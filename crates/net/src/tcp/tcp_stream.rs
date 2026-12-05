// Copyright 2015-2016 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! This module contains all the TCP structures for demuxing TCP into streams of DNS packets.

use core::future::poll_fn;
use core::net::SocketAddr;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;

use futures_util::stream::Stream;
use tracing::debug;

use crate::proto::op::SerialMessage;
use crate::runtime::DnsTcpStream;
use crate::xfer::{BufDnsStreamHandle, StreamReceiver};

/// A Stream used for sending data to and from a remote DNS endpoint (client or server).
#[must_use = "futures do nothing unless polled"]
pub struct TcpStream<S: DnsTcpStream> {
    socket: S,
    outbound_messages: StreamReceiver,
    /// Bytes read from the socket that do not make up a whole message yet.
    rx: Buffer,
    /// Messages not written to the socket yet, each with its length prefix.
    tx: Buffer,
    peer_addr: SocketAddr,
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Waits until the next message has started to arrive.
    ///
    /// Returns `false` if the peer closed the connection before it did. This tells how long the
    /// connection has been idle apart from how long a message takes to arrive.
    pub async fn wait(&mut self) -> io::Result<bool> {
        poll_fn(|cx| {
            if self.rx.is_empty() {
                self.rx.trim(TRIM_THRESHOLD);
                ready!(self.rx.poll_fill(cx, &mut self.socket, READ_CHUNK))?;
            }

            Poll::Ready(Ok(!self.rx.is_empty()))
        })
        .await
    }

    /// Writes a message to the connection and flushes it.
    pub async fn send(&mut self, message: &[u8]) -> io::Result<()> {
        poll_fn(|cx| self.poll_write(cx, message)).await?;
        poll_fn(|cx| self.poll_flush(cx)).await
    }

    /// Returns the address of the peer connection.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Initializes a TcpStream with an established connection.
    ///
    /// Uses the default buffer size (32) for the outbound message queue.
    ///
    /// # Arguments
    ///
    /// * `stream` - the established IO stream for communication
    /// * `peer_addr` - address of the remote peer
    pub fn from_stream(stream: S, peer_addr: SocketAddr) -> (Self, BufDnsStreamHandle) {
        let (message_sender, outbound_messages) = BufDnsStreamHandle::new(peer_addr);
        let stream = Self::from_stream_with_receiver(stream, peer_addr, outbound_messages);
        (stream, message_sender)
    }

    /// Wraps a stream where a sender and receiver have already been established
    pub fn from_stream_with_receiver(
        socket: S,
        peer_addr: SocketAddr,
        outbound_messages: StreamReceiver,
    ) -> Self {
        Self {
            socket,
            outbound_messages,
            rx: Buffer::default(),
            tx: Buffer::default(),
            peer_addr,
        }
    }
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Writes queued messages until all are written and flushed, or the socket is not ready.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_flush(cx))?;

            let Poll::Ready(Some(message)) = Pin::new(&mut self.outbound_messages).poll_next(cx)
            else {
                break;
            };

            let (buffer, dst) = message.into();
            // This is TCP, so a message for any other destination is an error.
            if self.peer_addr != dst {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mismatched peer: {} and dst: {dst}", self.peer_addr),
                )));
            }

            let Ok(len) = u16::try_from(buffer.len()) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "message of {} bytes does not fit the 16-bit TCP length prefix",
                        buffer.len()
                    ),
                )));
            };

            debug!("sending message len: {} to: {}", buffer.len(), dst);
            self.tx.reserve(2 + buffer.len());
            self.tx.extend_from_slice(&len.to_be_bytes());
            self.tx.extend_from_slice(&buffer);
        }

        self.poll_flush(cx)
    }

    /// Encodes `message` with its length prefix into the write buffer, after flushing any
    /// buffered bytes.
    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        message: &[u8],
    ) -> Poll<io::Result<()>> {
        let Ok(len) = u16::try_from(message.len()) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "message of {} bytes does not fit the 16-bit TCP length prefix",
                    message.len()
                ),
            )));
        };

        ready!(self.poll_flush(cx))?;

        self.tx.reserve(2 + message.len());
        self.tx.extend_from_slice(&len.to_be_bytes());
        self.tx.extend_from_slice(message);
        Poll::Ready(Ok(()))
    }

    /// Writes buffered messages to the socket and flushes it.
    pub(super) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx.is_empty() {
            let n = ready!(Pin::new(&mut self.socket).poll_write(cx, &self.tx))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write message to the socket",
                )));
            }
            self.tx.advance(n);
        }

        self.tx.trim(TRIM_THRESHOLD);

        Pin::new(&mut self.socket).poll_flush(cx)
    }
}

impl<S: DnsTcpStream> Stream for TcpStream<S> {
    type Item = io::Result<SerialMessage>;

    /// Reads the next message, or returns `None` if the peer closed the connection between
    /// messages.
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;

        // Queued messages are written before anything is read.
        if let Err(error) = ready!(this.poll_send(cx)) {
            return Poll::Ready(Some(Err(error)));
        }

        loop {
            // A message starts with its 16-bit length prefix.
            if this.rx.len() >= 2 {
                let len = usize::from(u16::from_be_bytes([this.rx[0], this.rx[1]]));
                if this.rx.len() >= 2 + len {
                    this.rx.advance(2);
                    let message = this.rx.read(len).to_vec();
                    return Poll::Ready(Some(Ok(SerialMessage::new(message, this.peer_addr))));
                }
            }

            this.rx.trim(TRIM_THRESHOLD);

            if ready!(this.rx.poll_fill(cx, &mut this.socket, READ_CHUNK))? == 0 {
                return Poll::Ready((!this.rx.is_empty()).then(|| {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "closed while reading message",
                    ))
                }));
            }
        }
    }
}

use self::buffer::Buffer;

mod buffer {
    use core::ops::Deref;
    use core::pin::Pin;
    use core::task::{Context, Poll, ready};
    use std::io;

    use futures_io::AsyncRead;

    /// Contiguous byte buffer with a read cursor that compacts before growing.
    #[derive(Default)]
    pub(super) struct Buffer {
        buf: Vec<u8>,
        start: usize,
        end: usize,
    }

    impl Buffer {
        /// Reads bytes from `reader` into the buffer's spare capacity, growing by at least
        /// `chunk` bytes first when full.
        pub(super) fn poll_fill(
            &mut self,
            cx: &mut Context<'_>,
            reader: &mut (impl AsyncRead + Unpin),
            chunk: usize,
        ) -> Poll<io::Result<usize>> {
            assert!(chunk > 0);
            if self.end == self.buf.len() {
                self.reserve(chunk);
                self.buf.resize(self.buf.capacity(), 0);
            }
            let n = ready!(Pin::new(reader).poll_read(cx, &mut self.buf[self.end..]))?;
            self.end += n;
            Poll::Ready(Ok(n))
        }

        pub(super) fn extend_from_slice(&mut self, bytes: &[u8]) {
            self.reserve(bytes.len());
            let tail = self.buf.len() - self.end;
            let copy = bytes.len().min(tail);
            self.buf[self.end..self.end + copy].copy_from_slice(&bytes[..copy]);
            self.buf.extend_from_slice(&bytes[copy..]);
            self.end += bytes.len();
        }

        pub(super) fn reserve(&mut self, additional: usize) {
            if self.buf.capacity() - self.end >= additional {
                return;
            }
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            if self.buf.capacity() - self.end < additional {
                // `Vec::reserve` reserves beyond `self.buf.len()`, not `self.end`.
                self.buf.reserve(additional - (self.buf.len() - self.end));
            }
        }

        pub(super) fn read(&mut self, n: usize) -> &[u8] {
            let start = self.start;
            self.advance(n);
            &self.buf[start..start + n]
        }

        pub(super) fn advance(&mut self, n: usize) {
            assert!(n <= self.len());
            self.start += n;
            if self.start == self.end {
                self.start = 0;
                self.end = 0;
            }
        }

        /// Drops the backing allocation if the buffer is empty and larger than `threshold`.
        pub(super) fn trim(&mut self, threshold: usize) {
            if self.is_empty() && self.buf.capacity() > threshold {
                *self = Self::default();
            }
        }
    }

    impl Deref for Buffer {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            &self.buf[self.start..self.end]
        }
    }
}

/// Initial and minimum growth size of the read buffer, sized for a typical DNS message so the
/// buffer grows as bytes arrive instead of preallocating the announced length.
const READ_CHUNK: usize = 512;

/// Buffers larger than this are dropped once drained so one large message does not keep memory
/// allocated on a long-lived connection.
const TRIM_THRESHOLD: usize = 8 * 1024;

#[cfg(test)]
#[cfg(feature = "tokio")]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::io;

    use futures_util::StreamExt;
    use test_support::subscribe;
    use tokio::io::AsyncWriteExt;

    use super::TcpStream;
    use crate::runtime::{RuntimeProvider, TokioRuntimeProvider};
    use crate::tcp::tests::tcp_stream_test;

    #[tokio::test]
    async fn test_tcp_stream_ipv4() {
        subscribe();
        tcp_stream_test(IpAddr::V4(Ipv4Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_stream_ipv6() {
        subscribe();
        tcp_stream_test(IpAddr::V6(Ipv6Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_stream_rejects_oversized_message() {
        subscribe();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (_server, _) = listener.accept().unwrap();
        let (mut stream, _sender) = TcpStream::from_stream(tcp, server_addr);

        // 65536 bytes would wrap to a length prefix of 0
        let oversized = vec![0; usize::from(u16::MAX) + 1];
        let error = stream.send(&oversized).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn test_tcp_stream_reads_empty_message() {
        subscribe();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let (mut stream, _sender) = TcpStream::from_stream(tcp, server_addr);

        peer.write_all(&[0, 0, 0, 1, 7]).await.unwrap();
        let empty = stream.next().await.unwrap().unwrap();
        assert!(empty.bytes().is_empty());
        let message = stream.next().await.unwrap().unwrap();
        assert_eq!(message.bytes(), [7]);
    }
}

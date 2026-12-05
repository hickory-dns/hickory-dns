// Copyright 2015-2016 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! This module contains all the TCP structures for demuxing TCP into streams of DNS packets.

use core::net::SocketAddr;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::stream::Stream;
use futures_util::{self, Sink, SinkExt, future::poll_fn, ready};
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
    rx: BytesMut,
    /// Messages not written to the socket yet, each with its length prefix.
    tx: BytesMut,
    peer_addr: SocketAddr,
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Waits until the next message has started to arrive; see [`Self::poll_wait()`].
    pub async fn wait(&mut self) -> io::Result<bool> {
        poll_fn(|cx| self.poll_wait(cx)).await
    }

    /// Waits until the next message has started to arrive.
    ///
    /// Returns `false` if the peer closed the connection before it did. This tells how long the
    /// connection has been idle apart from how long a message takes to arrive.
    pub fn poll_wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.rx.is_empty() {
            ready!(self.poll_fill(cx))?;
        }

        Poll::Ready(Ok(!self.rx.is_empty()))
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
            rx: BytesMut::new(),
            tx: BytesMut::new(),
            peer_addr,
        }
    }
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Writes queued messages until all are written and flushed, or the socket is not ready.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_ready_unpin(cx))?;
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

            debug!("sending message len: {} to: {}", buffer.len(), dst);
            self.start_send_unpin(Bytes::from(buffer))?;
        }

        self.poll_flush_unpin(cx)
    }

    /// Reads bytes from the socket into the read buffer, returning how many were read.
    ///
    /// Like `tokio_util::io::poll_read_buf()`, but for futures-io, which only reads into
    /// initialized memory.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let start = self.rx.len();
        self.rx.resize(start + READ_CHUNK, 0);
        let result = Pin::new(&mut self.socket).poll_read(cx, &mut self.rx[start..]);
        let n = match result {
            Poll::Ready(Ok(n)) => n,
            _ => 0,
        };
        self.rx.truncate(start + n);
        result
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
                    return Poll::Ready(Some(Ok(SerialMessage::new(
                        this.rx.split_to(len).to_vec(),
                        this.peer_addr,
                    ))));
                }
            }

            if ready!(this.poll_fill(cx))? == 0 {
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

impl<S: DnsTcpStream> Sink<Bytes> for TcpStream<S> {
    type Error = io::Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx.len() >= FLUSH_THRESHOLD {
            return self.poll_flush(cx);
        }

        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, message: Bytes) -> io::Result<()> {
        let Ok(len) = u16::try_from(message.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "message of {} bytes does not fit the 16-bit TCP length prefix",
                    message.len()
                ),
            ));
        };

        self.tx.reserve(2 + message.len());
        self.tx.put_u16(len);
        self.tx.extend_from_slice(&message);
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.tx.is_empty() {
            let n = ready!(Pin::new(&mut this.socket).poll_write(cx, &this.tx))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write message to the socket",
                )));
            }
            this.tx.advance(n);
        }

        Pin::new(&mut this.socket).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.socket).poll_close(cx)
    }
}

/// The most bytes read from the socket at once, so the read buffer grows as bytes arrive.
const READ_CHUNK: usize = 4096;

/// Once this many bytes are waiting to be written, `poll_ready()` flushes them out before it
/// accepts another message, as tokio-util's `Framed` does by default.
const FLUSH_THRESHOLD: usize = 8 * 1024;

#[cfg(test)]
#[cfg(feature = "tokio")]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::io;

    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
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
        let (mut stream, _) = TcpStream::from_stream(tcp, server_addr);

        // 65536 bytes would wrap to a length prefix of 0
        let oversized = Bytes::from(vec![0; usize::from(u16::MAX) + 1]);
        let error = stream.send(oversized).await.unwrap_err();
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

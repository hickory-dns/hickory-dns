// Copyright 2015-2016 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! This module contains all the TCP structures for demuxing TCP into streams of DNS packets.

use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;

use crate::runtime::DnsTcpStream;

/// A connection that sends and receives length-prefixed DNS messages (client or server).
///
/// All state lives in the struct, so a cancelled read resumes where it left off.
pub struct TcpStream<S: DnsTcpStream> {
    socket: S,
    /// Bytes read from the socket that do not make up a whole message yet.
    rx: Buffer,
    /// Messages not written to the socket yet, each with its length prefix.
    tx: Buffer,
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Wraps an established connection.
    pub fn new(socket: S) -> Self {
        Self {
            socket,
            rx: Buffer::default(),
            tx: Buffer::default(),
        }
    }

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

    /// Reads the next message, or returns `Ok(None)` if the peer closed the connection between
    /// messages.
    pub async fn recv(&mut self) -> io::Result<Option<&[u8]>> {
        let len = poll_fn(|cx| self.poll_frame(cx)).await?;
        Ok(len.map(|len| self.rx.read(len)))
    }

    /// Writes a message to the connection and flushes it.
    ///
    /// If this is cancelled, the message may be partly written, and the next call first writes the
    /// rest of it. Sending the same message again would send it twice, so drop the connection
    /// instead.
    pub async fn send(&mut self, message: &[u8]) -> io::Result<()> {
        poll_fn(|cx| self.poll_write(cx, message)).await?;
        poll_fn(|cx| self.poll_flush(cx)).await
    }

    /// Polls for the next message; see [`Self::recv()`].
    pub(super) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<&[u8]>>> {
        Poll::Ready(Ok(ready!(self.poll_frame(cx))?.map(|len| self.rx.read(len))))
    }

    /// Encodes `message` with its length prefix into the write buffer, flushing first once
    /// [`FLUSH_THRESHOLD`] bytes are waiting.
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

        if self.tx.len() >= FLUSH_THRESHOLD {
            ready!(self.poll_flush(cx))?;
        }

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

    /// Polls until a whole message is in the read buffer, advancing past its length prefix and
    /// returning its length.
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        loop {
            // A message starts with its 16-bit length prefix.
            if self.rx.len() >= 2 {
                let len = usize::from(u16::from_be_bytes([self.rx[0], self.rx[1]]));
                if self.rx.len() >= 2 + len {
                    self.rx.advance(2);
                    return Poll::Ready(Ok(Some(len)));
                }
            }

            self.rx.trim(TRIM_THRESHOLD);

            if ready!(self.rx.poll_fill(cx, &mut self.socket, READ_CHUNK))? == 0 {
                return Poll::Ready(if self.rx.is_empty() {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "closed while reading message",
                    ))
                });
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

        #[cfg(test)]
        pub(super) fn capacity(&self) -> usize {
            self.buf.capacity()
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

/// Once this many bytes are waiting to be written, `poll_write()` flushes them out before it
/// accepts another message.
const FLUSH_THRESHOLD: usize = 8 * 1024;

/// Buffers larger than this are dropped once drained so one large message does not keep memory
/// allocated on a long-lived connection.
const TRIM_THRESHOLD: usize = 8 * 1024;

#[cfg(test)]
#[cfg(feature = "tokio")]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use core::time::Duration;
    use std::io;

    use test_support::subscribe;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    use super::{TRIM_THRESHOLD, TcpStream};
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
        let mut stream = TcpStream::new(tcp);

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
        let mut stream = TcpStream::new(tcp);

        peer.write_all(&[0, 0, 0, 1, 7]).await.unwrap();
        let empty = stream.recv().await.unwrap().unwrap();
        assert!(empty.is_empty());
        let message = stream.recv().await.unwrap().unwrap();
        assert_eq!(message, [7]);
    }

    #[tokio::test]
    async fn test_tcp_stream_reassembles_fragmented_message() {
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
        let mut stream = TcpStream::new(tcp);

        // The length prefix and the start of the message arrive first.
        peer.write_all(&[0, 5, 1, 2]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), stream.recv())
                .await
                .is_err()
        );

        peer.write_all(&[3, 4, 5]).await.unwrap();
        let message = stream.recv().await.unwrap().unwrap();
        assert_eq!(message, [1, 2, 3, 4, 5]);
    }

    #[tokio::test]
    async fn test_tcp_stream_yields_messages_arriving_together() {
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
        let mut stream = TcpStream::new(tcp);

        // Two messages arrive in one write.
        peer.write_all(&[0, 3, 1, 2, 3, 0, 2, 4, 5]).await.unwrap();
        let first = stream.recv().await.unwrap().unwrap();
        assert_eq!(first, [1, 2, 3]);
        let second = stream.recv().await.unwrap().unwrap();
        assert_eq!(second, [4, 5]);
    }

    #[tokio::test]
    async fn test_tcp_stream_accepts_maximum_message() {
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
        let mut stream = TcpStream::new(tcp);

        // 65535 bytes is the largest message the length prefix can announce.
        let message = vec![7; usize::from(u16::MAX)];
        let mut frame = u16::MAX.to_be_bytes().to_vec();
        frame.extend_from_slice(&message);
        peer.write_all(&frame).await.unwrap();

        let received = stream.recv().await.unwrap().unwrap();
        assert_eq!(received, message);
    }

    #[tokio::test]
    async fn test_tcp_stream_does_not_preallocate_message() {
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
        let mut stream = TcpStream::new(tcp);

        // Announce the largest message, but send none of it.
        peer.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), stream.recv())
                .await
                .is_err()
        );

        // Only the prefix has been read, so the buffer has not grown to the announced length.
        assert_eq!(stream.rx.len(), 2);
        assert!(stream.rx.capacity() < 2 + usize::from(u16::MAX));
    }

    #[tokio::test]
    async fn test_tcp_stream_drops_oversized_buffers() {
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
        let mut stream = TcpStream::new(tcp);

        let large = vec![7; usize::from(u16::MAX)];
        let peer_task = tokio::spawn(async move {
            let mut buf = vec![0; 2 + usize::from(u16::MAX)];
            peer.read_exact(&mut buf).await.unwrap();
            peer.write_all(&buf).await.unwrap();
            peer
        });

        stream.send(&large).await.unwrap();
        assert_eq!(stream.tx.capacity(), 0);

        let received = stream.recv().await.unwrap().unwrap();
        assert_eq!(received, large);
        assert!(stream.rx.capacity() > TRIM_THRESHOLD);

        let mut peer = peer_task.await.unwrap();
        peer.write_all(&[0, 1, 9]).await.unwrap();
        let small = stream.recv().await.unwrap().unwrap();
        assert_eq!(small, [9]);
        assert!(stream.rx.capacity() <= TRIM_THRESHOLD);
    }
}

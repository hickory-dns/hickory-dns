// Copyright 2015-2016 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! This module contains all the TCP structures for demuxing TCP into streams of DNS packets.

use core::net::SocketAddr;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use core::time::Duration;
use std::io;

use futures_util::io::{ReadHalf, WriteHalf};
use futures_util::stream::{Stream, StreamExt};
use futures_util::{self, future::Future};
use tracing::debug;

use super::{FrameReader, FrameWriter};
use crate::proto::op::SerialMessage;
use crate::runtime::{DnsTcpStream, Time};
use crate::xfer::{BufDnsStreamHandle, StreamReceiver};

/// A Stream used for sending data to and from a remote DNS endpoint (client or server).
#[must_use = "futures do nothing unless polled"]
pub struct TcpStream<S: DnsTcpStream> {
    reader: FrameReader<ReadHalf<S>>,
    writer: FrameWriter<WriteHalf<S>>,
    outbound_messages: StreamReceiver,
    peer_addr: SocketAddr,
}

impl<S: DnsTcpStream> TcpStream<S> {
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

    /// Initializes a TcpStream with an established connection and explicit buffer size.
    ///
    /// Use this when you need a larger buffer to handle high message rates without
    /// dropping messages due to backpressure.
    ///
    /// # Arguments
    ///
    /// * `stream` - the established IO stream for communication
    /// * `peer_addr` - address of the remote peer
    /// * `buffer_size` - maximum number of messages that can be queued for sending
    pub fn from_stream_with_buffer_size(
        stream: S,
        peer_addr: SocketAddr,
        buffer_size: usize,
    ) -> (Self, BufDnsStreamHandle) {
        let (message_sender, outbound_messages) =
            BufDnsStreamHandle::with_buffer_size(peer_addr, buffer_size);
        let stream = Self::from_stream_with_receiver(stream, peer_addr, outbound_messages);
        (stream, message_sender)
    }

    /// Wraps a stream where a sender and receiver have already been established
    pub fn from_stream_with_receiver(
        socket: S,
        peer_addr: SocketAddr,
        outbound_messages: StreamReceiver,
    ) -> Self {
        let (reader, writer) = socket.framed();
        Self {
            reader,
            writer,
            outbound_messages,
            peer_addr,
        }
    }

    /// Creates a new future of the eventually establish a IO stream connection or fail trying
    ///
    /// # Arguments
    ///
    /// * `future` - underlying stream future which this tcp stream relies on
    /// * `name_server` - the IP and Port of the DNS server to connect to
    /// * `timeout` - connection timeout
    pub fn with_future<F: Future<Output = Result<S, io::Error>> + Send + 'static>(
        future: F,
        name_server: SocketAddr,
        timeout: Duration,
    ) -> (
        impl Future<Output = Result<Self, io::Error>> + Send,
        BufDnsStreamHandle,
    ) {
        let (message_sender, outbound_messages) = BufDnsStreamHandle::new(name_server);
        let stream_fut = async move {
            let socket = S::Time::timeout(timeout, future).await??;
            debug!("TCP connection established to: {}", name_server);
            Ok(Self::from_stream_with_receiver(
                socket,
                name_server,
                outbound_messages,
            ))
        };

        (stream_fut, message_sender)
    }

    /// Writes queued outbound messages, returning `Ready` once all of them have been flushed.
    ///
    /// New messages are only taken from the queue once the previous ones have been written, so a
    /// peer that stops reading pushes back on the senders instead of growing the write buffer.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let drained = self.writer.is_empty();
            if drained {
                while let Poll::Ready(Some(message)) = self.outbound_messages.poll_next_unpin(cx) {
                    let (buffer, dst) = message.into_parts();
                    // This is TCP, every message must go to our peer.
                    if dst != self.peer_addr {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("mismatched peer: {} and dst: {dst}", self.peer_addr),
                        )));
                    }
                    debug!("sending message len: {} to: {}", buffer.len(), dst);
                    self.writer.feed(&buffer)?;
                }
            }

            ready!(self.writer.poll_flush(cx))?;
            if drained {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<S: DnsTcpStream> Stream for TcpStream<S> {
    type Item = io::Result<SerialMessage>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;

        // Keep reading while writes are pending, so that two peers that both stop to write
        // cannot deadlock each other.
        if let Poll::Ready(Err(error)) = this.poll_send(cx) {
            return Poll::Ready(Some(Err(error)));
        }

        match ready!(this.reader.poll_wait(cx)) {
            Ok(true) => {}
            Ok(false) => return Poll::Ready(None),
            Err(error) => return Poll::Ready(Some(Err(error))),
        }
        let frame = ready!(this.reader.poll_read(cx));
        Poll::Ready(Some(
            frame.map(|bytes| SerialMessage::new(bytes.into(), this.peer_addr)),
        ))
    }
}

#[cfg(test)]
#[cfg(feature = "tokio")]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use core::time::Duration;
    use std::io;

    use futures_util::StreamExt;
    use test_support::subscribe;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::TcpStream;
    use crate::proto::op::SerialMessage;
    use crate::runtime::{RuntimeProvider, TokioRuntimeProvider, iocompat::AsyncIoTokioAsStd};
    use crate::tcp::tests::tcp_stream_test;
    use crate::xfer::dns_handle::DnsStreamHandle;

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
        let (mut stream, mut sender) = TcpStream::from_stream(tcp, server_addr);

        // 65536 bytes would wrap to a length prefix of 0
        let oversized = vec![0; usize::from(u16::MAX) + 1];
        sender
            .send(SerialMessage::new(oversized, server_addr))
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("oversized message was written instead of rejected");
        let Some(Err(error)) = result else {
            panic!("expected an error for the oversized message");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn test_tcp_stream_reads_while_writes_are_blocked() {
        subscribe();
        let (client, mut server) = tokio::io::duplex(64);
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let (mut stream, mut sender) = TcpStream::from_stream(AsyncIoTokioAsStd(client), peer);

        // Both messages are larger than the pipe, so neither side can finish writing before the
        // other one reads.
        sender
            .send(SerialMessage::new(vec![1; 1024], peer))
            .unwrap();
        let mut server = tokio::spawn(async move {
            server.write_all(&1024u16.to_be_bytes()).await.unwrap();
            server.write_all(&[2; 1024]).await.unwrap();
            let mut request = vec![0; 2 + 1024];
            server.read_exact(&mut request).await.unwrap();
            // Keep the connection open, so the client doesn't see EOF.
            (request, server)
        });

        let response = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("client stopped reading while its write was blocked")
            .unwrap()
            .unwrap();
        assert_eq!(response.bytes(), &[2; 1024][..]);

        let (request, _server) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = &mut server => result.unwrap(),
                _ = stream.next() => panic!("unexpected message from the server"),
            }
        })
        .await
        .expect("request was not written");
        assert_eq!(request[..2], 1024u16.to_be_bytes());
        assert!(request[2..].iter().all(|&byte| byte == 1));
    }
}

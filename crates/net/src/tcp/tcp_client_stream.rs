// Copyright 2015-2016 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use core::net::SocketAddr;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use core::time::Duration;
use std::future::Future;
use std::io;

use futures_util::io::{ReadHalf, WriteHalf};
use futures_util::stream::{Stream, StreamExt};
use tracing::debug;

use super::{FrameReader, FrameWriter};
use crate::DnsMultiplexer;
use crate::error::NetError;
use crate::proto::op::SerialMessage;
#[cfg(feature = "tokio")]
use crate::runtime::TokioTime;
#[cfg(feature = "tokio")]
use crate::runtime::iocompat::AsyncIoTokioAsStd;
use crate::runtime::{DnsTcpStream, RuntimeProvider, Spawn};
use crate::xfer::{BufDnsStreamHandle, DnsClientStream, DnsExchange, StreamReceiver};

/// A DNS client stream over TCP, sending and receiving length-prefixed DNS messages.
///
/// Use with [`DnsMultiplexer`].
#[must_use = "futures do nothing unless polled"]
pub struct TcpClientStream<S: DnsTcpStream> {
    reader: FrameReader<ReadHalf<S>>,
    writer: FrameWriter<WriteHalf<S>>,
    outbound_messages: StreamReceiver,
    peer_addr: SocketAddr,
}

impl<S: DnsTcpStream> TcpClientStream<S> {
    /// Create a new [`DnsExchange`] wrapped around a multiplexed [`TcpClientStream`]
    ///
    /// # Arguments
    ///
    /// * `remote_addr` - Address of the remote nameserver
    /// * `bind_addr` - Optional local address to bind to
    /// * `connect_timeout` - Timeout for establishing the TCP connection
    /// * `request_timeout` - Timeout for individual DNS requests
    /// * `max_active_requests` - Optional limit on concurrent in-flight requests.
    ///   If `None`, uses the default (32).
    /// * `provider` - Runtime provider for spawning background tasks
    pub async fn exchange<P: RuntimeProvider<Tcp = S>>(
        remote_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        connect_timeout: Duration,
        request_timeout: Duration,
        max_active_requests: Option<usize>,
        provider: P,
    ) -> Result<DnsExchange<P>, NetError> {
        let mut handle = provider.create_handle();
        let (future, sender) = Self::new(remote_addr, bind_addr, Some(connect_timeout), provider);

        // TODO: need config for Signer...
        let mut multiplexer =
            DnsMultiplexer::new(future.await?, sender).with_timeout(request_timeout);
        if let Some(max) = max_active_requests {
            multiplexer = multiplexer.with_max_active_requests(max);
        }
        let (exchange, bg) = DnsExchange::from_stream(multiplexer);
        handle.spawn_bg(bg);
        Ok(exchange)
    }

    /// Create a new TcpClientStream
    pub fn new<P: RuntimeProvider<Tcp = S>>(
        peer_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
        provider: P,
    ) -> (
        impl Future<Output = Result<Self, NetError>> + Send + 'static,
        BufDnsStreamHandle,
    ) {
        let (sender, outbound_messages) = BufDnsStreamHandle::new(peer_addr);
        (
            async move {
                let tcp = provider.connect_tcp(peer_addr, bind_addr, timeout).await?;
                Ok(Self::from_stream_with_receiver(
                    tcp,
                    peer_addr,
                    outbound_messages,
                ))
            },
            sender,
        )
    }

    /// Wraps an established connection to `peer_addr`.
    ///
    /// Returns the stream along with a handle for sending messages on it, which queues up to 32
    /// messages.
    pub fn from_stream(socket: S, peer_addr: SocketAddr) -> (Self, BufDnsStreamHandle) {
        let (sender, outbound_messages) = BufDnsStreamHandle::new(peer_addr);
        let stream = Self::from_stream_with_receiver(socket, peer_addr, outbound_messages);
        (stream, sender)
    }

    /// Wraps an established connection to `peer_addr`, sending the messages from
    /// `outbound_messages`.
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

impl<S: DnsTcpStream> DnsClientStream for TcpClientStream<S> {
    type Time = S::Time;

    fn name_server_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

impl<S: DnsTcpStream> Stream for TcpClientStream<S> {
    type Item = Result<SerialMessage, NetError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;

        // Keep reading while writes are pending, so that two peers that both stop to write
        // cannot deadlock each other.
        if let Poll::Ready(Err(error)) = this.poll_send(cx) {
            return Poll::Ready(Some(Err(error.into())));
        }

        match ready!(this.reader.poll_wait(cx)) {
            Ok(true) => {}
            Ok(false) => return Poll::Ready(None),
            Err(error) => return Poll::Ready(Some(Err(error.into()))),
        }
        let frame = ready!(this.reader.poll_read(cx));
        Poll::Ready(Some(
            frame
                .map(|bytes| SerialMessage::new(bytes.into(), this.peer_addr))
                .map_err(NetError::from),
        ))
    }
}

#[cfg(feature = "tokio")]
impl<T> DnsTcpStream for AsyncIoTokioAsStd<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + Sized + 'static,
{
    type Time = TokioTime;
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

    use super::TcpClientStream;
    use crate::error::NetError;
    use crate::proto::op::SerialMessage;
    use crate::runtime::{RuntimeProvider, TokioRuntimeProvider, iocompat::AsyncIoTokioAsStd};
    use crate::tcp::tests::tcp_client_stream_test;
    use crate::xfer::dns_handle::DnsStreamHandle;

    #[tokio::test]
    async fn test_tcp_client_stream_ipv4() {
        subscribe();
        tcp_client_stream_test(IpAddr::V4(Ipv4Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_client_stream_ipv6() {
        subscribe();
        tcp_client_stream_test(IpAddr::V6(Ipv6Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_client_stream_rejects_oversized_message() {
        subscribe();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (_server, _) = listener.accept().unwrap();
        let (mut stream, mut sender) = TcpClientStream::from_stream(tcp, server_addr);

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
        assert!(
            matches!(&error, NetError::Io(error) if error.kind() == io::ErrorKind::InvalidData),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn test_tcp_client_stream_reads_while_writes_are_blocked() {
        subscribe();
        let (client, mut server) = tokio::io::duplex(64);
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let (mut stream, mut sender) =
            TcpClientStream::from_stream(AsyncIoTokioAsStd(client), peer);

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

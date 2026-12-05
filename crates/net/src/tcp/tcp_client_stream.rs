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

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, stream::Stream};
use tracing::debug;

use crate::error::NetError;
use crate::proto::op::SerialMessage;
#[cfg(feature = "tokio")]
use crate::runtime::TokioTime;
#[cfg(feature = "tokio")]
use crate::runtime::iocompat::AsyncIoTokioAsStd;
use crate::runtime::{DnsTcpStream, RuntimeProvider, Spawn};
use crate::tcp::TcpStream;
use crate::xfer::{DnsClientStream, DnsExchange, StreamReceiver};
use crate::{BufDnsStreamHandle, DnsMultiplexer};

/// Tcp client stream
///
/// Use with `hickory_client::client::DnsMultiplexer` impls. Messages queued through the
/// [`BufDnsStreamHandle`] are written while responses are read, so neither direction waits for
/// the other.
#[must_use = "futures do nothing unless polled"]
pub struct TcpClientStream<S>
where
    S: DnsTcpStream,
{
    tcp_stream: TcpStream<S>,
    outbound_messages: StreamReceiver,
    /// Whether the peer closed the connection while messages were still being written.
    eof: bool,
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
                Ok(Self::from_stream(
                    TcpStream::new(tcp, peer_addr),
                    outbound_messages,
                ))
            },
            sender,
        )
    }

    /// Wraps the TcpStream in TcpClientStream, writing the messages from `outbound_messages`
    pub fn from_stream(tcp_stream: TcpStream<S>, outbound_messages: StreamReceiver) -> Self {
        Self {
            tcp_stream,
            outbound_messages,
            eof: false,
        }
    }

    /// Writes queued messages until all are written and flushed, or the socket is not ready.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.tcp_stream.poll_ready_unpin(cx))?;
            let Poll::Ready(Some(message)) = self.outbound_messages.poll_next_unpin(cx) else {
                break;
            };

            let (buffer, dst) = message.into_parts();
            // This is TCP, so a message for any other destination is an error.
            let peer = self.tcp_stream.peer_addr();
            if peer != dst {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mismatched peer: {peer} and dst: {dst}"),
                )));
            }

            debug!("sending message len: {} to: {}", buffer.len(), dst);
            self.tcp_stream.start_send_unpin(Bytes::from(buffer))?;
        }

        self.tcp_stream.poll_flush_unpin(cx)
    }
}

impl<S: DnsTcpStream> DnsClientStream for TcpClientStream<S> {
    type Time = S::Time;

    fn name_server_addr(&self) -> SocketAddr {
        self.tcp_stream.peer_addr()
    }
}

impl<S: DnsTcpStream> Stream for TcpClientStream<S> {
    type Item = Result<SerialMessage, NetError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;

        // Keep reading while a write is blocked, so that both peers filling their send buffers
        // at the same time cannot stall the connection.
        let write = this.poll_send(cx);
        if let Poll::Ready(Err(error)) = write {
            return Poll::Ready(Some(Err(NetError::from(error))));
        }

        // The peer closed the connection; finish writing before ending the stream.
        if this.eof {
            return write.map(|_| None);
        }

        match ready!(this.tcp_stream.poll_next_unpin(cx)) {
            Some(Ok(message)) => Poll::Ready(Some(Ok(SerialMessage::new(
                Vec::from(message),
                this.tcp_stream.peer_addr(),
            )))),
            Some(Err(error)) => Poll::Ready(Some(Err(NetError::from(error)))),
            None if write.is_pending() => {
                // `poll_send` returned `Pending`, so the socket will wake us up.
                this.eof = true;
                Poll::Pending
            }
            None => Poll::Ready(None),
        }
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
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use core::time::Duration;

    use futures_util::StreamExt;
    use test_support::subscribe;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::TcpClientStream;
    use crate::proto::op::SerialMessage;
    use crate::runtime::{RuntimeProvider, TokioRuntimeProvider};
    use crate::tcp::TcpStream;
    use crate::tcp::tests::tcp_client_stream_test;
    use crate::xfer::{BufDnsStreamHandle, dns_handle::DnsStreamHandle};
    #[tokio::test]
    async fn test_tcp_stream_ipv4() {
        subscribe();
        tcp_client_stream_test(IpAddr::V4(Ipv4Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_stream_ipv6() {
        subscribe();
        tcp_client_stream_test(IpAddr::V6(Ipv6Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_client_stream_reads_while_write_is_blocked() {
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
        let (mut sender, outbound_messages) =
            BufDnsStreamHandle::with_buffer_size(server_addr, 512);
        let mut stream =
            TcpClientStream::from_stream(TcpStream::new(tcp, server_addr), outbound_messages);

        // The peer never reads, so these fill the socket buffers and block the write.
        for _ in 0..512 {
            sender
                .send(SerialMessage::new(vec![0; 60_000], server_addr))
                .unwrap();
        }
        peer.write_all(&[0, 3, 1, 2, 3]).await.unwrap();

        let message = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("reading stalled behind a blocked write")
            .unwrap()
            .unwrap();
        assert_eq!(message.bytes(), [1, 2, 3]);
    }

    #[tokio::test]
    async fn test_tcp_client_stream_finishes_writing_after_peer_closes() {
        subscribe();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let (mut sender, outbound_messages) = BufDnsStreamHandle::new(server_addr);
        let mut stream =
            TcpClientStream::from_stream(TcpStream::new(tcp, server_addr), outbound_messages);

        let (mut peer_read, mut peer_write) = peer.into_split();
        peer_write.shutdown().await.unwrap();
        let message = vec![7; 60_000];
        sender
            .send(SerialMessage::new(message.clone(), server_addr))
            .unwrap();

        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            peer_read.read_to_end(&mut buf).await.unwrap();
            buf
        });

        let end = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("stream did not end");
        assert!(end.is_none());
        drop(stream);

        let received = reader.await.unwrap();
        assert_eq!(received[..2], (message.len() as u16).to_be_bytes());
        assert_eq!(received[2..], message[..]);
    }
}

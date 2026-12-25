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
use std::io;

use futures_util::stream::Stream;
use tracing::debug;

use super::{REQUEST_TIMEOUT, TcpStream};
use crate::error::NetError;
use crate::proto::op::SerialMessage;
#[cfg(feature = "__dnssec")]
use crate::proto::rr::TSigner;
#[cfg(feature = "tokio")]
use crate::runtime::TokioTime;
#[cfg(feature = "tokio")]
use crate::runtime::iocompat::AsyncIoTokioAsStd;
use crate::runtime::{DnsTcpStream, RuntimeProvider, Spawn};
use crate::xfer::{
    CONNECT_TIMEOUT, DnsClientStream, DnsExchange, DnsRequestSender, StreamReceiver,
};
use crate::{BufDnsStreamHandle, DnsMultiplexer};

/// Builder for creating a TCP client stream with configurable options
pub struct TcpClientStreamBuilder<'a, P> {
    remote_addr: SocketAddr,
    bind_addr: Option<SocketAddr>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_active_requests: Option<usize>,
    #[cfg(feature = "__dnssec")]
    signer: Option<TSigner>,
    provider: &'a P,
}

impl<'a, P: RuntimeProvider> TcpClientStreamBuilder<'a, P> {
    /// Create a new builder for a multiplexed [`TcpClientStream`] to `remote_addr`
    pub fn new(remote_addr: SocketAddr, provider: &'a P) -> Self {
        Self {
            remote_addr,
            bind_addr: None,
            connect_timeout: CONNECT_TIMEOUT,
            request_timeout: REQUEST_TIMEOUT,
            max_active_requests: None,
            #[cfg(feature = "__dnssec")]
            signer: None,
            provider,
        }
    }

    /// Sets the local address to bind to for the TCP connection
    pub fn with_bind_addr(mut self, bind_addr: SocketAddr) -> Self {
        self.bind_addr = Some(bind_addr);
        self
    }

    /// Sets the timeout for establishing the TCP connection
    ///
    /// Defaults to [`CONNECT_TIMEOUT`].
    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Sets the timeout for individual DNS requests
    ///
    /// Defaults to [`REQUEST_TIMEOUT`].
    pub fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    /// Sets the maximum number of concurrent in-flight requests
    ///
    /// Defaults to 32.
    pub fn with_max_active_requests(mut self, max_active_requests: usize) -> Self {
        self.max_active_requests = Some(max_active_requests);
        self
    }

    /// Sets a signer to TSIG authenticate requests
    #[cfg(feature = "__dnssec")]
    pub fn with_signer(mut self, signer: TSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Establishes the TCP connection and returns a [`DnsRequestSender`] wrapped around the stream.
    ///
    /// The background task driving the connection is spawned on the provider's handle, so the
    /// provider must be kept alive for as long as the returned sender is used.
    pub async fn connect(self) -> Result<impl DnsRequestSender, NetError> {
        let Self {
            remote_addr,
            bind_addr,
            connect_timeout,
            request_timeout,
            max_active_requests,
            #[cfg(feature = "__dnssec")]
            signer,
            provider,
        } = self;

        let mut handle = provider.create_handle();
        let (sender, outbound_messages) = BufDnsStreamHandle::new(remote_addr);

        let tcp = provider
            .connect_tcp(remote_addr, bind_addr, Some(connect_timeout))
            .await?;
        let stream =
            TcpClientStream::from_stream(TcpStream::new(tcp), remote_addr, outbound_messages);

        let mut multiplexer = DnsMultiplexer::new(stream, sender).with_timeout(request_timeout);
        if let Some(max) = max_active_requests {
            multiplexer = multiplexer.with_max_active_requests(max);
        }
        #[cfg(feature = "__dnssec")]
        if let Some(signer) = signer {
            multiplexer = multiplexer.with_signer(signer);
        }
        let (exchange, bg) = DnsExchange::<P>::from_stream(multiplexer);
        handle.spawn_bg(bg);
        Ok(exchange)
    }
}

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
    peer_addr: SocketAddr,
    outbound_messages: StreamReceiver,
    /// Whether the peer closed the connection while messages were still being written.
    eof: bool,
}

impl<S: DnsTcpStream> TcpClientStream<S> {
    /// Wraps the TcpStream in TcpClientStream, writing the messages from `outbound_messages`.
    pub(crate) fn from_stream(
        tcp_stream: TcpStream<S>,
        peer_addr: SocketAddr,
        outbound_messages: StreamReceiver,
    ) -> Self {
        Self {
            tcp_stream,
            peer_addr,
            outbound_messages,
            eof: false,
        }
    }

    /// Writes queued messages until all are written and flushed, or the socket is not ready.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut outbound = Pin::new(&mut self.outbound_messages);
        while let Poll::Ready(Some(message)) = outbound.as_mut().poll_peek(cx) {
            // This is TCP, so a message for any other destination is an error.
            let dst = message.addr();
            if self.peer_addr != dst {
                let _ = outbound.as_mut().poll_next(cx);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mismatched peer: {} and dst: {dst}", self.peer_addr),
                )));
            }

            let len = message.bytes().len();
            let result = ready!(self.tcp_stream.poll_write(cx, message.bytes()));
            // Take the message off the queue even if writing it failed, or it would block the rest.
            let _ = outbound.as_mut().poll_next(cx);
            result?;
            debug!("sending message len: {len} to: {dst}");
        }

        self.tcp_stream.poll_flush(cx)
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

        match ready!(this.tcp_stream.poll_recv(cx)) {
            Ok(Some(message)) => Poll::Ready(Some(Ok(SerialMessage::new(
                message.to_vec(),
                this.peer_addr,
            )))),
            Err(error) => Poll::Ready(Some(Err(NetError::from(error)))),
            Ok(None) if write.is_pending() => {
                // `poll_send` returned `Pending`, so the socket will wake us up.
                this.eof = true;
                Poll::Pending
            }
            Ok(None) => Poll::Ready(None),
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
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use core::time::Duration;

    use futures_util::{FutureExt, StreamExt};
    use test_support::subscribe;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::TcpClientStream;
    use crate::proto::op::SerialMessage;
    use crate::runtime::iocompat::AsyncIoTokioAsStd;
    use crate::runtime::{RuntimeProvider, TokioRuntimeProvider};
    use crate::tcp::TcpStream;
    use crate::tcp::tests::tcp_client_stream_test;
    use crate::xfer::{BufDnsStreamHandle, DnsStreamHandle};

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
    async fn test_tcp_client_stream_drops_oversized_message() {
        subscribe();
        let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let (socket, mut peer) = duplex(64);
        let (mut sender, outbound_messages) = BufDnsStreamHandle::new(server_addr);
        let mut stream = TcpClientStream::from_stream(
            TcpStream::new(AsyncIoTokioAsStd(socket)),
            server_addr,
            outbound_messages,
        );

        // 65536 bytes would wrap to a length prefix of 0
        let oversized = vec![0; usize::from(u16::MAX) + 1];
        sender
            .send(SerialMessage::new(oversized, server_addr))
            .unwrap();
        sender
            .send(SerialMessage::new(vec![1, 2, 3], server_addr))
            .unwrap();
        peer.write_all(&[0, 1, 9]).await.unwrap();
        assert!(stream.next().await.unwrap().is_err());

        // The message behind it is still written, and responses are still read.
        let response = stream.next().await.unwrap().unwrap();
        assert_eq!(response.bytes(), [9]);
        let mut request = [0; 5];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [0, 3, 1, 2, 3]);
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
            TcpClientStream::from_stream(TcpStream::new(tcp), server_addr, outbound_messages);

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
        let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let (socket, mut peer) = duplex(64);
        let (mut sender, outbound_messages) = BufDnsStreamHandle::new(server_addr);
        let mut stream = TcpClientStream::from_stream(
            TcpStream::new(AsyncIoTokioAsStd(socket)),
            server_addr,
            outbound_messages,
        );

        peer.shutdown().await.unwrap();
        let message = vec![7; 1_000];
        sender
            .send(SerialMessage::new(message.clone(), server_addr))
            .unwrap();
        // The message does not fit the pipe, so the write is still blocked when the close is read.
        assert!(stream.next().now_or_never().is_none());

        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            peer.read_to_end(&mut buf).await.unwrap();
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

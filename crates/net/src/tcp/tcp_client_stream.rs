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

use futures_util::{StreamExt, stream::Stream};
use tracing::warn;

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
use crate::xfer::{CONNECT_TIMEOUT, DnsClientStream, DnsExchange, DnsRequestSender};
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
        let stream = TcpClientStream::from_stream(TcpStream::from_stream_with_receiver(
            tcp,
            remote_addr,
            outbound_messages,
        ));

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
/// Use with `hickory_client::client::DnsMultiplexer` impls
#[must_use = "futures do nothing unless polled"]
pub struct TcpClientStream<S>
where
    S: DnsTcpStream,
{
    tcp_stream: TcpStream<S>,
}

impl<S: DnsTcpStream> TcpClientStream<S> {
    /// Wraps the TcpStream in TcpClientStream
    pub(crate) fn from_stream(tcp_stream: TcpStream<S>) -> Self {
        Self { tcp_stream }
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
        let message = match ready!(self.tcp_stream.poll_next_unpin(cx)) {
            Some(Ok(t)) => t,
            Some(Err(e)) => return Poll::Ready(Some(Err(NetError::from(e)))),
            None => return Poll::Ready(None),
        };

        // this is busted if the tcp connection doesn't have a peer
        let peer = self.tcp_stream.peer_addr();
        if message.addr() != peer {
            // TODO: this should be an error, right?
            warn!("{} does not match name_server: {}", message.addr(), peer)
        }

        Poll::Ready(Some(Ok(message)))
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

    use test_support::subscribe;

    use crate::runtime::TokioRuntimeProvider;
    use crate::tcp::tests::tcp_client_stream_test;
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
}

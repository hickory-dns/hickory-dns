// Copyright 2015-2018 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! `Server` component for hosting domain name server operations.

use std::future::Future;
use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZero,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, future::poll_fn};
use hickory_net::runtime::{Accepted, DnsTcpListener, DnsTcpStream, DnsUdpSocket};
use hickory_proto::{
    op::{DEFAULT_MAX_PAYLOAD_LEN, Edns},
    rr::rdata::opt::NSIDPayload,
};
use ipnet::IpNet;
#[cfg(feature = "__tls")]
use rustls::{ServerConfig, server::ResolvesServerCert};
use tokio::task::JoinSet;
use tokio::time::{error::Elapsed, timeout};
#[cfg(feature = "__tls")]
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

#[cfg(feature = "metrics")]
use crate::metrics::ResponseHandlerMetrics;
#[cfg(feature = "__tls")]
use crate::net::{
    runtime::iocompat::{AsyncIoStdAsTokio, AsyncIoTokioAsStd},
    tls::default_provider,
};
use crate::{
    access::AccessControl,
    net::{
        BufDnsStreamHandle, DnsStreamHandle, NetError, runtime::TokioTime, tcp::TcpStream,
        xfer::Protocol,
    },
    proto::{
        op::{
            Header, LowerQuery, MessageRequest, MessageType, Metadata, OpCode, Queries,
            ResponseCode, SerialMessage,
        },
        serialize::binary::{BinDecodable, BinDecoder},
    },
    zone_handler::MessageResponseBuilder,
};

#[cfg(feature = "__https")]
mod h2_handler;
#[cfg(feature = "__https")]
pub use h2_handler::H2;
#[cfg(feature = "__h3")]
mod h3_handler;
#[cfg(feature = "__h3")]
pub use h3_handler::H3;
#[cfg(feature = "__quic")]
mod quic_handler;
#[cfg(feature = "__quic")]
pub use quic_handler::Quic;
mod request_handler;
pub use request_handler::{Request, RequestHandler, ResponseInfo};

// TODO, would be nice to have a Slab for buffers here...
/// A Futures based implementation of a DNS server
pub struct Server<T: RequestHandler> {
    context: Arc<ServerContext<T>>,
    join_set: JoinSet<Result<(), NetError>>,
}

impl<T: RequestHandler> Server<T> {
    /// Returns a [`ServerBuilder`] for a server with the specified handler.
    pub fn builder(handler: T) -> ServerBuilder<T> {
        ServerBuilder {
            context: ServerContext::new(handler),
        }
    }

    /// Registers a transport on this server.
    ///
    /// The transport's constructor initializes its listener and reports initialization errors.
    pub fn register(&mut self, transport: impl Transport) {
        debug!(
            transport = std::any::type_name_of_val(&transport),
            "registering transport"
        );
        self.join_set.spawn(transport.run(self.context.clone()));
    }

    /// Triggers a shutdown and waits for the registered transport tasks to finish.
    ///
    /// Transports stop accepting new work. Their local task sets are dropped,
    /// cancelling the owned tasks without waiting for cancellation to complete.
    /// Independently spawned request tasks may continue running.
    pub async fn shutdown_gracefully(&mut self) -> Result<(), NetError> {
        self.shutdown_token().cancel();

        // Wait for the server to complete.
        self.block_until_done().await
    }

    /// Returns a reference to the [`CancellationToken`] used to gracefully shut down the server.
    ///
    /// Once cancellation is requested, transports stop accepting new work.
    /// `block_until_done()` waits for the registered transport tasks to finish.
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.context.shutdown
    }

    /// This will run until all background tasks complete. If one or more tasks return an error,
    /// one will be chosen as the returned error for this future.
    pub async fn block_until_done(&mut self) -> Result<(), NetError> {
        if self.join_set.is_empty() {
            warn!("block_until_done called with no pending tasks");
            return Ok(());
        }

        let mut out = Ok(());
        while let Some(join_result) = self.join_set.join_next().await {
            match join_result {
                Ok(Ok(())) => continue,
                Ok(Err(e)) => out = Err(e),
                Err(e) => return Err(NetError::from(format!("internal error in spawn: {e}"))),
            }
        }

        out
    }
}

/// Builder and transport implementation for UDP.
///
/// Wraps an already-bound UDP socket and handles incoming DNS datagrams.
#[derive(Debug)]
pub struct Udp<S: DnsUdpSocket> {
    socket: S,
    max_concurrent: NonZero<usize>,
}

impl<S: DnsUdpSocket> Udp<S> {
    /// Constructs a new UDP transport.
    ///
    /// The `socket` must be already bound to the desired local address. The number of requests
    /// handled concurrently defaults to [`DEFAULT_MAX_CONCURRENT`].
    pub fn new(socket: S) -> Self {
        Self {
            socket,
            max_concurrent: DEFAULT_MAX_CONCURRENT,
        }
    }

    /// Sets the maximum number of requests handled concurrently per socket.
    ///
    /// While the limit is reached, further datagrams are left in the kernel receive buffer until
    /// a request finishes.
    pub fn max_concurrent(self, max_concurrent: NonZero<usize>) -> Self {
        Self {
            max_concurrent,
            ..self
        }
    }
}

impl<S: DnsUdpSocket + 'static> SealedTransport for Udp<S> {
    async fn run(self, cx: Arc<ServerContext<impl RequestHandler>>) -> Result<(), NetError> {
        let Self {
            socket,
            max_concurrent,
        } = self;
        let socket = Arc::new(socket);
        let mut buf = vec![0; usize::from(cx.max_payload_size)];
        let mut inner_join_set = JoinSet::new();
        loop {
            if inner_join_set.len() >= max_concurrent.get() {
                // Leave further datagrams in the kernel receive buffer until a request finishes,
                // so that the task set stays bounded.
                if cx
                    .shutdown
                    .run_until_cancelled(inner_join_set.join_next())
                    .await
                    .is_none()
                {
                    break;
                }
                continue;
            }

            let (len, src_addr) = match cx
                .shutdown
                .run_until_cancelled(socket.recv_from(&mut buf))
                .await
            {
                Some(Ok(received)) => received,
                Some(Err(error)) => {
                    warn!(%error, "error receiving message on udp_socket");
                    if is_unrecoverable_socket_error(&error) {
                        break;
                    }
                    continue;
                }
                // Graceful shutdown
                None => break,
            };

            debug!("received udp request from: {}", src_addr);

            // verify that the src address is safe for responses
            if let Err(error) = sanitize_src_address(src_addr) {
                warn!(
                    %error,
                    %src_addr,
                    "address can not be responded to"
                );
                continue;
            }

            let message = Bytes::copy_from_slice(&buf[..len]);
            let cx = cx.clone();
            let socket = socket.clone();
            inner_join_set.spawn(async move {
                let Some((info, reporter)) =
                    cx.handle_request(message, src_addr, Protocol::Udp).await
                else {
                    return;
                };

                match socket.send_to(&info.bytes, src_addr).await {
                    Ok(_) => reporter.report(&info.header),
                    Err(error) => warn!(%error, "failed to send response"),
                }
            });

            reap_tasks(&mut inner_join_set);
        }

        if cx.shutdown.is_cancelled() {
            Ok(())
        } else {
            // TODO: let's consider capturing all the initial configuration details so that the socket could be recreated...
            Err(NetError::from("unexpected close of UDP socket"))
        }
    }
}

/// Builder and transport implementation for TCP.
///
/// Wraps an already-bound TCP listener and handles incoming connections.
///
/// To make the server more resilient to DOS issues, timeouts are enabled by default. Care
/// should be taken to not make them too low depending on use cases.
#[derive(Debug)]
pub struct Tcp<L: DnsTcpListener> {
    listener: L,
    stream_timeout: Option<Duration>,
}

impl<L: DnsTcpListener> Tcp<L> {
    /// Constructs a new TCP transport.
    ///
    /// The `listener` must be already bound to the desired local address.
    /// The stream timeout defaults to [`DEFAULT_STREAM_TIMEOUT`].
    pub fn new(listener: L) -> Self {
        Self {
            listener,
            stream_timeout: Some(DEFAULT_STREAM_TIMEOUT),
        }
    }

    /// Sets the timeout for receiving the next request on a stream; pass `None` to disable it.
    ///
    /// Connections that do not send a complete request within this period are closed.
    pub fn stream_timeout(self, stream_timeout: Option<Duration>) -> Self {
        Self {
            stream_timeout,
            ..self
        }
    }
}

impl<L: DnsTcpListener> SealedTransport for Tcp<L> {
    async fn run(self, cx: Arc<ServerContext<impl RequestHandler>>) -> Result<(), NetError> {
        let Self {
            mut listener,
            stream_timeout,
        } = self;

        let mut inner_join_set = JoinSet::new();
        loop {
            let accept = poll_fn(|cx| listener.poll_accept(cx));
            let Some(result) = cx.shutdown.run_until_cancelled(accept).await else {
                // A graceful shutdown was initiated. Break out of the loop.
                break;
            };
            let (connection, src_addr) = match result {
                Ok(Accepted {
                    connection,
                    src_addr,
                }) => (connection, src_addr),
                Err(error) => {
                    debug!(%error, "error receiving TCP tcp_stream error");
                    if is_unrecoverable_socket_error(&error) {
                        break;
                    }
                    continue;
                }
            };

            // verify that the src address is safe for responses
            if let Err(error) = sanitize_src_address(src_addr) {
                warn!(
                    %src_addr, %error,
                    "address can not be responded to (TCP)",
                );
                continue;
            }

            // and spawn to the io_loop
            let cx = cx.clone();
            inner_join_set.spawn(async move {
                debug!(%src_addr, "accepted TCP request");
                stream_handler(connection, src_addr, Protocol::Tcp, stream_timeout, &cx).await;
            });

            reap_tasks(&mut inner_join_set);
        }

        if cx.shutdown.is_cancelled() {
            Ok(())
        } else {
            Err(NetError::from("unexpected close of socket"))
        }
    }
}

/// Builder and transport implementation for DNS-over-TLS (DoT).
///
/// Wraps an already-bound TCP listener and a TLS configuration to accept encrypted DNS queries.
///
/// To make the server more resilient to DOS issues, timeouts are enabled by default. Care
/// should be taken to not make them too low depending on use cases.
#[cfg(feature = "__tls")]
pub struct Tls<L: DnsTcpListener> {
    listener: L,
    tls_config: Arc<ServerConfig>,
    handshake_timeout: Option<Duration>,
    stream_timeout: Option<Duration>,
}

#[cfg(feature = "__tls")]
impl<L: DnsTcpListener> Tls<L> {
    /// Constructs a new TLS transport with the provided [`ServerConfig`].
    ///
    /// The `listener` must already be bound to a local address, and `tls_config` should enable the
    /// `dot` ALPN protocol. Timeouts default to [`DEFAULT_HANDSHAKE_TIMEOUT`] and
    /// [`DEFAULT_STREAM_TIMEOUT`].
    pub fn new(listener: L, tls_config: Arc<ServerConfig>) -> Self {
        Self {
            listener,
            tls_config,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            stream_timeout: Some(DEFAULT_STREAM_TIMEOUT),
        }
    }

    /// Sets the timeout for completing a TLS handshake; pass `None` to disable it.
    pub fn handshake_timeout(self, handshake_timeout: Option<Duration>) -> Self {
        Self {
            handshake_timeout,
            ..self
        }
    }

    /// Sets the timeout for receiving the next request on a stream; pass `None` to disable it.
    ///
    /// Connections that do not send a complete request within this period are closed.
    pub fn stream_timeout(self, stream_timeout: Option<Duration>) -> Self {
        Self {
            stream_timeout,
            ..self
        }
    }
}

#[cfg(feature = "__tls")]
impl<L: DnsTcpListener> SealedTransport for Tls<L> {
    async fn run(self, cx: Arc<ServerContext<impl RequestHandler>>) -> Result<(), NetError> {
        let Self {
            mut listener,
            tls_config,
            handshake_timeout,
            stream_timeout,
        } = self;

        let tls_acceptor = TlsAcceptor::from(tls_config);
        let mut inner_join_set = JoinSet::new();
        loop {
            let accept = poll_fn(|cx| listener.poll_accept(cx));
            let Some(result) = cx.shutdown.run_until_cancelled(accept).await else {
                // A graceful shutdown was initiated. Break out of the loop.
                break;
            };
            let (connection, src_addr) = match result {
                Ok(Accepted {
                    connection,
                    src_addr,
                }) => (connection, src_addr),
                Err(error) => {
                    debug!(%error, "error receiving TLS tcp_stream error");
                    if is_unrecoverable_socket_error(&error) {
                        break;
                    }
                    continue;
                }
            };

            // verify that the src address is safe for responses
            if let Err(error) = sanitize_src_address(src_addr) {
                warn!(
                    %src_addr, %error,
                    "address can not be responded to (TLS)",
                );
                continue;
            }

            let cx = cx.clone();
            let tls_acceptor = tls_acceptor.clone();
            // kick out to a different task immediately, let them do the TLS handshake
            inner_join_set.spawn(async move {
                debug!(%src_addr, "starting TLS request");

                // perform the TLS
                let Ok(tls_stream) = optional_timeout(
                    handshake_timeout,
                    tls_acceptor.accept(AsyncIoStdAsTokio(connection)),
                )
                .await
                else {
                    warn!("tls timeout expired during handshake");
                    return;
                };

                let tls_stream = match tls_stream {
                    Ok(tls_stream) => AsyncIoTokioAsStd(tls_stream),
                    Err(error) => {
                        debug!(%src_addr, %error, "tls handshake error");
                        return;
                    }
                };
                debug!(%src_addr, "accepted TLS request");
                stream_handler(tls_stream, src_addr, Protocol::Tls, stream_timeout, &cx).await;
            });

            reap_tasks(&mut inner_join_set);
        }

        if cx.shutdown.is_cancelled() {
            Ok(())
        } else {
            Err(NetError::from("unexpected close of socket"))
        }
    }
}

#[cfg(feature = "__tls")]
impl<L: DnsTcpListener + fmt::Debug> fmt::Debug for Tls<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            listener,
            tls_config: _,
            handshake_timeout,
            stream_timeout,
        } = self;

        f.debug_struct("Tls")
            .field("listener", listener)
            .field("handshake_timeout", handshake_timeout)
            .field("stream_timeout", stream_timeout)
            .finish_non_exhaustive()
    }
}

/// Serves the requests on a TCP or TLS connection one at a time, until the peer closes it.
async fn stream_handler(
    stream: impl DnsTcpStream,
    src_addr: SocketAddr,
    protocol: Protocol,
    stream_timeout: Option<Duration>,
    cx: &ServerContext<impl RequestHandler>,
) {
    let (mut stream, stream_handle) = TcpStream::from_stream(stream, src_addr);

    loop {
        let message = match optional_timeout(stream_timeout, stream.next()).await {
            Ok(Some(Ok(message))) => message,
            Ok(None) => return,
            Ok(Some(Err(error))) => {
                debug!(%src_addr, %error, "error in {protocol} request stream");
                return;
            }
            Err(_) => {
                debug!(%src_addr, "timeout waiting for {protocol} request");
                return;
            }
        };

        // we don't spawn here to limit clients from getting too many resources
        cx.handle_raw_request(message, protocol, stream_handle.clone())
            .await;
    }
}

impl<T: SealedTransport> Transport for T {}

/// Common interface for server transports.
///
/// A `Transport` encapsulates a bound network resource (such as a UDP socket or
/// a TCP listener) together with protocol-specific configuration.
/// Transport implementations are sealed to keep the server's execution interface internal.
#[expect(private_bounds)]
pub trait Transport: SealedTransport {}

pub(super) trait SealedTransport: Send + 'static {
    /// Runs a transport whose listener was initialized by its constructor.
    fn run(
        self,
        cx: Arc<ServerContext<impl RequestHandler>>,
    ) -> impl Future<Output = Result<(), NetError>> + Send + 'static;
}

/// Reap finished tasks from a `JoinSet`, without awaiting or blocking.
fn reap_tasks(join_set: &mut JoinSet<()>) {
    while join_set.try_join_next().is_some() {}
}

/// Construct a default `ServerConfig` for the given ALPN protocol and server cert resolver.
#[cfg(feature = "__tls")]
pub fn default_tls_server_config(
    protocol: &[u8],
    server_cert_resolver: Arc<dyn ResolvesServerCert>,
) -> io::Result<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("error creating TLS acceptor: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(server_cert_resolver);

    config.alpn_protocols = vec![protocol.to_vec()];

    Ok(config)
}

/// Builder for a [`Server`].
pub struct ServerBuilder<T: RequestHandler> {
    context: ServerContext<T>,
}

impl<T: RequestHandler> ServerBuilder<T> {
    /// Denies requests from the given networks.
    pub fn denied_networks(mut self, networks: impl IntoIterator<Item = IpNet>) -> Self {
        self.context.access.insert_deny(networks);
        self
    }

    /// Allows requests from the given networks, overriding any matching denied networks.
    pub fn allowed_networks(mut self, networks: impl IntoIterator<Item = IpNet>) -> Self {
        self.context.access.insert_allow(networks);
        self
    }

    /// Sets the UDP payload size advertised in outgoing EDNS pseudo-records.
    ///
    /// This should match the server's receive buffer size. Defaults to
    /// [`DEFAULT_MAX_PAYLOAD_LEN`].
    pub fn max_payload_size(mut self, max_payload_size: u16) -> Self {
        self.context.max_payload_size = max_payload_size;
        self
    }

    /// Sets the NSID payload to include in responses to requests that ask for it.
    pub fn nsid(mut self, nsid: Option<NSIDPayload>) -> Self {
        self.context.nsid = nsid;
        self
    }

    /// Builds the [`Server`].
    pub fn build(self) -> Server<T> {
        Server {
            context: Arc::new(self.context),
            join_set: JoinSet::new(),
        }
    }
}

/// Shared request handling and shutdown state for registered transports.
pub(super) struct ServerContext<T> {
    handler: T,
    nsid: Option<NSIDPayload>,
    /// The server's UDP payload size.
    ///
    /// This should match the server's receive buffer size. This value will be used in outgoing EDNS
    /// pseudo-records.
    max_payload_size: u16,
    access: AccessControl,
    shutdown: CancellationToken,
}

impl<T> ServerContext<T> {
    fn new(handler: T) -> Self {
        Self {
            handler,
            nsid: None,
            max_payload_size: DEFAULT_MAX_PAYLOAD_LEN,
            access: AccessControl::default(),
            shutdown: CancellationToken::new(),
        }
    }
}

impl<T: RequestHandler> ServerContext<T> {
    async fn handle_raw_request(
        &self,
        message: SerialMessage,
        protocol: Protocol,
        mut stream_handle: BufDnsStreamHandle,
    ) {
        let (message, src_addr) = message.into_parts();
        let Some((info, reporter)) = self
            .handle_request(Bytes::from(message), src_addr, protocol)
            .await
        else {
            return;
        };

        match stream_handle.send(SerialMessage::new(info.bytes, src_addr)) {
            Ok(()) => reporter.report(&info.header),
            Err(error) => warn!(%error, "failed to send response"),
        }
    }

    /// Decodes and handles a request
    async fn handle_request(
        &self,
        message_bytes: Bytes,
        src_addr: SocketAddr,
        protocol: Protocol,
    ) -> Option<(ResponseInfo, ResponseReporter)> {
        let mut decoder = BinDecoder::new(&message_bytes);
        let Ok(header) = Header::read(&mut decoder) else {
            // This will only fail if the message is less than twelve bytes long. Such messages are
            // definitely not valid DNS queries, so it should be fine to return without sending a
            // response.
            return None;
        };

        if header.metadata.message_type == MessageType::Response {
            // Don't process response messages to avoid DoS attacks from reflection.
            return None;
        }

        if matches!(header.metadata.op_code, OpCode::Unknown(_)) {
            return Some(error_response(
                protocol,
                src_addr,
                header,
                None,
                ResponseCode::NotImp,
                None,
                "unsupported op code",
            ));
        }

        let queries = match Queries::read(&mut decoder, header.counts.queries as usize) {
            Ok(queries) => queries,
            Err(error) => {
                return Some(error_response(
                    protocol,
                    src_addr,
                    header,
                    None,
                    ResponseCode::FormErr,
                    None,
                    error,
                ));
            }
        };

        if !self.access.allow(src_addr.ip()) {
            info!(
                "request:Refused src:{proto}://{addr}#{port}",
                proto = protocol,
                addr = src_addr.ip(),
                port = src_addr.port(),
            );

            return Some(error_response(
                protocol,
                src_addr,
                header,
                Some(queries),
                ResponseCode::Refused,
                None,
                "request refused",
            ));
        }

        // Attempt to decode the message
        let request = match MessageRequest::read_with_queries(&mut decoder, queries.clone(), header)
        {
            Ok(message) => {
                let response_edns = match message.edns.as_ref() {
                    Some(edns) => {
                        let (rsp_edns, result) =
                            Edns::for_response(edns, self.max_payload_size, self.nsid.as_ref());
                        match result {
                            Ok(()) => Some(rsp_edns),
                            Err(code) => {
                                return Some(error_response(
                                    protocol,
                                    src_addr,
                                    header,
                                    Some(queries),
                                    code,
                                    Some(&rsp_edns),
                                    "request refused",
                                ));
                            }
                        }
                    }
                    None => None,
                };

                Request {
                    message,
                    response_edns,
                    raw: message_bytes,
                    src: src_addr,
                    protocol,
                }
            }
            Err(error) => {
                return Some(error_response(
                    protocol,
                    src_addr,
                    header,
                    Some(queries),
                    ResponseCode::FormErr,
                    None,
                    error,
                ));
            }
        };

        let id = request.message.metadata.id;
        let qflags = request.message.metadata.flags();
        let qop_code = request.message.metadata.op_code;
        let message_type = request.message.metadata.message_type;
        let is_dnssec = request
            .message
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);

        debug!(
            "request:{id} src:{proto}://{addr}#{port} type:{message_type} dnssec:{is_dnssec} {op} qflags:{qflags}",
            id = id,
            proto = request.protocol(),
            addr = request.src().ip(),
            port = request.src().port(),
            message_type = message_type,
            is_dnssec = is_dnssec,
            op = qop_code,
            qflags = qflags
        );

        let query = &*request.message.queries;
        debug!(
            "query:{query}:{qtype}:{class}",
            query = query.name(),
            qtype = query.query_type(),
            class = query.query_class(),
        );

        // The reporter will handle making sure to log the result of the request
        let reporter = ResponseReporter {
            request_meta: request.metadata,
            query: Some(query.clone()),
            protocol: request.protocol(),
            src_addr: request.src(),
            #[cfg(feature = "metrics")]
            metrics: ResponseHandlerMetrics::default(),
        };

        let info = self.handler.handle_request::<TokioTime>(&request).await;
        Some((info, reporter))
    }
}

// method to build an error response for the client
fn error_response(
    protocol: Protocol,
    src_addr: SocketAddr,
    header: Header,
    queries: Option<Queries>,
    response_code: ResponseCode,
    response_edns: Option<&Edns>,
    error: impl fmt::Display,
) -> (ResponseInfo, ResponseReporter) {
    // debug for more info on why the message parsing failed
    debug!(
        "request:{id} src:{proto}://{addr}#{port} type:{message_type} {op}:{response_code}:{error}",
        id = header.id,
        proto = protocol,
        addr = src_addr.ip(),
        port = src_addr.port(),
        message_type = header.message_type,
        op = header.op_code,
        response_code = response_code,
        error = error,
    );

    // The reporter will handle making sure to log the result of the request
    let reporter = ResponseReporter {
        request_meta: header.metadata,
        query: queries.as_ref().map(|q| (**q).clone()),
        protocol,
        src_addr,
        #[cfg(feature = "metrics")]
        metrics: ResponseHandlerMetrics::default(),
    };

    let response = match queries.as_ref() {
        Some(queries) => MessageResponseBuilder::new(queries, response_edns, None),
        None => MessageResponseBuilder::no_queries(response_edns),
    };

    (
        response.error_msg(&header, response_code).encode(protocol),
        reporter,
    )
}

pub(super) struct ResponseReporter {
    pub(super) request_meta: Metadata,
    query: Option<LowerQuery>,
    pub(super) protocol: Protocol,
    src_addr: SocketAddr,
    #[cfg(feature = "metrics")]
    metrics: ResponseHandlerMetrics,
}

impl ResponseReporter {
    /// Logs the response sent for the request, and updates metrics
    fn report(&self, header: &Header) {
        let id = self.request_meta.id;
        let rid = header.id;
        if id != rid {
            warn!("request id:{id} does not match response id:{rid}");
            debug_assert_eq!(id, rid, "request id and response id should match");
        }

        let rflags = header.flags();
        let counts = header.counts;
        info!(
            "request:{id} src:{proto}://{addr}#{port} {op} qflags:{qflags} response:{code:?} rr:{answers}/{authorities}/{additionals} rflags:{rflags}",
            id = rid,
            proto = self.protocol,
            addr = self.src_addr.ip(),
            port = self.src_addr.port(),
            op = self.request_meta.op_code,
            qflags = self.request_meta.flags(),
            code = header.response_code,
            answers = counts.answers,
            authorities = counts.authorities,
            additionals = counts.additionals,
            rflags = rflags
        );

        if let Some(query) = &self.query {
            info!(
                "query:{query}:{qtype}:{class}",
                query = query.name(),
                qtype = query.query_type(),
                class = query.query_class(),
            );
        }

        #[cfg(feature = "metrics")]
        self.metrics.update(header, self);
    }
}

/// Checks if the IP address is safe for returning messages
///
/// Examples of unsafe addresses are any with a port of `0`
///
/// # Returns
///
/// Error if the address should not be used for returned requests
fn sanitize_src_address(src: SocketAddr) -> anyhow::Result<()> {
    // currently checks that the src address aren't either the undefined IPv4 or IPv6 address, and not port 0.
    if src.port() == 0 {
        return Err(anyhow::Error::msg(format!(
            "cannot respond to src on port 0: {src}"
        )));
    }

    fn verify_v4(src: Ipv4Addr) -> anyhow::Result<()> {
        if src.is_unspecified() {
            return Err(anyhow::Error::msg(format!(
                "cannot respond to unspecified v4 addr: {src}"
            )));
        }

        if src.is_broadcast() {
            return Err(anyhow::Error::msg(format!(
                "cannot respond to broadcast v4 addr: {src}"
            )));
        }

        // TODO: add check for is_reserved when that stabilizes

        Ok(())
    }

    fn verify_v6(src: Ipv6Addr) -> anyhow::Result<()> {
        if src.is_unspecified() {
            return Err(anyhow::Error::msg(format!(
                "cannot respond to unspecified v6 addr: {src}"
            )));
        }

        Ok(())
    }

    // currently checks that the src address aren't either the undefined IPv4 or IPv6 address, and not port 0.
    match src.ip() {
        IpAddr::V4(v4) => verify_v4(v4),
        IpAddr::V6(v6) => verify_v6(v6),
    }
}

/// Returns `true` if an `accept()` error means the listener itself is no longer usable.
fn is_unrecoverable_socket_error(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::NotConnected)
}

/// Optionally applies a timeout to a future.
async fn optional_timeout<T>(
    timeout_opt: Option<Duration>,
    future: impl Future<Output = T>,
) -> Result<T, Elapsed> {
    match timeout_opt {
        Some(timeout_duration) => timeout(timeout_duration, future).await,
        None => Ok(future.await),
    }
}

/// Default timeout for completing a TLS or QUIC handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for receiving a complete request once it has started.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for sending a complete response once it has started.
pub const DEFAULT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout before closing an idle connection.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for receiving the next request on a TCP or TLS stream.
///
/// A single timer covers both the idle period and receiving the request, so this is
/// [`DEFAULT_IDLE_TIMEOUT`] plus [`DEFAULT_REQUEST_TIMEOUT`].
pub const DEFAULT_STREAM_TIMEOUT: Duration =
    DEFAULT_IDLE_TIMEOUT.saturating_add(DEFAULT_REQUEST_TIMEOUT);

/// Default number of requests a transport handles concurrently.
pub const DEFAULT_MAX_CONCURRENT: NonZero<usize> = NonZero::new(32).unwrap();

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };

    use futures_util::future;
    #[cfg(feature = "__tls")]
    use rustls::sign::SingleCertAndKey;
    #[cfg(feature = "__tls")]
    use test_support::TestCertificates;
    use test_support::subscribe;
    use tokio::{
        net::{TcpListener, TcpStream, UdpSocket},
        time::{sleep, timeout},
    };

    use super::*;
    #[cfg(feature = "__tls")]
    use crate::server::Tls;
    use crate::{
        net::runtime::{Accepted, DnsTcpListener, Time, iocompat::AsyncIoTokioAsStd},
        server::{Tcp, Udp},
        zone_handler::Catalog,
    };

    #[tokio::test]
    async fn abort() {
        subscribe();

        let endpoints = Endpoints::new().await;

        let endpoints2 = endpoints.clone();
        let (abortable, abort_handle) = future::abortable(async move {
            let mut server_future = Server::builder(Catalog::new()).build();
            endpoints2.register(&mut server_future).await;
            server_future.block_until_done().await
        });

        abort_handle.abort();
        abortable.await.expect_err("expected abort");

        endpoints.rebind_all().await;
    }

    #[tokio::test]
    async fn graceful_shutdown() {
        subscribe();
        let mut server_future = Server::builder(Catalog::new()).build();
        let endpoints = Endpoints::new().await;
        endpoints.register(&mut server_future).await;

        timeout(Duration::from_secs(2), server_future.shutdown_gracefully())
            .await
            .expect("timed out waiting for the server to complete")
            .expect("error while awaiting tasks");

        endpoints.rebind_all().await;
    }

    #[tokio::test]
    async fn udp_limits_concurrent_requests() {
        subscribe();

        let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let server_addr = socket.local_addr().unwrap();
        let client = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();

        let handler = SlowHandler::new();
        let peak = handler.peak.clone();
        let cx = Arc::new(ServerContext::new(handler));
        let shutdown = cx.shutdown.clone();
        let server = tokio::spawn(Udp::new(socket).run(cx));

        let mut query = crate::proto::op::Message::query();
        query.add_query(crate::proto::op::Query::new(
            crate::proto::rr::Name::root(),
            crate::proto::rr::RecordType::NS,
        ));
        let query = crate::proto::serialize::binary::BinEncodable::to_bytes(&query).unwrap();

        for _ in 0..2 * DEFAULT_MAX_CONCURRENT.get() {
            client.send_to(&query, server_addr).await.unwrap();
        }

        timeout(Duration::from_secs(5), async {
            while peak.load(Ordering::SeqCst) < DEFAULT_MAX_CONCURRENT.get() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("requests did not pile up to the limit");

        shutdown.cancel();
        timeout(Duration::from_secs(5), server)
            .await
            .expect("UDP transport did not stop")
            .unwrap()
            .unwrap();

        assert_eq!(peak.load(Ordering::SeqCst), DEFAULT_MAX_CONCURRENT.get());
    }

    /// A catalog that takes its time, recording how many requests are in flight at once.
    struct SlowHandler {
        catalog: Catalog,
        in_flight: AtomicUsize,
        peak: Arc<AtomicUsize>,
    }

    impl SlowHandler {
        fn new() -> Self {
            Self {
                catalog: Catalog::new(),
                in_flight: AtomicUsize::new(0),
                peak: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    #[async_trait::async_trait]
    impl RequestHandler for SlowHandler {
        async fn handle_request<T: Time>(&self, request: &Request) -> ResponseInfo {
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(active, Ordering::SeqCst);
            sleep(Duration::from_millis(100)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.catalog.handle_request::<T>(request).await
        }
    }

    #[test]
    fn test_sanitize_src_addr() {
        // ipv4 tests
        assert!(sanitize_src_address(SocketAddr::from(([192, 168, 1, 1], 4_096))).is_ok());
        assert!(sanitize_src_address(SocketAddr::from(([127, 0, 0, 1], 53))).is_ok());

        assert!(sanitize_src_address(SocketAddr::from(([0, 0, 0, 0], 0))).is_err());
        assert!(sanitize_src_address(SocketAddr::from(([192, 168, 1, 1], 0))).is_err());
        assert!(sanitize_src_address(SocketAddr::from(([0, 0, 0, 0], 4_096))).is_err());
        assert!(sanitize_src_address(SocketAddr::from(([255, 255, 255, 255], 4_096))).is_err());

        // ipv6 tests
        assert!(
            sanitize_src_address(SocketAddr::from(([0x20, 0, 0, 0, 0, 0, 0, 0x1], 4_096))).is_ok()
        );
        assert!(sanitize_src_address(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 4_096))).is_ok());

        assert!(sanitize_src_address(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 4_096))).is_err());
        assert!(sanitize_src_address(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))).is_err());
        assert!(
            sanitize_src_address(SocketAddr::from(([0x20, 0, 0, 0, 0, 0, 0, 0x1], 0))).is_err()
        );
    }

    #[tokio::test]
    async fn test_custom_listener_permanent_close() {
        let mut server = Server::builder(Catalog::new()).build();
        server.register(Tcp::new(ClosedListener));

        let result = timeout(Duration::from_secs(1), server.block_until_done()).await;
        assert!(result.is_ok(), "server accept loop timed out or hung");
        assert!(result.unwrap().is_err());
    }

    #[derive(Debug)]
    struct ClosedListener;

    impl DnsTcpListener for ClosedListener {
        type Stream = AsyncIoTokioAsStd<TcpStream>;

        fn poll_accept(
            &mut self,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<Accepted<Self::Stream>>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "listener closed permanently",
            )))
        }
    }

    #[derive(Clone)]
    struct Endpoints {
        udp_addr: SocketAddr,
        tcp_addr: SocketAddr,
        #[cfg(feature = "__tls")]
        rustls_addr: SocketAddr,
        #[cfg(feature = "__https")]
        https_rustls_addr: SocketAddr,
        #[cfg(feature = "__quic")]
        quic_addr: SocketAddr,
        #[cfg(feature = "__h3")]
        h3_addr: SocketAddr,
    }

    impl Endpoints {
        async fn new() -> Self {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            #[cfg(feature = "__tls")]
            let rustls = TcpListener::bind("127.0.0.1:0").await.unwrap();
            #[cfg(feature = "__https")]
            let https_rustls = TcpListener::bind("127.0.0.1:0").await.unwrap();
            #[cfg(feature = "__quic")]
            let quic = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            #[cfg(feature = "__h3")]
            let h3 = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            Self {
                udp_addr: udp.local_addr().unwrap(),
                tcp_addr: tcp.local_addr().unwrap(),
                #[cfg(feature = "__tls")]
                rustls_addr: rustls.local_addr().unwrap(),
                #[cfg(feature = "__https")]
                https_rustls_addr: https_rustls.local_addr().unwrap(),
                #[cfg(feature = "__quic")]
                quic_addr: quic.local_addr().unwrap(),
                #[cfg(feature = "__h3")]
                h3_addr: h3.local_addr().unwrap(),
            }
        }

        async fn register<T: RequestHandler>(&self, server: &mut Server<T>) {
            server.register(Udp::new(UdpSocket::bind(self.udp_addr).await.unwrap()));
            server.register(Tcp::new(TcpListener::bind(self.tcp_addr).await.unwrap()));

            #[cfg(feature = "__tls")]
            server.register(Tls::new(
                TcpListener::bind(self.rustls_addr).await.unwrap(),
                Arc::new(default_tls_server_config(b"dot", rustls_cert_key()).unwrap()),
            ));

            #[cfg(feature = "__https")]
            server.register(H2::new(
                TcpListener::bind(self.https_rustls_addr).await.unwrap(),
                Arc::new(default_tls_server_config(b"h2", rustls_cert_key()).unwrap()),
            ));

            #[cfg(feature = "__quic")]
            server.register(
                Quic::new(
                    UdpSocket::bind(self.quic_addr)
                        .await
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    Arc::new(default_tls_server_config(b"doq", rustls_cert_key()).unwrap()),
                )
                .unwrap(),
            );

            #[cfg(feature = "__h3")]
            server.register(
                H3::new(
                    UdpSocket::bind(self.h3_addr)
                        .await
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    Arc::new(default_tls_server_config(b"h3", rustls_cert_key()).unwrap()),
                )
                .unwrap(),
            );
        }

        async fn rebind_all(&self) {
            UdpSocket::bind(self.udp_addr).await.unwrap();
            TcpListener::bind(self.tcp_addr).await.unwrap();
            #[cfg(feature = "__tls")]
            TcpListener::bind(self.rustls_addr).await.unwrap();
            #[cfg(feature = "__https")]
            TcpListener::bind(self.https_rustls_addr).await.unwrap();
            #[cfg(feature = "__quic")]
            UdpSocket::bind(self.quic_addr).await.unwrap();
            #[cfg(feature = "__h3")]
            UdpSocket::bind(self.h3_addr).await.unwrap();
        }
    }

    #[cfg(feature = "__tls")]
    fn rustls_cert_key() -> Arc<dyn ResolvesServerCert> {
        Arc::new(SingleCertAndKey::from(
            TestCertificates::generate().certified_key(),
        ))
    }

    #[test]
    fn task_reap_on_empty_joinset() {
        let mut joinset = JoinSet::new();

        // this should return immediately
        reap_tasks(&mut joinset);
    }

    #[tokio::test]
    async fn task_reap_on_nonempty_joinset() {
        let mut joinset = JoinSet::new();
        let t = joinset.spawn(sleep(Duration::from_secs(2)));

        // this should return immediately since no task is ready
        reap_tasks(&mut joinset);
        t.abort();

        // this should also return immediately since the task has been aborted
        reap_tasks(&mut joinset);
    }

    #[cfg(feature = "__quic")]
    mod quic_migration_tests {
        use std::{
            collections::HashMap,
            io::{self, IoSliceMut},
            net::{IpAddr, Ipv4Addr, SocketAddr},
            pin::Pin,
            str::FromStr,
            sync::{
                Arc, Mutex,
                atomic::{AtomicUsize, Ordering},
            },
            task::{Context, Poll, ready},
            time::Duration,
        };

        use futures_util::StreamExt;
        use quinn::{
            AsyncUdpSocket, Runtime, UdpPoller,
            udp::{RecvMeta, Transmit},
        };
        use rustls::{ClientConfig, RootCertStore, sign::SingleCertAndKey};
        use test_support::{TestCertificates, subscribe};
        use tokio::net::UdpSocket;
        use tokio::time::timeout;

        #[cfg(feature = "__h3")]
        use super::super::H3;
        use super::super::{
            Quic, Request, RequestHandler, ResponseInfo, Server, default_tls_server_config,
        };
        #[cfg(feature = "__h3")]
        use crate::net::{h3::H3ClientStream, http::DEFAULT_QUERY_PATH};
        use crate::{
            net::{
                quic::{QuicClientStream, QuicSocket},
                runtime::Time,
                tls::default_provider,
                xfer::DnsRequestSender,
            },
            proto::{
                op::{Message, Query, ResponseCode},
                rr::{Name, RecordType},
            },
            zone_handler::MessageResponseBuilder,
        };

        struct RecordingHandler {
            seen_srcs: Arc<Mutex<Vec<SocketAddr>>>,
        }

        impl RecordingHandler {
            fn new() -> (Self, Arc<Mutex<Vec<SocketAddr>>>) {
                let seen_srcs = Arc::new(Mutex::new(Vec::new()));
                (
                    Self {
                        seen_srcs: seen_srcs.clone(),
                    },
                    seen_srcs,
                )
            }
        }

        #[async_trait::async_trait]
        impl RequestHandler for RecordingHandler {
            async fn handle_request<T: Time>(&self, request: &Request) -> ResponseInfo {
                self.seen_srcs.lock().unwrap().push(request.src());
                let mut metadata = request.metadata;
                metadata.message_type = crate::proto::op::MessageType::Response;
                metadata.response_code = ResponseCode::NoError;
                MessageResponseBuilder::from_message_request(request)
                    .build_no_records(metadata)
                    .encode(request.protocol())
            }
        }

        #[derive(Debug)]
        struct SwitchableClientSocket {
            sockets: [Arc<dyn AsyncUdpSocket>; 2],
            active: AtomicUsize,
        }

        impl SwitchableClientSocket {
            async fn new() -> (Arc<Self>, [SocketAddr; 2]) {
                let s0 = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                    .await
                    .unwrap();
                let s1 = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                    .await
                    .unwrap();
                let addrs = [s0.local_addr().unwrap(), s1.local_addr().unwrap()];
                let q0 = quinn::TokioRuntime
                    .wrap_udp_socket(s0.into_std().unwrap())
                    .unwrap();
                let q1 = quinn::TokioRuntime
                    .wrap_udp_socket(s1.into_std().unwrap())
                    .unwrap();
                (
                    Arc::new(Self {
                        sockets: [q0, q1],
                        active: AtomicUsize::new(0),
                    }),
                    addrs,
                )
            }

            fn switch(&self, idx: usize) {
                assert!(idx < 2);
                self.active.store(idx, Ordering::Release);
            }
        }

        struct SwitchablePoller {
            socket: Arc<SwitchableClientSocket>,
            pollers: [Pin<Box<dyn UdpPoller>>; 2],
        }

        impl std::fmt::Debug for SwitchablePoller {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("SwitchablePoller").finish_non_exhaustive()
            }
        }

        impl UdpPoller for SwitchablePoller {
            fn poll_writable(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                let idx = self.socket.active.load(Ordering::Acquire);
                self.pollers[idx].as_mut().poll_writable(cx)
            }
        }

        impl AsyncUdpSocket for SwitchableClientSocket {
            fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
                let p0 = self.sockets[0].clone().create_io_poller();
                let p1 = self.sockets[1].clone().create_io_poller();
                Box::pin(SwitchablePoller {
                    socket: self,
                    pollers: [p0, p1],
                })
            }

            fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
                let idx = self.active.load(Ordering::Acquire);
                self.sockets[idx].try_send(transmit)
            }

            fn poll_recv(
                &self,
                cx: &mut Context<'_>,
                bufs: &mut [IoSliceMut<'_>],
                meta: &mut [RecvMeta],
            ) -> Poll<io::Result<usize>> {
                let primary = self.active.load(Ordering::Acquire);
                let secondary = 1 - primary;
                if let Poll::Ready(res) = self.sockets[primary].poll_recv(cx, bufs, meta) {
                    return Poll::Ready(res);
                }
                self.sockets[secondary].poll_recv(cx, bufs, meta)
            }

            fn local_addr(&self) -> io::Result<SocketAddr> {
                let idx = self.active.load(Ordering::Acquire);
                self.sockets[idx].local_addr()
            }

            fn max_transmit_segments(&self) -> usize {
                1
            }

            fn max_receive_segments(&self) -> usize {
                1
            }
        }

        #[derive(Debug)]
        struct RemappingServerSocket {
            inner: Arc<dyn AsyncUdpSocket>,
            port_to_ip: HashMap<u16, IpAddr>,
        }

        impl RemappingServerSocket {
            async fn new(port_to_ip: HashMap<u16, IpAddr>) -> (Arc<Self>, SocketAddr) {
                let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                    .await
                    .unwrap();
                let addr = socket.local_addr().unwrap();
                let inner = quinn::TokioRuntime
                    .wrap_udp_socket(socket.into_std().unwrap())
                    .unwrap();
                (Arc::new(Self { inner, port_to_ip }), addr)
            }
        }

        impl AsyncUdpSocket for RemappingServerSocket {
            fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
                self.inner.clone().create_io_poller()
            }

            fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
                let rewritten = Transmit {
                    destination: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        transmit.destination.port(),
                    ),
                    ecn: transmit.ecn,
                    contents: transmit.contents,
                    segment_size: transmit.segment_size,
                    src_ip: transmit.src_ip,
                };
                self.inner.try_send(&rewritten)
            }

            fn poll_recv(
                &self,
                cx: &mut Context<'_>,
                bufs: &mut [IoSliceMut<'_>],
                meta: &mut [RecvMeta],
            ) -> Poll<io::Result<usize>> {
                let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
                for entry in &mut meta[..n] {
                    if let Some(&mapped_ip) = self.port_to_ip.get(&entry.addr.port()) {
                        entry.addr.set_ip(mapped_ip);
                    }
                }
                Poll::Ready(Ok(n))
            }

            fn local_addr(&self) -> io::Result<SocketAddr> {
                self.inner.local_addr()
            }

            fn max_transmit_segments(&self) -> usize {
                self.inner.max_transmit_segments()
            }

            fn max_receive_segments(&self) -> usize {
                self.inner.max_receive_segments()
            }

            fn may_fragment(&self) -> bool {
                self.inner.may_fragment()
            }
        }

        fn test_tls_configs(alpn: &[u8]) -> (Arc<rustls::ServerConfig>, ClientConfig) {
            let certificates = TestCertificates::generate();
            let cert_resolver = Arc::new(SingleCertAndKey::from(certificates.certified_key()));
            let server_config = Arc::new(default_tls_server_config(alpn, cert_resolver).unwrap());

            let mut roots = RootCertStore::empty();
            let (_, ignored) = roots.add_parsable_certificates([certificates.ca.der().clone()]);
            assert_eq!(ignored, 0);

            let client_config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();

            (server_config, client_config)
        }

        fn test_query() -> Message {
            let mut message = Message::query();
            message.add_query(Query::new(
                Name::from_str("www.example.test.").unwrap(),
                RecordType::A,
            ));
            message.metadata.id = 0;
            message
        }

        #[tokio::test]
        async fn doq_migration_updates_request_src_on_plain_udp_socket() {
            subscribe();

            let (server_tls, client_tls) = test_tls_configs(b"doq");
            let server_udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
            let server_addr = server_udp.local_addr().unwrap();

            let (handler, seen_srcs) = RecordingHandler::new();
            let mut server = Server::builder(handler).build();
            server.register(Quic::new(server_udp.try_into().unwrap(), server_tls).unwrap());

            let (client_socket, client_addrs) = SwitchableClientSocket::new().await;
            let client = QuicClientStream::builder()
                .crypto_config(client_tls)
                .build_with_future(
                    QuicSocket::from(client_socket.clone()),
                    server_addr,
                    Arc::from("ns.example.com"),
                )
                .await
                .expect("failed to connect DoQ client");

            let resp1 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp1.metadata.response_code, ResponseCode::NoError);

            client_socket.switch(1);

            let resp2 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp2.metadata.response_code, ResponseCode::NoError);

            assert_eq!(
                *seen_srcs.lock().unwrap(),
                vec![client_addrs[0], client_addrs[1]]
            );

            timeout(Duration::from_secs(2), server.shutdown_gracefully())
                .await
                .unwrap()
                .unwrap();
        }

        #[tokio::test]
        async fn doq_migration_enforces_deny_networks() {
            subscribe();

            let allowed_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let denied_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

            let (client_socket, client_addrs) = SwitchableClientSocket::new().await;
            let port_to_ip = HashMap::from([
                (client_addrs[0].port(), allowed_ip),
                (client_addrs[1].port(), denied_ip),
            ]);
            let (server_socket, server_addr) = RemappingServerSocket::new(port_to_ip).await;
            let (server_tls, client_tls) = test_tls_configs(b"doq");

            let (handler, seen_srcs) = RecordingHandler::new();
            let mut server = Server::builder(handler)
                .denied_networks(["198.51.100.0/24".parse().unwrap()])
                .build();
            server.register(Quic::new(QuicSocket::from(server_socket), server_tls).unwrap());

            let client = QuicClientStream::builder()
                .crypto_config(client_tls)
                .build_with_future(
                    QuicSocket::from(client_socket.clone()),
                    server_addr,
                    Arc::from("ns.example.com"),
                )
                .await
                .expect("failed to connect DoQ client");

            // 1. Initial allowed IP succeeds.
            let resp1 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp1.metadata.response_code, ResponseCode::NoError);
            assert_eq!(
                *seen_srcs.lock().unwrap(),
                vec![SocketAddr::new(allowed_ip, client_addrs[0].port())]
            );

            // 2. Migrate to denied IP on the same QUIC connection: must be refused.
            client_socket.switch(1);
            let resp2 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp2.metadata.response_code, ResponseCode::Refused);
            assert_eq!(seen_srcs.lock().unwrap().len(), 1);

            // 3. Migrate back to allowed IP: succeeds again.
            client_socket.switch(0);
            let resp3 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp3.metadata.response_code, ResponseCode::NoError);
            assert_eq!(
                *seen_srcs.lock().unwrap(),
                vec![
                    SocketAddr::new(allowed_ip, client_addrs[0].port()),
                    SocketAddr::new(allowed_ip, client_addrs[0].port()),
                ]
            );

            timeout(Duration::from_secs(2), server.shutdown_gracefully())
                .await
                .unwrap()
                .unwrap();
        }

        #[tokio::test]
        async fn doq_migration_enforces_allow_networks() {
            subscribe();

            let allowed_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let other_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

            let (client_socket, client_addrs) = SwitchableClientSocket::new().await;
            let port_to_ip = HashMap::from([
                (client_addrs[0].port(), other_ip),
                (client_addrs[1].port(), allowed_ip),
            ]);
            let (server_socket, server_addr) = RemappingServerSocket::new(port_to_ip).await;
            let (server_tls, client_tls) = test_tls_configs(b"doq");

            let (handler, seen_srcs) = RecordingHandler::new();
            let mut server = Server::builder(handler)
                .allowed_networks(["192.0.2.0/24".parse().unwrap()])
                .build();
            server.register(Quic::new(QuicSocket::from(server_socket), server_tls).unwrap());

            let client = QuicClientStream::builder()
                .crypto_config(client_tls)
                .build_with_future(
                    QuicSocket::from(client_socket.clone()),
                    server_addr,
                    Arc::from("ns.example.com"),
                )
                .await
                .expect("failed to connect DoQ client");

            // 1. Starts outside allow_networks -> Refused.
            let resp1 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp1.metadata.response_code, ResponseCode::Refused);
            assert!(seen_srcs.lock().unwrap().is_empty());

            // 2. Migrates into allow_networks -> NoError.
            client_socket.switch(1);
            let resp2 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp2.metadata.response_code, ResponseCode::NoError);
            assert_eq!(
                *seen_srcs.lock().unwrap(),
                vec![SocketAddr::new(allowed_ip, client_addrs[1].port())]
            );

            // 3. Migrates back outside allow_networks -> Refused.
            client_socket.switch(0);
            let resp3 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp3.metadata.response_code, ResponseCode::Refused);
            assert_eq!(seen_srcs.lock().unwrap().len(), 1);

            timeout(Duration::from_secs(2), server.shutdown_gracefully())
                .await
                .unwrap()
                .unwrap();
        }

        #[cfg(feature = "__h3")]
        #[tokio::test]
        async fn h3_migration_updates_request_src_on_plain_udp_socket() {
            subscribe();

            let (server_tls, client_tls) = test_tls_configs(b"h3");
            let server_udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
            let server_addr = server_udp.local_addr().unwrap();

            let (handler, seen_srcs) = RecordingHandler::new();
            let mut server = Server::builder(handler).build();
            server.register(H3::new(server_udp.try_into().unwrap(), server_tls).unwrap());

            let (client_socket, client_addrs) = SwitchableClientSocket::new().await;
            let client = H3ClientStream::builder()
                .crypto_config(client_tls)
                .build_with_future(
                    QuicSocket::from(client_socket.clone()),
                    server_addr,
                    Arc::from("ns.example.com"),
                    Arc::from(DEFAULT_QUERY_PATH),
                )
                .await
                .expect("failed to connect H3 client");

            let resp1 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp1.metadata.response_code, ResponseCode::NoError);

            client_socket.switch(1);

            let resp2 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp2.metadata.response_code, ResponseCode::NoError);

            assert_eq!(
                *seen_srcs.lock().unwrap(),
                vec![client_addrs[0], client_addrs[1]]
            );

            timeout(Duration::from_secs(2), server.shutdown_gracefully())
                .await
                .unwrap()
                .unwrap();
        }

        #[cfg(feature = "__h3")]
        #[tokio::test]
        async fn h3_migration_enforces_deny_networks() {
            subscribe();

            let allowed_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let denied_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

            let (client_socket, client_addrs) = SwitchableClientSocket::new().await;
            let port_to_ip = HashMap::from([
                (client_addrs[0].port(), allowed_ip),
                (client_addrs[1].port(), denied_ip),
            ]);
            let (server_socket, server_addr) = RemappingServerSocket::new(port_to_ip).await;
            let (server_tls, client_tls) = test_tls_configs(b"h3");

            let (handler, seen_srcs) = RecordingHandler::new();
            let mut server = Server::builder(handler)
                .denied_networks(["198.51.100.0/24".parse().unwrap()])
                .build();
            server.register(H3::new(QuicSocket::from(server_socket), server_tls).unwrap());

            let client = H3ClientStream::builder()
                .crypto_config(client_tls)
                .build_with_future(
                    QuicSocket::from(client_socket.clone()),
                    server_addr,
                    Arc::from("ns.example.com"),
                    Arc::from(DEFAULT_QUERY_PATH),
                )
                .await
                .expect("failed to connect H3 client");

            // 1. Initial allowed IP succeeds.
            let resp1 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp1.metadata.response_code, ResponseCode::NoError);
            assert_eq!(
                *seen_srcs.lock().unwrap(),
                vec![SocketAddr::new(allowed_ip, client_addrs[0].port())]
            );

            // 2. Migrate to denied IP on the same H3/QUIC connection: must be refused.
            client_socket.switch(1);
            let resp2 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp2.metadata.response_code, ResponseCode::Refused);
            assert_eq!(seen_srcs.lock().unwrap().len(), 1);

            // 3. Migrate back to allowed IP: succeeds again.
            client_socket.switch(0);
            let resp3 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp3.metadata.response_code, ResponseCode::NoError);
            assert_eq!(
                *seen_srcs.lock().unwrap(),
                vec![
                    SocketAddr::new(allowed_ip, client_addrs[0].port()),
                    SocketAddr::new(allowed_ip, client_addrs[0].port()),
                ]
            );

            timeout(Duration::from_secs(2), server.shutdown_gracefully())
                .await
                .unwrap()
                .unwrap();
        }

        #[cfg(feature = "__h3")]
        #[tokio::test]
        async fn h3_migration_enforces_allow_networks() {
            subscribe();

            let allowed_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let other_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

            let (client_socket, client_addrs) = SwitchableClientSocket::new().await;
            let port_to_ip = HashMap::from([
                (client_addrs[0].port(), other_ip),
                (client_addrs[1].port(), allowed_ip),
            ]);
            let (server_socket, server_addr) = RemappingServerSocket::new(port_to_ip).await;
            let (server_tls, client_tls) = test_tls_configs(b"h3");

            let (handler, seen_srcs) = RecordingHandler::new();
            let mut server = Server::builder(handler)
                .allowed_networks(["192.0.2.0/24".parse().unwrap()])
                .build();
            server.register(H3::new(QuicSocket::from(server_socket), server_tls).unwrap());

            let client = H3ClientStream::builder()
                .crypto_config(client_tls)
                .build_with_future(
                    QuicSocket::from(client_socket.clone()),
                    server_addr,
                    Arc::from("ns.example.com"),
                    Arc::from(DEFAULT_QUERY_PATH),
                )
                .await
                .expect("failed to connect H3 client");

            // 1. Starts outside allow_networks -> Refused.
            let resp1 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp1.metadata.response_code, ResponseCode::Refused);
            assert!(seen_srcs.lock().unwrap().is_empty());

            // 2. Migrates into allow_networks -> NoError.
            client_socket.switch(1);
            let resp2 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp2.metadata.response_code, ResponseCode::NoError);
            assert_eq!(
                *seen_srcs.lock().unwrap(),
                vec![SocketAddr::new(allowed_ip, client_addrs[1].port())]
            );

            // 3. Migrates back outside allow_networks -> Refused.
            client_socket.switch(0);
            let resp3 = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp3.metadata.response_code, ResponseCode::Refused);
            assert_eq!(seen_srcs.lock().unwrap().len(), 1);

            timeout(Duration::from_secs(2), server.shutdown_gracefully())
                .await
                .unwrap()
                .unwrap();
        }

        struct GatedHandler {
            entered: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }

        #[async_trait::async_trait]
        impl RequestHandler for GatedHandler {
            async fn handle_request<T: Time>(&self, request: &Request) -> ResponseInfo {
                self.entered.notify_one();
                self.release.notified().await;
                let mut metadata = request.metadata;
                metadata.message_type = crate::proto::op::MessageType::Response;
                metadata.response_code = ResponseCode::NoError;
                MessageResponseBuilder::from_message_request(request)
                    .build_no_records(metadata)
                    .encode(request.protocol())
            }
        }

        #[tokio::test]
        async fn doq_midflight_migration_to_denied_ip_drops_response() {
            subscribe();

            let allowed_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let denied_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

            let (client_socket, client_addrs) = SwitchableClientSocket::new().await;
            let port_to_ip = HashMap::from([
                (client_addrs[0].port(), allowed_ip),
                (client_addrs[1].port(), denied_ip),
            ]);
            let (server_socket, server_addr) = RemappingServerSocket::new(port_to_ip).await;
            let (server_tls, client_tls) = test_tls_configs(b"doq");

            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let handler = GatedHandler {
                entered: entered.clone(),
                release: release.clone(),
            };
            let mut server = Server::builder(handler)
                .denied_networks(["198.51.100.0/24".parse().unwrap()])
                .build();
            server.register(Quic::new(QuicSocket::from(server_socket), server_tls).unwrap());

            let client = QuicClientStream::builder()
                .crypto_config(client_tls)
                .build_with_future(
                    QuicSocket::from(client_socket.clone()),
                    server_addr,
                    Arc::from("ns.example.com"),
                )
                .await
                .expect("failed to connect DoQ client");

            // Start an in-flight query from the allowed IP and wait until it enters the handler.
            let in_flight = tokio::spawn({
                let client = client.clone();
                async move { client.send(test_query().into()).next().await.unwrap() }
            });
            timeout(Duration::from_secs(2), entered.notified())
                .await
                .expect("handler did not receive initial query");

            // Migrate to the denied IP and confirm the server observed the migration.
            client_socket.switch(1);
            let resp_denied = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp_denied.metadata.response_code, ResponseCode::Refused);

            // Release the in-flight query: the server must not deliver the allowed response to the denied IP.
            release.notify_one();
            let in_flight_result = timeout(Duration::from_secs(2), in_flight)
                .await
                .expect("in-flight query timed out")
                .unwrap();
            assert!(
                in_flight_result.is_err(),
                "expected stream reset after mid-flight migration to denied IP, got {in_flight_result:?}"
            );

            timeout(Duration::from_secs(2), server.shutdown_gracefully())
                .await
                .unwrap()
                .unwrap();
        }

        #[cfg(feature = "__h3")]
        #[tokio::test]
        async fn h3_midflight_migration_to_denied_ip_drops_response() {
            subscribe();

            let allowed_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let denied_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

            let (client_socket, client_addrs) = SwitchableClientSocket::new().await;
            let port_to_ip = HashMap::from([
                (client_addrs[0].port(), allowed_ip),
                (client_addrs[1].port(), denied_ip),
            ]);
            let (server_socket, server_addr) = RemappingServerSocket::new(port_to_ip).await;
            let (server_tls, client_tls) = test_tls_configs(b"h3");

            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let handler = GatedHandler {
                entered: entered.clone(),
                release: release.clone(),
            };
            let mut server = Server::builder(handler)
                .denied_networks(["198.51.100.0/24".parse().unwrap()])
                .build();
            server.register(H3::new(QuicSocket::from(server_socket), server_tls).unwrap());

            let client = H3ClientStream::builder()
                .crypto_config(client_tls)
                .build_with_future(
                    QuicSocket::from(client_socket.clone()),
                    server_addr,
                    Arc::from("ns.example.com"),
                    Arc::from(DEFAULT_QUERY_PATH),
                )
                .await
                .expect("failed to connect H3 client");

            let in_flight = tokio::spawn({
                let client = client.clone();
                async move { client.send(test_query().into()).next().await.unwrap() }
            });
            timeout(Duration::from_secs(2), entered.notified())
                .await
                .expect("handler did not receive initial query");

            client_socket.switch(1);
            let resp_denied = client
                .send(test_query().into())
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp_denied.metadata.response_code, ResponseCode::Refused);

            release.notify_one();
            let in_flight_result = timeout(Duration::from_secs(2), in_flight)
                .await
                .expect("in-flight query timed out")
                .unwrap();
            assert!(
                in_flight_result.is_err(),
                "expected stream rejection after mid-flight migration to denied IP, got {in_flight_result:?}"
            );

            timeout(Duration::from_secs(2), server.shutdown_gracefully())
                .await
                .unwrap()
                .unwrap();
        }
    }
}

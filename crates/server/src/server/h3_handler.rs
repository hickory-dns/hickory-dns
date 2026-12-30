// Copyright 2015-2021 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use std::{sync::Arc, task::Context, time::Duration};

use bytes::{Buf, Bytes};
use h3::error::Code;
use rustls::ServerConfig;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use super::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_IDLE_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_RESPONSE_TIMEOUT, SealedTransport, ServerContext, optional_timeout, reap_tasks,
    request_handler::RequestHandler, sanitize_src_address,
};
use crate::{
    net::{
        NetError,
        h3::{
            BodyStream,
            h3_server::{H3Connection, H3Server},
        },
        http::{DEFAULT_QUERY_PATH, Version},
        quic::QuicSocket,
        xfer::Protocol,
    },
    proto::op::ResponseCode,
};

/// Builder and transport implementation for DNS-over-HTTPS (DoH) using HTTP/3.
///
/// Wraps an already-bound [`QuicSocket`] and a TLS configuration to accept HTTP/3 DNS queries.
///
/// To make the server more resilient to DOS issues, timeouts are enabled by default. Care
/// should be taken to not make them too low depending on use cases.
#[derive(Debug)]
pub struct H3 {
    server: H3Server,
    handshake_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    response_timeout: Option<Duration>,
    dns_hostname: Option<String>,
    query_path: String,
}

impl H3 {
    /// Constructs a new HTTP/3 transport with the provided [`ServerConfig`].
    ///
    /// The `socket` must already be bound to a local address, and `tls_config` must support
    /// TLS 1.3 and enable the `h3` ALPN protocol. Timeouts default to
    /// [`DEFAULT_HANDSHAKE_TIMEOUT`], [`DEFAULT_IDLE_TIMEOUT`], [`DEFAULT_REQUEST_TIMEOUT`], and
    /// [`DEFAULT_RESPONSE_TIMEOUT`],
    /// and the query path defaults to [`DEFAULT_QUERY_PATH`].
    ///
    /// Initializes the QUIC endpoint immediately.
    pub fn new(socket: QuicSocket, tls_config: Arc<ServerConfig>) -> Result<Self, NetError> {
        Ok(Self {
            server: H3Server::new(socket, tls_config)?,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            request_timeout: Some(DEFAULT_REQUEST_TIMEOUT),
            response_timeout: Some(DEFAULT_RESPONSE_TIMEOUT),
            dns_hostname: None,
            query_path: DEFAULT_QUERY_PATH.to_owned(),
        })
    }

    /// Sets the timeout for completing a QUIC handshake; pass `None` to disable it.
    pub fn handshake_timeout(self, handshake_timeout: Option<Duration>) -> Self {
        Self {
            handshake_timeout,
            ..self
        }
    }

    /// Sets the timeout before closing an idle connection; pass `None` to disable it.
    pub fn idle_timeout(self, idle_timeout: Option<Duration>) -> Self {
        Self {
            idle_timeout,
            ..self
        }
    }

    /// Sets the timeout for receiving a complete request on a stream; pass `None` to disable it.
    pub fn request_timeout(self, request_timeout: Option<Duration>) -> Self {
        Self {
            request_timeout,
            ..self
        }
    }

    /// Sets the timeout for sending a complete response on a stream; pass `None` to disable it.
    pub fn response_timeout(self, response_timeout: Option<Duration>) -> Self {
        Self {
            response_timeout,
            ..self
        }
    }

    /// Sets the expected DNS hostname for HTTP/3 requests; pass `None` to disable it.
    pub fn dns_hostname(self, dns_hostname: Option<String>) -> Self {
        Self {
            dns_hostname,
            ..self
        }
    }

    /// Sets the HTTP query path used to serve DNS queries.
    pub fn query_path(self, query_path: String) -> Self {
        Self { query_path, ..self }
    }
}

impl SealedTransport for H3 {
    async fn run(self, cx: Arc<ServerContext<impl RequestHandler>>) -> Result<(), NetError> {
        let Self {
            mut server,
            handshake_timeout,
            idle_timeout,
            request_timeout,
            response_timeout,
            dns_hostname,
            query_path,
        } = self;

        let dns_hostname = dns_hostname.map(|n| n.into());
        let query_path: Arc<str> = Arc::from(query_path);

        let mut inner_join_set = JoinSet::new();
        loop {
            let future = cx.shutdown.run_until_cancelled(server.accept());
            let Some(incoming_opt) = future.await else {
                break; // A graceful shutdown was initiated. Break out of the loop.
            };
            let Some(incoming) = incoming_opt else {
                break; // Connection is closed.
            };

            // If the remote address isn't validated, send a retry packet to request that the client try
            // connecting again, with address validation.
            if !incoming.remote_address_validated() {
                if let Err(error) = incoming.retry() {
                    warn!(%error, "could not send retry packet");
                }
                continue;
            }

            // Verify that the source address is safe for responses.
            let src_addr = incoming.remote_address();
            if let Err(error) = sanitize_src_address(src_addr) {
                warn!(
                    %error, %src_addr,
                    "address can not be responded to",
                );
                continue;
            }

            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(error) => {
                    debug!(%error, "error accepting incoming h3 connection");
                    continue;
                }
            };

            let cx = cx.clone();
            let dns_hostname = dns_hostname.clone();
            let query_path = query_path.clone();
            inner_join_set.spawn(async move {
                let handshake_future = H3Connection::new(connecting);
                let Ok(connection_result) =
                    optional_timeout(handshake_timeout, handshake_future).await
                else {
                    warn!("h3 timeout expired during handshake");
                    return;
                };
                let connection = match connection_result {
                    Ok(connection) => connection,
                    Err(error) => {
                        debug!(%error, "error establishing incoming h3 connection");
                        return;
                    }
                };

                let quinn_connection = connection.quinn_connection().clone();
                debug!(
                    "starting h3 stream request from: {}",
                    quinn_connection.remote_address()
                );

                let result = h3_handler(
                    connection,
                    idle_timeout,
                    request_timeout,
                    response_timeout,
                    dns_hostname,
                    query_path,
                    cx,
                )
                .await;

                if let Err(error) = result {
                    warn!(
                        %error,
                        src_addr = %quinn_connection.remote_address(),
                        "h3 stream processing failed"
                    )
                }
            });

            reap_tasks(&mut inner_join_set);
        }

        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn h3_handler(
    mut connection: H3Connection,
    idle_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    response_timeout: Option<Duration>,
    dns_hostname: Option<Arc<str>>,
    query_path: Arc<str>,
    cx: Arc<ServerContext<impl RequestHandler>>,
) -> Result<(), NetError> {
    // TODO: we should make this configurable
    let mut max_requests = 100u32;

    // Accept all inbound requests sent over the connection.
    loop {
        let future = cx
            .shutdown
            .run_until_cancelled(optional_timeout(idle_timeout, connection.accept()));
        let Some(timeout_result) = future.await else {
            break; // A graceful shutdown was initiated.
        };
        let Ok(accept_result) = timeout_result else {
            break; // Timeout elapsed while waiting for a request.
        };
        let request_resolver_opt = match accept_result {
            Ok(request_resolver_opt) => request_resolver_opt,
            Err(error) => {
                warn!(
                    src_addr = %connection.remote_address(),
                    %error,
                    "error accepting request"
                );
                return Err(error);
            }
        };
        let Some(request_resolver) = request_resolver_opt else {
            break; // The connection is closed.
        };

        let cx = cx.clone();
        let dns_hostname = dns_hostname.clone();
        let query_path = query_path.clone();
        let quinn_connection = connection.quinn_connection().clone();
        tokio::spawn(async move {
            let (request, stream) = match request_resolver.resolve_request().await {
                Ok((request, stream)) => (request, stream),
                Err(error) => {
                    warn!(%error, "error receiving request headers");
                    return;
                }
            };

            debug!("Received request: {:#?}", request);

            let (mut send, mut recv) = stream.split();

            let body_stream = BodyStream::from(move |cx: &mut Context<'_>| recv.poll_recv_data(cx));
            let request = request.map(|()| body_stream);
            let message_future = Version::Http3.message_from(request, query_path, dns_hostname);
            let Ok(result) = optional_timeout(request_timeout, message_future).await else {
                return; // Timeout while reading request.
            };
            let src_addr = quinn_connection.remote_address();
            let body = match result {
                Ok(bytes) => bytes,
                Err(error) => {
                    warn!(%error, %src_addr, "error while handling request");
                    return;
                }
            };

            if let Err(error) = sanitize_src_address(src_addr) {
                warn!(%error, %src_addr, "address can not be responded to");
                return;
            }

            debug!(
                %src_addr,
                bytes = body.remaining(),
                ?body,
                "Received request body"
            );

            let Some((info, reporter)) = cx
                .handle_request(body.freeze(), src_addr, Protocol::H3)
                .await
            else {
                return;
            };

            let current_addr = quinn_connection.remote_address();
            if info.header.response_code != ResponseCode::Refused
                && current_addr.ip() != src_addr.ip()
                && !cx.access.allow(current_addr.ip())
            {
                info!(
                    "request:Refused src:{proto}://{addr}#{port}",
                    proto = Protocol::H3,
                    addr = current_addr.ip(),
                    port = current_addr.port(),
                );
                send.stop_stream(Code::H3_REQUEST_REJECTED);
                return;
            }

            let bytes = Bytes::from(info.bytes);
            let response = match Version::Http3.response(bytes.len(), info.cache_ttl) {
                Ok(response) => response,
                Err(error) => {
                    warn!(%error, "failed to build response");
                    return;
                }
            };

            debug!("sending response: {:#?}", response);
            match optional_timeout(response_timeout, async {
                send.send_response(response).await?;
                send.send_data(bytes).await?;
                send.finish().await
            })
            .await
            {
                Ok(Ok(())) => reporter.report(&info.header),
                Ok(Err(error)) => warn!(%error, "failed to send response"),
                Err(_) => {
                    warn!(%src_addr, "response timeout elapsed");
                    send.stop_stream(Code::H3_REQUEST_CANCELLED);
                }
            }
        });

        max_requests -= 1;
        if max_requests == 0 {
            warn!(
                "exceeded request count, shutting down h3 conn: {}",
                connection.remote_address()
            );
            connection.shutdown().await?;
            break;
        }
        // we'll continue handling requests from here.
    }

    Ok(())
}

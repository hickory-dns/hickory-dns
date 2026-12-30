// Copyright 2015-2022 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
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
        quic::{DoqErrorCode, QuicServer, QuicSocket, QuicStreams},
        xfer::Protocol,
    },
    proto::op::ResponseCode,
};

/// Builder and transport implementation for DNS-over-QUIC (DoQ).
///
/// Wraps an already-bound [`QuicSocket`] and a TLS configuration to accept QUIC connections.
///
/// To make the server more resilient to DOS issues, timeouts are enabled by default. Care
/// should be taken to not make them too low depending on use cases.
#[derive(Debug)]
pub struct Quic {
    server: QuicServer,
    handshake_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    response_timeout: Option<Duration>,
}

impl Quic {
    /// Constructs a new QUIC transport with the provided [`ServerConfig`].
    ///
    /// The `socket` must already be bound to a local address, and `tls_config` must support
    /// TLS 1.3 and enable the `doq` ALPN protocol. Timeouts default to
    /// [`DEFAULT_HANDSHAKE_TIMEOUT`], [`DEFAULT_IDLE_TIMEOUT`], [`DEFAULT_REQUEST_TIMEOUT`], and
    /// [`DEFAULT_RESPONSE_TIMEOUT`].
    ///
    /// Initializes the QUIC endpoint immediately.
    pub fn new(socket: QuicSocket, tls_config: Arc<ServerConfig>) -> Result<Self, NetError> {
        Ok(Self {
            server: QuicServer::new(socket, tls_config)?,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            request_timeout: Some(DEFAULT_REQUEST_TIMEOUT),
            response_timeout: Some(DEFAULT_RESPONSE_TIMEOUT),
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
}

impl SealedTransport for Quic {
    async fn run(self, cx: Arc<ServerContext<impl RequestHandler>>) -> Result<(), NetError> {
        let Self {
            mut server,
            handshake_timeout,
            idle_timeout,
            request_timeout,
            response_timeout,
        } = self;

        let mut inner_join_set = JoinSet::new();
        loop {
            let future = cx.shutdown.run_until_cancelled(server.next());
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
                    debug!(%error, "error accepting incoming quic connection");
                    continue;
                }
            };

            let cx = cx.clone();
            inner_join_set.spawn(async move {
                let handshake_future = QuicStreams::new(connecting);
                let Ok(streams_result) =
                    optional_timeout(handshake_timeout, handshake_future).await
                else {
                    warn!("quic timeout expired during handshake");
                    return;
                };
                let streams = match streams_result {
                    Ok(streams) => streams,
                    Err(error) => {
                        debug!(%error, "error completing incoming quic connection");
                        return;
                    }
                };

                let peer = streams.clone();
                debug!(
                    "starting quic stream request from: {}",
                    peer.remote_address()
                );

                let result =
                    quic_handler(streams, idle_timeout, request_timeout, response_timeout, cx)
                        .await;

                if let Err(error) = result {
                    warn!(
                        %error,
                        src_addr = %peer.remote_address(),
                        "quic stream processing failed"
                    )
                }
            });

            reap_tasks(&mut inner_join_set);
        }

        Ok(())
    }
}

pub(crate) async fn quic_handler(
    mut quic_streams: QuicStreams,
    idle_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    response_timeout: Option<Duration>,
    cx: Arc<ServerContext<impl RequestHandler>>,
) -> Result<(), NetError> {
    // TODO: we should make this configurable
    let mut max_requests = 100u32;

    // Accept all inbound quic streams sent over the connection.
    loop {
        let future = cx
            .shutdown
            .run_until_cancelled(optional_timeout(idle_timeout, quic_streams.next()));
        let Some(timeout_result) = future.await else {
            break; // A graceful shutdown was initiated.
        };
        let Ok(stream_option) = timeout_result else {
            break; // Timeout elapsed while waiting for a request.
        };
        let Some(result) = stream_option else {
            break;
        };
        let mut request_stream = match result {
            Ok(next_request) => next_request,
            Err(err) => {
                warn!(
                    "error accepting request {}: {}",
                    quic_streams.remote_address(),
                    err
                );
                return Err(err);
            }
        };

        let cx = cx.clone();
        let connection = quic_streams.clone();
        tokio::spawn(async move {
            let Ok(request_res) =
                optional_timeout(request_timeout, request_stream.receive_bytes()).await
            else {
                return; // Timeout while reading body.
            };
            let src_addr = connection.remote_address();
            let request = match request_res {
                Ok(bytes_mut) => bytes_mut.freeze(),
                Err(error) => {
                    warn!(%error, %src_addr, "reading quic request failed");
                    return;
                }
            };

            if let Err(error) = sanitize_src_address(src_addr) {
                warn!(%error, %src_addr, "address can not be responded to");
                return;
            }

            // RFC 9250 section 4.2.1 requires the DNS Message ID to be 0
            if request.get(..2).is_some_and(|id| id != [0, 0]) {
                warn!(%src_addr, "received QUIC request with non-zero message id");
                connection.close(DoqErrorCode::ProtocolError);
                return;
            }

            debug!(
                "Received bytes {} from {src_addr} {request:?}",
                request.len()
            );

            let Some((info, reporter)) = cx.handle_request(request, src_addr, Protocol::Quic).await
            else {
                return;
            };

            let current_addr = connection.remote_address();
            if info.header.response_code != ResponseCode::Refused
                && current_addr.ip() != src_addr.ip()
                && !cx.access.allow(current_addr.ip())
            {
                info!(
                    "request:Refused src:{proto}://{addr}#{port}",
                    proto = Protocol::Quic,
                    addr = current_addr.ip(),
                    port = current_addr.port(),
                );
                let _ = request_stream.reset(DoqErrorCode::NoError);
                return;
            }

            let bytes = Bytes::from(info.bytes);
            debug!("sending quic response: {}", bytes.len());
            match optional_timeout(response_timeout, async {
                request_stream.send_bytes(bytes).await?;
                request_stream.finish().await
            })
            .await
            {
                Ok(Ok(())) => reporter.report(&info.header),
                Ok(Err(error)) => warn!(%error, "failed to send response"),
                Err(_) => {
                    warn!(%src_addr, "response timeout elapsed");
                    let _ = request_stream.reset(DoqErrorCode::InternalError);
                }
            }
        });

        max_requests -= 1;
        if max_requests == 0 {
            warn!(
                "exceeded request count, shutting down quic conn: {}",
                quic_streams.remote_address()
            );
            break;
        }
        // we'll continue handling requests from here.
    }

    Ok(())
}

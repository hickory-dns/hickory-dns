// Copyright 2015-2022 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! HTTP/3 related server items

use core::net::SocketAddr;
use std::{fmt, io, sync::Arc};

use bytes::Bytes;
use h3::server::{Connection, RequestResolver};
use h3_quinn::Endpoint;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connecting, EndpointConfig, Incoming, ServerConfig};
use rustls::server::ServerConfig as TlsServerConfig;

use crate::error::NetError;

/// A DNS-over-HTTP/3 Server, see H3ClientStream for the client counterpart
pub struct H3Server {
    endpoint: Endpoint,
}

impl H3Server {
    /// Construct the new server with an existing socket and TLS configuration
    ///
    /// The TLS configuration should support TLS 1.3 and have the H3 ALPN protocol enabled.
    pub fn new(
        socket: tokio::net::UdpSocket,
        tls_config: Arc<TlsServerConfig>,
    ) -> Result<Self, NetError> {
        let mut server_config =
            ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_config)?));
        server_config.transport = Arc::new(super::transport());

        let socket = socket.into_std()?;

        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;

        Ok(Self { endpoint })
    }

    /// Accept the next incoming connection.
    ///
    /// # Returns
    ///
    /// A remote connection that could accept many potential requests and the remote socket address
    pub async fn accept(&mut self) -> Option<Incoming> {
        self.endpoint.accept().await
    }

    /// Returns the address this server is listening on
    ///
    /// This can be useful in tests, where a random port can be associated with the server by binding on `127.0.0.1:0` and then getting the
    ///   associated port address with this function.
    pub fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        self.endpoint.local_addr()
    }
}

impl fmt::Debug for H3Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { endpoint: _ } = self;

        f.debug_struct("H3Server")
            .field("local_addr", &self.local_addr())
            .finish_non_exhaustive()
    }
}

/// A HTTP/3 connection.
pub struct H3Connection {
    connection: Connection<h3_quinn::Connection, Bytes>,
}

impl H3Connection {
    /// Complete a QUIC handshake and set up an HTTP/3 connection.
    pub async fn new(connecting: Connecting) -> Result<Self, NetError> {
        let quinn_connection = connecting.await?;
        let h3_quinn_connection = h3_quinn::Connection::new(quinn_connection);
        let h3_connection = Connection::new(h3_quinn_connection)
            .await
            .map_err(|e| NetError::from(format!("h3 connection failed: {e}")))?;
        Ok(Self {
            connection: h3_connection,
        })
    }

    /// Accept the next request from the client
    pub async fn accept(
        &mut self,
    ) -> Result<Option<RequestResolver<h3_quinn::Connection, Bytes>>, NetError> {
        self.connection
            .accept()
            .await
            .map_err(|e| NetError::from(format!("h3 request failed: {e}")))
    }

    /// Shutdown the connection.
    pub async fn shutdown(&mut self) -> Result<(), NetError> {
        self.connection
            .shutdown(0)
            .await
            .map_err(|e| NetError::from(format!("h3 connection shutdown failed: {e}")))
    }
}

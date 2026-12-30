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

use crate::{error::NetError, quic::QuicSocket};

/// A DNS-over-HTTP/3 Server, see H3ClientStream for the client counterpart
pub struct H3Server {
    endpoint: Endpoint,
}

impl H3Server {
    /// Construct the new server with an existing socket and TLS configuration
    ///
    /// The TLS configuration should support TLS 1.3 and have the H3 ALPN protocol enabled.
    pub fn new(socket: QuicSocket, tls_config: Arc<TlsServerConfig>) -> Result<Self, NetError> {
        let mut server_config =
            ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_config)?));
        server_config.transport = Arc::new(super::transport());

        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_config),
            socket.into_inner(),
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
    quinn_connection: quinn::Connection,
}

impl H3Connection {
    /// Complete a QUIC handshake and set up an HTTP/3 connection.
    pub async fn new(connecting: Connecting) -> Result<Self, NetError> {
        let quinn_connection = connecting.await?;
        let h3_quinn_connection = h3_quinn::Connection::new(quinn_connection.clone());
        let h3_connection = Connection::new(h3_quinn_connection)
            .await
            .map_err(|e| NetError::from(format!("h3 connection failed: {e}")))?;
        Ok(Self {
            connection: h3_connection,
            quinn_connection,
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

    /// Returns the peer's current UDP address.
    ///
    /// QUIC connections can migrate across network paths, so this address may
    /// change over the lifetime of the connection.
    pub fn remote_address(&self) -> SocketAddr {
        self.quinn_connection.remote_address()
    }

    /// Returns a reference to the underlying QUIC connection.
    pub fn quinn_connection(&self) -> &quinn::Connection {
        &self.quinn_connection
    }
}

#[cfg(test)]
mod tests {
    use core::net::SocketAddr;
    use std::sync::Arc;

    use bytes::Bytes;
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig, sign::SingleCertAndKey, version::TLS13,
    };
    use test_support::{TestCertificates, subscribe};
    use tokio::net::UdpSocket;

    use super::*;
    use crate::{h3::ALPN_H3, tls::default_provider};

    #[tokio::test]
    async fn test_h3_connection_remote_address_updates_after_migration() {
        subscribe();

        let certificates = TestCertificates::generate();
        let cert_and_key = SingleCertAndKey::from(certificates.certified_key());

        let mut server_tls = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(cert_and_key));
        server_tls.alpn_protocols = vec![ALPN_H3.to_vec()];

        let server_socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let mut server = H3Server::new(server_socket.try_into().unwrap(), Arc::new(server_tls))
            .expect("failed to initialize H3Server");
        let server_addr = server.local_addr().expect("no address");

        let (addr_tx, mut addr_rx) = tokio::sync::mpsc::unbounded_channel();
        let server_join = tokio::spawn(async move {
            let incoming = server.accept().await.expect("missing incoming connection");
            let connecting = incoming.accept().expect("failed to accept connection");
            let mut conn = H3Connection::new(connecting)
                .await
                .expect("failed to complete h3 handshake");

            while let Some(resolver) = conn.accept().await.expect("failed to accept h3 request") {
                let (_req, mut stream) = resolver
                    .resolve_request()
                    .await
                    .expect("failed to resolve h3 request");
                addr_tx.send(conn.remote_address()).unwrap();
                let resp = http::Response::builder().status(200).body(()).unwrap();
                stream.send_response(resp).await.unwrap();
                stream.finish().await.unwrap();
            }
        });

        let mut roots = RootCertStore::empty();
        let (_, ignored) = roots.add_parsable_certificates([certificates.ca.der().clone()]);
        assert_eq!(ignored, 0);

        let mut client_tls = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![ALPN_H3.to_vec()];

        let quinn_client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));

        let socket1 = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let client_addr1 = socket1.local_addr().unwrap();
        let mut endpoint = Endpoint::new(
            EndpointConfig::default(),
            None,
            socket1,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        endpoint.set_default_client_config(quinn_client_cfg);

        let quinn_conn = endpoint
            .connect(server_addr, "ns.example.com")
            .unwrap()
            .await
            .expect("failed to connect");

        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(quinn_conn))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = core::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        async fn send_h3(sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>) {
            let req = http::Request::builder()
                .uri("https://ns.example.com/dns-query")
                .body(())
                .unwrap();
            let mut stream = sender.send_request(req).await.unwrap();
            stream.finish().await.unwrap();
            let resp = stream.recv_response().await.unwrap();
            assert_eq!(resp.status(), 200);
        }

        send_h3(&mut send_request).await;
        assert_eq!(addr_rx.recv().await.unwrap(), client_addr1);

        let socket2 = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let client_addr2 = socket2.local_addr().unwrap();
        assert_ne!(client_addr1, client_addr2);
        endpoint.rebind(socket2).unwrap();

        send_h3(&mut send_request).await;
        assert_eq!(addr_rx.recv().await.unwrap(), client_addr2);

        driver_task.abort();
        server_join.abort();
    }
}

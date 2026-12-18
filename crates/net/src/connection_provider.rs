// Copyright 2015-2019 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use std::collections::HashSet;
use std::future::Future;
use std::marker::Unpin;
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "__quic")]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "__https")]
use crate::h2::HttpsClientStream;
use crate::tcp::TcpClientStreamBuilder;
#[cfg(feature = "__tls")]
use rustls::DigitallySignedStruct;
#[cfg(feature = "__tls")]
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[cfg(feature = "__tls")]
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
#[cfg(feature = "__tls")]
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
#[cfg(feature = "serde")]
use serde::{
    Deserialize, Serialize,
    de::{self, Visitor, value::MapAccessDeserializer},
};
#[cfg(not(feature = "__tls"))]
use tracing::warn;

#[cfg(feature = "__h3")]
use crate::h3::H3ClientStream;
#[cfg(any(feature = "__https", feature = "__h3"))]
use crate::http::DEFAULT_QUERY_PATH;
#[cfg(feature = "__quic")]
use crate::quic::QuicClientStream;
#[cfg(feature = "__tls")]
use crate::tls::{TlsClientStreamBuilder, client_config, default_provider};
use crate::{
    NetError,
    runtime::RuntimeProvider,
    udp::UdpClientStream,
    xfer::{CONNECT_TIMEOUT, DnsRequestSender, Protocol},
};

/// Create [`DnsRequestSender`] connections with the help of a [`RuntimeProvider`].
/// This trait is designed for customization.
///
/// Connections that need to be driven (implementing
/// [`DnsClientStream`](crate::xfer::DnsClientStream)) can be wrapped with
/// [`DnsMultiplexer::client()`](crate::xfer::DnsMultiplexer::client), which spawns the
/// background task.
pub trait ConnectionProvider: 'static + Clone + Send + Sync + Unpin {
    /// Ths future is responsible for spawning any background tasks as necessary.
    type FutureConn: Future<Output = Result<Arc<dyn DnsRequestSender>, NetError>> + Send + 'static;
    /// Provider that handles the underlying I/O and timing.
    type RuntimeProvider: RuntimeProvider;

    /// Create a new connection.
    fn connect(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        cx: &NetworkContext,
    ) -> Result<Self::FutureConn, NetError>;

    /// Get a reference to a [`RuntimeProvider`].
    fn runtime_provider(&self) -> &Self::RuntimeProvider;
}

impl<P: RuntimeProvider> ConnectionProvider for P {
    type FutureConn =
        Pin<Box<dyn Future<Output = Result<Arc<dyn DnsRequestSender>, NetError>> + Send + 'static>>;
    type RuntimeProvider = P;

    fn connect(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        cx: &NetworkContext,
    ) -> Result<Self::FutureConn, NetError> {
        let remote_addr = SocketAddr::new(ip, config.port);
        match (&config.protocol, self.quic_binder()) {
            (ProtocolConfig::Udp, _) => {
                let (timeout, os_port_selection, avoid_local_udp_ports, bind_addr, provider) = (
                    cx.config.timeout,
                    cx.config.os_port_selection,
                    cx.config.avoid_local_udp_ports.clone(),
                    config.bind_addr,
                    self.clone(),
                );

                Ok(Box::pin(async move {
                    let stream = UdpClientStream::builder(remote_addr, provider)
                        .with_timeout(Some(timeout))
                        .with_os_port_selection(os_port_selection)
                        .avoid_local_ports(avoid_local_udp_ports)
                        .with_bind_addr(bind_addr)
                        .build();
                    Ok(Arc::new(stream) as Arc<dyn DnsRequestSender>)
                }))
            }
            (ProtocolConfig::Tcp, _) => {
                let (bind_addr, connect_timeout, timeout, max_active_requests, provider) = (
                    config.bind_addr,
                    cx.config.connect_timeout,
                    cx.config.timeout,
                    cx.config.max_active_requests,
                    self.clone(),
                );

                Ok(Box::pin(async move {
                    let mut builder = TcpClientStreamBuilder::new(remote_addr, &provider);
                    if let Some(addr) = bind_addr {
                        builder = builder.with_bind_addr(addr);
                    }

                    let exchange = builder
                        .with_connect_timeout(connect_timeout)
                        .with_request_timeout(timeout)
                        .with_max_active_requests(max_active_requests)
                        .connect()
                        .await?;
                    Ok(Arc::new(exchange) as Arc<dyn DnsRequestSender>)
                }))
            }
            #[cfg(feature = "__tls")]
            (
                ProtocolConfig::Tls {
                    server_name,
                    disable_sni,
                },
                _,
            ) => {
                let Ok(server_name) = ServerName::try_from(&**server_name) else {
                    return Err(NetError::from(format!(
                        "invalid server name: {server_name}"
                    )));
                };

                let (
                    server_name,
                    tls_config,
                    bind_addr,
                    connect_timeout,
                    timeout,
                    max_active_requests,
                    provider,
                ) = (
                    server_name.to_owned(),
                    cx.tls_config(*disable_sni),
                    config.bind_addr,
                    cx.config.connect_timeout,
                    cx.config.timeout,
                    cx.config.max_active_requests,
                    self.clone(),
                );

                Ok(Box::pin(async move {
                    let mut builder = TlsClientStreamBuilder::new(
                        remote_addr,
                        server_name,
                        tls_config,
                        &provider,
                    );

                    if let Some(bind_addr) = bind_addr {
                        builder = builder.with_bind_addr(bind_addr);
                    }

                    let exchange = builder
                        .with_connect_timeout(connect_timeout)
                        .with_timeout(timeout)
                        .with_max_active_requests(max_active_requests)
                        .connect()
                        .await?;
                    Ok(Arc::new(exchange) as Arc<dyn DnsRequestSender>)
                }))
            }
            #[cfg(feature = "__https")]
            (
                ProtocolConfig::Https {
                    server_name,
                    path,
                    disable_sni,
                },
                _,
            ) => {
                let mut builder =
                    HttpsClientStream::builder(Arc::new(cx.tls_config(*disable_sni)), self.clone())
                        .connect_timeout(cx.config.connect_timeout);
                if let Some(bind_addr) = config.bind_addr {
                    builder.bind_addr(bind_addr);
                }
                let connect = builder.build(remote_addr, server_name.clone(), path.clone());
                Ok(Box::pin(async move {
                    Ok(Arc::new(connect.await?) as Arc<dyn DnsRequestSender>)
                }))
            }

            #[cfg(feature = "__quic")]
            (
                ProtocolConfig::Quic {
                    server_name,
                    disable_sni,
                },
                Some(binder),
            ) => {
                let bind_addr = config.bind_addr.unwrap_or(match remote_addr {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                });

                let connect = QuicClientStream::builder()
                    .crypto_config(cx.tls_config(*disable_sni))
                    .connect_timeout(cx.config.connect_timeout)
                    .build_with_future(
                        binder.bind_quic(bind_addr, remote_addr)?,
                        remote_addr,
                        server_name.clone(),
                    );

                Ok(Box::pin(async move {
                    Ok(Arc::new(connect.await?) as Arc<dyn DnsRequestSender>)
                }))
            }
            #[cfg(feature = "__h3")]
            (
                ProtocolConfig::H3 {
                    server_name,
                    path,
                    disable_grease,
                    disable_sni,
                },
                Some(binder),
            ) => {
                let bind_addr = config.bind_addr.unwrap_or(match remote_addr {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                });

                let connect = H3ClientStream::builder()
                    .crypto_config(cx.tls_config(*disable_sni))
                    .disable_grease(*disable_grease)
                    .connect_timeout(cx.config.connect_timeout)
                    .build_with_future(
                        binder.bind_quic(bind_addr, remote_addr)?,
                        remote_addr,
                        server_name.clone(),
                        path.clone(),
                    );

                Ok(Box::pin(async move {
                    Ok(Arc::new(connect.await?) as Arc<dyn DnsRequestSender>)
                }))
            }
            #[cfg(feature = "__quic")]
            (ProtocolConfig::Quic { .. }, None) => {
                Err(NetError::from("runtime provider does not support QUIC"))
            }
            #[cfg(feature = "__h3")]
            (ProtocolConfig::H3 { .. }, None) => {
                Err(NetError::from("runtime provider does not support QUIC"))
            }
        }
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        self
    }
}

/// Configuration for a connection to a nameserver
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[non_exhaustive]
pub struct ConnectionConfig {
    /// The remote port to connect to
    pub port: u16,
    /// The protocol to use for the connection
    pub protocol: ProtocolConfig,
    /// The client address (IP and port) to use for connecting to the server
    pub bind_addr: Option<SocketAddr>,
}

impl ConnectionConfig {
    /// Constructs a new ConnectionConfig for UDP
    pub fn udp() -> Self {
        Self::new(ProtocolConfig::Udp)
    }

    /// Constructs a new ConnectionConfig for TCP
    pub fn tcp() -> Self {
        Self::new(ProtocolConfig::Tcp)
    }

    /// Constructs a new ConnectionConfig for TLS
    #[cfg(feature = "__tls")]
    pub fn tls(server_name: Arc<str>) -> Self {
        Self::new(ProtocolConfig::Tls {
            server_name,
            disable_sni: false,
        })
    }

    /// Constructs a new ConnectionConfig for HTTPS (HTTP/2)
    #[cfg(feature = "__https")]
    pub fn https(server_name: Arc<str>, path: Option<Arc<str>>) -> Self {
        Self::new(ProtocolConfig::Https {
            server_name,
            path: path.unwrap_or_else(|| Arc::from(DEFAULT_QUERY_PATH)),
            disable_sni: false,
        })
    }

    /// Constructs a new ConnectionConfig for QUIC
    #[cfg(feature = "__quic")]
    pub fn quic(server_name: Arc<str>) -> Self {
        Self::new(ProtocolConfig::Quic {
            server_name,
            disable_sni: false,
        })
    }

    /// Constructs a new ConnectionConfig for HTTP/3
    #[cfg(feature = "__h3")]
    pub fn h3(server_name: Arc<str>, path: Option<Arc<str>>) -> Self {
        Self::new(ProtocolConfig::H3 {
            server_name,
            path: path.unwrap_or_else(|| Arc::from(DEFAULT_QUERY_PATH)),
            disable_grease: false,
            disable_sni: false,
        })
    }

    /// Constructs a new ConnectionConfig with the specified [`ProtocolConfig`].
    pub fn new(protocol: ProtocolConfig) -> Self {
        Self {
            port: protocol.to_protocol().default_port(),
            protocol,
            bind_addr: None,
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for ConnectionConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OptionalParts {
            #[serde(default)]
            port: Option<u16>,
            #[serde(deserialize_with = "connection_config_protocol_parser")]
            protocol: ProtocolConfig,
            #[serde(default)]
            bind_addr: Option<SocketAddr>,
        }

        let parts = OptionalParts::deserialize(deserializer)?;
        Ok(Self {
            port: parts
                .port
                .unwrap_or_else(|| parts.protocol.to_protocol().default_port()),
            protocol: parts.protocol,
            bind_addr: parts.bind_addr,
        })
    }
}

#[cfg(feature = "serde")]
fn connection_config_protocol_parser<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<ProtocolConfig, D::Error> {
    struct ProtocolConfigVisitor;

    impl<'de> Visitor<'de> for ProtocolConfigVisitor {
        type Value = ProtocolConfig;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(r#"a string ("udp" | "tcp") or a protocol table"#)
        }

        fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
            match s {
                "tcp" => Ok(ProtocolConfig::Tcp),
                "udp" => Ok(ProtocolConfig::Udp),
                _ => Err(E::custom(
                    r#"only "tcp" and "udp" are allowed in string form!"#,
                )),
            }
        }

        fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            ProtocolConfig::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_any(ProtocolConfigVisitor)
}

/// Protocol configuration
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(deny_unknown_fields, rename_all = "snake_case", tag = "type")
)]
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq)]
pub enum ProtocolConfig {
    /// DNS over UDP
    #[default]
    Udp,
    /// DNS over TCP
    Tcp,
    /// DNS over TLS
    #[cfg(feature = "__tls")]
    Tls {
        /// The server name to use in the TLS handshake.
        server_name: Arc<str>,
        /// Whether to disable sending the server name (SNI) in the TLS handshake
        #[cfg_attr(feature = "serde", serde(default))]
        disable_sni: bool,
    },
    /// DNS over HTTP, with HTTP/2
    #[cfg(feature = "__https")]
    Https {
        /// The server name to use in the TLS handshake.
        server_name: Arc<str>,
        /// The path (or endpoint) to use for the DNS query.
        path: Arc<str>,
        /// Whether to disable sending the server name (SNI) in the TLS handshake
        #[cfg_attr(feature = "serde", serde(default))]
        disable_sni: bool,
    },
    /// DNS over QUIC
    #[cfg(feature = "__quic")]
    Quic {
        /// The server name to use in the TLS handshake.
        server_name: Arc<str>,
        /// Whether to disable sending the server name (SNI) in the TLS handshake
        #[cfg_attr(feature = "serde", serde(default))]
        disable_sni: bool,
    },
    /// DNS over HTTP, with HTTP/3
    #[cfg(feature = "__h3")]
    H3 {
        /// The server name to use in the TLS handshake.
        server_name: Arc<str>,
        /// The path (or endpoint) to use for the DNS query.
        path: Arc<str>,
        /// Whether to disable sending "grease"
        #[cfg_attr(feature = "serde", serde(default))]
        disable_grease: bool,
        /// Whether to disable sending the server name (SNI) in the TLS handshake
        #[cfg_attr(feature = "serde", serde(default))]
        disable_sni: bool,
    },
}

impl ProtocolConfig {
    /// Get the [`Protocol`] for this [`ProtocolConfig`].
    pub fn to_protocol(&self) -> Protocol {
        match self {
            Self::Udp => Protocol::Udp,
            Self::Tcp => Protocol::Tcp,
            #[cfg(feature = "__tls")]
            Self::Tls { .. } => Protocol::Tls,
            #[cfg(feature = "__https")]
            Self::Https { .. } => Protocol::Https,
            #[cfg(feature = "__quic")]
            Self::Quic { .. } => Protocol::Quic,
            #[cfg(feature = "__h3")]
            Self::H3 { .. } => Protocol::H3,
        }
    }

    /// Returns the TLS server name, if the protocol uses TLS.
    pub fn server_name(&self) -> Option<&Arc<str>> {
        match self {
            Self::Udp | Self::Tcp => None,
            #[cfg(feature = "__tls")]
            Self::Tls { server_name, .. } => Some(server_name),
            #[cfg(feature = "__https")]
            Self::Https { server_name, .. } => Some(server_name),
            #[cfg(feature = "__quic")]
            Self::Quic { server_name, .. } => Some(server_name),
            #[cfg(feature = "__h3")]
            Self::H3 { server_name, .. } => Some(server_name),
        }
    }
}

/// TLS configuration for the connection provider.
#[derive(Clone)]
#[non_exhaustive]
pub struct NetworkContext {
    /// The network configuration to use for the connection provider.
    pub config: NetworkConfig,
    /// The TLS configuration to use for secure connections.
    #[cfg(feature = "__tls")]
    pub tls: rustls::ClientConfig,
}

impl NetworkContext {
    /// Create a new `TlsConfig` with default settings.
    pub fn new(config: NetworkConfig) -> Result<Self, NetError> {
        Ok(Self {
            config,
            #[cfg(feature = "__tls")]
            tls: client_config()?,
        })
    }

    /// Create a new `NetworkContext` with the specified TLS configuration.
    #[cfg(feature = "__tls")]
    pub fn with_tls(config: NetworkConfig, tls: rustls::ClientConfig) -> Self {
        Self { config, tls }
    }

    /// Disable certificate verification.
    ///
    /// This is typically unsafe and insecure, except in the context of RFC 9539 opportunistic
    /// encryption which requires the peer certificate not be verified.
    #[cfg(feature = "__tls")]
    pub fn insecure_skip_verify(&mut self) {
        self.tls
            .dangerous()
            .set_certificate_verifier(Arc::new(NoCertificateVerification::default()))
    }

    /// Disable certificate verification.
    ///
    /// This is typically unsafe and insecure, except in the context of RFC 9539 opportunistic
    /// encryption which requires the peer certificate not be verified.
    #[cfg(not(feature = "__tls"))]
    pub fn insecure_skip_verify(&mut self) {
        warn!("asked to skip TLS verification without TLS support")
    }

    /// Clone the pool's TLS client configuration, turning off SNI if requested.
    #[cfg(feature = "__tls")]
    fn tls_config(&self, disable_sni: bool) -> rustls::ClientConfig {
        let mut config = self.tls.clone();
        if disable_sni {
            config.enable_sni = false;
        }
        config
    }
}

/// Configuration for the [`ConnectionProvider`].
#[derive(Debug, Clone)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(default, deny_unknown_fields)
)]
#[non_exhaustive]
pub struct NetworkConfig {
    /// Specify the timeout for a request. Defaults to 5 seconds
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_timeout", with = "duration")
    )]
    pub timeout: Duration,
    /// Maximum number of active (in-flight) requests per multiplexed connection.
    ///
    /// This limits how many DNS queries can be simultaneously pending on a single
    /// connection to an upstream nameserver. When the limit is reached, new requests
    /// will return a busy error.
    ///
    /// Defaults to 32. Higher values allow more parallelism but consume more memory.
    #[cfg_attr(feature = "serde", serde(default = "default_max_active_requests"))]
    pub max_active_requests: usize,
    /// Local UDP ports to avoid when making outgoing queries
    pub avoid_local_udp_ports: Arc<HashSet<u16>>,
    /// Request UDP bind ephemeral ports directly from the OS
    ///
    /// Boolean parameter to specify whether to use the operating system's standard UDP port
    /// selection logic instead of Hickory's logic to securely select a random source port. We do
    /// not recommend using this option unless absolutely necessary, as the operating system may
    /// select ephemeral ports from a smaller range than Hickory, which can make response poisoning
    /// attacks easier to conduct. Some operating systems (notably, Windows) might display a
    /// user-prompt to allow a Hickory-specified port to be used, and setting this option will
    /// prevent those prompts from being displayed. If os_port_selection is true, avoid_local_udp_ports
    /// will be ignored.
    pub os_port_selection: bool,
    /// Enable case randomization.
    ///
    /// Randomize the case of letters in query names, and require that responses preserve the case
    /// of the query name, in order to mitigate spoofing attacks. This is only applied over UDP.
    ///
    /// This implements the mechanism described in
    /// [draft-vixie-dnsext-dns0x20-00](https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00).
    pub case_randomization: bool,
    /// Per-connection timeout for TCP/TLS/QUIC connect attempts.
    ///
    /// This controls how long a single connection attempt (TCP SYN + TLS/QUIC handshake) is
    /// allowed to take before being abandoned, allowing the pool to move on to the next server.
    /// Defaults to 2s.
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_connect_timeout", with = "duration")
    )]
    pub connect_timeout: Duration,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            timeout: default_timeout(),
            max_active_requests: default_max_active_requests(),
            avoid_local_udp_ports: Arc::new(HashSet::new()),
            os_port_selection: false,
            case_randomization: false,
            connect_timeout: default_connect_timeout(),
        }
    }
}

fn default_timeout() -> Duration {
    Duration::from_secs(5)
}

fn default_max_active_requests() -> usize {
    32
}

fn default_connect_timeout() -> Duration {
    CONNECT_TIMEOUT
}

#[cfg(feature = "serde")]
pub(crate) mod duration {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// This is an alternate serialization function for a [`Duration`] that emits a single number,
    /// representing the number of seconds, instead of a struct with `secs` and `nanos` fields.
    pub(super) fn serialize<S: Serializer>(
        duration: &Duration,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        duration.as_secs().serialize(serializer)
    }

    /// This is an alternate deserialization function for a [`Duration`] that expects a single number,
    /// representing the number of seconds, instead of a struct with `secs` and `nanos` fields.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Duration, D::Error> {
        Ok(Duration::from_secs(u64::deserialize(deserializer)?))
    }
}

/// A rustls ServerCertVerifier that performs **no** certificate verification.
///
/// This should only be used with great care, as skipping certificate verification is insecure
/// and could allow person-in-the-middle attacks.
#[cfg(feature = "__tls")]
#[derive(Debug)]
struct NoCertificateVerification(CryptoProvider);

#[cfg(feature = "__tls")]
impl Default for NoCertificateVerification {
    fn default() -> Self {
        Self(default_provider())
    }
}

#[cfg(feature = "__tls")]
impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(all(test, feature = "serde"))]
mod tests {
    use super::NetworkConfig;

    #[test]
    fn default_opts() {
        let network = NetworkConfig::default();
        let json = serde_json::from_str::<NetworkConfig>("{}").unwrap();
        assert_eq!(network.timeout, json.timeout);
        assert_eq!(network.avoid_local_udp_ports, json.avoid_local_udp_ports);
        assert_eq!(network.os_port_selection, json.os_port_selection);
        assert_eq!(network.connect_timeout, json.connect_timeout);
    }
}

#[cfg(all(test, feature = "tokio", feature = "__tls"))]
mod sni_tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use rustls::server::Acceptor;
    use tokio::net::TcpListener;
    use tokio_rustls::LazyConfigAcceptor;

    use super::*;
    use crate::runtime::TokioRuntimeProvider;

    #[tokio::test]
    async fn tls_sends_sni_by_default() {
        assert_eq!(
            tls_client_hello_sni(false).await.as_deref(),
            Some("dns.example.com")
        );
    }

    #[tokio::test]
    async fn tls_disable_sni() {
        assert_eq!(tls_client_hello_sni(true).await, None);
    }

    /// Connect over DNS-over-TLS and return the SNI the server sees in the ClientHello.
    async fn tls_client_hello_sni(disable_sni: bool) -> Option<String> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let start = LazyConfigAcceptor::new(Acceptor::default(), stream)
                .await
                .unwrap();
            start.client_hello().server_name().map(str::to_owned)
        });

        let mut config = ConnectionConfig::new(ProtocolConfig::Tls {
            server_name: Arc::from("dns.example.com"),
            disable_sni,
        });
        config.port = port;
        let cx = NetworkContext::new(NetworkConfig::default()).unwrap();

        // The server never completes the handshake, so the connection itself fails.
        let _ = TokioRuntimeProvider::default()
            .connect(IpAddr::V4(Ipv4Addr::LOCALHOST), &config, &cx)
            .unwrap()
            .await;

        server.await.unwrap()
    }
}

#[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
use std::sync::Arc;
use std::time::Duration;
use std::{
    io::Error,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::Context;
use clap::{Parser, ValueEnum};
#[cfg(feature = "metrics")]
use metrics_process::Collector;
#[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
use rustls::KeyLogFile;
#[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
use rustls::server::ResolvesServerCert;
use socket2::{Domain, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
#[cfg(any(feature = "metrics", all(unix, feature = "systemd")))]
use tokio::time::sleep;
#[cfg(any(
    feature = "__tls",
    feature = "__https",
    feature = "__quic",
    all(unix, feature = "systemd"),
))]
use tracing::warn;
use tracing::{error, info};

use hickory_server::proto::ProtoError;
use hickory_server::proto::rr::rdata::opt::NSIDPayload;
#[cfg(feature = "__https")]
use hickory_server::server::H2;
#[cfg(feature = "__h3")]
use hickory_server::server::H3;
#[cfg(feature = "__quic")]
use hickory_server::server::Quic;
#[cfg(feature = "__tls")]
use hickory_server::server::{Tls, default_tls_server_config};
use hickory_server::{
    server::{Server, Tcp, Udp},
    zone_handler::Catalog,
};

mod config;
use config::{Config, TcpSocketConfig, UdpSocketConfig};

#[cfg(feature = "__dnssec")]
pub mod dnssec;

#[cfg(feature = "metrics")]
pub mod metrics;
#[cfg(feature = "metrics")]
use crate::metrics::ConfigMetrics;

#[cfg(feature = "prometheus-metrics")]
mod prometheus_server;
#[cfg(feature = "prometheus-metrics")]
use prometheus_server::PrometheusServer;

/// Cli struct for all options managed with clap derive api.
#[derive(Debug, Parser)]
#[clap(name = "Hickory DNS named server", version, about)]
pub struct DnsServer {
    /// Test validation of configuration files
    #[clap(long = "validate")]
    validate: bool,

    /// Number of runtime workers, defaults to the number of CPU cores
    #[clap(long = "workers")]
    pub workers: Option<usize>,

    /// Disable INFO messages, WARN and ERROR will remain
    #[clap(short = 'q', long = "quiet", conflicts_with = "debug")]
    pub quiet: bool,

    /// Turn on `DEBUG` messages (default is only `INFO`)
    #[clap(short = 'd', long = "debug", conflicts_with = "quiet")]
    pub debug: bool,

    /// Set target for logging.
    #[clap(long = "logging")]
    pub logging: Option<Logging>,

    /// Path to configuration file of named server
    #[clap(
        short = 'c',
        long = "config",
        default_value = "/etc/named.toml",
        value_name = "NAME",
        value_hint=clap::ValueHint::FilePath,
    )]
    config: PathBuf,

    /// Path to the root directory for all zone files,
    /// see also config toml
    #[clap(short = 'z', long = "zonedir", value_name = "DIR", value_hint=clap::ValueHint::DirPath)]
    zonedir: Option<PathBuf>,

    /// Listening port for DNS queries,
    /// overrides any value in config file
    #[clap(short = 'p', long = "port", value_name = "PORT")]
    port: Option<u16>,

    /// Listening port for DNS over TLS queries,
    /// overrides any value in config file
    #[cfg(feature = "__tls")]
    #[clap(long = "tls-port", value_name = "TLS-PORT")]
    tls_port: Option<u16>,

    /// Listening port for DNS over HTTPS queries,
    /// overrides any value in config file
    #[cfg(feature = "__https")]
    #[clap(long = "https-port", value_name = "HTTPS-PORT")]
    https_port: Option<u16>,

    /// Listening port for DNS over QUIC queries,
    /// overrides any value in config file
    #[cfg(feature = "__quic")]
    #[clap(long = "quic-port", value_name = "QUIC-PORT")]
    quic_port: Option<u16>,

    /// Listening port for DNS over HTTP/3 queries,
    /// overrides any value in config file
    #[cfg(feature = "__h3")]
    #[clap(long = "h3-port", value_name = "H3-PORT")]
    h3_port: Option<u16>,

    /// Listening socket for Prometheus metrics,
    /// for remote access configure socket as needed (e.g. 0.0.0.0:9000)
    /// overrides any value in config file
    #[cfg(feature = "prometheus-metrics")]
    #[clap(
        long = "prometheus-listen-address",
        value_name = "PROMETHEUS-LISTEN-ADDRESS"
    )]
    prometheus_listen_addr: Option<SocketAddr>,

    /// Disable TCP protocol,
    /// overrides any value in config file
    #[clap(long = "disable-tcp")]
    disable_tcp: bool,

    /// Disable UDP protocol,
    /// overrides any value in config file
    #[clap(long = "disable-udp")]
    disable_udp: bool,

    /// Disable TLS protocol,
    /// overrides any value in config file
    #[cfg(feature = "__tls")]
    #[clap(long = "disable-tls", conflicts_with = "tls_port")]
    disable_tls: bool,

    /// Disable HTTPS protocol,
    /// overrides any value in config file
    #[cfg(feature = "__https")]
    #[clap(long = "disable-https", conflicts_with = "https_port")]
    disable_https: bool,

    /// Disable QUIC protocol,
    /// overrides any value in config file
    #[cfg(feature = "__quic")]
    #[clap(long = "disable-quic", conflicts_with = "quic_port")]
    disable_quic: bool,

    /// Disable HTTP/3 protocol,
    /// overrides any value in config file
    #[cfg(feature = "__h3")]
    #[clap(long = "disable-h3", conflicts_with = "h3_port")]
    disable_h3: bool,

    /// Disable Prometheus metrics,
    /// overrides any value in config file
    #[cfg(feature = "prometheus-metrics")]
    #[clap(long = "disable-prometheus", conflicts_with = "prometheus_listen_addr")]
    disable_prometheus: bool,

    /// Name server identifier (NSID) payload for EDNS responses.
    /// Use `0x` prefix for hex-encoded data. Mutually exclusive with --nsid-hostname
    #[clap(long = "nsid", value_name = "NSID", conflicts_with = "nsid_hostname", value_parser = parse_nsid_payload)]
    nsid: Option<NSIDPayload>,

    /// Use the system hostname as the name server identifier (NSID) payload
    /// for EDNS responses.
    /// Mutually exclusive with --nsid
    #[clap(long = "nsid-hostname", conflicts_with = "nsid")]
    nsid_hostname: bool,
}

impl DnsServer {
    pub async fn run(self) -> anyhow::Result<()> {
        let Self {
            validate,
            workers: _, // Used in `main()`
            quiet: _,   // Used in `main()`
            debug: _,   // Used in `main()`
            logging: _, // Used in `main()`
            config,
            zonedir,
            port,
            #[cfg(feature = "__tls")]
            tls_port,
            #[cfg(feature = "__https")]
            https_port,
            #[cfg(feature = "__quic")]
            quic_port,
            #[cfg(feature = "__h3")]
            h3_port,
            #[cfg(feature = "prometheus-metrics")]
            prometheus_listen_addr,
            disable_tcp,
            disable_udp,
            #[cfg(feature = "__tls")]
            disable_tls,
            #[cfg(feature = "__https")]
            disable_https,
            #[cfg(feature = "__quic")]
            disable_quic,
            #[cfg(feature = "__h3")]
            disable_h3,
            #[cfg(feature = "prometheus-metrics")]
            disable_prometheus,
            mut nsid,
            nsid_hostname,
        } = self;

        let config_path = Path::new(&config);
        info!("loading configuration from: {config_path:?}");
        let mut config = Config::read_config(config_path)
            .with_context(|| format!("failed to read config file from {config_path:?}"))?;

        // Apply the command line overrides before anything else reads from the configuration, so
        // that the configuration metrics report the effective configuration.
        if let Some(zonedir) = zonedir {
            config.directory = zonedir;
        }
        if let Some(port) = port {
            config.listen_port = port;
        }
        #[cfg(feature = "__tls")]
        if let Some(port) = tls_port {
            config.tls_listen_port = port;
        }
        #[cfg(feature = "__https")]
        if let Some(port) = https_port {
            config.https_listen_port = port;
        }
        #[cfg(feature = "__quic")]
        if let Some(port) = quic_port {
            config.quic_listen_port = port;
        }
        #[cfg(feature = "__h3")]
        if let Some(port) = h3_port {
            config.h3_listen_port = port;
        }
        #[cfg(feature = "prometheus-metrics")]
        if let Some(addr) = prometheus_listen_addr {
            config.prometheus_listen_addr = Some(addr);
        }

        #[cfg(feature = "prometheus-metrics")]
        {
            config.disable_prometheus |= disable_prometheus;
        }
        config.disable_udp |= disable_udp;
        config.disable_tcp |= disable_tcp;
        #[cfg(feature = "__tls")]
        {
            config.disable_tls |= disable_tls;
        }
        #[cfg(feature = "__https")]
        {
            config.disable_https |= disable_https;
        }
        #[cfg(feature = "__quic")]
        {
            config.disable_quic |= disable_quic;
        }
        #[cfg(feature = "__h3")]
        {
            config.disable_h3 |= disable_h3;
        }

        #[cfg(feature = "prometheus-metrics")]
        let prometheus_server_opt = if !config.disable_prometheus {
            let socket_addr = config
                .prometheus_listen_addr
                .unwrap_or_else(|| SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000));
            let listener = build_tcp_listener(
                socket_addr.ip(),
                socket_addr.port(),
                TcpSocketConfig::default(),
            )
            .with_context(|| {
                format!("failed to bind to Prometheus TCP socket address {socket_addr:?}")
            })?;
            let local_addr = listener
                .local_addr()
                .context("failed to look up local address")?;

            // Set up Prometheus HTTP server.
            let server = PrometheusServer::new(listener)?;
            info!("listening for Prometheus metrics on {local_addr:?}");
            Some(server)
        } else {
            info!("Prometheus metrics are disabled");
            None
        };

        #[cfg(feature = "metrics")]
        let (process_metrics_collector, config_metrics) = {
            // setup process metrics (cpu, memory, ...) collection
            let collector = Collector::default();
            collector.describe(); // add metric descriptions

            let process_metrics_collector = tokio::spawn(async move {
                loop {
                    sleep(Duration::from_secs(1)).await;
                    collector.collect();
                }
            });

            // metrics need to be created after the recorder is registered
            // calling increment() after registration is not sufficient
            let config_metrics = ConfigMetrics::new(&config);
            (process_metrics_collector, config_metrics)
        };

        let Config {
            listen_addrs_ipv4,
            listen_addrs_ipv6,
            listen_port,
            #[cfg(feature = "__tls")]
            tls_listen_port,
            #[cfg(feature = "__https")]
            https_listen_port,
            #[cfg(feature = "__quic")]
            quic_listen_port,
            #[cfg(feature = "__h3")]
            h3_listen_port,
            #[cfg(feature = "prometheus-metrics")]
                prometheus_listen_addr: _,
            disable_tcp,
            disable_udp,
            #[cfg(feature = "__tls")]
            disable_tls,
            #[cfg(feature = "__https")]
            disable_https,
            #[cfg(feature = "__quic")]
            disable_quic,
            #[cfg(feature = "__h3")]
            disable_h3,
            #[cfg(feature = "prometheus-metrics")]
                disable_prometheus: _,
            #[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
            handshake_timeout,
            request_timeout,
            response_timeout,
            idle_timeout,
            #[cfg(feature = "__tls")]
            ssl_keylog_enabled,
            directory,
            user,
            group,
            zones,
            drop_privileges,
            #[cfg(feature = "__tls")]
            tls_cert,
            #[cfg(any(feature = "__https", feature = "__h3"))]
            query_path,
            deny_networks,
            allow_networks,
            udp_socket: udp_socket_config,
            tcp_socket: tcp_socket_config,
            udp_max_payload_size,
        } = config;

        #[cfg(unix)]
        let mut signal =
            signal(SignalKind::terminate()).context("failed to register signal handler")?;

        let mut catalog = Catalog::new();

        // configure our server based on the config_path
        let zone_dir = directory;
        for zone in zones {
            let zone_name = zone
                .zone()
                .with_context(|| format!("failed to read zone name from {config_path:?}"))?;

            #[cfg(feature = "metrics")]
            config_metrics.increment_zone_metrics(&zone);

            let handlers = zone
                .load(&zone_dir)
                .await
                .with_context(|| format!("could not load zone {zone_name}"))?;
            catalog.upsert(zone_name.into(), handlers);
        }

        if udp_max_payload_size < 512 {
            return Err(anyhow::Error::msg(
                "udp_max_payload_size is smaller than 512 bytes",
            ));
        }

        if validate {
            info!("configuration files are validated");
            return Ok(());
        }

        if nsid_hostname {
            let hostname = hostname::get().context("failed to get system hostname")?;
            let payload =
                NSIDPayload::new(hostname.into_encoded_bytes()).context("invalid NSID payload")?;
            nsid = Some(payload);
        }

        // now, run the server, based on the config
        #[cfg_attr(not(feature = "__tls"), allow(unused_mut))]
        let mut server = Server::builder(catalog)
            .denied_networks(deny_networks)
            .allowed_networks(allow_networks)
            .max_payload_size(udp_max_payload_size)
            .nsid(nsid)
            .build();

        let mut listen_addrs = listen_addrs_ipv4
            .into_iter()
            .map(IpAddr::V4)
            .chain(listen_addrs_ipv6.into_iter().map(IpAddr::V6))
            .collect::<Vec<_>>();

        if listen_addrs.is_empty() {
            listen_addrs.push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            listen_addrs.push(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        }

        let mut setup = ServerSetup {
            listen_addrs,
            server: &mut server,
            #[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
            handshake_timeout,
            request_timeout,
            response_timeout,
            idle_timeout,
            #[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
            cert_resolver: tls_cert
                .as_ref()
                .map(|config| {
                    config.load(&zone_dir).with_context(|| {
                        format!("failed to load TLS certificate from {:?}", config.path)
                    })
                })
                .transpose()?,
            #[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
            ssl_keylog_enabled,
            udp_socket_config,
            tcp_socket_config,
        };

        match disable_udp {
            true => info!("UDP protocol is disabled"),
            false => setup.udp(listen_port)?,
        }

        match disable_tcp {
            true => info!("TCP protocol is disabled"),
            false => setup.tcp(listen_port)?,
        }

        #[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
        if setup.cert_resolver.is_none() {
            info!("TLS certificates are not provided");
            info!("TLS related protocols (TLS, HTTPS, QUIC and HTTP/3) are disabled")
        }

        #[cfg(feature = "__tls")]
        match disable_tls {
            true => info!("TLS protocol is disabled"),
            false => setup.tls(tls_listen_port)?,
        }

        #[cfg(feature = "__https")]
        match disable_https {
            true => info!("HTTPS protocol is disabled"),
            false => setup.https(
                https_listen_port,
                &query_path,
                tls_cert
                    .as_ref()
                    .and_then(|config| config.endpoint_name.as_deref()),
            )?,
        }

        #[cfg(feature = "__quic")]
        match disable_quic {
            true => info!("QUIC protocol is disabled"),
            false => setup.quic(quic_listen_port)?,
        }

        #[cfg(feature = "__h3")]
        match disable_h3 {
            true => info!("HTTP/3 protocol is disabled"),
            false => setup.h3(
                h3_listen_port,
                &query_path,
                tls_cert
                    .as_ref()
                    .and_then(|config| config.endpoint_name.as_deref()),
            )?,
        }

        // Drop privileges on Unix systems if running as root.
        #[cfg(target_family = "unix")]
        if drop_privileges {
            check_drop_privs(
                user.as_deref().unwrap_or(DEFAULT_USER),
                group.as_deref().unwrap_or(DEFAULT_GROUP),
            )?;
        }
        #[cfg(not(target_family = "unix"))]
        if drop_privileges && (user.is_some() || group.is_some()) {
            return Err(anyhow::Error::msg(
                "dropping privileges is only supported on Unix systems",
            ));
        }

        #[cfg(unix)]
        {
            let token = server.shutdown_token().clone();
            tokio::spawn(async move {
                signal.recv().await;
                token.cancel();
            });
        }

        // config complete, starting!
        banner();

        // TODO: how to do threads? should we do a bunch of listener threads and then query threads?
        // Ideally the processing would be n-threads for receiving, which hand off to m-threads for
        //  request handling. It would generally be the case that n <= m.
        info!("server starting up, awaiting connections...");

        #[cfg(all(unix, feature = "systemd"))]
        sd_notify::notify(&[sd_notify::NotifyState::Ready]).context("sd_notify READY=1 failed")?;

        #[cfg(all(unix, feature = "systemd"))]
        if let Some(timeout) = sd_notify::watchdog_enabled() {
            let interval = timeout / 2;
            let token = server.shutdown_token().clone();
            tokio::spawn(async move {
                loop {
                    sleep(interval).await;
                    if token.is_cancelled() {
                        break;
                    }
                    if let Err(error) = sd_notify::notify(&[sd_notify::NotifyState::Watchdog]) {
                        warn!(%error, "systemd watchdog ping failed");
                    }
                }
            });
            info!(?interval, "systemd watchdog enabled");
        }

        match server.block_until_done().await {
            Ok(()) => {
                // we're exiting for some reason...
                #[cfg(all(unix, feature = "systemd"))]
                sd_notify::notify(&[sd_notify::NotifyState::Stopping]).ok();
                info!("Hickory DNS {} stopping", env!("CARGO_PKG_VERSION"));
            }
            Err(e) => {
                let error_msg = format!(
                    "Hickory DNS {} has encountered an error: {}",
                    env!("CARGO_PKG_VERSION"),
                    e
                );

                error!("{}", error_msg);
                panic!("{}", error_msg);
            }
        };

        // Shut down the Prometheus metrics server after the DNS server has gracefully shut down.
        #[cfg(feature = "prometheus-metrics")]
        if let Some(server) = prometheus_server_opt {
            server.stop().await;
        }

        #[cfg(feature = "metrics")]
        process_metrics_collector.abort();

        Ok(())
    }
}

#[allow(clippy::exhaustive_enums)]
#[derive(ValueEnum, Debug, PartialEq, Eq, Clone)]
pub enum Logging {
    /// Print formatted logs to standard output.
    Stdout,
    /// Send structured logs to systemd journal (selected automatically if journal is detected)
    #[cfg(feature = "systemd")]
    Journal,
}

struct ServerSetup<'a> {
    listen_addrs: Vec<IpAddr>,
    server: &'a mut Server<Catalog>,
    /// Timeout for performing TLS or QUIC handshakes.
    #[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
    handshake_timeout: Option<Duration>,
    /// Timeout for receiving a complete request over a connection.
    request_timeout: Option<Duration>,
    /// Timeout for sending a complete response over a connection.
    #[cfg_attr(not(any(feature = "__https", feature = "__quic")), allow(dead_code))]
    response_timeout: Option<Duration>,
    /// Timeout before closing an idle connection.
    idle_timeout: Option<Duration>,
    #[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
    cert_resolver: Option<Arc<dyn ResolvesServerCert>>,
    #[cfg(any(feature = "__tls", feature = "__https", feature = "__quic"))]
    ssl_keylog_enabled: bool,
    udp_socket_config: UdpSocketConfig,
    tcp_socket_config: TcpSocketConfig,
}

impl ServerSetup<'_> {
    fn udp(&mut self, port: u16) -> anyhow::Result<()> {
        #[cfg(unix)]
        let num_sockets = self
            .udp_socket_config
            .sockets
            .map_or(1, |sockets| sockets.get());
        #[cfg(not(unix))]
        let num_sockets = 1_usize;
        // Only the plain UDP listeners share their port between several sockets; QUIC endpoints
        // keep per-connection state, so every datagram of a connection must reach the same socket.
        let reuse_port = num_sockets > 1;
        for addr in &self.listen_addrs {
            info!("binding {num_sockets} UDP socket(s) to {addr:?}:{port}");

            // Bind the first socket up-front so we can log the local address. This is helpful
            // when binding :0 and allowing the OS to choose the listen port.
            let first_socket = build_udp_socket(*addr, port, reuse_port, self.udp_socket_config)
                .with_context(|| format!("failed to bind to UDP socket address {addr:?}"))?;
            let bound_addr = first_socket
                .local_addr()
                .context("failed to lookup local address")?;
            self.server.register(Udp::new(first_socket));

            // Afterward, bind any additional sockets.
            for _ in 1..num_sockets {
                self.server.register(Udp::new(
                    build_udp_socket(*addr, port, reuse_port, self.udp_socket_config)
                        .with_context(|| {
                            format!("failed to bind to UDP socket address {addr:?}")
                        })?,
                ));
            }

            info!("listening for UDP on {bound_addr:?}");
        }

        Ok(())
    }

    fn tcp(&mut self, port: u16) -> anyhow::Result<()> {
        for addr in &self.listen_addrs {
            info!("binding TCP to {addr:?}");

            let tcp_listener = build_tcp_listener(*addr, port, self.tcp_socket_config)
                .with_context(|| format!("failed to bind to TCP socket address {addr:?}"))?;

            info!(
                "listening for TCP on {:?}",
                tcp_listener
                    .local_addr()
                    .context("failed to lookup local address")?
            );

            self.server
                .register(Tcp::new(tcp_listener).stream_timeout(self.stream_timeout()));
        }

        Ok(())
    }

    /// Computes the timeout to be passed to `TimeoutStream`.
    ///
    /// This adds the request timeout and idle timeout together, or returns None if either timeout
    /// has been disabled. Since `TimeoutStream` applies a timeout to the combination of waiting
    /// for the next request to begin and waiting for the request to be read to the end, we need
    /// to combine these two timeout configuration parameters. If either timeout has been disabled,
    /// then `TimeoutStream`'s timeout should be disabled entirely.
    fn stream_timeout(&self) -> Option<Duration> {
        match (self.request_timeout, self.idle_timeout) {
            (Some(request_timeout), Some(idle_timeout)) => Some(request_timeout + idle_timeout),
            _ => None,
        }
    }

    #[cfg(feature = "__tls")]
    fn tls(&mut self, port: u16) -> anyhow::Result<()> {
        let Some(cert_resolver) = &self.cert_resolver else {
            return Ok(());
        };

        for addr in &self.listen_addrs {
            info!("binding TLS to {addr:?}");

            let tls_listener = build_tcp_listener(*addr, port, self.tcp_socket_config)
                .with_context(|| format!("failed to bind to TLS socket address {addr:?}"))?;

            info!(
                "listening for TLS on {:?}",
                tls_listener
                    .local_addr()
                    .context("failed to lookup local address")?
            );

            let mut tls_config = default_tls_server_config(b"dot", cert_resolver.clone())
                .context("failed to build default TLS config")?;
            if self.ssl_keylog_enabled {
                warn!("DoT SSL_KEYLOG_FILE support enabled");
                tls_config.key_log = Arc::new(KeyLogFile::new());
            }

            self.server.register(
                Tls::new(tls_listener, Arc::new(tls_config))
                    .handshake_timeout(self.handshake_timeout)
                    .stream_timeout(self.stream_timeout()),
            );
        }
        Ok(())
    }

    #[cfg(feature = "__https")]
    fn https(
        &mut self,
        port: u16,
        query_path: &str,
        dns_hostname: Option<&str>,
    ) -> anyhow::Result<()> {
        let Some(cert_resolver) = &self.cert_resolver else {
            return Ok(());
        };

        for addr in &self.listen_addrs {
            info!("binding HTTPS to {addr:?}");

            let https_listener = build_tcp_listener(*addr, port, self.tcp_socket_config)
                .with_context(|| format!("failed to bind to HTTPS socket address {addr:?}"))?;

            info!(
                "listening for HTTPS on {:?}",
                https_listener
                    .local_addr()
                    .context("failed to lookup local address")?
            );

            let mut tls_config = default_tls_server_config(b"h2", cert_resolver.clone())
                .context("failed to build default TLS config")?;
            if self.ssl_keylog_enabled {
                warn!("DoH SSL_KEYLOG_FILE support enabled");
                tls_config.key_log = Arc::new(KeyLogFile::new());
            }

            self.server.register(
                H2::new(https_listener, Arc::new(tls_config))
                    .handshake_timeout(self.handshake_timeout)
                    .idle_timeout(self.idle_timeout)
                    .request_timeout(self.request_timeout)
                    .response_timeout(self.response_timeout)
                    .dns_hostname(dns_hostname.map(str::to_owned))
                    .query_path(query_path.to_owned()),
            );
        }

        Ok(())
    }

    #[cfg(feature = "__quic")]
    fn quic(&mut self, port: u16) -> anyhow::Result<()> {
        let Some(cert_resolver) = &self.cert_resolver else {
            return Ok(());
        };

        for addr in &self.listen_addrs {
            info!("Binding QUIC to {addr:?}");

            let quic_listener = build_udp_socket(*addr, port, false, self.udp_socket_config)
                .with_context(|| format!("failed to bind to QUIC socket address {addr:?}"))?;

            info!(
                "listening for QUIC on {:?}",
                quic_listener
                    .local_addr()
                    .context("failed to lookup local address")?
            );

            let mut tls_config = default_tls_server_config(b"doq", cert_resolver.clone())
                .context("failed to build default TLS config")?;
            if self.ssl_keylog_enabled {
                warn!("DoQ SSL_KEYLOG_FILE support enabled");
                tls_config.key_log = Arc::new(KeyLogFile::new());
            }

            let quic_socket = quic_listener
                .try_into()
                .context("failed to wrap QUIC socket")?;

            self.server.register(
                Quic::new(quic_socket, Arc::new(tls_config))
                    .context("failed to register QUIC listener")?
                    .handshake_timeout(self.handshake_timeout)
                    .idle_timeout(self.idle_timeout)
                    .request_timeout(self.request_timeout)
                    .response_timeout(self.response_timeout),
            );
        }
        Ok(())
    }

    #[cfg(feature = "__h3")]
    fn h3(
        &mut self,
        port: u16,
        query_path: &str,
        dns_hostname: Option<&str>,
    ) -> anyhow::Result<()> {
        let Some(cert_resolver) = &self.cert_resolver else {
            return Ok(());
        };

        for addr in &self.listen_addrs {
            info!("binding H3 to {addr:?}");

            let h3_listener = build_udp_socket(*addr, port, false, self.udp_socket_config)
                .with_context(|| format!("failed to bind to H3 socket address {addr:?}"))?;

            info!(
                "listening for H3 on {:?}",
                h3_listener
                    .local_addr()
                    .context("failed to lookup local address")?
            );

            let mut tls_config = default_tls_server_config(b"h3", cert_resolver.clone())
                .context("failed to build default TLS config")?;
            if self.ssl_keylog_enabled {
                warn!("DoH3 SSL_KEYLOG_FILE support enabled");
                tls_config.key_log = Arc::new(KeyLogFile::new());
            }

            let quic_socket = h3_listener.try_into().context("failed to wrap H3 socket")?;

            self.server.register(
                H3::new(quic_socket, Arc::new(tls_config))
                    .context("failed to register H3 listener")?
                    .handshake_timeout(self.handshake_timeout)
                    .idle_timeout(self.idle_timeout)
                    .request_timeout(self.request_timeout)
                    .response_timeout(self.response_timeout)
                    .dns_hostname(dns_hostname.map(str::to_owned))
                    .query_path(query_path.to_owned()),
            );
        }
        Ok(())
    }
}

fn banner() {
    #[cfg(feature = "ascii-art")]
    const HICKORY_DNS_LOGO: &str = include_str!("hickory-dns.ascii");

    #[cfg(not(feature = "ascii-art"))]
    const HICKORY_DNS_LOGO: &str = "Hickory DNS";

    info!("");
    for line in HICKORY_DNS_LOGO.lines() {
        info!(" {line}");
    }
    info!("");
}

/// Build a TcpListener for a given IP, port pair; IPv6 listeners will not accept v4 connections
fn build_tcp_listener(
    ip: IpAddr,
    port: u16,
    socket_config: TcpSocketConfig,
) -> Result<TcpListener, Error> {
    let sock = if ip.is_ipv4() {
        Socket::new(Domain::IPV4, Type::STREAM, None)?
    } else {
        let s = Socket::new(Domain::IPV6, Type::STREAM, None)?;
        s.set_only_v6(true)?;
        s
    };

    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;

    let s_addr = SocketAddr::new(ip, port);
    sock.bind(&s_addr.into())?;

    sock.listen(socket_config.listen_backlog)?;

    TcpListener::from_std(sock.into())
}

/// Build a UdpSocket for a given IP, port pair; IPv6 sockets will not accept v4 connections
fn build_udp_socket(
    ip: IpAddr,
    port: u16,
    reuse_port: bool,
    socket_config: UdpSocketConfig,
) -> Result<UdpSocket, Error> {
    #[cfg(not(unix))]
    let _ = reuse_port;

    let sock = if ip.is_ipv4() {
        Socket::new(Domain::IPV4, Type::DGRAM, None)?
    } else {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
        s.set_only_v6(true)?;
        s
    };

    sock.set_nonblocking(true)?;

    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }

    if let Some(size) = socket_config.recv_buffer_size {
        sock.set_recv_buffer_size(size)?;
    }
    if let Some(size) = socket_config.send_buffer_size {
        sock.set_send_buffer_size(size)?;
    }
    if socket_config.recv_buffer_size.is_some() || socket_config.send_buffer_size.is_some() {
        info!(
            "UDP socket buffer sizes: recv={} send={} (requested recv={:?} send={:?})",
            sock.recv_buffer_size().unwrap_or(0),
            sock.send_buffer_size().unwrap_or(0),
            socket_config.recv_buffer_size,
            socket_config.send_buffer_size,
        );
    }

    set_dont_fragment(&sock, ip)?;
    let s_addr = SocketAddr::new(ip, port);
    sock.bind(&s_addr.into())?;

    UdpSocket::from_std(sock.into())
}

/// Prevents the operating system from fragmenting datagrams sent from a socket.
fn set_dont_fragment(sock: &Socket, ip: IpAddr) -> Result<(), Error> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let (level, option, value) = if ip.is_ipv4() {
            (
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_DO,
            )
        } else {
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_DO,
            )
        };
        set_socket_option(sock, level, option, value)?;
    }

    #[cfg(target_os = "macos")]
    {
        let (level, option) = if ip.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_DONTFRAG)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG)
        };
        set_socket_option(sock, level, option, 1)?;
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock;

        let (level, option) = if ip.is_ipv4() {
            (WinSock::IPPROTO_IP, WinSock::IP_DONTFRAGMENT)
        } else {
            (WinSock::IPPROTO_IPV6, WinSock::IPV6_DONTFRAG)
        };
        set_socket_option(sock, level, option, 1)?;
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows
    )))]
    {
        // No fragmentation options are set on this platform yet.
        let _ = (sock, ip);
    }

    Ok(())
}

/// Sets an integer-valued socket option.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn set_socket_option(
    sock: &Socket,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> Result<(), Error> {
    use std::os::fd::AsRawFd;

    let result = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            option,
            (&value as *const libc::c_int).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(Error::last_os_error());
    }

    Ok(())
}

/// Sets an integer-valued socket option.
#[cfg(windows)]
fn set_socket_option(sock: &Socket, level: i32, option: i32, value: i32) -> Result<(), Error> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock;

    let result = unsafe {
        WinSock::setsockopt(
            sock.as_raw_socket() as WinSock::SOCKET,
            level,
            option,
            (&value as *const i32).cast(),
            size_of::<i32>() as i32,
        )
    };
    if result == WinSock::SOCKET_ERROR {
        return Err(Error::from_raw_os_error(unsafe {
            WinSock::WSAGetLastError()
        }));
    }

    Ok(())
}

/// Drop privileges on Unix systems if running as root. Errors that prevent dropping privileges will
/// halt the server.  This must be called after binding to low numbered sockets is complete.
#[cfg(target_family = "unix")]
fn check_drop_privs(user: &str, group: &str) -> anyhow::Result<()> {
    use libc::{getegid, geteuid, getgid, getgrnam, getpwnam, getuid, setgid, setgroups, setuid};
    use std::ffi::CString;
    use std::ptr;

    // These calls are guaranteed to succeed in a POSIX-conforming environment. In non-conforming
    // environments, implementations may return -1 to indicate a process running without an
    // associated UID/EUID/GID/EGID. In that case, our main block below will not execute as
    // libc typedefs uid_t and gid_t to u32; -1 will be u32::MAX.
    //
    // POSIX reference: IEEE Std 1003.1-1024 getuid, geteuid, getgid, and getegid specifications
    // https://pubs.opengroup.org/onlinepubs/9799919799/functions/getuid.html
    // https://pubs.opengroup.org/onlinepubs/9799919799/functions/geteuid.html
    // https://pubs.opengroup.org/onlinepubs/9799919799/functions/getgid.html
    // https://pubs.opengroup.org/onlinepubs/9799919799/functions/getegid.html
    let (uid, gid, euid, egid) = unsafe { (getuid(), getgid(), geteuid(), getegid()) };

    if uid == 0 || euid == 0 {
        info!(
            "running as root (uid: {uid} gid: {gid} euid: {euid} egid: {egid})...dropping privileges.",
        );

        let Ok(user_cstring) = CString::new(user) else {
            return Err(anyhow::Error::msg(format!(
                "unable to create CString for user {user}"
            )));
        };

        let Ok(group_cstring) = CString::new(group) else {
            return Err(anyhow::Error::msg(format!(
                "unable to create CString for group {group}. Exiting."
            )));
        };

        // These functions must be supplied a NULL-terminated string, which is guaranteed by
        // std::ffi::CString.  Upon success, they will return a pointer to a struct passwd or
        // struct group, or NULL upon failure. Testing for a NULL return value is mandatory.
        //
        // POSIX reference: IEEE Std 1003.1-1024 getpwnam and getgrnam specifications
        // https://pubs.opengroup.org/onlinepubs/9799919799/functions/getpwnam.html
        // https://pubs.opengroup.org/onlinepubs/9799919799/functions/getgrnam.html
        let (user_info, group_info) = unsafe {
            (
                getpwnam(user_cstring.as_ptr()),
                getgrnam(group_cstring.as_ptr()),
            )
        };

        if user_info.is_null() {
            return Err(anyhow::Error::msg(format!(
                "unable to lookup user '{user}'. Exiting."
            )));
        }

        if group_info.is_null() {
            return Err(anyhow::Error::msg(format!(
                "unable to lookup group '{group}'. Exiting."
            )));
        }

        // Also clear the supplementary group list, before running `setuid()`;
        // the pointer should not be dereferenced when the count is zero.
        let setgroups_rc = unsafe { setgroups(0, ptr::null()) };
        if setgroups_rc < 0 {
            return Err(anyhow::Error::msg(
                "unable to drop supplementary groups. Exiting.",
            ));
        }

        // These functions must be supplied a gid_t (setgid) and uid_t (setuid), which are
        // supplied by the passwd and group structs returned by getpwnam and getgrnam.
        // The structs are tested to be valid by the calls to is_null() above.
        //
        // The call to setgid must be completed before the call to setuid is made or the
        // process will almost certainly lack the privileges necessary to switch its real gid.
        //
        // POSIX reference: IEEE Std 1003.1-1024 setgid and setuid specifications
        // https://pubs.opengroup.org/onlinepubs/9799919799/functions/setgid.html
        // https://pubs.opengroup.org/onlinepubs/9799919799/functions/setuid.html
        let (setgid_rc, setuid_rc) =
            unsafe { (setgid((*group_info).gr_gid), setuid((*user_info).pw_uid)) };

        if setgid_rc < 0 {
            return Err(anyhow::Error::msg("unable to set gid. Exiting."));
        }

        if setuid_rc < 0 {
            return Err(anyhow::Error::msg("unable to set uid. Exiting."));
        }
    }

    let (uid, gid, euid, egid) = unsafe { (getuid(), getgid(), geteuid(), getegid()) };

    info!("now running as uid: {uid}, gid: {gid} (euid: {euid}, egid: {egid})",);
    Ok(())
}

fn parse_nsid_payload(raw_payload: &str) -> Result<NSIDPayload, ProtoError> {
    let bytes = if let Some(hex_str) = raw_payload.strip_prefix("0x") {
        hex::decode(hex_str)
            .map_err(|e| ProtoError::from(format!("invalid NSID hex encoding: {e}")))?
    } else {
        raw_payload.as_bytes().to_vec()
    };
    if bytes.len() > usize::from(u16::MAX / 2) {
        // Don't allow extremely large NSID options that would keep us from fitting the OPT record
        // in a response.
        return Err(ProtoError::from("NSID payload is too long"));
    }
    NSIDPayload::new(bytes)
}

#[cfg(target_family = "unix")]
const DEFAULT_USER: &str = "nobody";
#[cfg(target_family = "unix")]
const DEFAULT_GROUP: &str = "nogroup";

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::opt::NSIDPayload;

    use super::parse_nsid_payload;

    #[test]
    fn test_hex_nsid_payload() {
        let expected = NSIDPayload::new(vec![0xC0, 0xFF, 0xEE]).unwrap();
        let value = parse_nsid_payload("0xC0FFEE").unwrap();
        assert_eq!(value, expected);
    }

    #[test]
    fn test_string_nsid_payload() {
        let string_value = "HickoryDNS";
        let expected = NSIDPayload::new(string_value.as_bytes()).unwrap();
        let value = parse_nsid_payload(string_value).unwrap();
        assert_eq!(value, expected);
    }

    #[test]
    fn test_nsid_payload_too_long() {
        let too_large = "x".repeat(65536);
        let err = parse_nsid_payload(&too_large).unwrap_err();
        assert_eq!(err.to_string(), "NSID payload is too long");

        let too_large = "x".repeat(32768);
        let err = parse_nsid_payload(&too_large).unwrap_err();
        assert_eq!(err.to_string(), "NSID payload is too long");
    }

    #[cfg(target_os = "linux")]
    mod dont_fragment {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::os::fd::AsRawFd;

        use super::super::{UdpSocketConfig, build_udp_socket};

        #[tokio::test]
        async fn ipv4_socket_does_not_fragment() {
            let socket = build_udp_socket(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
                false,
                UdpSocketConfig::default(),
            )
            .unwrap();
            assert_mtu_discovery(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_DO,
            );
        }

        #[tokio::test]
        async fn ipv6_socket_does_not_fragment() {
            let socket = build_udp_socket(
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                0,
                false,
                UdpSocketConfig::default(),
            )
            .unwrap();
            assert_mtu_discovery(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_DO,
            );
        }

        fn assert_mtu_discovery(
            fd: libc::c_int,
            level: libc::c_int,
            option: libc::c_int,
            expected: libc::c_int,
        ) {
            let mut value: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            let result = unsafe {
                libc::getsockopt(
                    fd,
                    level,
                    option,
                    (&mut value as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            if result != 0 {
                panic!("getsockopt failed: {}", std::io::Error::last_os_error());
            }
            assert_eq!(value, expected);
        }
    }

    #[cfg(target_os = "macos")]
    mod dont_fragment {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::os::fd::AsRawFd;

        use super::super::{UdpSocketConfig, build_udp_socket};

        #[tokio::test]
        async fn ipv4_socket_does_not_fragment() {
            let socket = build_udp_socket(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
                false,
                UdpSocketConfig::default(),
            )
            .unwrap();
            assert_option_value(socket.as_raw_fd(), libc::IPPROTO_IP, libc::IP_DONTFRAG, 1);
        }

        #[tokio::test]
        async fn ipv6_socket_does_not_fragment() {
            let socket = build_udp_socket(
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                0,
                false,
                UdpSocketConfig::default(),
            )
            .unwrap();
            assert_option_value(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_DONTFRAG,
                1,
            );
        }

        /// Asserts that the given socket option is set to `expected`.
        fn assert_option_value(
            fd: libc::c_int,
            level: libc::c_int,
            option: libc::c_int,
            expected: libc::c_int,
        ) {
            let mut value: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            let result = unsafe {
                libc::getsockopt(
                    fd,
                    level,
                    option,
                    (&mut value as *mut libc::c_int).cast(),
                    &mut len,
                )
            };
            if result != 0 {
                panic!("getsockopt failed: {}", std::io::Error::last_os_error());
            }
            assert_eq!(value, expected);
        }
    }

    #[cfg(target_os = "windows")]
    mod dont_fragment {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::os::windows::io::{AsRawSocket, RawSocket};

        use windows_sys::Win32::Networking::WinSock;

        use super::super::{UdpSocketConfig, build_udp_socket};

        #[tokio::test]
        async fn ipv4_socket_does_not_fragment() {
            let socket = build_udp_socket(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
                false,
                UdpSocketConfig::default(),
            )
            .unwrap();
            assert_option_value(
                socket.as_raw_socket(),
                WinSock::IPPROTO_IP,
                WinSock::IP_DONTFRAGMENT,
                1,
            );
        }

        #[tokio::test]
        async fn ipv6_socket_does_not_fragment() {
            let socket = build_udp_socket(
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                0,
                false,
                UdpSocketConfig::default(),
            )
            .unwrap();
            assert_option_value(
                socket.as_raw_socket(),
                WinSock::IPPROTO_IPV6,
                WinSock::IPV6_DONTFRAG,
                1,
            );
        }

        /// Asserts that the given WinSock option is set to `expected`.
        fn assert_option_value(socket: RawSocket, level: i32, option: i32, expected: i32) {
            let mut value: i32 = 0;
            let mut len = size_of::<i32>() as i32;
            let result = unsafe {
                WinSock::getsockopt(
                    socket as WinSock::SOCKET,
                    level,
                    option,
                    (&mut value as *mut i32).cast(),
                    &mut len,
                )
            };
            if result == WinSock::SOCKET_ERROR {
                panic!(
                    "getsockopt failed: {}",
                    std::io::Error::from_raw_os_error(unsafe { WinSock::WSAGetLastError() })
                );
            }
            assert_eq!(value, expected);
        }
    }
}

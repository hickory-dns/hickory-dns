#![allow(unreachable_pub)]

use std::{
    collections::HashMap,
    env,
    io::{BufRead, BufReader},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    str::FromStr,
    thread::{JoinHandle, spawn},
    time::*,
};

use tracing::{info, warn};

use hickory_net::{NetError, client::ClientHandle, xfer::Protocol};
#[cfg(feature = "__dnssec")]
use hickory_net::{client::Client, runtime::TokioRuntimeProvider, xfer::DnsHandle};
#[cfg(feature = "__dnssec")]
use hickory_proto::{
    dnssec::Algorithm,
    op::{DnsRequest, Edns},
};
use hickory_proto::{
    op::{DnsResponse, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType, rdata::A},
};
#[cfg(feature = "__dnssec")]
use hickory_server::zone_handler::LookupOptions;

#[derive(Debug, Default)]
struct SocketPort {
    v4: u16,
    v6: u16,
}

#[derive(Debug, Default)]
pub struct SocketPorts(HashMap<ServerProtocol, SocketPort>);

impl SocketPorts {
    /// This will overwrite the existing value
    fn put(&mut self, protocol: impl Into<ServerProtocol>, addr: SocketAddr) {
        let entry = self.0.entry(protocol.into()).or_default();

        if addr.is_ipv4() {
            entry.v4 = addr.port();
        } else {
            entry.v6 = addr.port();
        }
    }

    /// Assumes there is only one V4 addr for the IP based on the usage in the Server
    pub fn get_v4(&self, protocol: impl Into<ServerProtocol>) -> Option<u16> {
        self.0
            .get(&protocol.into())
            .iter()
            .find_map(|ports| if ports.v4 == 0 { None } else { Some(ports.v4) })
    }

    /// Assumes there is only one V4 addr for the IP based on the usage in the Server
    pub fn get_v6(&self, protocol: impl Into<ServerProtocol>) -> Option<u16> {
        self.0
            .get(&protocol.into())
            .iter()
            .find_map(|ports| if ports.v6 == 0 { None } else { Some(ports.v6) })
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ServerProtocol {
    Dns(Protocol),
    #[cfg(feature = "metrics")]
    PrometheusMetrics,
}

impl From<Protocol> for ServerProtocol {
    fn from(proto: Protocol) -> Self {
        Self::Dns(proto)
    }
}

fn collect_and_print<R: BufRead>(read: &mut R, output: &mut String) {
    output.clear();
    read.read_line(output).expect("could not read stdio");

    if !output.is_empty() {
        // uncomment for debugging
        // println!("SRV: {}", output.trim_end());
    }
}

pub struct TestServer {
    pub ports: SocketPorts,
    child: Child,
    stdout_handle: Option<JoinHandle<()>>,
}

impl TestServer {
    /// Spins up a Server and handles shutting it down after running the test
    pub fn start(toml: &str) -> Self {
        let server_path = env::var("TDNS_WORKSPACE_ROOT").unwrap_or_else(|_| "..".to_owned());
        println!("using server src path: {server_path}");

        let mut command = Command::new(env!("CARGO_BIN_EXE_hickory-dns"));
        command
        .stdout(Stdio::piped())
        .env(
            "RUST_LOG",
            "hickory_dns=debug,hickory_client=debug,hickory_proto=debug,hickory_resolver=debug,hickory_server=debug",
        )
        .arg("-d")
        .arg(format!(
            "--config={server_path}/tests/test-data/test_configs/{toml}"
        ))
        .arg(format!(
            "--zonedir={server_path}/tests/test-data/test_configs"
        ))
        .arg("--logging=stdout")
        .arg(format!("--port={}", 0));
        #[cfg(feature = "__tls")]
        command.arg(format!("--tls-port={}", 0));
        #[cfg(feature = "__https")]
        command.arg(format!("--https-port={}", 0));
        #[cfg(feature = "__quic")]
        command.arg(format!("--quic-port={}", 0));
        #[cfg(feature = "__h3")]
        command.arg(format!("--h3-port={}", 0));
        #[cfg(feature = "prometheus-metrics")]
        command.arg(format!("--prometheus-listen-address=127.0.0.1:{}", 0));

        println!("named cli options: {command:#?}");

        let mut named = command.spawn().expect("failed to start named");

        println!("server starting");

        let mut stdout = BufReader::new(named.stdout.take().expect("no stdout"));

        // These will be collected from the server startup output
        let mut ports = SocketPorts::default();

        let mut output = String::new();
        let mut found = false;
        let wait_for_start_until = Instant::now() + Duration::from_secs(60);

        while Instant::now() < wait_for_start_until {
            if let Some(ret_code) = named.try_wait().expect("failed to check status of named") {
                panic!("named has already exited with code: {ret_code}");
            }

            collect_and_print(&mut stdout, &mut output);

            if let Some((proto, socket_addr)) = listening(&output) {
                match proto {
                    "UDP" => ports.put(Protocol::Udp, socket_addr),
                    "TCP" => ports.put(Protocol::Tcp, socket_addr),
                    #[cfg(feature = "__tls")]
                    "TLS" => ports.put(Protocol::Tls, socket_addr),
                    #[cfg(feature = "__https")]
                    "HTTPS" => ports.put(Protocol::Https, socket_addr),
                    #[cfg(feature = "__quic")]
                    "QUIC" => ports.put(Protocol::Quic, socket_addr),
                    #[cfg(feature = "__h3")]
                    "H3" => ports.put(Protocol::H3, socket_addr),
                    #[cfg(feature = "metrics")]
                    "Prometheus metrics" => {
                        ports.put(ServerProtocol::PrometheusMetrics, socket_addr)
                    }
                    _ => panic!("unsupported protocol: {proto}"),
                }
            } else if output.contains("awaiting connections...") {
                found = true;
                break;
            }
        }

        assert!(found);
        println!("Test server started. ports: {ports:?}");

        let stdout_handle = Some(spawn(move || {
            let mut line = String::new();
            loop {
                match stdout.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        print!("SRV: {line}");
                        line.clear();
                    }
                    Err(err) => {
                        warn!("could not read remaining stdout: {err}");
                        break;
                    }
                }
            }
        }));

        Self {
            ports,
            child: named,
            stdout_handle,
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        match self.child.kill() {
            Ok(()) => info!("killed test server"),
            Err(error) => warn!(%error, "could not kill test server"),
        }
        match self.child.wait() {
            Ok(exit_status) => info!(%exit_status, "test server exited"),
            Err(error) => warn!(%error, "error waiting for test server to exit"),
        }

        self.stdout_handle.take().unwrap().join().unwrap();
    }
}

/// Parse the protocol and socket address from a "listening for <proto> on <addr>" log line
fn listening(line: &str) -> Option<(&str, SocketAddr)> {
    let (_, rest) = line.split_once("listening for ")?;
    let (proto, rest) = rest.split_once(" on ")?;
    let addr = rest.split_whitespace().next()?;
    let addr = SocketAddr::from_str(addr).expect("could not parse socket_addr");
    Some((proto, addr))
}

pub async fn query_message<C: ClientHandle>(
    client: &mut C,
    name: Name,
    record_type: RecordType,
) -> Result<DnsResponse, NetError> {
    println!("sending request: {name} for: {record_type}");
    client.query(name, DNSClass::IN, record_type).await
}

// This only validates that a query to the server works, it shouldn't be used for more than this.
//  i.e. more complex checks live with the clients and zone handlers to validate deeper functionality
pub async fn query_a<C: ClientHandle>(client: &mut C) {
    let name = Name::from_str("www.example.com.").unwrap();
    let response = query_message(client, name, RecordType::A).await.unwrap();
    let record = &response.answers[0];

    if let RData::A(address) = record.data {
        assert_eq!(address, A::new(127, 0, 0, 1))
    } else {
        panic!("wrong RDATA")
    }
}

// This only validates that a query to the server works, it shouldn't be used for more than this.
//  i.e. more complex checks live with the clients and zone handlers to validate deeper functionality
pub async fn query_a_refused<C: ClientHandle>(client: &mut C) {
    let name = Name::from_str("www.example.com.").unwrap();
    let response = query_message(client, name, RecordType::A).await.unwrap();

    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
}

// This only validates that a query to the server works, it shouldn't be used for more than this.
//  i.e. more complex checks live with the clients and zone handlers to validate deeper functionality
#[cfg(feature = "__dnssec")]
pub async fn query_all_dnssec(client: Client<TokioRuntimeProvider>, algorithm: Algorithm) {
    use hickory_proto::{
        dnssec::{
            PublicKey,
            rdata::{DNSKEY, RRSIG},
        },
        rr::RecordData,
    };

    let name = Name::from_str("example.com.").unwrap();
    let mut client = MutMessageHandle::new(client);
    client.lookup_options.dnssec_ok = true;

    let response = query_message(&mut client, name.clone(), RecordType::DNSKEY)
        .await
        .unwrap();

    let dnskey = response
        .answers
        .iter()
        .map(|r| &r.data)
        .filter_map(DNSKEY::try_borrow)
        .find(|d| d.public_key().algorithm() == algorithm);
    assert!(dnskey.is_some(), "DNSKEY not found");

    let response = query_message(&mut client, name, RecordType::DNSKEY)
        .await
        .unwrap();

    let rrsig = response
        .answers
        .iter()
        .map(|r| &r.data)
        .filter_map(RRSIG::try_borrow)
        .filter(|rrsig| rrsig.input().algorithm == algorithm)
        .find(|rrsig| rrsig.input().type_covered == RecordType::DNSKEY);
    assert!(rrsig.is_some(), "Associated RRSIG not found");
}

#[cfg(feature = "__dnssec")]
#[derive(Clone)]
pub struct MutMessageHandle<C: ClientHandle + Unpin> {
    client: C,
    pub lookup_options: LookupOptions,
}

#[cfg(feature = "__dnssec")]
impl<C: ClientHandle + Unpin> MutMessageHandle<C> {
    pub fn new(client: C) -> Self {
        Self {
            client,
            #[cfg(feature = "__dnssec")]
            lookup_options: LookupOptions::default(),
        }
    }
}

#[cfg(feature = "__dnssec")]
impl<C: ClientHandle + Unpin> DnsHandle for MutMessageHandle<C> {
    type Runtime = C::Runtime;

    fn is_verifying_dnssec(&self) -> bool {
        true
    }

    async fn send(&self, mut request: DnsRequest) -> Result<DnsResponse, NetError> {
        // mutable block
        let edns = request.edns.get_or_insert_with(Edns::new);
        edns.set_dnssec_ok(true);

        println!("sending message");
        self.client.send(request).await
    }
}

#[cfg(feature = "__tls")]
pub(crate) mod tls {
    use std::{fs, sync::OnceLock};

    use rustls_pki_types::CertificateDer;
    use test_support::TestCertificates;

    /// Generates and writes certificates needed for DoT/DoQ/DoH configurations.
    ///
    /// Returns the root CA certificate.
    pub(crate) fn prepare_certificates(server_path: &str) -> &'static CertificateDer<'static> {
        static ONCE: OnceLock<CertificateDer<'static>> = OnceLock::new();
        ONCE.get_or_init(|| prepare_certificates_inner(server_path))
    }

    fn prepare_certificates_inner(server_path: &str) -> CertificateDer<'static> {
        if let Some(ca_cert) = load_certificates(server_path) {
            return ca_cert;
        }

        let certificates = TestCertificates::generate();
        write_certificates(server_path, &certificates);
        certificates.ca.der().clone()
    }

    fn load_certificates(server_path: &str) -> Option<CertificateDer<'static>> {
        let ca_cert = fs::read(tls_file_path(server_path, CA_CERTIFICATE_FILENAME))
            .ok()?
            .into();
        // Check that the rest of the files exist.
        for filename in [
            CA_KEY_FILENAME,
            SERVER_CERTIFICATE_DER_FILENAME,
            SERVER_CERTIFICATE_PEM_FILENAME,
            SERVER_KEY_FILENAME,
        ] {
            if !fs::exists(tls_file_path(server_path, filename)).unwrap() {
                return None;
            }
        }
        Some(ca_cert)
    }

    fn write_certificates(server_path: &str, certificates: &TestCertificates) {
        fs::create_dir_all(format!("{server_path}/tests/test-data/test_configs/tls")).unwrap();
        fs::write(
            tls_file_path(server_path, CA_CERTIFICATE_FILENAME),
            certificates.ca.der().as_ref(),
        )
        .unwrap();
        fs::write(
            tls_file_path(server_path, CA_KEY_FILENAME),
            certificates.ca.key().serialize_der(),
        )
        .unwrap();
        fs::write(
            tls_file_path(server_path, SERVER_CERTIFICATE_DER_FILENAME),
            certificates.leaf.der().as_ref(),
        )
        .unwrap();
        fs::write(
            tls_file_path(server_path, SERVER_CERTIFICATE_PEM_FILENAME),
            certificates.leaf.pem().as_bytes(),
        )
        .unwrap();
        fs::write(
            tls_file_path(server_path, SERVER_KEY_FILENAME),
            certificates.key.serialize_der(),
        )
        .unwrap();
    }

    fn tls_file_path(server_path: &str, filename: &str) -> String {
        format!("{server_path}/tests/test-data/test_configs/tls/{filename}")
    }

    const CA_CERTIFICATE_FILENAME: &str = "ca.crt";
    const CA_KEY_FILENAME: &str = "ca.key";
    const SERVER_CERTIFICATE_DER_FILENAME: &str = "example.crt";
    const SERVER_CERTIFICATE_PEM_FILENAME: &str = "example.pem";
    const SERVER_KEY_FILENAME: &str = "example.key";
}

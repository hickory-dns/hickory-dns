use hickory_net::DnsHandle;
use hickory_net::client::Client;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::udp::UdpClientStream;
use hickory_proto::op::{DEFAULT_MAX_PAYLOAD_LEN, DnsRequest, DnsResponse, Edns, Message, Query};
use hickory_proto::rr::rdata::{A, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordSet, RecordType, RrKey};
use hickory_server::Server;
#[cfg(feature = "__dnssec")]
use hickory_server::dnssec::NxProofKind;
use hickory_server::server::Udp;
use hickory_server::store::in_memory::InMemoryZoneHandler;
use hickory_server::zone_handler::{AxfrPolicy, Catalog};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::sync::Arc;
use test_support::subscribe;
use tokio::net::UdpSocket;

#[tokio::test]
async fn test_truncation() {
    subscribe();

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let udp_socket = UdpSocket::bind(&addr).await.unwrap();

    let nameserver = udp_socket.local_addr().unwrap();
    println!("udp_socket on port: {nameserver}");

    // Create and start the server.
    let mut server = Server::new(new_large_catalog(128));
    server.register(Udp::new(udp_socket));

    // Create the UDP client.
    let stream = UdpClientStream::builder(nameserver, TokioRuntimeProvider::new()).build();
    let (client, bg) = Client::<TokioRuntimeProvider>::from_sender(stream);

    // Run the client exchange in the background.
    tokio::spawn(bg);

    // Build the query.
    let max_payload = 512;
    let mut msg = Message::query();
    msg.add_query(Query::new(large_name(), RecordType::A));
    msg.metadata.recursion_desired = true;
    msg.edns = Some({
        let mut edns = Edns::new();
        edns.set_max_payload(max_payload).set_version(0);
        edns
    });

    let result = client
        .send(DnsRequest::from(msg))
        .await
        .expect("query failed");

    assert!(result.metadata.truncation);
    assert!(result.as_buffer().len() <= max_payload as usize);
    assert_eq!(result.max_payload(), DEFAULT_MAX_PAYLOAD_LEN);

    server.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn test_udp_response_bounded_by_default_max_payload() {
    subscribe();

    // The requestor advertises the largest payload it can, but the response is still bounded by
    // the server's default upper bound, rather than the advertised 65535 bytes.
    let result = large_udp_query(None, u16::MAX).await;

    assert!(result.metadata.truncation);
    assert!(result.as_buffer().len() <= DEFAULT_MAX_PAYLOAD_LEN as usize);
}

#[tokio::test]
async fn test_udp_response_bounded_by_configured_max_payload() {
    subscribe();

    // With a larger bound configured, the full answer fits and is not truncated.
    let result = large_udp_query(Some(4096), u16::MAX).await;

    assert!(!result.metadata.truncation);
    assert!(result.as_buffer().len() > DEFAULT_MAX_PAYLOAD_LEN as usize);
    assert!(result.as_buffer().len() <= 4096);
}

/// Queries the large name over UDP, advertising `max_payload` in the request's EDNS.
///
/// `max_udp_response_payload_size` overrides the server's upper bound on response sizes.
async fn large_udp_query(
    max_udp_response_payload_size: Option<u16>,
    max_payload: u16,
) -> DnsResponse {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let udp_socket = UdpSocket::bind(&addr).await.unwrap();
    let nameserver = udp_socket.local_addr().unwrap();

    let catalog = new_large_catalog(128);
    let mut server = match max_udp_response_payload_size {
        Some(size) => Server::with_access(catalog, [], [], DEFAULT_MAX_PAYLOAD_LEN, size, None),
        None => Server::new(catalog),
    };
    server.register(Udp::new(udp_socket));

    // The client sizes its receive buffer from the request's own advertised payload size.
    let stream = UdpClientStream::builder(nameserver, TokioRuntimeProvider::new()).build();
    let (client, bg) = Client::<TokioRuntimeProvider>::from_sender(stream);
    tokio::spawn(bg);

    let mut msg = Message::query();
    msg.add_query(Query::new(large_name(), RecordType::A));
    msg.metadata.recursion_desired = true;
    msg.edns = Some({
        let mut edns = Edns::new();
        edns.set_max_payload(max_payload).set_version(0);
        edns
    });

    let result = client
        .send(DnsRequest::from(msg))
        .await
        .expect("query failed");

    server.shutdown_gracefully().await.unwrap();
    result
}

fn new_large_catalog(num_records: u32) -> Catalog {
    // Create a large record set.
    let name = large_name();
    let mut record_set = RecordSet::new(name.clone(), RecordType::A, 0);
    for i in 1..num_records + 1 {
        let ip = Ipv4Addr::from(i);
        let rdata = RData::A(A(ip));
        record_set.insert(Record::from_rdata(name.clone(), 86400, rdata), 0);
    }

    let mut soa_record_set = RecordSet::new(name.clone(), RecordType::SOA, 0);
    soa_record_set.insert(
        Record::from_rdata(
            name.clone(),
            86400,
            RData::SOA(SOA::new(
                n("sns.dns.icann.org."),
                n("noc.dns.icann.org."),
                2015082403,
                7200,
                3600,
                1209600,
                3600,
            )),
        ),
        0,
    );

    let mut records = BTreeMap::new();
    records.insert(RrKey::new(name.clone().into(), RecordType::A), record_set);
    records.insert(
        RrKey::new(name.clone().into(), RecordType::SOA),
        soa_record_set,
    );
    let handler = InMemoryZoneHandler::<TokioRuntimeProvider>::new(
        name,
        records,
        AxfrPolicy::Deny,
        #[cfg(feature = "__dnssec")]
        Some(NxProofKind::Nsec),
    )
    .unwrap();

    let mut catalog = Catalog::new();
    catalog.upsert(Name::root().into(), vec![Arc::new(handler)]);
    catalog
}

const LARGE_NAME: &str = "large.com.";

fn large_name() -> Name {
    n(LARGE_NAME)
}

fn n<S: AsRef<str>>(name: S) -> Name {
    Name::from_str(name.as_ref()).unwrap()
}

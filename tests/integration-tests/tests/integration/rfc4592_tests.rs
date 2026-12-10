//! These tests exercise handling of wildcards in zones.
//!
//! They are based on the example zone and responses in [RFC 4592 section
//! 2.2.1](https://datatracker.ietf.org/doc/html/rfc4592#section-2.2.1).

use std::{net::Ipv4Addr, sync::Arc};

use hickory_integration::print_response;
use hickory_net::{
    client::{Client, ClientHandle},
    runtime::TokioRuntimeProvider,
    udp::UdpClientStream,
};
use hickory_proto::{
    op::ResponseCode,
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, MX, NS, SOA, SRV, TXT},
    },
};
use hickory_server::{
    Server,
    server::Udp,
    store::in_memory::InMemoryZoneHandler,
    zone_handler::{AxfrPolicy, Catalog},
};
use test_support::subscribe;
use tokio::net::UdpSocket;

/// ```text
/// The following responses would be synthesized from one of the
/// wildcards in the zone:
///
///    QNAME=host3.example. QTYPE=MX, QCLASS=IN
///         the answer will be a "host3.example. IN MX ..."
/// ```
#[tokio::test]
async fn wildcard_synthesis_1() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("host3.example.", None).unwrap();
    let query_type = RecordType::MX;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == query_type && record.name == query_name)
    );
}

/// ```text
/// The following responses would be synthesized from one of the
/// wildcards in the zone:
///
///    QNAME=host3.example. QTYPE=A, QCLASS=IN
///         the answer will reflect "no error, but no data"
///         because there is no A RR set at '*.example.'
/// ```
#[tokio::test]
async fn wildcard_synthesis_2() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("host3.example.", None).unwrap();
    let query_type = RecordType::A;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers, []);
}

/// ```text
/// The following responses would be synthesized from one of the
/// wildcards in the zone:
///
///    QNAME=foo.bar.example. QTYPE=TXT, QCLASS=IN
///         the answer will be "foo.bar.example. IN TXT ..."
///         because bar.example. does not exist, but the wildcard
///         does.
/// ```
#[tokio::test]
async fn wildcard_synthesis_3() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("foo.bar.example.", None).unwrap();
    let query_type = RecordType::TXT;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == query_type && record.name == query_name)
    );
}

/// An ANY query for a name that exists only through a wildcard is answered from the wildcard.
#[tokio::test]
async fn wildcard_synthesis_any() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("host3.example.", None).unwrap();
    let query_type = RecordType::ANY;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::MX && record.name == query_name)
    );
}

/// ```text
/// The following responses would not be synthesized from any of the
/// wildcards in the zone:
///
///    QNAME=host1.example., QTYPE=MX, QCLASS=IN
///         because host1.example. exists
/// ```
#[tokio::test]
async fn no_synthesis_1() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("host1.example.", None).unwrap();
    let query_type = RecordType::MX;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers, []);
}

/// ```text
/// The following responses would not be synthesized from any of the
/// wildcards in the zone:
///
///    QNAME=sub.*.example., QTYPE=MX, QCLASS=IN
///         because sub.*.example. exists
/// ```
#[tokio::test]
async fn no_synthesis_2() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("sub.*.example.", None).unwrap();
    let query_type = RecordType::MX;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers, []);
}

/// ```text
/// The following responses would not be synthesized from any of the
/// wildcards in the zone:
///
///    QNAME=_telnet._tcp.host1.example., QTYPE=SRV, QCLASS=IN
///         because _tcp.host1.example. exists (without data)
/// ```
#[tokio::test]
async fn no_synthesis_3() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("_telnet._tcp.host1.example.", None).unwrap();
    let query_type = RecordType::SRV;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(response.answers, []);
}

/// An ANY query for an empty non-terminal is not answered from a wildcard.
#[tokio::test]
async fn no_synthesis_any_empty_non_terminal() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("_tcp.host1.example.", None).unwrap();
    let query_type = RecordType::ANY;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers, []);
}

/// The QNAME of `no_synthesis_3`, asked for a type the zone's wildcards do hold.
#[tokio::test]
async fn no_synthesis_3_mx() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("_telnet._tcp.host1.example.", None).unwrap();
    let query_type = RecordType::MX;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(response.answers, []);
}

/// ```text
/// The following responses would not be synthesized from any of the
/// wildcards in the zone:
///
///    QNAME=host.subdel.example., QTYPE=A, QCLASS=IN
///         because subdel.example. exists (and is a zone cut)
/// ```
#[tokio::test]
async fn no_synthesis_4() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("host.subdel.example.", None).unwrap();
    let query_type = RecordType::A;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers, []);
    let delegation_name = query_name.base_name();
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::NS && record.name == delegation_name)
    );
}

/// ```text
/// The following responses would not be synthesized from any of the
/// wildcards in the zone:
///
///    QNAME=ghost.*.example., QTYPE=MX, QCLASS=IN
///         because *.example. exists
/// ```
#[tokio::test]
async fn no_synthesis_5() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("ghost.*.example.", None).unwrap();
    let query_type = RecordType::MX;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(response.answers, []);
}

/// An asterisk label in the query name has no special meaning (RFC 4592 section 2.3).
#[tokio::test]
async fn asterisk_label_in_query_name() {
    subscribe();

    let (mut client, _server) = setup().await;

    let query_name = Name::parse("*.absent.example.", None).unwrap();
    let query_type = RecordType::MX;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == query_type && record.name == query_name)
    );
}

/// A wildcard's NS RRset does not delegate, so a query for another type is still answered from
/// the wildcard.
#[tokio::test]
async fn wildcard_ns_does_not_delegate() {
    subscribe();

    let (mut client, _server) = setup_wildcard_ns().await;

    let query_name = Name::parse("host.example.", None).unwrap();
    let query_type = RecordType::TXT;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == query_type && record.name == query_name)
    );
    assert!(
        !response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::NS)
    );
}

/// A query for NS is answered from the wildcard's NS RRset.
#[tokio::test]
async fn wildcard_ns_answers_an_ns_query() {
    subscribe();

    let (mut client, _server) = setup_wildcard_ns().await;

    let query_name = Name::parse("host.example.", None).unwrap();
    let query_type = RecordType::NS;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.record_type() == query_type && record.name == query_name)
    );
}

/// [RFC 4592 section 4.9](https://datatracker.ietf.org/doc/html/rfc4592#section-4.9):
///
/// ```text
/// If a source of synthesis is an empty non-terminal, then the response
/// will be one of no error in the return code and no RRSet in the answer
/// section.
/// ```
#[tokio::test]
async fn empty_non_terminal_source_of_synthesis() {
    subscribe();

    let (mut client, _server) = setup_empty_non_terminal_wildcard().await;

    let query_name = Name::parse("host.e.example.", None).unwrap();
    let response = client
        .query(query_name, DNSClass::IN, RecordType::A)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers, []);
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );
}

/// ```text
/// $ORIGIN example.
/// example.                 3600 IN  SOA   <SOA RDATA>
/// example.                 3600     NS    ns.example.com.
/// example.                 3600     NS    ns.example.net.
/// *.example.               3600     TXT   "this is a wildcard"
/// *.example.               3600     MX    10 host1.example.
/// sub.*.example.           3600     TXT   "this is not a wildcard"
/// host1.example.           3600     A     192.0.2.1
/// _ssh._tcp.host1.example. 3600     SRV   <SRV RDATA>
/// _ssh._tcp.host2.example. 3600     SRV   <SRV RDATA>
/// subdel.example.          3600     NS    ns.example.com.
/// subdel.example.          3600     NS    ns.example.net.
/// ```
async fn setup() -> (Client<TokioRuntimeProvider>, Server<Catalog>) {
    // Zone setup
    let origin = Name::parse("example.", None).unwrap();

    const SERIAL: u32 = 1;
    const TTL: u32 = 3600;

    let mut handler = InMemoryZoneHandler::<TokioRuntimeProvider>::empty(
        origin.clone(),
        AxfrPolicy::Deny,
        #[cfg(feature = "__dnssec")]
        None,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::SOA(SOA::new(
                Name::parse("mname", Some(&origin)).unwrap(),
                Name::parse("rname", Some(&origin)).unwrap(),
                SERIAL,
                3600,
                300,
                3600000,
                TTL,
            )),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::NS(NS(Name::parse("ns.example.com.", None).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::NS(NS(Name::parse("ns.example.net.", None).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("*", Some(&origin)).unwrap(),
            TTL,
            RData::TXT(TXT::try_from("this is a wildcard".to_string()).unwrap()),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("*", Some(&origin)).unwrap(),
            TTL,
            RData::MX(MX::new(10, Name::parse("host1", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("sub.*", Some(&origin)).unwrap(),
            TTL,
            RData::TXT(TXT::try_from("this is not a wildcard".to_string()).unwrap()),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("host1", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 1)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("_ssh._tcp.host1", Some(&origin)).unwrap(),
            TTL,
            RData::SRV(SRV::new(
                0,
                0,
                22,
                Name::parse("ssh.example.com.", None).unwrap(),
            )),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("_ssh._tcp.host2", Some(&origin)).unwrap(),
            TTL,
            RData::SRV(SRV::new(
                0,
                0,
                22,
                Name::parse("ssh.example.net.", None).unwrap(),
            )),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("subdel", Some(&origin)).unwrap(),
            TTL,
            RData::NS(NS(Name::parse("ns.example.com.", None).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("subdel", Some(&origin)).unwrap(),
            TTL,
            RData::NS(NS(Name::parse("ns.example.net.", None).unwrap())),
        ),
        SERIAL,
    );

    let mut catalog = Catalog::new();
    catalog.upsert(origin.into(), vec![Arc::new(handler)]);

    // Server setup
    let udp_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_addr = udp_socket.local_addr().unwrap();
    let mut server = Server::builder(catalog).build();
    server.register(Udp::new(udp_socket));

    // Client setup
    let stream = UdpClientStream::builder(local_addr, TokioRuntimeProvider::new()).build();
    let (client, bg) = Client::from_sender(stream);
    tokio::spawn(bg);

    (client, server)
}

/// A zone whose wildcard owns an NS RRset, which [RFC 4592 section
/// 4.2](https://datatracker.ietf.org/doc/html/rfc4592#section-4.2) leaves undefined.
///
/// ```text
/// $ORIGIN example.
/// example.                 3600 IN  SOA   <SOA RDATA>
/// example.                 3600     NS    ns.example.com.
/// *.example.               3600     NS    ns.example.net.
/// *.example.               3600     TXT   "this is a wildcard"
/// ```
async fn setup_wildcard_ns() -> (Client<TokioRuntimeProvider>, Server<Catalog>) {
    let origin = Name::parse("example.", None).unwrap();

    const SERIAL: u32 = 1;
    const TTL: u32 = 3600;

    let mut handler = InMemoryZoneHandler::<TokioRuntimeProvider>::empty(
        origin.clone(),
        AxfrPolicy::Deny,
        #[cfg(feature = "__dnssec")]
        None,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::SOA(SOA::new(
                Name::parse("mname", Some(&origin)).unwrap(),
                Name::parse("rname", Some(&origin)).unwrap(),
                SERIAL,
                3600,
                300,
                3600000,
                TTL,
            )),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::NS(NS(Name::parse("ns.example.com.", None).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("*", Some(&origin)).unwrap(),
            TTL,
            RData::NS(NS(Name::parse("ns.example.net.", None).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("*", Some(&origin)).unwrap(),
            TTL,
            RData::TXT(TXT::try_from("this is a wildcard".to_string()).unwrap()),
        ),
        SERIAL,
    );

    let mut catalog = Catalog::new();
    catalog.upsert(origin.into(), vec![Arc::new(handler)]);

    let udp_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_addr = udp_socket.local_addr().unwrap();
    let mut server = Server::builder(catalog).build();
    server.register(Udp::new(udp_socket));

    let stream = UdpClientStream::builder(local_addr, TokioRuntimeProvider::new()).build();
    let (client, bg) = Client::from_sender(stream);
    tokio::spawn(bg);

    (client, server)
}

/// A zone where both the closest encloser and the wildcard below it are empty
/// non-terminals.
///
/// ```text
/// $ORIGIN example.
/// example.                 3600 IN  SOA   <SOA RDATA>
/// example.                 3600     NS    ns.example.com.
/// f.*.e.example.           3600     A     192.0.2.2
/// t.e.example.             3600     A     192.0.2.1
/// ```
async fn setup_empty_non_terminal_wildcard() -> (Client<TokioRuntimeProvider>, Server<Catalog>) {
    let origin = Name::parse("example.", None).unwrap();

    const SERIAL: u32 = 1;
    const TTL: u32 = 3600;

    let mut handler = InMemoryZoneHandler::<TokioRuntimeProvider>::empty(
        origin.clone(),
        AxfrPolicy::Deny,
        #[cfg(feature = "__dnssec")]
        None,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::SOA(SOA::new(
                Name::parse("mname", Some(&origin)).unwrap(),
                Name::parse("rname", Some(&origin)).unwrap(),
                SERIAL,
                3600,
                300,
                3600000,
                TTL,
            )),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::NS(NS(Name::parse("ns.example.com.", None).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("f.*.e", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 2)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("t.e", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 1)),
        ),
        SERIAL,
    );

    let mut catalog = Catalog::new();
    catalog.upsert(origin.into(), vec![Arc::new(handler)]);

    let udp_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_addr = udp_socket.local_addr().unwrap();
    let mut server = Server::builder(catalog).build();
    server.register(Udp::new(udp_socket));

    let stream = UdpClientStream::builder(local_addr, TokioRuntimeProvider::new()).build();
    let (client, bg) = Client::from_sender(stream);
    tokio::spawn(bg);

    (client, server)
}

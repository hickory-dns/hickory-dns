//! Tests for the forwarding zone handler.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{LowerName, Name, RData, Record, RecordType, rdata::A},
};
use hickory_resolver::config::NameServerConfig;
use hickory_server::{
    store::forwarder::{ForwardConfig, ForwardZoneHandler},
    zone_handler::{LookupControlFlow, LookupOptions, ZoneHandler},
};
use test_support::subscribe;
use tokio::{net::UdpSocket, task::JoinHandle};

/// A forwarder passes the requested name to its name servers as it arrived, and does not fall
/// back to a name under one of the resolver's search domains.
#[tokio::test]
async fn forward_lookup_ignores_the_search_list() {
    subscribe();

    let (upstream_addr, queried, _upstream) = search_domain_name_server().await;

    let mut name_server = NameServerConfig::udp(upstream_addr.ip());
    name_server.connections[0].port = upstream_addr.port();
    let mut forward_config = ForwardConfig::default();
    forward_config.name_servers = vec![name_server];
    let handler = ForwardZoneHandler::builder_tokio(forward_config)
        .with_search(vec![SEARCH_DOMAIN.parse().unwrap()])
        .build()
        .unwrap();

    let result = handler
        .lookup(
            &LowerName::from(Name::from_ascii(REQUESTED).unwrap()),
            RecordType::A,
            None,
            LookupOptions::default(),
        )
        .await;

    assert_eq!(
        *queried.lock().unwrap(),
        vec![Name::from_ascii(REQUESTED).unwrap()],
    );
    match result {
        LookupControlFlow::Continue(Ok(lookup)) => assert_eq!(
            lookup.iter().collect::<Vec<_>>(),
            Vec::<&Record>::new(),
            "answered with records from the search domain",
        ),
        LookupControlFlow::Continue(Err(_)) => {}
        _ => panic!("forwarder did not continue the zone handler chain"),
    }
}

/// A name server that knows the requested name only under the search domain, and that records
/// every name it is asked for.
async fn search_domain_name_server() -> (SocketAddr, Arc<Mutex<Vec<Name>>>, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_addr = socket.local_addr().unwrap();
    let queried = Arc::new(Mutex::new(Vec::new()));

    let handle = tokio::spawn({
        let queried = queried.clone();
        let searched = Name::from_ascii(format!("{REQUESTED}{SEARCH_DOMAIN}")).unwrap();
        async move {
            let mut buffer = [0_u8; 512];
            loop {
                let (len, addr) = socket.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[0..len]).unwrap();
                let query = request.queries[0].clone();
                queried.lock().unwrap().push(query.name.clone());

                let mut response = Message::response(request.id, request.op_code);
                response.add_queries(request.queries.to_vec());
                response.authoritative = true;
                match query.name == searched && query.query_type == RecordType::A {
                    true => {
                        response.add_answer(Record::from_rdata(
                            query.name.clone(),
                            3600,
                            RData::A(A(Ipv4Addr::new(9, 9, 9, 9))),
                        ));
                    }
                    false => response.metadata.response_code = ResponseCode::NXDomain,
                }
                socket
                    .send_to(&response.to_vec().unwrap(), addr)
                    .await
                    .unwrap();
            }
        }
    });

    (local_addr, queried, handle)
}

const REQUESTED: &str = "wpad.";
const SEARCH_DOMAIN: &str = "search.example.";

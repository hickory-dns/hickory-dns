use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use futures_util::stream::{FuturesUnordered, StreamExt};
use test_support::{
    DelayedBindProvider, MockNetworkHandler, MockProvider, MockResponse, subscribe,
};

use hickory_net::{
    DnsRequestOptions, NetworkConfig, NetworkContext,
    xfer::{DnsHandle, Protocol},
};
use hickory_proto::{
    ProtoError,
    op::{Message, Query, ResponseCode},
    rr::{Name, RecordType},
};
use hickory_resolver::{
    NameServer, NameServerPool, PoolContext,
    config::{NameServerConfig, ResolverOpts},
};

#[tokio::test]
async fn test_shared_lookup() -> Result<(), ProtoError> {
    subscribe();

    let query_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let query_ip = Ipv4Addr::new(10, 0, 0, 1);

    let responses =
        vec![MockResponse::new(query_ip, &query_name, RecordType::A).a(&query_name, query_ip)];

    let counter = Arc::new(AtomicU8::new(0));
    let counter_copy = counter.clone();
    let mutator = Box::new(
        move |_destination: IpAddr, _protocol: Protocol, _msg: &mut Message| {
            counter_copy.fetch_add(1, Ordering::Relaxed);
        },
    );

    let handler = MockNetworkHandler::new(responses).with_mutation(mutator);

    // Ensure the first query is still active when the second is polled
    let provider = DelayedBindProvider::new(MockProvider::new(handler), Duration::from_millis(10));
    let opts = ResolverOpts::default();
    let name_server = Arc::new(NameServer::new(
        [],
        NameServerConfig::udp(query_ip.into()),
        &opts,
        provider,
    ));

    let mut network = NetworkConfig::default();
    network.case_randomization = true;
    let pool = NameServerPool::from_nameservers(
        vec![name_server],
        Arc::new(PoolContext::new(
            opts,
            NetworkContext::new(network).unwrap(),
        )),
    );

    let mut futures = vec![
        pool.lookup(
            Query::new(query_name.clone(), RecordType::A),
            DnsRequestOptions::default(),
        ),
        pool.lookup(
            Query::new(query_name.clone(), RecordType::A),
            DnsRequestOptions::default(),
        ),
    ]
    .into_iter()
    .collect::<FuturesUnordered<_>>();

    let mut ok_count = 0;
    while let Some(Ok(response)) = futures.next().await {
        assert_eq!(response.response_code, ResponseCode::NoError);
        ok_count += 1;
    }

    assert_eq!(ok_count, 2);
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    Ok(())
}

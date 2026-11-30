#![cfg(not(windows))]
#![cfg(feature = "__h3")]

use std::{env, net::*, sync::Arc};

use rustls::{ClientConfig, RootCertStore};

use crate::server_harness::tls::prepare_certificates;
use crate::server_harness::{TestServer, query_a};
use hickory_net::client::Client;
use hickory_net::h3::H3ClientStream;
use hickory_net::http::DEFAULT_QUERY_PATH;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::tls::default_provider;
use hickory_net::xfer::Protocol;
use test_support::subscribe;

#[tokio::test]
async fn test_example_h3_toml_startup() {
    subscribe();

    let server_path = env::var("TDNS_WORKSPACE_ROOT").unwrap_or_else(|_| "..".to_owned());
    let ca_cert = prepare_certificates(&server_path);

    let server = TestServer::start("dns_over_h3.toml");
    let h3_port = server.ports.get_v4(Protocol::H3);
    println!("using server src path: {server_path} and h3_port: {h3_port:?}");

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, h3_port.expect("no h3_port")));
    std::thread::sleep(std::time::Duration::from_secs(1));

    // using the mozilla default root store
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    root_store.add(ca_cert.clone()).unwrap();

    let client_config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let (mut client, bg) = Client::<TokioRuntimeProvider>::from_sender(
        H3ClientStream::builder()
            .crypto_config(client_config)
            .build(
                addr,
                Arc::from("ns.example.com"),
                Arc::from(DEFAULT_QUERY_PATH),
            )
            .await
            .expect("client failed to connect"),
    );
    tokio::spawn(bg);

    // ipv4 should succeed
    query_a(&mut client).await;

    // a second request should work...
    query_a(&mut client).await;
}

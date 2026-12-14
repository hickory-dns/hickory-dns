use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use test_support::{MockNetworkHandler, MockProvider, MockResponse, subscribe};
use tokio::time as TokioTime;

use super::{
    Recursor, RecursorError, RecursorMode, RecursorOptions, handle::RequestLimits, is_subzone,
};
use crate::{
    cache::TtlConfig,
    config::ResolverOpts,
    net::{NetError, runtime::TokioRuntimeProvider, xfer::Protocol},
    proto::{
        op::{Message, Query, ResponseCode},
        rr::{Name, Record, RecordType},
    },
    recursor::QNameMinimization,
};

#[tokio::test]
async fn recursor_connection_deduplication() -> Result<(), NetError> {
    subscribe();

    let query_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let dup_query_name = Name::from_ascii("host.hickory-dns-dup.testing.")?;
    let (provider, options) = test_fixture()?;
    let recursor = Recursor::with_options(&[ROOT_IP.into()], options, provider.clone())?;

    // This test is inspecting the number of new TCP connection calls for each nameserver.
    // If deduplication is working correctly, there should be one for each after the
    // first query (because the handler returns truncated messages), and there should
    // still be one for each after the second query, particularly to the leaf IP which
    // is used in two separate zones.
    for query in [query_name, dup_query_name] {
        let response = recursor
            .resolve(Query::new(query, RecordType::A), Instant::now(), false)
            .await?;

        assert_eq!(response.response_code, ResponseCode::NoError);

        assert_eq!(
            provider.count_new_connection_calls(ROOT_IP.into(), Protocol::Tcp),
            1
        );
        assert_eq!(
            provider.count_new_connection_calls(TLD_IP.into(), Protocol::Tcp),
            1
        );
        assert_eq!(
            provider.count_new_connection_calls(LEAF_IP.into(), Protocol::Tcp),
            1
        );
    }

    Ok(())
}

#[tokio::test]
async fn recursor_connection_deduplication_non_cached() -> Result<(), NetError> {
    subscribe();

    let query_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let dup_query_name = Name::from_ascii("host.hickory-dns-dup.testing.")?;
    let (provider, options) = test_fixture()?;
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            ns_cache_size: 1,
            ..options
        },
        provider.clone(),
    )?;

    let response = recursor
        .resolve(Query::new(query_name, RecordType::A), Instant::now(), false)
        .await?;

    assert_eq!(response.response_code, ResponseCode::NoError);
    assert_eq!(
        provider.count_new_connection_calls(ROOT_IP.into(), Protocol::Tcp),
        1
    );
    assert_eq!(
        provider.count_new_connection_calls(TLD_IP.into(), Protocol::Tcp),
        1
    );
    assert_eq!(
        provider.count_new_connection_calls(LEAF_IP.into(), Protocol::Tcp),
        1
    );

    // With the ns_cache_size set to 1, we should see new connections for the TLD
    // and leaf queries because the NameServer objects have dropped out of the
    // connection cache.
    let response = recursor
        .resolve(
            Query::new(dup_query_name, RecordType::A),
            Instant::now(),
            false,
        )
        .await
        .unwrap();

    assert_eq!(response.response_code, ResponseCode::NoError);
    // Roots aren't subject to cache expiration
    assert_eq!(
        provider.count_new_connection_calls(ROOT_IP.into(), Protocol::Tcp),
        1
    );
    assert_eq!(
        provider.count_new_connection_calls(TLD_IP.into(), Protocol::Tcp),
        2
    );
    assert_eq!(
        provider.count_new_connection_calls(LEAF_IP.into(), Protocol::Tcp),
        2
    );

    Ok(())
}

#[tokio::test(start_paused = true)]
async fn name_server_cache_ttl() -> Result<(), NetError> {
    let query_1_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let query_2_name = Name::from_ascii("host2.hickory-dns.testing.")?;

    let target_1_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_1_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
    let target_2_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_2_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));

    let zone_ttl = 60;
    let recursor = ns_cache_test_fixture(zone_ttl, zone_ttl, TtlConfig::default(), false)?;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_1));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_1));

    // Query the names again after pausing for 2 * the zone ttl, which should
    // force the recursor to discard the cached zone and query again.  The TLD
    // server will return a different nameserver on the second query which will
    // in turn provide different answers to the A queries.
    let _ = TokioTime::advance(Duration::from_secs((zone_ttl * 2) as u64)).await;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_2));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_2));

    Ok(())
}

#[tokio::test(start_paused = true)]
async fn name_server_cache_ttl_clamp_min() -> Result<(), NetError> {
    let query_1_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let query_2_name = Name::from_ascii("host2.hickory-dns.testing.")?;

    let target_1_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_1_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
    let target_2_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_2_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));

    let zone_ttl = 60;
    let recursor_min_ttl: u32 = 240;
    let recursor_max_ttl = 86400;

    assert!(zone_ttl * 2 < recursor_min_ttl); // test pre-requisite
    let opts = ResolverOpts {
        positive_min_ttl: Some(Duration::from_secs(recursor_min_ttl as u64)),
        positive_max_ttl: Some(Duration::from_secs(recursor_max_ttl)),
        ..ResolverOpts::default()
    };

    let recursor = ns_cache_test_fixture(zone_ttl, zone_ttl, TtlConfig::from_opts(&opts), false)?;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_1));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_1));

    // Wait for longer than the zone ttl, but less than the recursor_min_ttl to make sure
    // the cache was clamped.  The A queries should return the same results as above.
    let _ = TokioTime::advance(Duration::from_secs(u64::from(zone_ttl * 2))).await;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_1));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_1));

    // Wait for recursor_min_ttl seconds, which should cause the NS cache to expire.
    let _ = TokioTime::advance(Duration::from_secs(recursor_min_ttl as u64)).await;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_2));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_2));

    Ok(())
}

#[tokio::test(start_paused = true)]
async fn name_server_cache_ttl_clamp_max() -> Result<(), NetError> {
    let query_1_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let query_2_name = Name::from_ascii("host2.hickory-dns.testing.")?;

    let target_1_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_1_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
    let target_2_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_2_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));

    let zone_ttl: u32 = 3600;
    let recursor_min_ttl = 1;
    let recursor_max_ttl = 60;

    assert!(zone_ttl > recursor_max_ttl * 2); // test pre-requisite

    let opts = ResolverOpts {
        positive_min_ttl: Some(Duration::from_secs(recursor_min_ttl)),
        positive_max_ttl: Some(Duration::from_secs(recursor_max_ttl as u64)),
        ..ResolverOpts::default()
    };

    let recursor = ns_cache_test_fixture(zone_ttl, zone_ttl, TtlConfig::from_opts(&opts), false)?;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_1));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_1));

    // Wait for longer than the recursor_max_ttl, but less than the zone ttl to make
    // sure the max clamp is respected.
    let _ = TokioTime::advance(Duration::from_secs(u64::from(recursor_max_ttl * 2))).await;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_2));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_2));

    Ok(())
}

#[tokio::test(start_paused = true)]
async fn name_server_cache_ttl_glue() -> Result<(), NetError> {
    let query_1_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let query_2_name = Name::from_ascii("host2.hickory-dns.testing.")?;

    let target_1_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_1_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
    let target_2_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_2_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));

    let zone_ttl = 60;
    let ns_ttl = 15;

    assert!(zone_ttl > ns_ttl * 2); // test pre-requisite
    let recursor = ns_cache_test_fixture(zone_ttl, ns_ttl, TtlConfig::default(), false)?;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_1));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_1));

    // Query the names again after pausing for 2 * the NS record (zone) ttl.
    // The cache lifetime is derived from the NS record TTL, not the glue
    // record TTL, so we must wait past zone_ttl for the entry to expire and
    // force the recursor to re-query the TLD server.  The TLD server will
    // return a different nameserver on the second query which will in turn
    // provide different answers to the A queries.
    let _ = TokioTime::advance(Duration::from_secs((zone_ttl * 2) as u64)).await;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_2));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_2));

    Ok(())
}

#[tokio::test(start_paused = true)]
async fn name_server_cache_ttl_glue_off_domain() -> Result<(), NetError> {
    let query_1_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let query_2_name = Name::from_ascii("host2.hickory-dns.testing.")?;

    let target_1_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_1_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
    let target_2_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let target_2_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));

    let zone_ttl = 60;
    let ns_ttl = 15;

    assert!(zone_ttl > ns_ttl * 2); // test pre-requisite
    // Use ns.otherdomain.testing. as the authoritative name server for this test.
    let recursor = ns_cache_test_fixture(zone_ttl, ns_ttl, TtlConfig::default(), true)?;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_1));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_1));

    // Query the names again after pausing for 2 * the ns record ttl, which should
    // force the recursor to discard the cached zone and query again.  The TLD
    // server will return a different nameserver on the second query which will
    // in turn provide different answers to the A queries.
    let _ = TokioTime::advance(Duration::from_secs((ns_ttl * 2) as u64)).await;

    let response = ttl_lookup(&recursor, &query_1_name).await?;
    assert!(validate_response(response, &query_1_name, target_1_ip_2));

    let response = ttl_lookup(&recursor, &query_2_name).await?;
    assert!(validate_response(response, &query_2_name, target_2_ip_2));

    Ok(())
}

#[tokio::test]
async fn ns_pool_zone_name_test() -> Result<(), NetError> {
    subscribe();

    let query_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let nx_query_name = Name::from_ascii("invalid.hickory-dns.testing.")?;
    let delegated_query_name = Name::from_ascii("host.delegated.hickory-dns.testing.")?;
    let ent_query_name = Name::from_ascii("ent.hickory-dns.testing.")?;
    let ent_delegated_query_name = Name::from_ascii("host.delegated.ent.hickory-dns.testing.")?;

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns.hickory-dns.testing.")?;
    let delegated_leaf_zone = Name::from_ascii("delegated.hickory-dns.testing.")?;
    let delegated_leaf_ns = Name::from_ascii("ns.delegated.hickory-dns.testing.")?;
    let ent_delegated_leaf_zone = Name::from_ascii("delegated.ent.hickory-dns.testing.")?;
    let ent_delegated_leaf_ns = Name::from_ascii("ns.delegated.ent.hickory-dns.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &delegated_leaf_zone, RecordType::NS)
            .ns_referral(&delegated_leaf_zone, &delegated_leaf_ns)
            .a_glue(&delegated_leaf_ns, DELEGATED_LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &ent_delegated_leaf_zone, RecordType::NS)
            .ns_referral(&ent_delegated_leaf_zone, &ent_delegated_leaf_ns)
            .a_glue(&ent_delegated_leaf_ns, ENT_DELEGATED_LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &query_name, RecordType::A).a(&query_name, LEAF_IP),
        MockResponse::new(LEAF_IP, &ent_query_name, RecordType::A).a(&ent_query_name, LEAF_IP),
        MockResponse::new(DELEGATED_LEAF_IP, &delegated_query_name, RecordType::A)
            .a(&delegated_query_name, DELEGATED_LEAF_IP),
        MockResponse::new(
            ENT_DELEGATED_LEAF_IP,
            &ent_delegated_query_name,
            RecordType::A,
        )
        .a(&ent_delegated_query_name, ENT_DELEGATED_LEAF_IP),
    ];

    let recursor_no_cache = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ns_cache_size: 1,
            ..RecursorOptions::default()
        },
        MockProvider::new(MockNetworkHandler::new(responses.clone())),
    )?;

    let recursor_cache = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ns_cache_size: 1024,
            ..RecursorOptions::default()
        },
        MockProvider::new(MockNetworkHandler::new(responses.clone())),
    )?;

    for recursor in [recursor_no_cache, recursor_cache] {
        assert_eq!(
            get_zone_name(&recursor, &query_name).await?,
            Some(leaf_zone.clone())
        );
        assert_eq!(
            get_zone_name(&recursor, &leaf_zone).await?,
            Some(leaf_zone.clone())
        );
        assert_eq!(
            get_zone_name(&recursor, &nx_query_name).await?,
            Some(leaf_zone.clone())
        );
        assert_eq!(
            get_zone_name(&recursor, &delegated_query_name).await?,
            Some(delegated_leaf_zone.clone())
        );
        assert_eq!(
            get_zone_name(&recursor, &ent_query_name).await?,
            Some(leaf_zone.clone())
        );
        assert_eq!(
            get_zone_name(&recursor, &ent_delegated_query_name).await?,
            Some(ent_delegated_leaf_zone.clone())
        );

        // Sanity check - IPs are correct
        assert!(validate_response(
            ttl_lookup(&recursor, &query_name).await?,
            &query_name,
            LEAF_IP.into()
        ));
        assert!(validate_response(
            ttl_lookup(&recursor, &delegated_query_name).await?,
            &delegated_query_name,
            DELEGATED_LEAF_IP.into()
        ));
        assert!(validate_response(
            ttl_lookup(&recursor, &ent_delegated_query_name).await?,
            &ent_delegated_query_name,
            ENT_DELEGATED_LEAF_IP.into()
        ));
    }

    Ok(())
}

#[tokio::test]
async fn ns_pool_zone_name_nxdomain_at_ent() -> Result<(), NetError> {
    subscribe();

    let query_name = Name::from_ascii("host.ent.hickory-dns.testing.")?;
    let ent_name = Name::from_ascii("ent.hickory-dns.testing.")?;

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns.hickory-dns.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &ent_name, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_ns)
            .with_response_code(ResponseCode::NXDomain),
        MockResponse::new(LEAF_IP, &query_name, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_ns),
        MockResponse::new(LEAF_IP, &query_name, RecordType::A).a(&query_name, LEAF_IP),
    ];

    let recursor_no_cache = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ns_cache_size: 1,
            qname_minimization: QNameMinimization::Relaxed,
            ..RecursorOptions::default()
        },
        MockProvider::new(MockNetworkHandler::new(responses.clone())),
    )?;

    let recursor_cache = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ns_cache_size: 1024,
            qname_minimization: QNameMinimization::Relaxed,
            ..RecursorOptions::default()
        },
        MockProvider::new(MockNetworkHandler::new(responses.clone())),
    )?;

    for recursor in [recursor_no_cache, recursor_cache] {
        assert_eq!(
            get_zone_name(&recursor, &query_name).await?,
            Some(leaf_zone.clone())
        );

        // Sanity check - IPs are correct
        assert!(validate_response(
            ttl_lookup(&recursor, &query_name).await?,
            &query_name,
            LEAF_IP.into()
        ));
    }

    Ok(())
}

#[tokio::test]
async fn not_fully_qualified_domain_name_in_query() -> Result<(), NetError> {
    subscribe();

    let j_root_servers_net_ip = IpAddr::from([192, 58, 128, 30]);
    let recursor = Recursor::with_options(
        &[j_root_servers_net_ip],
        RecursorOptions::default(),
        TokioRuntimeProvider::default(),
    )?;

    let name = Name::from_ascii("example.com")?;
    assert!(!name.is_fqdn());
    let query = Query::new(name, RecordType::A);
    let res = recursor
        .resolve(query, Instant::now(), false)
        .await
        .unwrap_err();
    assert!(res.to_string().contains("fully qualified"));

    Ok(())
}

#[tokio::test]
async fn cache_negative_responses() -> Result<(), NetError> {
    subscribe();

    let exists_name = Name::from_ascii("exists.hickory-dns.testing.")?;
    let no_exist_name = Name::from_ascii("doesnotexist.hickory-dns.testing.")?;

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns.hickory-dns.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &exists_name, RecordType::A).a(&exists_name, LEAF_IP),
        MockResponse::new(LEAF_IP, &no_exist_name, RecordType::A)
            .soa_authority(&leaf_ns, &leaf_zone, &leaf_ns),
        MockResponse::new(LEAF_IP, &no_exist_name, RecordType::NS)
            .soa_authority(&leaf_ns, &leaf_zone, &leaf_ns),
    ];

    let provider = MockProvider::new(MockNetworkHandler::new(responses));
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(), // We use addresses in the default deny filters.
            ..RecursorOptions::default()
        },
        provider.clone(),
    )?;

    for _ in 0..2 {
        let response = recursor
            .resolve(
                Query::new(no_exist_name.clone(), RecordType::A),
                Instant::now(),
                false,
            )
            .await;
        assert!(response.is_err());

        assert_eq!(
            provider
                .queries(&LEAF_IP.into())
                .iter()
                .filter(|x| x.name == no_exist_name && x.query_type == RecordType::A)
                .count(),
            1,
        );
    }

    Ok(())
}

#[tokio::test]
async fn cached_ns_pool_bailiwick_filtering() -> Result<(), NetError> {
    subscribe();

    let first_query_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let second_query_name = Name::from_ascii("sub.hickory-dns.testing.")?;
    let victim_name = Name::from_ascii("victim.testing.")?;
    let forged_ip = Ipv4Addr::new(192, 168, 1, 66);

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns.hickory-dns.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &first_query_name, RecordType::A).a(&first_query_name, LEAF_IP),
        // The leaf zone's server answers the NS probe for `sub.hickory-dns.testing.` with an
        // in-zone delegation plus a record it has no authority over.
        MockResponse::new(LEAF_IP, &second_query_name, RecordType::NS)
            .ns_answer(&second_query_name, &leaf_ns)
            .a(&victim_name, forged_ip)
            .a_glue(&leaf_ns, LEAF_IP),
    ];

    let provider = MockProvider::new(MockNetworkHandler::new(responses));
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(), // We use addresses in the default deny filters.
            ..RecursorOptions::default()
        },
        provider.clone(),
    )?;

    // Populate the name server pool cache for `testing.` and `hickory-dns.testing.`.
    let response = recursor
        .resolve(
            Query::new(first_query_name.clone(), RecordType::A),
            Instant::now(),
            false,
        )
        .await?;
    assert_eq!(response.response_code, ResponseCode::NoError);

    // The NS probe for `sub.hickory-dns.testing.` now runs over cached name server pools, and
    // must still filter the probe response against the `hickory-dns.testing.` bailiwick.
    let response = recursor
        .resolve(
            Query::new(second_query_name.clone(), RecordType::NS),
            Instant::now(),
            false,
        )
        .await?;
    assert_eq!(response.response_code, ResponseCode::NoError);
    assert!(
        response
            .all_sections()
            .all(|record| record.name != victim_name),
        "out of bailiwick record returned to client: {response:?}"
    );
    assert!(
        response.answers.iter().any(
            |record| record.record_type() == RecordType::NS && record.name == second_query_name
        )
    );

    Ok(())
}

#[tokio::test]
async fn nxdomain_with_ns_records_short_circuits() -> Result<(), NetError> {
    subscribe();

    let no_exist_name = Name::from_ascii("www.doesnotexist.hickory-dns.testing.")?;
    let no_exist_cut = Name::from_ascii("doesnotexist.hickory-dns.testing.")?;

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns.hickory-dns.testing.")?;
    let bogus_ns = Name::from_ascii("ns.doesnotexist.hickory-dns.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        // The zone cut probe gets an NXDOMAIN whose authority section carries NS records
        // alongside the SOA.
        MockResponse::new(LEAF_IP, &no_exist_cut, RecordType::NS)
            .with_ttl(3600)
            .soa_authority(&leaf_ns, &leaf_zone, &leaf_ns)
            .ns_referral(&leaf_zone, &bogus_ns)
            .with_response_code(ResponseCode::NXDomain),
    ];

    let handler = MockNetworkHandler::new(responses);

    let provider = MockProvider::new(handler);
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(), // We use addresses in the default deny filters.
            ..RecursorOptions::default()
        },
        provider.clone(),
    )?;

    let error = recursor
        .resolve(
            Query::new(no_exist_name.clone(), RecordType::A),
            Instant::now(),
            false,
        )
        .await
        .unwrap_err();
    assert!(error.is_nx_domain());

    // Per RFC 8020 nothing below the NXDOMAIN name exists, so no further probe is made.
    assert_eq!(
        provider
            .queries(&LEAF_IP.into())
            .iter()
            .filter(|x| x.name == no_exist_name)
            .count(),
        0,
    );

    Ok(())
}

#[test]
fn is_subzone_test() {
    use core::str::FromStr;

    assert!(is_subzone(
        &Name::from_str(".").unwrap(),
        &Name::from_str("com.").unwrap(),
    ));
    assert!(is_subzone(
        &Name::from_str("com.").unwrap(),
        &Name::from_str("example.com.").unwrap(),
    ));
    assert!(is_subzone(
        &Name::from_str("example.com.").unwrap(),
        &Name::from_str("host.example.com.").unwrap(),
    ));
    assert!(is_subzone(
        &Name::from_str("example.com.").unwrap(),
        &Name::from_str("host.multilevel.example.com.").unwrap(),
    ));
    assert!(!is_subzone(
        &Name::from_str("").unwrap(),
        &Name::from_str("example.com.").unwrap(),
    ));
    assert!(!is_subzone(
        &Name::from_str("com.").unwrap(),
        &Name::from_str("example.net.").unwrap(),
    ));
    assert!(!is_subzone(
        &Name::from_str("example.com.").unwrap(),
        &Name::from_str("otherdomain.com.").unwrap(),
    ));
    assert!(!is_subzone(
        &Name::from_str("com").unwrap(),
        &Name::from_str("example.com.").unwrap(),
    ));
}

async fn get_zone_name(
    recursor: &Recursor<MockProvider>,
    query: &Name,
) -> Result<Option<Name>, NetError> {
    match &recursor.mode {
        RecursorMode::NonValidating { handle } => {
            let ns_pool = handle
                .ns_pool_for_name(query.clone(), Instant::now(), 0, &RequestLimits::new())
                .await?
                .1;
            Ok(ns_pool.zone().cloned())
        }
        #[cfg(feature = "__dnssec")]
        _ => panic!("test doesn't support validating mode"),
    }
}

fn ns_cache_test_fixture(
    zone_ttl: u32,
    ns_ttl: u32,
    ttl_config: TtlConfig,
    off_domain: bool,
) -> Result<Recursor<MockProvider>, RecursorError> {
    subscribe();
    let query_1_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let query_2_name = Name::from_ascii("host2.hickory-dns.testing.")?;

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns.hickory-dns.testing.")?;
    let off_domain_zone = Name::from_ascii("otherdomain.testing.")?;
    let off_domain_ns = Name::from_ascii("ns.otherdomain.testing.")?;
    let off_domain_ip = Ipv4Addr::new(10, 0, 5, 1);
    let leaf_2_ip = Ipv4Addr::new(10, 0, 4, 1);
    let target_1_ip_1 = Ipv4Addr::new(10, 1, 0, 1);
    let target_1_ip_2 = Ipv4Addr::new(10, 1, 0, 2);
    let target_2_ip_1 = Ipv4Addr::new(10, 1, 0, 1);
    let target_2_ip_2 = Ipv4Addr::new(10, 1, 0, 2);

    let mut responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &query_1_name, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_zone),
        MockResponse::new(LEAF_IP, &query_1_name, RecordType::A)
            .with_ttl(0)
            .a(&query_1_name, target_1_ip_1),
        MockResponse::new(leaf_2_ip, &query_1_name, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_zone),
        MockResponse::new(leaf_2_ip, &query_1_name, RecordType::A)
            .with_ttl(0)
            .a(&query_1_name, target_1_ip_2),
        MockResponse::new(LEAF_IP, &query_2_name, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_zone),
        MockResponse::new(LEAF_IP, &query_2_name, RecordType::A)
            .with_ttl(0)
            .a(&query_2_name, target_2_ip_1),
        MockResponse::new(leaf_2_ip, &query_2_name, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_zone),
        MockResponse::new(leaf_2_ip, &query_2_name, RecordType::A)
            .with_ttl(0)
            .a(&query_2_name, target_2_ip_2),
    ];

    // Off domain here refers to a zone (hickory-dns.testing.) with an authoritative name server
    // in a completely unrelated zone (otherdomain.testing.)  ns_pool_for_zone collects these
    // addresses differently, so we need a separate test to ensure the TTL tracking code is
    // working in all cases.
    if off_domain {
        responses.extend_from_slice(&[
            MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
                .with_ttl(zone_ttl)
                .ns_referral(&leaf_zone, &off_domain_ns)
                .with_aa(false),
            MockResponse::new(TLD_IP, &off_domain_zone, RecordType::NS)
                .with_ttl(zone_ttl)
                .ns_referral(&off_domain_zone, &off_domain_ns)
                .a_glue(&off_domain_ns, off_domain_ip)
                .with_aa(false),
            MockResponse::new(off_domain_ip, &off_domain_ns, RecordType::NS).soa_authority(
                &off_domain_ns,
                &off_domain_zone,
                &off_domain_ns,
            ),
            MockResponse::new(off_domain_ip, &off_domain_ns, RecordType::A)
                .with_ttl(ns_ttl)
                .a(&off_domain_ns, LEAF_IP),
            MockResponse::new(off_domain_ip, &off_domain_ns, RecordType::AAAA).soa_authority(
                &off_domain_ns,
                &off_domain_zone,
                &off_domain_ns,
            ),
        ]);
    } else {
        responses.push(
            MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
                .with_ttl(zone_ttl)
                .ns_referral(&leaf_zone, &leaf_ns)
                .a_glue(&leaf_ns, LEAF_IP)
                .with_aa(false),
        );
    }

    let counter = Arc::new(AtomicU8::new(0));

    let handler = MockNetworkHandler::new(responses).with_mutation(Box::new(
        move |destination: IpAddr, _protocol: Protocol, msg: &mut Message| {
            let leaf_ns = leaf_ns.clone();
            let query_name = &msg.queries[0].name;
            let query_type = msg.queries[0].query_type;

            if !off_domain {
                if destination == TLD_IP && *query_name == leaf_zone && query_type == RecordType::NS
                {
                    let count = counter.fetch_add(1, Ordering::Relaxed);
                    if count > 0 {
                        msg.additionals.clear();
                        msg.add_additional(Record::from_rdata(leaf_ns, ns_ttl, leaf_2_ip.into()));
                    }
                }
            } else if destination == off_domain_ip
                && *query_name == off_domain_ns
                && query_type == RecordType::A
            {
                let count = counter.fetch_add(1, Ordering::Relaxed);
                if count > 0 {
                    msg.answers.clear();
                    msg.add_answer(Record::from_rdata(
                        off_domain_ns.clone(),
                        zone_ttl,
                        leaf_2_ip.into(),
                    ));
                }
            }
        },
    ));

    Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            cache_policy: ttl_config,
            ..RecursorOptions::default()
        },
        MockProvider::new(handler),
    )
}

async fn ttl_lookup(
    recursor: &Recursor<MockProvider>,
    name: &Name,
) -> Result<Message, RecursorError> {
    recursor
        .resolve(
            Query::new(name.clone(), RecordType::A),
            TokioTime::Instant::now().into(),
            false,
        )
        .await
}

fn validate_response(response: Message, name: &Name, ip: IpAddr) -> bool {
    response.response_code == ResponseCode::NoError
        && response.answers == [Record::from_rdata(name.clone(), 0, ip.into())]
}

#[tokio::test]
async fn self_referential_cname_returns_servfail() -> Result<(), NetError> {
    subscribe();

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("ns.testing.")?;

    // `loop.testing.` aliases directly to itself.
    let direct = Name::from_ascii("loop.testing.")?;
    // `alias.testing.` aliases to `target.testing.`, which then aliases to itself.
    let alias = Name::from_ascii("alias.testing.")?;
    let target = Name::from_ascii("target.testing.")?;

    let mut responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &direct, RecordType::A).cname(&direct, &direct),
        MockResponse::new(TLD_IP, &alias, RecordType::A).cname(&alias, &target),
        MockResponse::new(TLD_IP, &target, RecordType::A).cname(&target, &target),
    ];

    // The QNAME minimization probes for each name are answered with a no-data SOA, so the
    // zone cut stays at `testing.`.
    for name in [&direct, &alias, &target] {
        responses.push(
            MockResponse::new(TLD_IP, name, RecordType::NS)
                .with_ttl(3600)
                .soa_authority(&tld_zone, &tld_ns, &tld_ns),
        );
    }

    let provider = MockProvider::new(MockNetworkHandler::new(responses));
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ..RecursorOptions::default()
        },
        provider.clone(),
    )?;

    for name in [&direct, &alias, &target] {
        // The CNAME chain never reaches an A record, so the name is unresolvable and the
        // recursor must not report success.
        let result = recursor
            .resolve(
                Query::new(name.clone(), RecordType::A),
                Instant::now(),
                false,
            )
            .await;

        let error = match result {
            Ok(response) => panic!(
                "expected an error for {name}, got {} with answers {:?}",
                response.response_code, response.answers
            ),
            Err(error) => error,
        };

        // The failure must be the loop detection itself, not some other error (the mock
        // answers unknown queries with SERVFAIL, which would also be a non-negative error).
        // A loop error is neither NXDOMAIN nor NODATA, so the server renders it as SERVFAIL.
        assert!(
            matches!(&error, RecursorError::Message(m) if m.contains("loop")),
            "expected CNAME loop error for {name}, got {error}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn cross_zone_cname_loop_returns_servfail() -> Result<(), NetError> {
    subscribe();

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("ns.testing.")?;

    // Two zones on separate name servers, each aliasing into the other:
    //   a.zone1.testing. -> b.zone2.testing. -> a.zone1.testing.
    // The loop is invisible within any single response and only closes across queries.
    let zone1 = Name::from_ascii("zone1.testing.")?;
    let zone1_ns = Name::from_ascii("ns.zone1.testing.")?;
    let zone2 = Name::from_ascii("zone2.testing.")?;
    let zone2_ns = Name::from_ascii("ns.zone2.testing.")?;
    let a = Name::from_ascii("a.zone1.testing.")?;
    let b = Name::from_ascii("b.zone2.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &zone1, RecordType::NS)
            .ns_referral(&zone1, &zone1_ns)
            .a_glue(&zone1_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &zone2, RecordType::NS)
            .ns_referral(&zone2, &zone2_ns)
            .a_glue(&zone2_ns, DELEGATED_LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &a, RecordType::A).cname(&a, &b),
        MockResponse::new(LEAF_IP, &a, RecordType::NS)
            .with_ttl(3600)
            .soa_authority(&zone1, &zone1_ns, &zone1_ns),
        MockResponse::new(DELEGATED_LEAF_IP, &b, RecordType::A).cname(&b, &a),
        MockResponse::new(DELEGATED_LEAF_IP, &b, RecordType::NS)
            .with_ttl(3600)
            .soa_authority(&zone2, &zone2_ns, &zone2_ns),
    ];

    let provider = MockProvider::new(MockNetworkHandler::new(responses));
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            // Disable the response cache so that an undetected loop is visible as repeated
            // upstream queries rather than being absorbed by cache hits.
            response_cache_size: 0,
            ..RecursorOptions::default()
        },
        provider.clone(),
    )?;

    let result = recursor
        .resolve(Query::new(a.clone(), RecordType::A), Instant::now(), false)
        .await;

    let error = match result {
        Ok(response) => panic!(
            "expected an error for {a}, got {} with answers {:?}",
            response.response_code, response.answers
        ),
        Err(error) => error,
    };
    assert!(
        !error.is_nx_domain(),
        "expected servfail for {a}, got {error}"
    );
    assert!(
        !error.is_no_records_found(),
        "expected servfail for {a}, got {error}"
    );

    // The loop must be detected on its first repeat, so each name server is asked for its
    // record exactly once rather than until the recursion limit is hit.
    for (ns, name) in [(LEAF_IP, &a), (DELEGATED_LEAF_IP, &b)] {
        assert_eq!(
            provider
                .queries(&ns.into())
                .iter()
                .filter(|q| q.name == *name && q.query_type == RecordType::A)
                .count(),
            1,
            "expected exactly one A query for {name}",
        );
    }

    Ok(())
}

fn test_fixture() -> Result<(MockProvider, RecursorOptions), NetError> {
    let query_name = Name::from_ascii("host.hickory-dns.testing.")?;
    let dup_query_name = Name::from_ascii("host.hickory-dns-dup.testing.")?;

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns.hickory-dns.testing.")?;
    let dup_leaf_zone = Name::from_ascii("hickory-dns-dup.testing.")?;
    let dup_leaf_ns = Name::from_ascii("ns.hickory-dns-dup.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &dup_leaf_zone, RecordType::NS)
            .ns_referral(&dup_leaf_zone, &dup_leaf_ns)
            .a_glue(&dup_leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &query_name, RecordType::A).a(&query_name, LEAF_IP),
        MockResponse::new(LEAF_IP, &dup_query_name, RecordType::A).a(&dup_query_name, LEAF_IP),
    ];

    let handler = MockNetworkHandler::new(responses).with_mutation(Box::new(
        |_destination: IpAddr, protocol: Protocol, msg: &mut Message| {
            if protocol == Protocol::Udp {
                msg.metadata.truncation = true;
            }
        },
    ));

    let provider = MockProvider::new(handler);
    let options = RecursorOptions {
        deny_server: Vec::new(),
        ..RecursorOptions::default()
    };

    Ok((provider, options))
}

#[cfg(feature = "metrics")]
mod metrics {
    use ::metrics::{Unit, with_local_recorder};
    use metrics_util::debugging::DebuggingRecorder;
    use test_support::{assert_counter_eq, assert_gauge_eq, assert_histogram_sample_count_eq};
    use tokio::runtime::Builder;

    use super::*;
    #[cfg(feature = "__dnssec")]
    use crate::metrics::recursor::{
        BOGUS_ANSWERS_TOTAL, INDETERMINATE_ANSWERS_TOTAL, INSECURE_ANSWERS_TOTAL,
        SECURE_ANSWERS_TOTAL, VALIDATED_RESPONSE_CACHE_SIZE,
    };
    use crate::metrics::recursor::{
        CACHE_HIT_DURATION, CACHE_HIT_TOTAL, CACHE_MISS_DURATION, CACHE_MISS_TOTAL,
        CONNECTION_CACHE_SIZE, IN_FLIGHT_QUERIES, NAME_SERVER_CACHE_SIZE, OUTGOING_QUERIES_TOTAL,
        RESPONSE_CACHE_SIZE,
    };
    #[cfg(feature = "__dnssec")]
    use crate::recursor::DnssecConfig;
    use crate::recursor::DnssecPolicy;

    #[test]
    fn test_recursor_metrics() {
        subscribe();
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();

        let query_name = Name::parse("hickory-dns.testing.", None).unwrap();

        with_local_recorder(&recorder, || {
            let runtime = Builder::new_current_thread().enable_all().build().unwrap();

            let tld_zone = Name::from_ascii("testing.").unwrap();
            let tld_ns = Name::from_ascii("testing.testing.").unwrap();
            let leaf_zone = Name::from_ascii("hickory-dns.testing.").unwrap();
            let leaf_ns = Name::from_ascii("leaf.testing.").unwrap();

            let handler = MockNetworkHandler::new(vec![
                MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
                    .ns_referral(&tld_zone, &tld_ns)
                    .a_glue(&tld_ns, TLD_IP)
                    .with_aa(false),
                MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
                    .ns_referral(&leaf_zone, &leaf_ns)
                    .a_glue(&leaf_ns, LEAF_IP)
                    .with_aa(false),
                MockResponse::new(LEAF_IP, &leaf_zone, RecordType::A).a(&leaf_zone, A_RR_IP),
            ]);

            let provider = MockProvider::new(handler);

            #[cfg(not(feature = "__dnssec"))]
            let policy = DnssecPolicy::SecurityUnaware;
            #[cfg(feature = "__dnssec")]
            let policy = DnssecPolicy::ValidateWithStaticKey(DnssecConfig::default());

            let recursor = Recursor::new(
                &[ROOT_IP.into()],
                policy,
                None,
                RecursorOptions {
                    deny_server: Vec::new(),
                    ..RecursorOptions::default()
                },
                provider,
            )
            .unwrap();

            runtime.block_on(async {
                for _ in 0..3 {
                    let response = recursor
                        .resolve(
                            Query::new(query_name.clone(), RecordType::A),
                            Instant::now(),
                            false,
                        )
                        .await
                        .unwrap();
                    assert_eq!(response.response_code, ResponseCode::NoError);
                }
            });
        });

        #[allow(clippy::mutable_key_type)]
        // False positive, see the documentation for metrics::Key.
        let map = snapshotter.snapshot().into_hashmap();

        // The expected counts of queries/cache hits/misses/etc differ
        // depending on whether we were validating DNSSEC, which requires
        // additional queries.

        #[cfg(not(feature = "__dnssec"))]
        {
            assert_counter_eq(&map, OUTGOING_QUERIES_TOTAL, vec![], 3);
            assert_counter_eq(&map, CACHE_HIT_TOTAL, vec![], 2);
            assert_counter_eq(&map, CACHE_MISS_TOTAL, vec![], 1);
            assert_histogram_sample_count_eq(&map, CACHE_HIT_DURATION, vec![], 2, Unit::Seconds);
            assert_histogram_sample_count_eq(&map, CACHE_MISS_DURATION, vec![], 1, Unit::Seconds);

            assert_gauge_eq(&map, RESPONSE_CACHE_SIZE, vec![], 3);
            assert_gauge_eq(&map, NAME_SERVER_CACHE_SIZE, vec![], 2);
            assert_gauge_eq(&map, CONNECTION_CACHE_SIZE, vec![], 2);
            assert_gauge_eq(&map, IN_FLIGHT_QUERIES, vec![], 0);
        }

        #[cfg(feature = "__dnssec")]
        {
            assert_counter_eq(&map, OUTGOING_QUERIES_TOTAL, vec![], 6);
            assert_counter_eq(&map, CACHE_HIT_TOTAL, vec![], 4);
            assert_counter_eq(&map, CACHE_MISS_TOTAL, vec![], 4);
            assert_histogram_sample_count_eq(&map, CACHE_HIT_DURATION, vec![], 2, Unit::Seconds);
            assert_histogram_sample_count_eq(&map, CACHE_MISS_DURATION, vec![], 1, Unit::Seconds);

            // When validating DNSSEC, we should also see DNSSEC-specific metrics.
            // The state of the mock data means all answers should have been considered
            // bogus.
            assert_counter_eq(&map, SECURE_ANSWERS_TOTAL, vec![], 0);
            assert_counter_eq(&map, INSECURE_ANSWERS_TOTAL, vec![], 0);
            assert_counter_eq(&map, BOGUS_ANSWERS_TOTAL, vec![], 5);
            assert_counter_eq(&map, INDETERMINATE_ANSWERS_TOTAL, vec![], 0);

            // Both the regular cache and validated cache should have entries.
            assert_gauge_eq(&map, RESPONSE_CACHE_SIZE, vec![], 3);
            assert_gauge_eq(&map, VALIDATED_RESPONSE_CACHE_SIZE, vec![], 1);
            assert_gauge_eq(&map, NAME_SERVER_CACHE_SIZE, vec![], 2);
            assert_gauge_eq(&map, CONNECTION_CACHE_SIZE, vec![], 2);
            assert_gauge_eq(&map, IN_FLIGHT_QUERIES, vec![], 0);
        }
    }

    const A_RR_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
}

#[cfg(all(
    test,
    feature = "serde",
    feature = "toml",
    any(feature = "__tls", feature = "__quic")
))]
mod config {
    use std::path::Path;

    use crate::{
        config::{OpportunisticEncryption, OpportunisticEncryptionConfig},
        recursor::{DnssecPolicyConfig, RecursiveConfig},
    };

    #[test]
    fn can_parse_recursive_config() {
        let input = r#"roots = "/etc/root.hints"
dnssec_policy.ValidateWithStaticKey.path = "/etc/trusted-key.key""#;

        let config = toml::from_str::<RecursiveConfig>(input).unwrap();

        if let DnssecPolicyConfig::ValidateWithStaticKey { path, .. } = config.dnssec_policy {
            assert_eq!(Some(Path::new("/etc/trusted-key.key")), path.as_deref());
        } else {
            unreachable!()
        }
    }

    #[test]
    fn can_parse_recursor_cache_policy() {
        use std::time::Duration;

        use hickory_proto::rr::RecordType;

        let input = r#"roots = "/etc/root.hints"

[cache_policy.default]
positive_max_ttl = 14400

[cache_policy.A]
positive_max_ttl = 3600"#;

        let config = toml::from_str::<RecursiveConfig>(input).unwrap();

        assert_eq!(
            *config
                .options
                .cache_policy
                .positive_response_ttl_bounds(RecordType::MX)
                .end(),
            Duration::from_secs(14400)
        );

        assert_eq!(
            *config
                .options
                .cache_policy
                .positive_response_ttl_bounds(RecordType::A)
                .end(),
            Duration::from_secs(3600)
        )
    }

    #[test]
    fn can_parse_recursor_opportunistic_enc_policy() {
        let input = r#"roots = "/etc/root.hints"
[opportunistic_encryption]
enabled = {}
"#;

        let config = toml::from_str::<RecursiveConfig>(input).unwrap();
        assert_eq!(
            config.options.opportunistic_encryption,
            OpportunisticEncryption::Enabled {
                config: OpportunisticEncryptionConfig::default()
            }
        );
    }
}

/// Regression test: when all glueless NS hostname lookups fail (e.g. transient
/// network issue), the resolver must not cache the resulting empty NameServerPool.
/// Previously, the empty pool was cached for the full NS TTL (up to 24 hours),
/// causing SERVFAIL for every subsequent query under that zone.
/// See: RFC 9520 section 3 — resolution failures must not be cached > 5 minutes.
#[tokio::test]
async fn empty_ns_pool_not_cached_on_glueless_failure() -> Result<(), NetError> {
    subscribe();

    let query_name = Name::from_ascii("host.hickory-dns.testing.")?;

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    // Glueless: NS hostname is in a different zone (otherdomain.testing.)
    let off_domain_zone = Name::from_ascii("otherdomain.testing.")?;
    let off_domain_ns = Name::from_ascii("ns.otherdomain.testing.")?;
    let off_domain_ip = Ipv4Addr::new(10, 0, 5, 1);

    let responses = vec![
        // Root -> TLD delegation (with glue)
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        // TLD -> leaf zone delegation, glueless NS in otherdomain.testing.
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &off_domain_ns)
            .with_aa(false),
        // TLD -> otherdomain.testing. delegation (with glue)
        MockResponse::new(TLD_IP, &off_domain_zone, RecordType::NS)
            .ns_referral(&off_domain_zone, &off_domain_ns)
            .a_glue(&off_domain_ns, off_domain_ip)
            .with_aa(false),
        // otherdomain.testing. SOA for NS query that has no zone cut
        MockResponse::new(off_domain_ip, &off_domain_ns, RecordType::NS).soa_authority(
            &off_domain_ns,
            &off_domain_zone,
            &off_domain_ns,
        ),
        // otherdomain.testing. authoritative: ns.otherdomain.testing. A record
        MockResponse::new(off_domain_ip, &off_domain_ns, RecordType::A).a(&off_domain_ns, LEAF_IP),
        // Leaf zone authoritative answer
        MockResponse::new(LEAF_IP, &query_name, RecordType::A).a(&query_name, LEAF_IP),
    ];

    // Use a counter to make the first A lookup for ns.otherdomain.testing. fail
    let counter = Arc::new(AtomicU8::new(0));
    let off_domain_ns_clone = off_domain_ns.clone();

    let handler = MockNetworkHandler::new(responses).with_mutation(Box::new(
        move |destination: IpAddr, _protocol: Protocol, msg: &mut Message| {
            if destination == off_domain_ip
                && msg.queries[0].name == off_domain_ns_clone
                && msg.queries[0].query_type == RecordType::A
            {
                let count = counter.fetch_add(1, Ordering::Relaxed);
                if count == 0 {
                    // First attempt: simulate transient failure
                    msg.answers.clear();
                    msg.metadata.response_code = ResponseCode::ServFail;
                }
                // Second+ attempts: return the real response
            }
        },
    ));

    let provider = MockProvider::new(handler);
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ..RecursorOptions::default()
        },
        provider,
    )?;

    let now = Instant::now();

    // First query: glueless NS hostname lookup fails -> should error
    let result = recursor
        .resolve(Query::new(query_name.clone(), RecordType::A), now, false)
        .await;
    assert!(
        result.is_err(),
        "first query should fail due to NS hostname lookup failure"
    );

    // Second query: NS hostname lookup now succeeds -> should succeed.
    // This verifies that the empty pool was NOT cached from the first failure.
    // Advance past the RFC 9520 failure cache TTL so the cached SERVFAIL expires.
    let result = recursor
        .resolve(
            Query::new(query_name.clone(), RecordType::A),
            now + Duration::from_secs(2),
            false,
        )
        .await;
    assert!(
        result.is_ok(),
        "second query should succeed because empty pool was not cached: {result:?}"
    );

    Ok(())
}

fn chain_delegation() -> Result<Vec<MockResponse>, NetError> {
    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns.hickory-dns.testing.")?;

    Ok(vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
    ])
}

#[tokio::test]
async fn cname_chain_answer_order() -> Result<(), NetError> {
    subscribe();

    let alias = Name::from_ascii("alias.hickory-dns.testing.")?;
    let intermediate = Name::from_ascii("intermediate.hickory-dns.testing.")?;
    let canonical = Name::from_ascii("canonical.hickory-dns.testing.")?;

    let delegation = chain_delegation()?;

    // The authoritative server returns the whole chain in all three cases: the address record
    // ahead of the aliases that lead to it, the aliases themselves reversed, and already
    // unrolled.
    let answer_orders = [
        MockResponse::new(LEAF_IP, &alias, RecordType::A)
            .a(&canonical, LEAF_IP)
            .cname(&alias, &intermediate)
            .cname(&intermediate, &canonical),
        MockResponse::new(LEAF_IP, &alias, RecordType::A)
            .cname(&intermediate, &canonical)
            .cname(&alias, &intermediate)
            .a(&canonical, LEAF_IP),
        MockResponse::new(LEAF_IP, &alias, RecordType::A)
            .cname(&alias, &intermediate)
            .cname(&intermediate, &canonical)
            .a(&canonical, LEAF_IP),
    ];

    for answer_response in answer_orders {
        let mut responses = delegation.clone();
        responses.push(answer_response);

        let recursor = Recursor::with_options(
            &[ROOT_IP.into()],
            RecursorOptions {
                deny_server: Vec::new(),
                ..RecursorOptions::default()
            },
            MockProvider::new(MockNetworkHandler::new(responses)),
        )?;

        let response = recursor
            .resolve(
                Query::new(alias.clone(), RecordType::A),
                Instant::now(),
                false,
            )
            .await?;

        let chain = response
            .answers
            .iter()
            .map(|record| (record.name.clone(), record.record_type()))
            .collect::<Vec<_>>();
        assert_eq!(
            chain,
            vec![
                (alias.clone(), RecordType::CNAME),
                (intermediate.clone(), RecordType::CNAME),
                (canonical.clone(), RecordType::A),
            ]
        );
    }

    Ok(())
}

#[tokio::test]
async fn cname_chain_answer_order_for_cname_query() -> Result<(), NetError> {
    subscribe();

    let alias = Name::from_ascii("alias.hickory-dns.testing.")?;
    let intermediate = Name::from_ascii("intermediate.hickory-dns.testing.")?;
    let canonical = Name::from_ascii("canonical.hickory-dns.testing.")?;

    // A CNAME query does not resolve the chain, so the upstream order is all there is.
    let mut responses = chain_delegation()?;
    responses.push(
        MockResponse::new(LEAF_IP, &alias, RecordType::CNAME)
            .cname(&intermediate, &canonical)
            .cname(&alias, &intermediate),
    );

    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ..RecursorOptions::default()
        },
        MockProvider::new(MockNetworkHandler::new(responses)),
    )?;

    let response = recursor
        .resolve(
            Query::new(alias.clone(), RecordType::CNAME),
            Instant::now(),
            false,
        )
        .await?;

    let names = response
        .answers
        .iter()
        .map(|record| record.name.clone())
        .collect::<Vec<_>>();
    assert_eq!(names, vec![alias, intermediate]);

    Ok(())
}

#[tokio::test]
async fn in_bailiwick_ns_cache_eviction_after_authoritative_ns_lookup() -> Result<(), NetError> {
    subscribe();

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("alibabadns.testing.")?;
    let leaf_ns = Name::from_ascii("ns1.alibabadns.testing.")?;
    let host1 = Name::from_ascii("host1.alibabadns.testing.")?;
    let host2 = Name::from_ascii("host2.alibabadns.testing.")?;
    let host1_ip = Ipv4Addr::new(192, 0, 2, 1);
    let host2_ip = Ipv4Addr::new(192, 0, 2, 2);

    let other1_zone = Name::from_ascii("other1.testing.")?;
    let other1_ns = Name::from_ascii("ns.other1.testing.")?;
    let other1_host = Name::from_ascii("www.other1.testing.")?;
    let other1_ip = Ipv4Addr::new(10, 0, 6, 1);

    let other2_zone = Name::from_ascii("other2.testing.")?;
    let other2_ns = Name::from_ascii("ns.other2.testing.")?;
    let other2_host = Name::from_ascii("www.other2.testing.")?;
    let other2_ip = Ipv4Addr::new(10, 0, 7, 1);

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        // Parent TLD returns standard referral + glue for NS, A, and AAAA queries under leaf_zone
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .with_ttl(172800)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_ns, RecordType::A)
            .with_ttl(172800)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_ns, RecordType::AAAA)
            .with_ttl(172800)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        // Authoritative leaf server answers NS authoritatively WITHOUT glue (like alibabadns.com)
        MockResponse::new(LEAF_IP, &leaf_zone, RecordType::NS)
            .with_ttl(86400)
            .ns_answer(&leaf_zone, &leaf_ns)
            .with_aa(true),
        MockResponse::new(LEAF_IP, &host1, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_zone),
        MockResponse::new(LEAF_IP, &host1, RecordType::A).a(&host1, host1_ip),
        MockResponse::new(LEAF_IP, &host2, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_zone),
        MockResponse::new(LEAF_IP, &host2, RecordType::A).a(&host2, host2_ip),
        // Two unrelated zones to evict leaf_zone from the small name_server_cache
        MockResponse::new(TLD_IP, &other1_zone, RecordType::NS)
            .ns_referral(&other1_zone, &other1_ns)
            .a_glue(&other1_ns, other1_ip)
            .with_aa(false),
        MockResponse::new(other1_ip, &other1_host, RecordType::NS).soa_authority(
            &other1_zone,
            &other1_ns,
            &other1_zone,
        ),
        MockResponse::new(other1_ip, &other1_host, RecordType::A).a(&other1_host, other1_ip),
        MockResponse::new(TLD_IP, &other2_zone, RecordType::NS)
            .ns_referral(&other2_zone, &other2_ns)
            .a_glue(&other2_ns, other2_ip)
            .with_aa(false),
        MockResponse::new(other2_ip, &other2_host, RecordType::NS).soa_authority(
            &other2_zone,
            &other2_ns,
            &other2_zone,
        ),
        MockResponse::new(other2_ip, &other2_host, RecordType::A).a(&other2_host, other2_ip),
    ];

    let provider = MockProvider::new(MockNetworkHandler::new(responses));
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            ns_cache_size: 2,
            response_cache_size: 64,
            deny_server: Vec::new(),
            ..RecursorOptions::default()
        },
        provider,
    )?;

    let now = Instant::now();

    let response = recursor
        .resolve(Query::new(host1.clone(), RecordType::A), now, false)
        .await?;
    assert_eq!(response.response_code, ResponseCode::NoError);

    let response = recursor
        .resolve(Query::new(leaf_zone.clone(), RecordType::NS), now, false)
        .await?;
    assert_eq!(response.response_code, ResponseCode::NoError);

    recursor
        .resolve(Query::new(other1_host, RecordType::A), now, false)
        .await?;
    recursor
        .resolve(Query::new(other2_host, RecordType::A), now, false)
        .await?;

    let response = recursor
        .resolve(Query::new(host2.clone(), RecordType::A), now, false)
        .await?;
    assert_eq!(response.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.data.ip_addr() == Some(host2_ip.into()))
    );

    Ok(())
}

#[tokio::test]
async fn in_bailiwick_glueless_ns_referral_fetches_parent_glue_from_additionals()
-> Result<(), NetError> {
    subscribe();

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("hickory-dns.testing.")?;
    let leaf_ns = Name::from_ascii("ns1.hickory-dns.testing.")?;
    let unrelated_ns = Name::from_ascii("evil.unrelated.testing.")?;
    let unrelated_ip = Ipv4Addr::new(198, 51, 100, 99);
    let host = Name::from_ascii("www.hickory-dns.testing.")?;
    let host_ip = Ipv4Addr::new(192, 0, 2, 42);

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &leaf_ns)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_ns, RecordType::A)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .a_glue(&unrelated_ns, unrelated_ip)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_ns, RecordType::AAAA)
            .ns_referral(&leaf_zone, &leaf_ns)
            .a_glue(&leaf_ns, LEAF_IP)
            .with_aa(false),
        MockResponse::new(LEAF_IP, &host, RecordType::NS)
            .soa_authority(&leaf_zone, &leaf_ns, &leaf_zone),
        MockResponse::new(LEAF_IP, &host, RecordType::A).a(&host, host_ip),
    ];

    let provider = MockProvider::new(MockNetworkHandler::new(responses));
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ..RecursorOptions::default()
        },
        provider.clone(),
    )?;

    let response = recursor
        .resolve(Query::new(host, RecordType::A), Instant::now(), false)
        .await?;
    assert_eq!(response.response_code, ResponseCode::NoError);
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.data.ip_addr() == Some(host_ip.into()))
    );
    assert!(
        provider.queries(&unrelated_ip.into()).is_empty(),
        "unrelated additional glue record must not be added to the nameserver pool"
    );

    Ok(())
}

#[tokio::test]
async fn out_of_bailiwick_ns_lookup_ignores_referral_additionals() -> Result<(), NetError> {
    subscribe();

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("victim.testing.")?;
    let ns_zone = Name::from_ascii("ns-host.testing.")?;
    let ns_zone_ns = Name::from_ascii("ns.ns-host.testing.")?;
    let ns_zone_ip = Ipv4Addr::new(10, 0, 8, 1);
    let oob_ns = Name::from_ascii("dns1.ns-host.testing.")?;
    let forged_ip = Ipv4Addr::new(198, 51, 100, 77);
    let host = Name::from_ascii("www.victim.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &oob_ns)
            .with_aa(false),
        MockResponse::new(TLD_IP, &ns_zone, RecordType::NS)
            .ns_referral(&ns_zone, &ns_zone_ns)
            .a_glue(&ns_zone_ns, ns_zone_ip)
            .with_aa(false),
        MockResponse::new(ns_zone_ip, &oob_ns, RecordType::NS).soa_authority(
            &ns_zone,
            &ns_zone_ns,
            &ns_zone,
        ),
        MockResponse::new(ns_zone_ip, &oob_ns, RecordType::A)
            .ns_referral(&ns_zone, &oob_ns)
            .a_glue(&oob_ns, forged_ip)
            .with_aa(false),
        MockResponse::new(ns_zone_ip, &oob_ns, RecordType::AAAA).soa_authority(
            &ns_zone,
            &ns_zone_ns,
            &ns_zone,
        ),
    ];

    let provider = MockProvider::new(MockNetworkHandler::new(responses));
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ..RecursorOptions::default()
        },
        provider.clone(),
    )?;

    let response = recursor
        .resolve(Query::new(host, RecordType::A), Instant::now(), false)
        .await;
    assert!(
        response.is_err(),
        "out-of-bailiwick NS lookup must not accept additional-section glue: {response:?}"
    );
    assert!(
        provider.queries(&forged_ip.into()).is_empty(),
        "forged additional IP must never be queried"
    );

    Ok(())
}

#[tokio::test]
async fn in_bailiwick_stale_ns_not_in_parent_referral_is_rejected() -> Result<(), NetError> {
    subscribe();

    let tld_zone = Name::from_ascii("testing.")?;
    let tld_ns = Name::from_ascii("testing.testing.")?;
    let leaf_zone = Name::from_ascii("migrated.testing.")?;
    let stale_ns = Name::from_ascii("ns-old.migrated.testing.")?;
    let current_ns = Name::from_ascii("ns-new.migrated.testing.")?;
    let stale_ip = Ipv4Addr::new(198, 51, 100, 88);
    let host = Name::from_ascii("www.migrated.testing.")?;

    let responses = vec![
        MockResponse::new(ROOT_IP, &tld_zone, RecordType::NS)
            .ns_referral(&tld_zone, &tld_ns)
            .a_glue(&tld_ns, TLD_IP)
            .with_aa(false),
        MockResponse::new(TLD_IP, &leaf_zone, RecordType::NS)
            .ns_referral(&leaf_zone, &stale_ns)
            .with_aa(false),
        // Parent's live referral now delegates only to current_ns, not stale_ns, even though
        // stale_ns glue is still present in additionals.
        MockResponse::new(TLD_IP, &stale_ns, RecordType::A)
            .ns_referral(&leaf_zone, &current_ns)
            .a_glue(&stale_ns, stale_ip)
            .with_aa(false),
        MockResponse::new(TLD_IP, &stale_ns, RecordType::AAAA)
            .ns_referral(&leaf_zone, &current_ns)
            .with_aa(false),
    ];

    let provider = MockProvider::new(MockNetworkHandler::new(responses));
    let recursor = Recursor::with_options(
        &[ROOT_IP.into()],
        RecursorOptions {
            deny_server: Vec::new(),
            ..RecursorOptions::default()
        },
        provider.clone(),
    )?;

    let response = recursor
        .resolve(Query::new(host, RecordType::A), Instant::now(), false)
        .await;
    assert!(
        response.is_err(),
        "additional glue for an NS not delegated in parent authorities must be rejected: {response:?}"
    );
    assert!(
        provider.queries(&stale_ip.into()).is_empty(),
        "stale NS IP must never be queried"
    );

    Ok(())
}

mod ghost_domain;

const ROOT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);
const TLD_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 1);
const LEAF_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 3, 1);
const DELEGATED_LEAF_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 4, 1);
const ENT_DELEGATED_LEAF_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 1);

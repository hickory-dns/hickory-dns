use std::net::Ipv4Addr;

use dns_test::{
    Error, FQDN, Network, Resolver,
    client::{Client, DigSettings, DigStatus},
    name_server::NameServer,
    record::{Record, RecordType},
    tshark::Capture,
    zone_file::SignSettings,
};

use crate::resolver::dnssec::fixtures;

/// Two queries are sent with DNSSEC enabled, the second query should take the answer from the cache.
#[test]
fn caches_dnssec_records() -> Result<(), Error> {
    // This test is flaky with BIND for unknown reasons.
    if dns_test::SUBJECT.is_bind() {
        return Ok(());
    }

    let network = &Network::new()?;
    let ns = NameServer::new(&dns_test::PEER, FQDN::ROOT, network)?
        .sign(SignSettings::default())?
        .start()?;
    let resolver = Resolver::new(network, ns.root_hint()).start()?;

    let client = Client::new(network)?;
    let settings = *DigSettings::default().dnssec().recurse().retries(0);

    let ans = client.dig(settings, resolver.ipv4_addr(), RecordType::SOA, &FQDN::ROOT)?;
    let [answer, rrsig] = ans.answer.try_into().unwrap();

    assert!(matches!(answer, Record::SOA(_)));
    assert!(matches!(rrsig, Record::RRSIG(_)));

    let mut tshark = resolver.eavesdrop_udp()?;

    let ans = client.dig(settings, resolver.ipv4_addr(), RecordType::SOA, &FQDN::ROOT)?;
    let [answer, rrsig] = ans.answer.try_into().unwrap();

    assert!(matches!(answer, Record::SOA(_)));
    assert!(matches!(rrsig, Record::RRSIG(_)));

    tshark.wait_for_outgoing_packet(client.ipv4_addr())?;
    let captures = tshark.terminate()?;

    // second query is cached so no communication between the resolver and the nameserver is
    // expected
    let ns_addr = ns.ipv4_addr();
    for capture @ Capture { direction, .. } in captures.iter() {
        assert_ne!(
            ns_addr,
            direction.peer_addr(),
            "{capture:#?}\n{}",
            resolver.logs()?
        );
    }

    Ok(())
}

/// Two queries are sent, the first without DNSSEC enabled is put into the cache, the second query with
/// DNSSEC enabled will fetch its result from the cache
#[test]
fn caches_query_without_dnssec_to_return_all_dnssec_records_in_subsequent_query()
-> Result<(), Error> {
    let network = &Network::new()?;
    let ns = NameServer::new(&dns_test::PEER, FQDN::ROOT, network)?
        .sign(SignSettings::default())?
        .start()?;
    let resolver = Resolver::new(network, ns.root_hint()).start()?;

    let client = Client::new(network)?;

    // send first query without DNSSEC, fills cache
    let settings = *DigSettings::default().recurse().retries(0);
    let dig = client.dig(settings, resolver.ipv4_addr(), RecordType::SOA, &FQDN::ROOT)?;
    assert_eq!(dig.status, DigStatus::NOERROR);

    // send second query to fetch all DNSSEC records
    let mut tshark = resolver.eavesdrop_udp()?;
    let settings = *DigSettings::default().dnssec().recurse().retries(0);
    let dig = client.dig(settings, resolver.ipv4_addr(), RecordType::SOA, &FQDN::ROOT)?;
    assert_eq!(dig.status, DigStatus::NOERROR);

    tshark.wait_for_outgoing_packet(client.ipv4_addr())?;
    let captures = tshark.terminate()?;

    // second query is cached so no communication between the resolver and the nameserver is
    // expected
    let ns_addr = ns.ipv4_addr();
    for capture @ Capture { direction, .. } in captures.iter() {
        assert_ne!(
            ns_addr,
            direction.peer_addr(),
            "{capture:#?}\n{}",
            resolver.logs()?
        );
    }

    Ok(())
}

/// The chain of trust used to validate `A example.hickory-dns.testing.` includes records within the
/// `hickory-dns.testing.`, `testing` and `.` zones. Those records should be cached in the "Secure"
/// cache as part of the validation of `A example.hickory-dns.testing.`.
///
/// Therefore, a second query for a record like `DS testing.` should be a cache hit.
#[test]
fn caches_intermediate_records() -> Result<(), Error> {
    // This test is flaky with BIND for unknown reasons.
    if dns_test::SUBJECT.is_bind() {
        return Ok(());
    }

    let leaf_fqdn = FQDN::EXAMPLE_SUBDOMAIN;
    let leaf_ipv4_addr = Ipv4Addr::new(1, 2, 3, 4);
    let (resolver, nameservers, _trust_anchor, network) =
        fixtures::minimally_secure(leaf_fqdn.clone(), leaf_ipv4_addr, SignSettings::default())?;

    let resolver_addr = resolver.ipv4_addr();

    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().authentic_data().retries(0);

    let output = client.dig(settings, resolver_addr, RecordType::A, &leaf_fqdn)?;

    assert_eq!(output.status, DigStatus::NOERROR);
    assert!(output.flags.authenticated_data);

    let [a] = output.answer.try_into().unwrap();
    let a = a.try_into_a().unwrap();

    assert_eq!(leaf_fqdn, a.fqdn);
    assert_eq!(leaf_ipv4_addr, a.ipv4_addr);

    let mut tshark = resolver.eavesdrop_udp()?;

    let output = client.dig(settings, resolver_addr, RecordType::DS, &FQDN::TEST_TLD)?;

    assert_eq!(output.status, DigStatus::NOERROR);
    assert!(output.flags.authenticated_data);

    tshark.wait_for_outgoing_packet(client.ipv4_addr())?;
    let captures = tshark.terminate()?;

    let ns_addrs = nameservers
        .iter()
        .map(|ns| ns.ipv4_addr())
        .collect::<Vec<_>>();
    for capture @ Capture { direction, .. } in captures.iter() {
        assert!(
            !ns_addrs.contains(&direction.peer_addr()),
            "{capture:#?}\n{}",
            resolver.logs()?
        );
    }

    Ok(())
}

// TODO check expiration case

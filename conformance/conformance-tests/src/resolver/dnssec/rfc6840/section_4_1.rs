//! These tests check if resolvers correctly reject nonexistence proofs
//! built from NSEC or NSEC3 records at a delegation cut in the parent zone.
//!
//! > 4.1.  Clarifications on Nonexistence Proofs
//!
//! > Section 5.4 of RFC4035 under-specifies the algorithm for checking
//! > nonexistence proofs.  In particular, the algorithm as presented would
//! > allow a validator to interpret an NSEC or NSEC3 RR from an ancestor
//! > zone as proving the nonexistence of an RR in a child zone.
//!
//! > Ancestor delegation NSEC or NSEC3 RRs MUST NOT be used to assume
//! > nonexistence of any RRs below that zone cut, which include all RRs at
//! > that (original) owner name other than DS RRs, and all RRs below that
//! > owner name regardless of type.
//!
//! <https://datatracker.ietf.org/doc/html/rfc6840#section-4.1>
//!
//! A proxy server sits in front of the parent zone's authoritative server.
//! The proxy rewrites referral responses into NXDOMAIN and NODATA denials,
//! using the NSEC or NSEC3 RR at the delegation cut in the parent zone as
//! the denial proof.

use dns_test::{
    Error, FQDN, Implementation, Network, PEER, Resolver,
    client::{Client, DigOutput, DigSettings, DigStatus},
    name_server::NameServer,
    record::{Record, RecordType},
    zone_file::{Nsec, SignSettings},
};

#[test]
fn ancestor_nsec_denies_name_below_cut() -> Result<(), Error> {
    let output = ancestor_nsec_test(
        SignSettings::default().nsec(Nsec::_1),
        true,
        FQDN("forged.sub.testing.")?,
    )?;
    assert_eq!(output.status, DigStatus::SERVFAIL, "{output:?}");
    Ok(())
}

#[test]
fn ancestor_nsec_denies_rrset_at_cut() -> Result<(), Error> {
    let output = ancestor_nsec_test(
        SignSettings::default().nsec(Nsec::_1),
        true,
        FQDN("sub.testing.")?,
    )?;
    assert_eq!(output.status, DigStatus::SERVFAIL, "{output:?}");
    Ok(())
}

#[test]
fn ancestor_nsec3_denies_rrset_at_cut() -> Result<(), Error> {
    let output = ancestor_nsec_test(
        SignSettings::default().nsec(Nsec::_3 {
            iterations: 1,
            opt_out: false,
            salt: None,
        }),
        true,
        FQDN("sub.testing.")?,
    )?;
    assert_eq!(output.status, DigStatus::SERVFAIL, "{output:?}");
    Ok(())
}

#[test]
fn in_zone_nsec_denial_control() -> Result<(), Error> {
    let output = ancestor_nsec_test(
        SignSettings::default().nsec(Nsec::_1),
        false,
        FQDN("forged.sub.testing.")?,
    )?;
    assert_eq!(output.status, DigStatus::NXDOMAIN, "{output:?}");
    assert!(output.flags.authenticated_data, "{output:?}");
    Ok(())
}

#[test]
fn in_zone_nsec3_denial_control() -> Result<(), Error> {
    let output = ancestor_nsec_test(
        SignSettings::default().nsec(Nsec::_3 {
            iterations: 1,
            opt_out: false,
            salt: None,
        }),
        false,
        FQDN("forged.sub.testing.")?,
    )?;
    assert_eq!(output.status, DigStatus::NXDOMAIN, "{output:?}");
    assert!(output.flags.authenticated_data, "{output:?}");
    Ok(())
}

/// Builds a root zone delegating to a signed `testing.` zone that delegates to a signed
/// `sub.testing.` zone. If `forge` is true, a proxy server is interposed in front of the
/// `testing.` zone's server, forging denials for `query_name` with the NSEC or NSEC3 RR at the
/// zone cut; the response is expected to be rejected. Otherwise the query reaches the
/// `sub.testing.` zone, whose own denial proof is expected to validate.
fn ancestor_nsec_test(
    sign_settings: SignSettings,
    forge: bool,
    query_name: FQDN,
) -> Result<DigOutput, Error> {
    let network = Network::new()?;
    let cut = FQDN("sub.testing.")?;

    // The child zone is signed with its own keys, and the parent zone holds its DS record, so
    // the delegation is secure. Both nameservers have out-of-zone names, so that no glue
    // records are needed anywhere except in the root zone.
    let child_ns = NameServer::builder(PEER.clone(), cut.clone(), network.clone())
        .nameserver_fqdn(FQDN("ns2.")?)
        .build()?;
    let child_ns = child_ns.sign(sign_settings.clone())?;

    let mut parent_ns = NameServer::new(&PEER, FQDN::TEST_TLD, &network)?;
    parent_ns.add(Record::ns(cut.clone(), child_ns.fqdn().clone()));
    parent_ns.add(child_ns.ds().ksk.clone());
    let parent_ns = parent_ns.sign(sign_settings.clone())?;

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    if forge {
        let proxy_ns = NameServer::builder(
            Implementation::test_server(
                "forged_ancestor_nsec",
                vec![parent_ns.ipv4_addr().to_string(), cut.to_string()],
                "both",
            ),
            parent_ns.zone().clone(),
            network.clone(),
        )
        .nameserver_fqdn(FQDN("ns1.")?)
        .build()?;
        root_ns.add(Record::ns(proxy_ns.zone().clone(), proxy_ns.fqdn().clone()));
        root_ns.add(Record::a(proxy_ns.fqdn().clone(), proxy_ns.ipv4_addr()));
    } else {
        root_ns.add(Record::ns(
            parent_ns.zone().clone(),
            parent_ns.fqdn().clone(),
        ));
        root_ns.add(Record::a(parent_ns.fqdn().clone(), parent_ns.ipv4_addr()));
    }
    root_ns.add(parent_ns.ds().ksk.clone());
    root_ns.add(Record::a(child_ns.fqdn().clone(), child_ns.ipv4_addr()));

    let root_ns = root_ns.sign(SignSettings::default())?;
    let trust_anchor = root_ns.trust_anchor();
    let hint = root_ns.root_hint();

    let _root_ns = root_ns.start()?;
    let _parent_ns = parent_ns.start()?;
    let _child_ns = child_ns.start()?;

    let client = Client::new(&network)?;
    let resolver = Resolver::new(&network, hint)
        .trust_anchor(&trust_anchor)
        .start()?;
    let dig_settings = *DigSettings::default().recurse().dnssec().authentic_data();
    client.dig(
        dig_settings,
        resolver.ipv4_addr(),
        RecordType::A,
        &query_name,
    )
}

mod no_rrsig_dnskey;

use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use dns_test::{
    Error, FQDN, Implementation, Network, PEER, Resolver, TrustAnchor,
    client::{Client, DigOutput, DigSettings, DigStatus, ExtendedDnsError},
    name_server::{Graph, NameServer, Running, Sign},
    record::{A, DNSKEY, DNSKEYRData, DS, NSEC, RRSIG, Record, RecordType},
    zone_file::{Nsec, SignSettings, Signer},
};

#[test]
fn ds_unassigned_key_algo() -> Result<(), Error> {
    let output =
        malformed_ds_fixture(&FQDN::TEST_TLD.push_label("ds-unassigned-key-algo"), |ds| {
            ds.algorithm = 100
        })?;

    dbg!(&output);

    assert_eq!(output.status, DigStatus::NOERROR);
    assert!(!output.flags.authenticated_data);

    if dns_test::SUBJECT.is_unbound() {
        assert!(output.ede.is_empty());
    }

    Ok(())
}

#[test]
fn ds_reserved_key_algo() -> Result<(), Error> {
    let output = malformed_ds_fixture(&FQDN::TEST_TLD.push_label("ds-reserved-key-algo"), |ds| {
        ds.algorithm = 200
    })?;

    dbg!(&output);

    assert_eq!(output.status, DigStatus::NOERROR);
    assert!(!output.flags.authenticated_data);

    if dns_test::SUBJECT.is_unbound() {
        assert!(output.ede.is_empty());
    }

    Ok(())
}

// the key tag in the DS record does not match the key tag in the DNSKEY record
#[test]
fn ds_bad_tag() -> Result<(), Error> {
    let output = malformed_ds_fixture(&FQDN::TEST_TLD.push_label("ds-bad-tag"), |ds| {
        ds.key_tag = !ds.key_tag;
    })?;

    dbg!(&output);

    assert_eq!(output.status, DigStatus::SERVFAIL);

    if dns_test::SUBJECT.is_unbound() {
        assert!(output.ede.iter().eq([&ExtendedDnsError::DnssecBogus]));
    }

    Ok(())
}

// the algorithm field in the DS record does not match the algorithm field in the DNSKEY record
#[test]
fn ds_bad_key_algo() -> Result<(), Error> {
    let output = malformed_ds_fixture(&FQDN::TEST_TLD.push_label("ds-bad-key-algo"), |ds| {
        assert_eq!(13, ds.algorithm, "number below may need to change");
        ds.algorithm = 7;
    })?;

    dbg!(&output);

    assert_eq!(output.status, DigStatus::SERVFAIL);

    if dns_test::SUBJECT.is_unbound() {
        assert!(output.ede.iter().eq([&ExtendedDnsError::DnssecBogus]));
    }

    Ok(())
}

// the RRSIG covering the DNSKEYs generated using the KSK has been removed
// but there's an RRSIG covering the DNSKEYs generated using the ZSK
#[test]
fn no_rrsig_ksk() -> Result<(), Error> {
    let network = Network::new()?;
    let leaf_zone = FQDN::TEST_TLD.push_label("no-rrsig-ksk");
    let leaf_ns = NameServer::new(&PEER, leaf_zone.clone(), &network)?;

    let Graph {
        nameservers: _nameservers,
        root,
        trust_anchor,
    } = Graph::build(
        leaf_ns,
        Sign::AndAmend {
            settings: SignSettings::default(),
            mutate: &|zone, records| {
                if zone == &leaf_zone {
                    let mut ksk_tag = None;
                    let mut zsk_tag = None;
                    for record in records.iter() {
                        if let Record::DNSKEY(dnskey) = record {
                            if dnskey.is_key_signing_key() {
                                assert!(ksk_tag.is_none(), "more than one KSK");
                                ksk_tag = Some(dnskey.rdata.calculate_key_tag());
                            } else {
                                assert!(zsk_tag.is_none(), "more than one ZSK");
                                zsk_tag = Some(dnskey.rdata.calculate_key_tag());
                            }
                        }
                    }

                    let ksk_tag = ksk_tag.expect("did not find the KSK");
                    let mut did_remove = false;
                    for (index, record) in records.iter().enumerate() {
                        if let Record::RRSIG(rrsig) = record {
                            if rrsig.type_covered == RecordType::DNSKEY && rrsig.key_tag == ksk_tag
                            {
                                records.remove(index);
                                did_remove = true;
                                break;
                            }
                        }
                    }
                    assert!(
                        did_remove,
                        "did not find an RRSIG covering DNSKEY generated using the KSK"
                    );

                    // PRE-CONDITION there must be a RRSIG covering DNSKEY but generated using
                    // the ZSK
                    let zsk_tag = zsk_tag.expect("did not find the ZSK");
                    let mut found = false;
                    for record in records.iter() {
                        if let Record::RRSIG(rrsig) = record {
                            if rrsig.type_covered == RecordType::DNSKEY && rrsig.key_tag == zsk_tag
                            {
                                found = true;
                                break;
                            }
                        }
                    }
                    assert!(
                        found,
                        "did not find an RRSIG covering DNSKEY generated using the ZSK"
                    );
                }
            },
        },
    )?;

    let mut resolver = Resolver::new(&network, root);

    let supports_ede = dns_test::SUBJECT.is_unbound();
    if supports_ede {
        resolver.extended_dns_errors();
    }

    let resolver = resolver.trust_anchor(&trust_anchor.unwrap()).start()?;

    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().authentic_data();
    let output = client.dig(settings, resolver.ipv4_addr(), RecordType::NS, &leaf_zone)?;

    dbg!(&output);

    assert_eq!(output.status, DigStatus::SERVFAIL);

    if supports_ede {
        assert!(output.ede.iter().eq([&ExtendedDnsError::DnssecBogus]));
    }

    Ok(())
}

fn malformed_ds_fixture(
    leaf_zone: &FQDN,
    mutate: impl FnOnce(&mut DS),
) -> Result<DigOutput, Error> {
    let network = Network::new()?;
    let sign_settings = SignSettings::default();

    let peer = &PEER;
    let mut root_ns = NameServer::new(peer, FQDN::ROOT, &network)?;
    let mut tld_ns = NameServer::new(peer, FQDN::TEST_TLD, &network)?;
    let mut nameservers_ns = NameServer::new(peer, FQDN::TEST_DOMAIN, &network)?;
    let leaf_ns = NameServer::new(peer, leaf_zone.clone(), &network)?;

    root_ns.referral_nameserver(&tld_ns);
    tld_ns.referral_nameserver(&nameservers_ns);
    tld_ns.referral_nameserver(&leaf_ns);

    nameservers_ns.add(root_ns.a());
    nameservers_ns.add(tld_ns.a());

    let nameservers_ns = nameservers_ns.sign(sign_settings.clone())?;
    let leaf_ns = leaf_ns.sign(sign_settings.clone())?;

    tld_ns.add(nameservers_ns.ds().ksk.clone());
    let mut ds = leaf_ns.ds().ksk.clone();
    mutate(&mut ds);
    tld_ns.add(ds);

    let tld_ns = tld_ns.sign(sign_settings.clone())?;
    root_ns.add(tld_ns.ds().ksk.clone());

    let mut trust_anchor = TrustAnchor::empty();
    let root_ns = root_ns.sign(sign_settings)?;
    trust_anchor.add(root_ns.key_signing_key().clone());
    trust_anchor.add(root_ns.zone_signing_key().clone());

    let root_hint = root_ns.root_hint();
    let _root_ns = root_ns.start()?;
    let _tld_ns = tld_ns.start()?;
    let _nameservers_ns = nameservers_ns.start()?;
    let _leaf_ns = leaf_ns.start()?;

    let mut resolver = Resolver::new(&network, root_hint);
    if dns_test::SUBJECT.is_unbound() {
        resolver.extended_dns_errors();
    }
    let resolver = resolver.trust_anchor(&trust_anchor).start()?;

    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().authentic_data();

    client.dig(settings, resolver.ipv4_addr(), RecordType::SOA, leaf_zone)
}

#[test]
fn bogus_zone_plus_trust_anchor_dnskey() -> Result<(), Error> {
    let network = Network::new()?;
    let sign_settings = SignSettings::default();

    let leaf_zone = FQDN::TEST_TLD.push_label("domain");

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    let mut tld_ns = NameServer::new(&PEER, FQDN::TEST_TLD, &network)?;
    let mut nameservers_ns = NameServer::new(&PEER, FQDN::TEST_DOMAIN, &network)?;
    let victim_leaf_ns = NameServer::new(&PEER, leaf_zone.clone(), &network)?;
    let mut attacker_leaf_ns = NameServer::new(&PEER, leaf_zone.clone(), &network)?;

    root_ns.referral_nameserver(&tld_ns);
    tld_ns.referral_nameserver(&nameservers_ns);
    // Add NS and A records pointing to the attacker's name server. The attacker
    // could alternately interfere with network traffic without tampering with
    // these records in the parent zone.
    tld_ns.referral_nameserver(&attacker_leaf_ns);

    nameservers_ns.add(root_ns.a());
    nameservers_ns.add(tld_ns.a());

    let nameservers_ns = nameservers_ns.sign(sign_settings.clone())?;

    // We need to phase root zone key generation before root zone signing, so we
    // can copy the root zone public key into a child zone before generating
    // keys and signatures for the child zone, which produces records that are
    // needed before parent zone signing can happen.
    let root_signer = Signer::new(&root_ns.container, sign_settings.clone())?;
    let root_keys = root_signer.generate_keys(&FQDN::ROOT)?;

    // The victim signs the leaf zone, and the victim's DS record goes into the parent zone.
    let victim_signer = Signer::new(&victim_leaf_ns.container, sign_settings.clone())?;
    let victim_keys = victim_signer.generate_keys(&leaf_zone)?;
    let victim_leaf_zone = victim_signer.sign_zone(victim_leaf_ns.zone_file(), &victim_keys)?;
    // The victim's private keys are not used past this point.
    drop(victim_keys);
    drop(victim_leaf_ns);

    // The attacker adds a DNSKEY record to its zone that contains the root
    // zone's public key, and signs the zone with its own keys.
    let mut modified_trust_anchor_key = root_keys.ksk.public.clone().with_ttl(86400);
    modified_trust_anchor_key.zone = leaf_zone.clone();
    attacker_leaf_ns.add(modified_trust_anchor_key);
    println!("before signing:\n{}", attacker_leaf_ns.zone_file());
    let attacker_leaf_ns = attacker_leaf_ns.sign(sign_settings.clone())?;
    println!("after signing:\n{}", attacker_leaf_ns.signed_zone_file());

    tld_ns.add(nameservers_ns.ds().ksk.clone());
    // Note that the victim's DS record is signed by the TLD zone.
    tld_ns.add(victim_leaf_zone.ds().ksk.clone());

    let tld_ns = tld_ns.sign(sign_settings.clone())?;
    root_ns.add(tld_ns.ds().ksk.clone());

    let mut trust_anchor = TrustAnchor::empty();
    let root_ns = root_ns.sign_with_keys(sign_settings, &root_keys)?;
    trust_anchor.add(root_ns.key_signing_key().clone());

    let root_hint = root_ns.root_hint();
    let _root_ns = root_ns.start()?;
    let _tld_ns = tld_ns.start()?;
    let _nameservers_ns = nameservers_ns.start()?;
    let _leaf_ns = attacker_leaf_ns.start()?;

    let mut resolver = Resolver::new(&network, root_hint);
    if dns_test::SUBJECT.is_unbound() {
        resolver.extended_dns_errors();
    }
    let resolver = resolver.trust_anchor(&trust_anchor).start()?;

    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().authentic_data();

    let output = client.dig(settings, resolver.ipv4_addr(), RecordType::SOA, &leaf_zone)?;

    dbg!(&output);

    assert_eq!(output.status, DigStatus::SERVFAIL);

    if dns_test::SUBJECT.is_unbound() {
        assert!(output.ede.iter().eq(&[ExtendedDnsError::DnssecBogus]));
    }

    Ok(())
}

/// Copy the public key from a root zone DNSKEY record, and put it in another DNSKEY record at a
/// different name.
///
/// This DNSKEY RRset should be rejected as bogus, since it lacks any signatures. This is a
/// regression test for previous behavior of comparing DNSKEY public keys to trust anchors without
/// looking at the DNSKEY record's name.
#[test]
fn trust_anchor_dnskey_wrong_name() -> Result<(), Error> {
    let network = Network::new()?;

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    let mut tld_ns = NameServer::new(&PEER, FQDN::TEST_TLD, &network)?;
    let mut leaf_ns = NameServer::new(&PEER, FQDN::TEST_DOMAIN, &network)?;

    root_ns.referral_nameserver(&tld_ns);
    tld_ns.referral_nameserver(&leaf_ns);

    // Fake DS record. This ensures the delegation is treated as a secure delegation.
    tld_ns.add(DS {
        zone: FQDN::TEST_DOMAIN,
        ttl: 86400,
        key_tag: u16::MAX,
        algorithm: 8,
        digest_type: 2,
        digest: "0".repeat(64),
    });
    let tld_ns = tld_ns.sign(SignSettings::default())?;
    root_ns.add(tld_ns.ds().ksk.clone());
    let root_ns = root_ns.sign(SignSettings::default())?;

    leaf_ns.add(DNSKEY {
        zone: FQDN::TEST_DOMAIN,
        ttl: 86400,
        rdata: root_ns.key_signing_key().rdata.clone(),
    });
    leaf_ns.add(root_ns.a());
    leaf_ns.add(tld_ns.a());

    let trust_anchor = root_ns.trust_anchor();
    let root_hint = root_ns.root_hint();
    let _root_ns = root_ns.start()?;
    let _tld_ns = tld_ns.start()?;
    let _leaf_ns = leaf_ns.start()?;

    let mut resolver = Resolver::new(&network, root_hint);
    if dns_test::SUBJECT.is_unbound() {
        resolver.extended_dns_errors();
    }
    let resolver = resolver.trust_anchor(&trust_anchor).start()?;

    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().authentic_data();

    let output = client.dig(
        settings,
        resolver.ipv4_addr(),
        RecordType::DNSKEY,
        &FQDN::TEST_DOMAIN,
    )?;

    assert_eq!(output.status, DigStatus::SERVFAIL, "{output:?}");
    assert!(!output.flags.authenticated_data, "{output:?}");

    if dns_test::SUBJECT.is_unbound() {
        assert!(
            output.ede.iter().eq(&[ExtendedDnsError::DnssecBogus]),
            "{output:?}"
        );
    }

    Ok(())
}

#[test]
fn bogus_zone_plus_ds_covered_dnskey() -> Result<(), Error> {
    let network = Network::new()?;
    let sign_settings = SignSettings::default();

    let leaf_zone = FQDN::TEST_TLD.push_label("domain");

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    let mut tld_ns = NameServer::new(&PEER, FQDN::TEST_TLD, &network)?;
    let mut nameservers_ns = NameServer::new(&PEER, FQDN::TEST_DOMAIN, &network)?;
    let victim_leaf_ns = NameServer::new(&PEER, leaf_zone.clone(), &network)?;
    let mut attacker_leaf_ns = NameServer::new(&PEER, leaf_zone.clone(), &network)?;

    root_ns.referral_nameserver(&tld_ns);
    tld_ns.referral_nameserver(&nameservers_ns);
    // Add NS and A records pointing to the attacker's name server. The attacker
    // could alternately interfere with network traffic without tampering with
    // these records in the parent zone.
    tld_ns.referral_nameserver(&attacker_leaf_ns);

    nameservers_ns.add(root_ns.a());
    nameservers_ns.add(tld_ns.a());

    let nameservers_ns = nameservers_ns.sign(sign_settings.clone())?;

    // The victim signs the leaf zone, and the victim's DS record goes into the parent zone.
    let victim_signer = Signer::new(&victim_leaf_ns.container, sign_settings.clone())?;
    let victim_keys = victim_signer.generate_keys(&leaf_zone)?;
    let victim_leaf_zone = victim_signer.sign_zone(victim_leaf_ns.zone_file(), &victim_keys)?;
    let victim_ksk_dnskey = victim_keys.ksk.public.clone();
    // The victim's private keys are not used past this point.
    drop(victim_keys);
    drop(victim_leaf_ns);

    // The attacker adds a DNSKEY record copied from the victim to its zone, and
    // signs the zone with its own keys.
    attacker_leaf_ns.add(victim_ksk_dnskey.with_ttl(86400));
    println!("before signing:\n{}", attacker_leaf_ns.zone_file());
    let attacker_leaf_ns = attacker_leaf_ns.sign(sign_settings.clone())?;
    println!("after signing:\n{}", attacker_leaf_ns.signed_zone_file());

    tld_ns.add(nameservers_ns.ds().ksk.clone());
    // Note that the victim's DS record is signed by the TLD zone.
    tld_ns.add(victim_leaf_zone.ds().ksk.clone());

    let tld_ns = tld_ns.sign(sign_settings.clone())?;
    root_ns.add(tld_ns.ds().ksk.clone());

    let mut trust_anchor = TrustAnchor::empty();
    let root_ns = root_ns.sign(sign_settings)?;
    trust_anchor.add(root_ns.key_signing_key().clone());

    let root_hint = root_ns.root_hint();
    let _root_ns = root_ns.start()?;
    let _tld_ns = tld_ns.start()?;
    let _nameservers_ns = nameservers_ns.start()?;
    let _leaf_ns = attacker_leaf_ns.start()?;

    let mut resolver = Resolver::new(&network, root_hint);
    if dns_test::SUBJECT.is_unbound() {
        resolver.extended_dns_errors();
    }
    let resolver = resolver.trust_anchor(&trust_anchor).start()?;

    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().authentic_data();

    let output = client.dig(settings, resolver.ipv4_addr(), RecordType::SOA, &leaf_zone)?;

    dbg!(&output);

    assert_eq!(output.status, DigStatus::SERVFAIL);

    if dns_test::SUBJECT.is_unbound() {
        assert!(output.ede.iter().eq(&[ExtendedDnsError::DnssecBogus]));
    }

    Ok(())
}

/// This test checks what happens when a secure delegation using a DS record set exists, but the
/// child zone does not contain the corresponding DNSKEY records, and all DNSKEY records in the
/// child zone use unsupported signature algorithms. The child zone ought to be treated as bogus.
#[test]
fn bogus_delegation_dnskey_unsupported_algorithm() -> Result<(), Error> {
    let network = Network::new()?;
    let sign_settings = SignSettings::default();

    let leaf_zone = FQDN::TEST_TLD.push_label("domain");

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    let mut tld_ns = NameServer::new(&PEER, FQDN::TEST_TLD, &network)?;
    let mut nameservers_ns = NameServer::new(&PEER, FQDN::TEST_DOMAIN, &network)?;
    let mut leaf_ns = NameServer::new(&PEER, leaf_zone.clone(), &network)?;

    root_ns.referral_nameserver(&tld_ns);
    tld_ns.referral_nameserver(&nameservers_ns);
    tld_ns.referral_nameserver(&leaf_ns);

    nameservers_ns.add(root_ns.a());
    nameservers_ns.add(tld_ns.a());

    let nameservers_ns = nameservers_ns.sign(sign_settings.clone())?;

    // Add a DNSKEY record using an unsupported algorithm to the leaf zone.
    leaf_ns.add(DNSKEY {
        zone: leaf_zone.clone(),
        ttl: 86400,
        rdata: DNSKEYRData {
            flags: 257,
            protocol: 3,
            algorithm: 3,
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                .to_owned(),
        },
    });
    // Add some RRSIG records, to skip an early check for a non-empty DS RRset.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    leaf_ns.add(RRSIG {
        fqdn: leaf_zone.clone(),
        ttl: 86400,
        type_covered: RecordType::DNSKEY,
        algorithm: 3,
        labels: 2,
        key_tag: 0,
        original_ttl: 86400,
        signature_expiration: now + 3600 * 24,
        signature_inception: now - 3600,
        signer_name: leaf_zone.clone(),
        signature: "AAAAAAAAAAA=".to_owned(),
    });
    leaf_ns.add(RRSIG {
        fqdn: leaf_zone.clone(),
        ttl: 86400,
        type_covered: RecordType::SOA,
        algorithm: 3,
        labels: 2,
        key_tag: 0,
        original_ttl: 86400,
        signature_expiration: now + 3600 * 24,
        signature_inception: now - 3600,
        signer_name: leaf_zone.clone(),
        signature: "AAAAAAAAAAA=".to_owned(),
    });

    tld_ns.add(nameservers_ns.ds().ksk.clone());

    // Add a DS record to the parent zone, using a supported algorithm.
    tld_ns.add(DS {
        zone: leaf_zone.clone(),
        ttl: 86400,
        algorithm: 8,
        digest_type: 2,
        key_tag: 0,
        digest: "0".repeat(64),
    });

    let tld_ns = tld_ns.sign(sign_settings.clone())?;
    root_ns.add(tld_ns.ds().ksk.clone());

    let mut trust_anchor = TrustAnchor::empty();
    let root_ns = root_ns.sign(sign_settings)?;
    trust_anchor.add(root_ns.key_signing_key().clone());

    let root_hint = root_ns.root_hint();
    let _root_ns = root_ns.start()?;
    let _tld_ns = tld_ns.start()?;
    let _nameservers_ns = nameservers_ns.start()?;
    let _leaf_ns = leaf_ns.start()?;

    let mut resolver = Resolver::new(&network, root_hint);
    if dns_test::SUBJECT.is_unbound() {
        resolver.extended_dns_errors();
    }
    let resolver = resolver.trust_anchor(&trust_anchor).start()?;

    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().authentic_data();

    let output = client.dig(settings, resolver.ipv4_addr(), RecordType::SOA, &leaf_zone)?;

    dbg!(&output);

    assert_eq!(output.status, DigStatus::SERVFAIL);

    if dns_test::SUBJECT.is_unbound() {
        assert!(output.ede.iter().eq(&[ExtendedDnsError::DnssecBogus]));
    }

    Ok(())
}

#[test]
fn unauthenticated_nsec_wildcard_name() -> Result<(), Error> {
    let wildcard_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("*");
    let any_modified = AtomicBool::new(false);
    invalid_nsec_wildcard_no_data_test(&|zone, records| {
        if *zone != FQDN::TEST_DOMAIN {
            return;
        }
        for rrsig in records.iter_mut().filter_map(Record::as_rrsig_mut) {
            if rrsig.fqdn == wildcard_fqdn && rrsig.type_covered == RecordType::NSEC {
                rrsig.signature = "AAAA".to_owned();
                any_modified.store(true, Ordering::SeqCst);
            }
        }
    })?;
    assert!(any_modified.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn unauthenticated_nsec_covering_qname() -> Result<(), Error> {
    let zero_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("0");
    let any_modified = AtomicBool::new(false);
    invalid_nsec_wildcard_no_data_test(&|zone, records| {
        if *zone != FQDN::TEST_DOMAIN {
            return;
        }
        for rrsig in records.iter_mut().filter_map(Record::as_rrsig_mut) {
            if rrsig.fqdn == zero_fqdn && rrsig.type_covered == RecordType::NSEC {
                rrsig.signature = "AAAA".to_owned();
                any_modified.store(true, Ordering::SeqCst);
            }
        }
    })?;
    assert!(any_modified.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn missing_nsec_wildcard_name() -> Result<(), Error> {
    let wildcard_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("*");
    let any_modified = AtomicBool::new(false);
    invalid_nsec_wildcard_no_data_test(&|zone, records| {
        if *zone != FQDN::TEST_DOMAIN {
            return;
        }
        records.retain(|record| match record {
            Record::NSEC(NSEC { fqdn, .. }) if *fqdn == wildcard_fqdn => {
                any_modified.store(true, Ordering::SeqCst);
                false
            }
            Record::RRSIG(RRSIG {
                fqdn, type_covered, ..
            }) if *fqdn == wildcard_fqdn && *type_covered == RecordType::NSEC => {
                any_modified.store(true, Ordering::SeqCst);
                false
            }
            _ => true,
        });
    })?;
    assert!(any_modified.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn missing_nsec_covering_qname() -> Result<(), Error> {
    let zero_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("0");
    let any_modified = AtomicBool::new(false);
    invalid_nsec_wildcard_no_data_test(&|zone, records| {
        if *zone != FQDN::TEST_DOMAIN {
            return;
        }
        records.retain(|record| match record {
            Record::NSEC(NSEC { fqdn, .. }) if *fqdn == zero_fqdn => {
                any_modified.store(true, Ordering::SeqCst);
                false
            }
            Record::RRSIG(RRSIG {
                fqdn, type_covered, ..
            }) if *fqdn == zero_fqdn && *type_covered == RecordType::NSEC => {
                any_modified.store(true, Ordering::SeqCst);
                false
            }
            _ => true,
        });
    })?;
    assert!(any_modified.load(Ordering::SeqCst));
    Ok(())
}

/// This makes a query that gets a wildcard no data response, with invalid DNSSEC records.
fn invalid_nsec_wildcard_no_data_test(
    mutate: &dyn Fn(&FQDN, &mut Vec<Record>),
) -> Result<(), Error> {
    let needle_fqdn = FQDN::EXAMPLE_SUBDOMAIN
        .push_label("a")
        .push_label("b")
        .push_label("c")
        .push_label("d");
    let wildcard_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("*");
    let zero_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("0");
    let network = Network::new()?;

    let mut leaf_ns = NameServer::new(&PEER, FQDN::TEST_DOMAIN, &network)?;
    leaf_ns.add(Record::a(wildcard_fqdn.clone(), Ipv4Addr::new(1, 2, 3, 4)));
    // This name ensures the NSEC records matching the wildcard and covering the query are
    // different.
    leaf_ns.add(Record::a(zero_fqdn.clone(), Ipv4Addr::LOCALHOST));

    let Graph {
        nameservers: _nameservers,
        root,
        trust_anchor,
    } = Graph::build(
        leaf_ns,
        Sign::AndAmend {
            settings: SignSettings::default().nsec(Nsec::_1),
            mutate,
        },
    )?;
    let trust_anchor = trust_anchor.unwrap();
    let resolver = Resolver::new(&network, root)
        .trust_anchor(&trust_anchor)
        .start()?;
    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().dnssec().authentic_data();

    let output = client.dig(
        settings,
        resolver.ipv4_addr(),
        RecordType::CAA,
        &needle_fqdn,
    )?;

    println!("{}", resolver.logs()?);
    assert_eq!(output.status, DigStatus::SERVFAIL);
    assert!(!output.flags.authenticated_data);

    Ok(())
}

#[test]
fn unauthenticated_nsec_wildcard_expanded_response() -> Result<(), Error> {
    let wildcard_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("*");
    let any_modified = AtomicBool::new(false);
    invalid_nsec_wildcard_expanded_test(&|zone, records| {
        if *zone != FQDN::TEST_DOMAIN {
            return;
        }
        for rrsig in records.iter_mut().filter_map(Record::as_rrsig_mut) {
            if rrsig.fqdn == wildcard_fqdn && rrsig.type_covered == RecordType::NSEC {
                rrsig.signature = "AAAA".to_string();
                any_modified.store(true, Ordering::SeqCst);
            }
        }
    })?;
    assert!(any_modified.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn missing_nsec_wildcard_expanded_response() -> Result<(), Error> {
    let wildcard_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("*");
    let any_modified = AtomicBool::new(false);
    invalid_nsec_wildcard_expanded_test(&|zone, records| {
        if *zone != FQDN::TEST_DOMAIN {
            return;
        }
        records.retain(|record| match record {
            Record::NSEC(NSEC { fqdn, .. }) if *fqdn == wildcard_fqdn => {
                any_modified.store(true, Ordering::SeqCst);
                false
            }
            Record::RRSIG(RRSIG {
                fqdn, type_covered, ..
            }) if *fqdn == wildcard_fqdn && *type_covered == RecordType::NSEC => {
                any_modified.store(true, Ordering::SeqCst);
                false
            }
            _ => true,
        });
    })?;
    assert!(any_modified.load(Ordering::SeqCst));
    Ok(())
}

/// This makes a query that gets a positive response expanded from a wildcard, with invalid DNSSEC records.
fn invalid_nsec_wildcard_expanded_test(
    mutate: &dyn Fn(&FQDN, &mut Vec<Record>),
) -> Result<(), Error> {
    let needle_fqdn = FQDN::EXAMPLE_SUBDOMAIN
        .push_label("a")
        .push_label("b")
        .push_label("c")
        .push_label("d");
    let wildcard_fqdn = FQDN::EXAMPLE_SUBDOMAIN.push_label("*");
    let network = Network::new()?;

    let mut leaf_ns = NameServer::new(&PEER, FQDN::TEST_DOMAIN, &network)?;
    leaf_ns.add(Record::a(wildcard_fqdn.clone(), Ipv4Addr::new(1, 2, 3, 4)));

    let Graph {
        nameservers: _nameservers,
        root,
        trust_anchor,
    } = Graph::build(
        leaf_ns,
        Sign::AndAmend {
            settings: SignSettings::default().nsec(Nsec::_1),
            mutate,
        },
    )?;
    let trust_anchor = trust_anchor.unwrap();
    let resolver = Resolver::new(&network, root)
        .trust_anchor(&trust_anchor)
        .start()?;
    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().dnssec().authentic_data();

    let output = client.dig(
        settings,
        resolver.ipv4_addr(),
        RecordType::CAA,
        &needle_fqdn,
    )?;

    assert_eq!(output.status, DigStatus::SERVFAIL);
    assert!(!output.flags.authenticated_data);

    Ok(())
}

/// This test uses an authoritative server that returns positive responses for the wrong RRset in
/// response to specific queries.
#[test]
fn wrong_rrset_nsec() -> Result<(), Error> {
    // Use NSEC instead of NSEC3 to simplify manual assembly of negative responses.
    let sign_settings = SignSettings::default().nsec(Nsec::_1);
    let leaf_name = FQDN::TEST_TLD.push_label("leaf");

    let (network, _nameservers, resolver) = setup_wrong_rrset(sign_settings)?;

    let client = Client::new(&network)?;
    let dig_settings = *DigSettings::default().recurse().dnssec().timeout(10);

    // This will get a response containing "other.leaf.testing. A 192.168.5.5". Validation should
    // fail because the record's name doesn't match the query name.
    let response = client.dig(
        dig_settings,
        resolver.ipv4_addr(),
        RecordType::A,
        &leaf_name.push_label("www"),
    )?;
    assert_eq!(response.status, DigStatus::SERVFAIL, "{response:?}");
    if dns_test::SUBJECT.is_unbound() {
        assert!(
            response.ede_messages.iter().any(|(ede, message)| {
                *ede == ExtendedDnsError::RrsigsMissing
                    && message.as_deref().is_some_and(|msg| {
                        msg.contains("validation failure <www.leaf.testing. A IN>: no signatures")
                    })
            }),
            "missing expected EDE message: {response:?}"
        );
    }

    // This will get a response containing "www.leaf.testing. A 192.168.1.1". Validation should fail
    // because the record's type doesn't match the query type.
    let response = client.dig(
        dig_settings,
        resolver.ipv4_addr(),
        RecordType::AAAA,
        &leaf_name.push_label("www"),
    )?;
    assert_eq!(response.status, DigStatus::SERVFAIL, "{response:?}");
    if dns_test::SUBJECT.is_unbound() {
        assert!(
            response.ede_messages.iter().any(|(ede, message)| {
                *ede == ExtendedDnsError::RrsigsMissing
                    && message.as_deref().is_some_and(|msg| {
                        msg.contains(
                            "validation failure <www.leaf.testing. AAAA IN>: no signatures",
                        )
                    })
            }),
            "missing expected EDE message: {response:?}"
        );
    }

    // This response contains both the wrong RRset in the answer section, and an NSEC record in the
    // authority section.
    let response = client.dig(
        dig_settings,
        resolver.ipv4_addr(),
        RecordType::A,
        &leaf_name.push_label("www2"),
    )?;
    assert_eq!(response.status, DigStatus::SERVFAIL, "{response:?}");
    if dns_test::SUBJECT.is_unbound() {
        assert!(
            response.ede_messages.iter().any(|(ede, message)| {
                *ede == ExtendedDnsError::DnssecBogus
                    && message.as_deref().is_some_and(|msg| {
                        msg.contains(
                            "validation failure <www2.leaf.testing. A IN>: nodata proof failed",
                        )
                    })
            }),
            "missing expected EDE message: {response:?}"
        );
    }

    Ok(())
}

#[test]
fn wrong_rrset_nsec3() -> Result<(), Error> {
    let sign_settings = SignSettings::default().nsec(Nsec::_3 {
        iterations: 1,
        opt_out: false,
        salt: None,
    });
    let leaf_name = FQDN::TEST_TLD.push_label("leaf");

    let (network, _nameservers, resolver) = setup_wrong_rrset(sign_settings)?;

    let client = Client::new(&network)?;
    let dig_settings = *DigSettings::default().recurse().dnssec().timeout(10);

    // This response contains both the wrong RRset in the answer section, and an NSEC3 record in the
    // authority section.
    let response = client.dig(
        dig_settings,
        resolver.ipv4_addr(),
        RecordType::A,
        &leaf_name.push_label("www2"),
    )?;
    assert_eq!(response.status, DigStatus::SERVFAIL, "{response:?}");
    if dns_test::SUBJECT.is_unbound() {
        assert!(
            response.ede_messages.iter().any(|(ede, message)| {
                *ede == ExtendedDnsError::DnssecBogus
                    && message.as_deref().is_some_and(|msg| {
                        msg.contains(
                            "validation failure <www2.leaf.testing. A IN>: nodata proof failed",
                        )
                    })
            }),
            "missing expected EDE message: {response:?}"
        );
    }

    Ok(())
}

#[test]
fn wrong_rrset_ds() -> Result<(), Error> {
    let sign_settings = SignSettings::default().nsec(Nsec::_1);
    let leaf_name = FQDN::TEST_TLD.push_label("leaf");
    let child_name = leaf_name.push_label("child");

    let (network, _nameservers, resolver) = setup_wrong_rrset(sign_settings)?;

    let client = Client::new(&network)?;
    let dig_settings = *DigSettings::default().recurse().dnssec().timeout(10);

    // Requests for a referral will get no DNSSEC records, and requests for the DS record itself
    // will get a different RRset.
    let response = client.dig(
        dig_settings,
        resolver.ipv4_addr(),
        RecordType::SOA,
        &child_name,
    )?;
    assert_eq!(response.status, DigStatus::SERVFAIL, "{response:?}");
    if dns_test::SUBJECT.is_unbound() {
        assert!(response.ede_messages.iter().any(|(ede, message)| {
            *ede == ExtendedDnsError::NsecMissing
                && message.as_deref().is_some_and(|msg| {
                    msg.contains("no DNSSEC records")
                        && msg.contains("for DS child.leaf.testing. while building chain of trust")
                })
        }));
    }

    Ok(())
}

fn setup_wrong_rrset(
    sign_settings: SignSettings,
) -> Result<(Network, Vec<NameServer<Running>>, Resolver), Error> {
    let network = Network::new()?;

    let nameservers_ns =
        NameServer::new(&PEER, FQDN::TEST_DOMAIN, &network)?.sign(sign_settings.clone())?;

    let leaf_name = FQDN::TEST_TLD.push_label("leaf");
    let child_name = leaf_name.push_label("child");

    let child_ns = NameServer::new(&PEER, child_name.clone(), &network)?;
    let mut leaf_ns = NameServer::new(
        &Implementation::test_server("wrong_rrset", Vec::new(), "both"),
        leaf_name.clone(),
        &network,
    )?;
    leaf_ns.add(A {
        fqdn: leaf_name.push_label("www"),
        ttl: 86400,
        ipv4_addr: Ipv4Addr::new(192, 168, 1, 1),
    });
    leaf_ns.add(A {
        fqdn: leaf_name.push_label("www2"),
        ttl: 86400,
        ipv4_addr: Ipv4Addr::new(192, 168, 2, 2),
    });
    leaf_ns.add(A {
        fqdn: leaf_name.push_label("other"),
        ttl: 86400,
        ipv4_addr: Ipv4Addr::new(192, 168, 5, 5),
    });
    leaf_ns.referral_nameserver(&child_ns);
    leaf_ns.add(DS {
        zone: child_name,
        ttl: 86400,
        key_tag: u16::MAX,
        algorithm: 8,
        digest_type: 2,
        digest: "0".repeat(64),
    });
    let leaf_ns = leaf_ns.sign(sign_settings.clone())?;

    let mut tld_ns = NameServer::new(&PEER, FQDN::TEST_TLD, &network)?;
    tld_ns.referral_nameserver(&nameservers_ns);
    tld_ns.add(nameservers_ns.ds().ksk.clone());
    tld_ns.referral_nameserver(&leaf_ns);
    tld_ns.add(leaf_ns.ds().ksk.clone());
    let tld_ns = tld_ns.sign(sign_settings.clone())?;

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    root_ns.referral_nameserver(&tld_ns);
    root_ns.add(tld_ns.ds().ksk.clone());
    let root_ns = root_ns.sign(sign_settings)?;

    let root_hint = root_ns.root_hint();
    let trust_anchor = root_ns.trust_anchor();

    let nameservers_ns = nameservers_ns.start()?;
    let leaf_ns = leaf_ns.start()?;
    let tld_ns = tld_ns.start()?;
    let root_ns = root_ns.start()?;
    let child_ns = child_ns.start()?;

    let mut resolver_settings = Resolver::new(&network, root_hint);
    resolver_settings.trust_anchor(&trust_anchor);
    if dns_test::SUBJECT.is_unbound() {
        resolver_settings.extended_dns_errors();
    }
    let resolver = resolver_settings.start()?;

    Ok((
        network,
        vec![nameservers_ns, leaf_ns, tld_ns, root_ns, child_ns],
        resolver,
    ))
}

/// This is a regression test for how secure/bogus NSEC/NSEC3 records were handled.
///
/// Previously, NSEC and NSEC3 records were passed to verify_nsec()/verify_nsec3() if at least one
/// record in the authority section with the same name passed signature validation. This is
/// obviously incorrect, because what we care about is whether the NSEC/NSEC3 record passed
/// signature validation. Only the NSEC case is tested here.
///
/// This test uses a server that sends crafted bogus responses exploiting this difference, and
/// checks whether resolvers correctly reject them. The victim zone contains A records at both a
/// wildcard name and a regular name. We send a query for the regular name, and the server
/// constructs a response claiming only the record at the wildcard name exists, doing wildcard
/// expanson on that record. A tampered NSEC record is included in the response, which will fail
/// signature validation.
///
/// Zone:
///
/// ```text
/// hickory-dns.testing. SOA ...
/// hickory-dns.testing. NS ...
/// hickory-dns.testing. NSEC *.hickory-dns.testing. NS SOA RRSIG NSEC DNSKEY
/// hickory-dns.testing. DNSKEY ...
/// hickory-dns.testing. RRSIG SOA ...
/// hickory-dns.testing. RRSIG NS ...
/// hickory-dns.testing. RRSIG NSEC ...
/// hickory-dns.testing. RRSIG DNSKEY ...
/// *.hickory-dns.testing. A 192.168.1.1
/// *.hickory-dns.testing. NSEC www.hickory-dns.testing. A RRSIG NSEC
/// *.hickory-dns.testing. RRSIG A ...
/// *.hickory-dns.testing. RRSIG NSEC ...
/// www.hickory-dns.testing. A 192.168.2.2
/// www.hickory-dns.testing. NSEC hickory-dns.testing. A RRSIG NSEC
/// www.hickory-dns.testing. RRSIG A ...
/// www.hickory-dns.testing. RRSIG NSEC ...
/// ```
///
/// Forged response:
///
/// ```text
/// ;; QUESTION SECTION:
/// ; subdomain.www.hickory-dns.testing. IN A
///
/// ;; ANSWER SECTION
/// subdomain.www.hickory-dns.testing. IN A 192.168.1.1
/// subdomain.www.hickory-dns.testing. IN RRSIG A 13 2 86400 (expiration) (inception) (tag) hickory-dns.testing. (signature)
/// ; Note that labels=2 indicates this RRSIG record was expanded from the
/// ; *.hickory-dns.testing. RRSIG record.
///
/// ;; AUTHORITY SECTION
/// *.hickory-dns.testing. IN NSEC z.hickory-dns.testing. A RRSIG NSEC
/// ; This is modified to prove that subdomain.www.hickory-dns.testing. does not exist.
/// *.hickory-dns.testing. IN RRSIG NSEC 13 2 86400 (expiration) (inception) (tag) hickory-dns.testing. (signature)
/// ; The signature is unmodified, so it will not validate.
/// *.hickory-dns.testing. IN A 192.168.1.1
/// *.hickory-dns.testing. IN RRSIG A 13 2 86400 (expiration) (inception) (tag) hickory-dns.testing. (signature)
/// ; This is included to trigger the condition that some record with the same
/// ; name passed signature validation.
/// ```
#[test]
fn invalid_wildcard_expansion_bogus_nsec_same_name() -> Result<(), Error> {
    let network = Network::new()?;
    let sign_settings = SignSettings::default().nsec(Nsec::_1);

    let mut leaf_ns = NameServer::new(
        &Implementation::test_server(
            "bogus_wildcard_expansion_nsec_same_name_condition",
            Vec::new(),
            "both",
        ),
        FQDN::TEST_DOMAIN,
        &network,
    )?;
    leaf_ns.add(A {
        fqdn: FQDN::TEST_DOMAIN.push_label("*"),
        ttl: 86400,
        ipv4_addr: Ipv4Addr::new(192, 168, 1, 1),
    });
    leaf_ns.add(A {
        fqdn: FQDN::TEST_DOMAIN.push_label("www"),
        ttl: 86400,
        ipv4_addr: Ipv4Addr::new(192, 168, 2, 2),
    });
    let leaf_ns = leaf_ns.sign(sign_settings.clone())?;

    let mut tld_ns = NameServer::new(&PEER, FQDN::TEST_TLD, &network)?;
    tld_ns.referral_nameserver(&leaf_ns);
    tld_ns.add(leaf_ns.ds().ksk.clone());
    let tld_ns = tld_ns.sign(sign_settings.clone())?;

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    root_ns.referral_nameserver(&tld_ns);
    root_ns.add(tld_ns.ds().ksk.clone());
    let root_ns = root_ns.sign(sign_settings.clone())?;
    let root_hint = root_ns.root_hint();
    let trust_anchor = root_ns.trust_anchor();

    let _leaf_ns = leaf_ns.start()?;
    let _tld_ns = tld_ns.start()?;
    let _root_ns = root_ns.start()?;

    let resolver = Resolver::new(&network, root_hint)
        .trust_anchor(&trust_anchor)
        .start()?;
    let client = Client::new(&network)?;
    let dig_settings = *DigSettings::default().recurse().dnssec();

    let response = client.dig(
        dig_settings,
        resolver.ipv4_addr(),
        RecordType::A,
        &FQDN::TEST_DOMAIN.push_label("www").push_label("subdomain"),
    )?;

    assert_eq!(response.status, DigStatus::SERVFAIL);

    Ok(())
}

/// This test is a regression test for a failure to check that the names of DS and DNSKEY records
/// match.
///
/// In this scenario, a network attacker produces their own keypair, signs their own version of the
/// victim's zone using that key, and produces a crafted DS record. The crafted DS records uses the
/// victim zone's name in the digest value, but uses the attacker zone's name as the owner of the DS
/// record. This DS record is included in the DS RRset for a zone the attacker controls, and served
/// by the parent zone. When a resolver requests the DS RRset for the victim zone, the attacker
/// substitutes a response containing both the victim zone's DS RRset and the DS RRset for its own
/// zone, with the parent zone's signatures over each RRset as well. The missing check for name
/// equality between DS and DNSKEY records means that the extra DS record with the wrong name will
/// be used to trust the attacker's DNSKEY RRset, and thus enable the attacker to get subsequent
/// forged responses validated.
#[test]
fn ds_wrong_name() -> Result<(), Error> {
    let network = Network::new()?;
    let sign_settings = SignSettings::default();

    let victim_zone = FQDN::TEST_DOMAIN;
    let attacker_zone = FQDN::TEST_TLD.push_label("attacker");

    // Generate the victim's keypair. We will only use their DS record, since all other queries will
    // be intercepted before reaching their honest nameserver.
    let victim_honest_ns = NameServer::new(&PEER, victim_zone.clone(), &network)?;
    let victim_honest_ns = victim_honest_ns.sign(sign_settings.clone())?;
    let victim_honest_ds = victim_honest_ns.ds().ksk.clone();
    drop(victim_honest_ns);

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    let mut tld_ns = NameServer::new(
        &Implementation::test_server("ds_wrong_name", vec![], "both"),
        FQDN::TEST_TLD,
        &network,
    )?;
    let mut victim_dishonest_ns = NameServer::new(&PEER, victim_zone.clone(), &network)?;

    root_ns.referral_nameserver(&tld_ns);
    tld_ns.referral_nameserver(&victim_dishonest_ns);

    victim_dishonest_ns.add(A {
        fqdn: victim_zone.clone(),
        ttl: 86400,
        ipv4_addr: Ipv4Addr::new(192, 168, 1, 1),
    });
    let victim_dishonest_ns = victim_dishonest_ns.sign(sign_settings.clone())?;
    let victim_dishonest_ds = victim_dishonest_ns.ds().ksk.clone();

    // Attacker adds their crafted DS record for their own zone.
    let crafted_ds = DS {
        zone: attacker_zone.clone(),
        ..victim_dishonest_ds
    };
    tld_ns.add(crafted_ds);
    // Victim DS record is in the parent zone as well.
    tld_ns.add(victim_honest_ds);

    let tld_ns = tld_ns.sign(sign_settings.clone())?;
    root_ns.add(tld_ns.ds().ksk.clone());
    let root_ns = root_ns.sign(sign_settings.clone())?;
    let trust_anchor = root_ns.trust_anchor();
    let root_hint = root_ns.root_hint();

    let _root_ns = root_ns.start()?;
    let _tld_ns = tld_ns.start()?;
    let _victim_dishonest_ns = victim_dishonest_ns.start()?;

    let mut resolver = Resolver::new(&network, root_hint);
    if dns_test::SUBJECT.is_unbound() {
        resolver.extended_dns_errors();
    }
    let resolver = resolver.trust_anchor(&trust_anchor).start()?;
    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse().authentic_data();

    let output = client.dig(settings, resolver.ipv4_addr(), RecordType::A, &victim_zone)?;
    assert_eq!(output.status, DigStatus::SERVFAIL, "{output:?}");

    Ok(())
}

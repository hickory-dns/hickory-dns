//! This example provides a testbed for experimenting with interactions between DNSSEC and CNAME
//! aliases.

use std::{net::Ipv4Addr, sync::mpsc};

use dns_test::{
    Error, FQDN, Network, PEER, Resolver,
    client::Client,
    name_server::NameServer,
    record::{A, CNAME},
    zone_file::{Nsec, SignSettings},
};

fn main() -> Result<(), Error> {
    let network = Network::new()?;

    let mut target_nsec_ns =
        NameServer::builder(PEER.clone(), FQDN("target-nsec.example.")?, network.clone())
            .nameserver_fqdn(FQDN("ns1.example.")?)
            .rname_fqdn(FQDN("root.ns1.example.")?)
            .build()?;
    target_nsec_ns.add(A {
        fqdn: FQDN("a.b.target-nsec.example.")?,
        ttl: TTL,
        ipv4_addr: Ipv4Addr::new(10, 0, 0, 1),
    });
    target_nsec_ns.add(A {
        fqdn: FQDN("*.w.target-nsec.example.")?,
        ttl: TTL,
        ipv4_addr: Ipv4Addr::new(10, 0, 0, 1),
    });
    let target_nsec_ns = target_nsec_ns.sign(SignSettings::default().nsec(Nsec::_1))?;

    let mut target_nsec3_ns = NameServer::builder(
        PEER.clone(),
        FQDN("target-nsec3.example.")?,
        network.clone(),
    )
    .nameserver_fqdn(FQDN("ns2.example.")?)
    .rname_fqdn(FQDN("root.ns2.example.")?)
    .build()?;
    target_nsec3_ns.add(A {
        fqdn: FQDN("a.b.target-nsec3.example.")?,
        ttl: TTL,
        ipv4_addr: Ipv4Addr::new(10, 0, 0, 1),
    });
    target_nsec3_ns.add(A {
        fqdn: FQDN("*.w.target-nsec3.example.")?,
        ttl: TTL,
        ipv4_addr: Ipv4Addr::new(10, 0, 0, 1),
    });
    let target_nsec3_ns = target_nsec3_ns.sign(SignSettings::default().nsec(Nsec::_3 {
        iterations: 0,
        opt_out: false,
        salt: None,
    }))?;

    let mut alias_nsec_ns =
        NameServer::builder(PEER.clone(), FQDN("alias-nsec.example.")?, network.clone())
            .nameserver_fqdn(FQDN("ns3.example.")?)
            .rname_fqdn(FQDN("root.ns3.example.")?)
            .build()?;
    for (alias, target) in [
        (
            "exists.to-nsec.alias-nsec.example.",
            "a.b.target-nsec.example.",
        ),
        ("nx.to-nsec.alias-nsec.example.", "x.y.target-nsec.example."),
        (
            "wildcard.to-nsec.alias-nsec.example.",
            "w.w.target-nsec.example.",
        ),
        (
            "*.exists.wildcards.to-nsec.alias-nsec.example.",
            "a.b.target-nsec.example.",
        ),
        (
            "*.nx.wildcards.to-nsec.alias-nsec.example.",
            "x.y.target-nsec.example.",
        ),
        (
            "*.wildcard.wildcards.to-nsec.alias-nsec.example.",
            "w.w.target-nsec.example.",
        ),
        (
            "exists.to-nsec3.alias-nsec.example.",
            "a.b.target-nsec3.example.",
        ),
        (
            "nx.to-nsec3.alias-nsec.example.",
            "x.y.target-nsec3.example.",
        ),
        (
            "wildcard.to-nsec3.alias-nsec.example.",
            "w.w.target-nsec3.example.",
        ),
        (
            "*.exists.wildcards.to-nsec3.alias-nsec.example.",
            "a.b.target-nsec3.example.",
        ),
        (
            "*.nx.wildcards.to-nsec3.alias-nsec.example.",
            "x.y.target-nsec3.example.",
        ),
        (
            "*.wildcard.wildcards.to-nsec3.alias-nsec.example.",
            "w.w.target-nsec3.example.",
        ),
    ] {
        alias_nsec_ns.add(CNAME {
            fqdn: FQDN(alias)?,
            ttl: TTL,
            target: FQDN(target)?,
        });
    }
    let alias_nsec_ns = alias_nsec_ns.sign(SignSettings::default().nsec(Nsec::_1))?;

    let mut alias_nsec3_ns =
        NameServer::builder(PEER.clone(), FQDN("alias-nsec3.example.")?, network.clone())
            .nameserver_fqdn(FQDN("ns4.example.")?)
            .rname_fqdn(FQDN("root.ns4.example.")?)
            .build()?;
    for (alias, target) in [
        (
            "exists.to-nsec.alias-nsec3.example.",
            "a.b.target-nsec.example.",
        ),
        (
            "nx.to-nsec.alias-nsec3.example.",
            "x.y.target-nsec.example.",
        ),
        (
            "wildcard.to-nsec.alias-nsec3.example.",
            "w.w.target-nsec.example.",
        ),
        (
            "*.exists.wildcards.to-nsec.alias-nsec3.example.",
            "a.b.target-nsec.example.",
        ),
        (
            "*.nx.wildcards.to-nsec.alias-nsec3.example.",
            "x.y.target-nsec.example.",
        ),
        (
            "*.wildcard.wildcards.to-nsec.alias-nsec3.example.",
            "w.w.target-nsec.example.",
        ),
        (
            "exists.to-nsec3.alias-nsec3.example.",
            "a.b.target-nsec3.example.",
        ),
        (
            "nx.to-nsec3.alias-nsec3.example.",
            "x.y.target-nsec3.example.",
        ),
        (
            "wildcard.to-nsec3.alias-nsec3.example.",
            "w.w.target-nsec3.example.",
        ),
        (
            "*.exists.wildcards.to-nsec3.alias-nsec3.example.",
            "a.b.target-nsec3.example.",
        ),
        (
            "*.nx.wildcards.to-nsec3.alias-nsec3.example.",
            "x.y.target-nsec3.example.",
        ),
        (
            "*.wildcard.wildcards.to-nsec3.alias-nsec3.example.",
            "w.w.target-nsec3.example.",
        ),
    ] {
        alias_nsec3_ns.add(CNAME {
            fqdn: FQDN(alias)?,
            ttl: TTL,
            target: FQDN(target)?,
        });
    }
    let alias_nsec3_ns = alias_nsec3_ns.sign(SignSettings::default().nsec(Nsec::_3 {
        iterations: 0,
        opt_out: false,
        salt: None,
    }))?;

    let mut tld_ns = NameServer::builder(PEER.clone(), FQDN("example.")?, network.clone())
        .nameserver_fqdn(FQDN("ns0.example.")?)
        .rname_fqdn(FQDN("root.ns0.example.")?)
        .build()?;
    tld_ns.referral_nameserver(&target_nsec_ns);
    tld_ns.add(target_nsec_ns.ds().ksk.clone());
    tld_ns.referral_nameserver(&target_nsec3_ns);
    tld_ns.add(target_nsec3_ns.ds().ksk.clone());
    tld_ns.referral_nameserver(&alias_nsec_ns);
    tld_ns.add(alias_nsec_ns.ds().ksk.clone());
    tld_ns.referral_nameserver(&alias_nsec3_ns);
    tld_ns.add(alias_nsec3_ns.ds().ksk.clone());
    let tld_ns = tld_ns.sign(SignSettings::default())?;

    let mut root_ns = NameServer::new(&PEER, FQDN::ROOT, &network)?;
    root_ns.referral_nameserver(&tld_ns);
    root_ns.add(tld_ns.ds().ksk.clone());
    let root_ns = root_ns.sign(SignSettings::default())?;
    let root_hint = root_ns.root_hint();
    let trust_anchor = root_ns.trust_anchor();

    for ns in [
        &target_nsec_ns,
        &target_nsec3_ns,
        &alias_nsec_ns,
        &alias_nsec3_ns,
    ] {
        println!("Zone file for {}:", ns.zone());
        println!("{}", ns.signed_zone_file());
        println!();
    }

    let target_nsec_ns = target_nsec_ns.start()?;
    let target_nsec3_ns = target_nsec3_ns.start()?;
    let alias_nsec_ns = alias_nsec_ns.start()?;
    let alias_nsec3_ns = alias_nsec3_ns.start()?;
    let tld_ns = tld_ns.start()?;
    let root_ns = root_ns.start()?;

    let client = Client::new(&network)?;

    let resolver = Resolver::new(&network, root_hint)
        .trust_anchor(&trust_anchor)
        .start()?;

    let (tx, rx) = mpsc::channel();

    ctrlc::set_handler(move || tx.send(()).expect("could not forward signal"))?;

    for ns in [
        &target_nsec_ns,
        &target_nsec3_ns,
        &alias_nsec_ns,
        &alias_nsec3_ns,
        &tld_ns,
        &root_ns,
    ] {
        println!(
            "Name server for {}: {} at {}",
            ns.zone(),
            ns.container.name(),
            ns.ipv4_addr()
        );
    }
    println!(
        "Resolver: {} at {}",
        resolver.container.name(),
        resolver.ipv4_addr()
    );
    println!(
        "Client: {} at {}",
        client.container.name(),
        client.ipv4_addr()
    );

    println!();
    println!("press Ctrl+C to shut down");

    rx.recv()?;
    println!();
    println!("shutting down...");

    Ok(())
}

const TTL: u32 = 3600;

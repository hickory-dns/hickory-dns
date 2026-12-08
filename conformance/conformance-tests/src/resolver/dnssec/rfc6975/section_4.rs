use dns_test::{
    Error, FQDN, Network, Resolver,
    client::{Client, DigSettings, DigStatus},
    name_server::{Graph, NameServer, Sign},
    record::RecordType,
    zone_file::SignSettings,
};

/// Section 4.2.1, last paragraph, says "Validating recursive resolvers MUST NOT set the DAU, DHU,
/// and/or N3U option(s) in the final response to the stub client."
#[test]
fn no_understood_options_in_response() -> Result<(), Error> {
    let network = Network::new()?;

    let leaf_ns = NameServer::new(&dns_test::PEER, FQDN::TEST_DOMAIN, &network)?;

    let Graph {
        nameservers: _nameservers,
        root,
        trust_anchor,
    } = Graph::build(
        leaf_ns,
        Sign::Yes {
            settings: SignSettings::default(),
        },
    )?;

    let trust_anchor = trust_anchor.unwrap();
    let resolver = Resolver::new(&network, root)
        .trust_anchor(&trust_anchor)
        .start()?;
    let resolver_addr = resolver.ipv4_addr();

    let client = Client::new(&network)?;
    let settings = *DigSettings::default().recurse();
    let output = client.dig(settings, resolver_addr, RecordType::SOA, &FQDN::TEST_DOMAIN)?;

    assert_eq!(output.status, DigStatus::NOERROR);
    // Disallow DAU, DHU, and N3U.
    assert!(
        output
            .options
            .iter()
            .all(|(option_number, _)| *option_number != 5
                && *option_number != 6
                && *option_number != 7),
        "{:?}",
        output.options
    );

    Ok(())
}

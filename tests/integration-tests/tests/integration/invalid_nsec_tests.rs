#![cfg(feature = "__dnssec")]

//! These tests confirm that NSEC validation fails when omitting any required NSEC record from
//! responses.

use std::{sync::Arc, time::Duration};

use hickory_integration::{
    generate_key,
    mock_request_handler::{MockHandler, fetch_dnskey},
    print_response, setup_dnssec_client_server,
};
use hickory_net::{DnsError, NetError, client::ClientHandle};
use hickory_proto::{
    DnsResponse, Name, ResponseCode,
    dnssec::{
        Algorithm, DigestType, DnssecSigner, Proof, SigningKey,
        crypto::Ed25519SigningKey,
        rdata::{DNSKEY, DNSSECRData, DS, NSEC},
    },
    rr::{
        DNSClass, RData, Record, RecordType,
        rdata::{A, AAAA, HINFO, MX, NS, SOA},
    },
};
use hickory_server::{
    dnssec::NxProofKind,
    store::{AxfrPolicy, in_memory::InMemoryZoneHandler},
    zone_handler::{Catalog, Zone},
};
use test_support::subscribe;

/// Based on RFC 4035 section B.2.
#[tokio::test]
async fn name_error() {
    subscribe();

    let (key, public_key) = generate_key();
    let catalog = example_zone_catalog(key);
    let zone_name = Name::parse("example.", None).unwrap();
    let (mut client, _honest_server) =
        setup_dnssec_client_server(catalog, &public_key, zone_name.into()).await;

    let query_name = Name::parse("ml.example.", None).unwrap();
    let query_type = RecordType::A;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);

    let nsec_count = response
        .all_sections()
        .filter(|record| record.record_type() == RecordType::NSEC)
        .count();
    assert_eq!(nsec_count, 2);

    let dnskey_response = fetch_dnskey(&mut client).await;

    // Proves name does not exist.
    test_exclude_nsec(
        &query_name,
        query_type,
        &response,
        &dnskey_response,
        Name::parse("b.example.", None).unwrap(),
    )
    .await;

    // Proves covering wildcard name does not exist.
    test_exclude_nsec(
        &query_name,
        query_type,
        &response,
        &dnskey_response,
        Name::parse("example.", None).unwrap(),
    )
    .await;
}

/// A name error whose closest encloser is the apex, two labels above the query name.
#[tokio::test]
async fn name_error_nonexistent_parent() {
    subscribe();

    let (key, public_key) = generate_key();
    let catalog = example_zone_catalog(key);
    let zone_name = Name::parse("example.", None).unwrap();
    let (mut client, _honest_server) =
        setup_dnssec_client_server(catalog, &public_key, zone_name.into()).await;

    let query_name = Name::parse("a.y.example.", None).unwrap();
    let query_type = RecordType::A;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);

    let nsec_count = response
        .all_sections()
        .filter(|record| record.record_type() == RecordType::NSEC)
        .count();
    assert_eq!(nsec_count, 2);

    let dnskey_response = fetch_dnskey(&mut client).await;

    // Proves name does not exist.
    test_exclude_nsec(
        &query_name,
        query_type,
        &response,
        &dnskey_response,
        Name::parse("xx.example.", None).unwrap(),
    )
    .await;

    // Proves covering wildcard name does not exist.
    test_exclude_nsec(
        &query_name,
        query_type,
        &response,
        &dnskey_response,
        Name::parse("example.", None).unwrap(),
    )
    .await;
}

/// Based on RFC 4035 section B.3.
#[tokio::test]
async fn no_data_error() {
    subscribe();

    let (key, public_key) = generate_key();
    let catalog = example_zone_catalog(key);
    let zone_name = Name::parse("example.", None).unwrap();
    let (mut client, _honest_server) =
        setup_dnssec_client_server(catalog, &public_key, zone_name.into()).await;

    let query_name = Name::parse("ns1.example.", None).unwrap();
    let query_type = RecordType::MX;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);

    let nsec_count = response
        .all_sections()
        .filter(|record| record.record_type() == RecordType::NSEC)
        .count();
    assert_eq!(nsec_count, 1);

    let dnskey_response = fetch_dnskey(&mut client).await;

    // Proves the requested RR type does not exist.
    test_exclude_nsec(
        &query_name,
        query_type,
        &response,
        &dnskey_response,
        Name::parse("ns1.example.", None).unwrap(),
    )
    .await;
}

/// Based on RFC 4035 section B.6.
#[tokio::test]
async fn wildcard_expansion() {
    subscribe();

    let (key, public_key) = generate_key();
    let catalog = example_zone_catalog(key);
    let zone_name = Name::parse("example.", None).unwrap();
    let (mut client, _honest_server) =
        setup_dnssec_client_server(catalog, &public_key, zone_name.into()).await;

    let query_name = Name::parse("a.z.w.example.", None).unwrap();
    let query_type = RecordType::MX;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);

    let nsec_count = response
        .authorities
        .iter()
        .filter(|record| record.record_type() == RecordType::NSEC)
        .count();
    assert_eq!(nsec_count, 1);

    let dnskey_response = fetch_dnskey(&mut client).await;

    // Proves that no closer match exists.
    test_exclude_nsec(
        &query_name,
        query_type,
        &response,
        &dnskey_response,
        Name::parse("x.y.w.example.", None).unwrap(),
    )
    .await;
}

/// Based on RFC 4035 section B.7.
#[tokio::test]
async fn wildcard_no_data_error() {
    subscribe();

    let (key, public_key) = generate_key();
    let catalog = example_zone_catalog(key);
    let zone_name = Name::parse("example.", None).unwrap();
    let (mut client, _honest_server) =
        setup_dnssec_client_server(catalog, &public_key, zone_name.into()).await;

    let query_name = Name::parse("a.z.w.example.", None).unwrap();
    let query_type = RecordType::AAAA;
    let response = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap();
    print_response(&response);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);

    let nsec_count = response
        .all_sections()
        .filter(|record| record.record_type() == RecordType::NSEC)
        .count();
    assert_eq!(nsec_count, 2);

    let dnskey_response = fetch_dnskey(&mut client).await;

    // Proves that the matching wildcard name does not have the requested RR type.
    test_exclude_nsec(
        &query_name,
        query_type,
        &response,
        &dnskey_response,
        Name::parse("*.w.example.", None).unwrap(),
    )
    .await;

    // Proves that no closer match exists.
    test_exclude_nsec(
        &query_name,
        query_type,
        &response,
        &dnskey_response,
        Name::parse("x.y.w.example.", None).unwrap(),
    )
    .await;
}

/// Based on RFC 4035 section B.8.
///
/// > A "no data" response for a QTYPE=DS query that was mistakenly sent to a name server for the
/// > child zone.
///
/// It seems that this section is primarily present to describe how authoritative name servers
/// should respond to queries when they are sent to the wrong server. Section C.8 reiterates that
/// the query was sent to the wrong server, and the NSEC records reflect this fact through the SOA
/// bit. No statement is made about how validating resolvers or validating forwarders should treat
/// such a response.
#[tokio::test]
async fn ds_child_zone_no_data_error() {
    subscribe();

    let (key, public_key) = generate_key();
    let catalog = example_zone_catalog(key);
    let zone_name = Name::parse("example.", None).unwrap();
    let (mut client, _honest_server) =
        setup_dnssec_client_server(catalog, &public_key, zone_name.into()).await;

    // Check that this query fails validation, since it was sent to the wrong zone.
    let query_name = Name::parse("example.", None).unwrap();
    let query_type = RecordType::DS;
    client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap_err();

    // Since the above query fails, there's nothing further we can test, so we skip excluding NSEC
    // records.
}

/// Modifies a response to remove a specific NSEC record, and confirms that the validating client
/// treats the response as bogus.
async fn test_exclude_nsec(
    query_name: &Name,
    query_type: RecordType,
    original_response: &DnsResponse,
    dnskey_response: &DnsResponse,
    nsec_owner_name: Name,
) {
    let mut modified_response = original_response.clone().into_message();
    modified_response.authorities.retain(|record| {
        record.name != nsec_owner_name || record.record_type() != RecordType::NSEC
    });
    assert!(
        modified_response.authorities.len() < original_response.authorities.len(),
        "failed to remove expected NSEC record at {nsec_owner_name}: {modified_response:?}"
    );

    let RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)) = &dnskey_response.answers[0].data else {
        panic!("expected DNSKEY in DNSKEY response: {dnskey_response:#?}");
    };

    let mock = MockHandler::new(
        query_name.into(),
        query_type,
        DnsResponse::from_message(modified_response).unwrap(),
        dnskey_response.clone(),
    );
    let zone_name = Name::parse("example.", None).unwrap();
    let (mut client, _mock_server) =
        setup_dnssec_client_server(mock, dnskey.public_key(), zone_name.into()).await;

    let error = client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
        .unwrap_err();
    let NetError::Dns(DnsError::Nsec { proof, .. }) = error else {
        panic!("wrong proto error kind {error}");
    };
    assert_eq!(proof, Proof::Bogus);
}

/// Constructs a catalog based on the zone file described in RFC 4035 Appendix A.
fn example_zone_catalog(key: Box<dyn SigningKey>) -> Catalog {
    let origin = Name::parse("example.", None).unwrap();

    let handler = example_zone_handler(origin.clone(), key);

    let mut catalog = Catalog::new();
    catalog.upsert(origin.into(), Zone::Authoritative(Arc::new(handler)));
    catalog
}

/// Constructs a zone handler based on the zone file described in RFC 4035 Appendix A.
fn example_zone_handler(origin: Name, key: Box<dyn SigningKey>) -> InMemoryZoneHandler {
    let mut handler =
        InMemoryZoneHandler::empty(origin.clone(), AxfrPolicy::Deny, Some(NxProofKind::Nsec));

    // Note that the serial will be incremented to 1081539377 by `secure_zone_mut()`.
    const SERIAL: u32 = 1081539376;
    const TTL: u32 = 3600;

    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::SOA(SOA::new(
                Name::parse("ns1", Some(&origin)).unwrap(),
                Name::parse("bugs.x.w", Some(&origin)).unwrap(),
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
            RData::NS(NS(Name::parse("ns1", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            3600,
            RData::NS(NS(Name::parse("ns2", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            origin.clone(),
            TTL,
            RData::MX(MX::new(1, Name::parse("xx", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("a", Some(&origin)).unwrap(),
            TTL,
            RData::NS(NS(Name::parse("ns1.a", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("a", Some(&origin)).unwrap(),
            TTL,
            RData::NS(NS(Name::parse("ns2.a", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("a", Some(&origin)).unwrap(),
            TTL,
            RData::DNSSEC(DNSSECRData::DS(DS::new(
                57855,
                #[allow(deprecated)]
                Algorithm::RSASHA1,
                DigestType::SHA1,
                data_encoding::HEXUPPER_PERMISSIVE
                    .decode(b"B6DCD485719ADCA18E5F3D48A2331627FDD3636B")
                    .unwrap(),
            ))),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ns1.a", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 5)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ns2.a", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 6)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ai", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 9)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ai", Some(&origin)).unwrap(),
            TTL,
            RData::HINFO(HINFO::new("KLH-10".to_string(), "ITS".to_string())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ai", Some(&origin)).unwrap(),
            TTL,
            RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0xf00, 0xbaa9)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("b", Some(&origin)).unwrap(),
            TTL,
            RData::NS(NS(Name::parse("ns1.b", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("b", Some(&origin)).unwrap(),
            TTL,
            RData::NS(NS(Name::parse("ns2.b", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ns1.b", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 7)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ns2.b", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 8)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ns1", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 1)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("ns2", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 2)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("*.w", Some(&origin)).unwrap(),
            TTL,
            RData::MX(MX::new(1, Name::parse("ai", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("x.w", Some(&origin)).unwrap(),
            TTL,
            RData::MX(MX::new(1, Name::parse("xx", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("x.y.w", Some(&origin)).unwrap(),
            TTL,
            RData::MX(MX::new(1, Name::parse("xx", Some(&origin)).unwrap())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("xx", Some(&origin)).unwrap(),
            TTL,
            RData::A(A::new(192, 0, 2, 10)),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("xx", Some(&origin)).unwrap(),
            TTL,
            RData::HINFO(HINFO::new("KLH-10".to_string(), "TOPS-20".to_string())),
        ),
        SERIAL,
    );
    handler.upsert_mut(
        Record::from_rdata(
            Name::parse("xx", Some(&origin)).unwrap(),
            TTL,
            RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0xf00, 0xbaaa)),
        ),
        SERIAL,
    );

    // Add DNSKEY and sign zone
    handler
        .add_zone_signing_key_mut(DnssecSigner::new(
            DNSKEY::from_key(&key.to_public_key().unwrap()),
            key,
            origin.clone(),
            Duration::from_secs(86400),
        ))
        .unwrap();
    handler.secure_zone_mut().unwrap();

    handler
}

/// Confirm that the generated NSEC chain matches the zone file from RFC 4035 Appendix A.
#[test]
fn example_zone_nsec_chain() {
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let origin = Name::parse("example.", None).unwrap();
    let mut handler = example_zone_handler(origin.clone(), Box::new(key));

    let mut nsecs = handler
        .records_get_mut()
        .iter()
        .filter_map(|(key, records)| {
            if key.record_type != RecordType::NSEC {
                return None;
            }

            let mut iterator = records.records(false);
            let record = iterator.next().unwrap();
            assert_eq!(iterator.next(), None);

            let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &record.data else {
                panic!("expected NSEC record: {record:#?}");
            };

            Some((record.name.clone(), nsec.clone()))
        })
        .collect::<Vec<_>>();
    nsecs.sort_by(|(left_name, _), (right_name, _)| left_name.cmp(right_name));

    let mut expected_name = nsecs.last().unwrap().1.next_domain_name();
    for (name, nsec) in nsecs.iter() {
        assert_eq!(name, expected_name, "NSEC chain is not complete {nsecs:#?}");
        expected_name = nsec.next_domain_name();
    }

    let expected_nsecs = vec![
        (
            Name::parse("example.", None).unwrap(),
            NSEC::new(
                Name::parse("a.example.", None).unwrap(),
                vec![
                    RecordType::NS,
                    RecordType::SOA,
                    RecordType::MX,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                    RecordType::DNSKEY,
                ],
            ),
        ),
        (
            Name::parse("a.example.", None).unwrap(),
            NSEC::new(
                Name::parse("ai.example.", None).unwrap(),
                vec![
                    RecordType::NS,
                    RecordType::DS,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ],
            ),
        ),
        (
            Name::parse("ai.example.", None).unwrap(),
            NSEC::new(
                Name::parse("b.example.", None).unwrap(),
                vec![
                    RecordType::A,
                    RecordType::HINFO,
                    RecordType::AAAA,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ],
            ),
        ),
        (
            Name::parse("b.example.", None).unwrap(),
            NSEC::new(
                Name::parse("ns1.example.", None).unwrap(),
                vec![RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
            ),
        ),
        (
            Name::parse("ns1.example.", None).unwrap(),
            NSEC::new(
                Name::parse("ns2.example.", None).unwrap(),
                vec![RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            ),
        ),
        (
            Name::parse("ns2.example.", None).unwrap(),
            NSEC::new(
                Name::parse("*.w.example.", None).unwrap(),
                vec![RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            ),
        ),
        (
            Name::parse("*.w.example.", None).unwrap(),
            NSEC::new(
                Name::parse("x.w.example.", None).unwrap(),
                vec![RecordType::MX, RecordType::RRSIG, RecordType::NSEC],
            ),
        ),
        (
            Name::parse("x.w.example.", None).unwrap(),
            NSEC::new(
                Name::parse("x.y.w.example.", None).unwrap(),
                vec![RecordType::MX, RecordType::RRSIG, RecordType::NSEC],
            ),
        ),
        (
            Name::parse("x.y.w.example.", None).unwrap(),
            NSEC::new(
                Name::parse("xx.example.", None).unwrap(),
                vec![RecordType::MX, RecordType::RRSIG, RecordType::NSEC],
            ),
        ),
        (
            Name::parse("xx.example.", None).unwrap(),
            NSEC::new(
                Name::parse("example.", None).unwrap(),
                vec![
                    RecordType::A,
                    RecordType::HINFO,
                    RecordType::AAAA,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ],
            ),
        ),
    ];

    pretty_assertions::assert_eq!(nsecs, expected_nsecs);
}

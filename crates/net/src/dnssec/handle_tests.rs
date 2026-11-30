//! Tests for [`DnssecDnsHandle`] against a mock upstream returning canned responses.

use core::future::Future;
use std::{
    assert_matches,
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::future;
use time::OffsetDateTime;

use super::DnssecDnsHandle;
use crate::{
    error::{DnsError, NetError},
    proto::{
        dnssec::{
            DigestType, DnssecSigner, Proof, PublicKeyBuf, SigningKey, TrustAnchors,
            crypto::Ed25519SigningKey,
            rdata::{DNSKEY, DNSSECRData, DS, NSEC, RRSIG},
        },
        op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, Query, ResponseCode},
        rr::{
            DNSClass, LowerName, Name, RData, Record, RecordSet, RecordType,
            rdata::{A, CNAME, NS, SOA},
        },
    },
    runtime::TokioRuntimeProvider,
    xfer::DnsHandle,
};
use test_support::subscribe;

/// A server answering a DS query for an insecure zone with the child zone's own SOA record
/// (instead of the parent's) must not cause a validation loop, and the zone must be recognized
/// as insecure if its parent zone is insecure.
///
/// Regression test for <https://github.com/hickory-dns/hickory-dns/issues/3974>.
#[tokio::test]
async fn insecure_delegation_with_child_soa_in_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&child)]);
    let (handle, queries) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
    assert_eq!(
        queries.count(&child, RecordType::DS),
        1,
        "the DS query for the child zone should only be sent once"
    );
}

/// A server answering a DS query for an insecure zone with an empty authority section must
/// still allow the zone to be recognized as insecure if its parent zone is insecure.
///
/// Regression test for <https://github.com/hickory-dns/hickory-dns/issues/3974>.
#[tokio::test]
async fn insecure_delegation_with_empty_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], []);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
}

/// The expected case: a DS query for an insecure zone is answered with the parent zone's SOA
/// record.
#[tokio::test]
async fn insecure_delegation_with_parent_soa_in_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    let parent = Name::from_ascii("example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
}

/// If the parent zone is secure, an unauthenticated DS response for the child zone must not be
/// accepted as proof of an insecure delegation, regardless of the SOA record it carries.
#[tokio::test]
async fn bogus_delegation_with_child_soa_in_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Secure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&child)]);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Bogus);
}

/// If the parent zone is secure, an empty DS response for the child zone must not be accepted
/// as proof of an insecure delegation.
#[tokio::test]
async fn bogus_delegation_with_empty_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Secure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], []);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Bogus);
}

/// Regression test: unrelated records from an insecure zone in the authority section should not
/// cause a negative response to be accepted as a valid insecure response.
#[tokio::test]
async fn bogus_nodata_unrelated_insecure_record() {
    subscribe();

    // This sets up responses for multiple secure delegations, ending in one for example.com.
    let mut builder = MockHandleBuilder::new(Parent::Secure);

    // Set up responses for an insecure delegation to another zone.
    let attacker_name = Name::from_ascii("attacker.").unwrap();
    builder.respond(&attacker_name, RecordType::NS, [ns(&attacker_name)], []);
    builder.respond(
        &attacker_name,
        RecordType::DS,
        [],
        sign([unsigned_soa(&Name::root())], &builder.root)
            .into_iter()
            .chain(sign(
                [Record::from_rdata(
                    attacker_name.clone(),
                    TTL,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                        Name::from_ascii("attacker0.").unwrap(),
                        [RecordType::NS, RecordType::NSEC, RecordType::RRSIG],
                    ))),
                )],
                &builder.root,
            )),
    );

    // Add responses for a victim zone, including crafted NODATA responses.
    let victim_name = Name::from_ascii("victim.").unwrap();
    builder.respond(&victim_name, RecordType::NS, [ns(&victim_name)], []);
    builder.respond(
        &victim_name,
        RecordType::A,
        [],
        [unsigned_soa(&attacker_name)],
    );
    builder.respond(
        &victim_name,
        RecordType::DS,
        [],
        [unsigned_soa(&attacker_name)],
    );

    let (handle, _) = builder.build();

    let err = handle
        .lookup(
            Query::new(victim_name.clone(), RecordType::A),
            DnsRequestOptions::default(),
        )
        .await
        .unwrap_err();
    assert_matches!(
        err,
        NetError::Dns(DnsError::Nsec {
            proof: Proof::Bogus,
            ..
        })
    );

    let err = handle
        .lookup(
            Query::new(victim_name.clone(), RecordType::DS),
            DnsRequestOptions::default(),
        )
        .await
        .unwrap_err();
    assert_matches!(
        err,
        NetError::Dns(DnsError::Nsec {
            proof: Proof::Bogus,
            ..
        })
    );
}

/// A signed CNAME doesn't prove anything about its target, so an NXDOMAIN or NODATA response
/// for the target still needs a valid NSEC/NSEC3 denial.
///
/// Regression test for <https://github.com/hickory-dns/hickory-dns/issues/4232>.
#[tokio::test]
async fn bogus_cname_denial() {
    subscribe();

    for response_code in [ResponseCode::NXDomain, ResponseCode::NoError] {
        for denial in [Denial::Nothing, Denial::Soa, Denial::UnrelatedNsec] {
            assert_bogus(cname_denial(response_code, true, denial).await);
        }
    }
}

/// Control: the same denials without a CNAME are rejected.
#[tokio::test]
async fn bogus_denial_without_cname() {
    subscribe();

    for response_code in [ResponseCode::NXDomain, ResponseCode::NoError] {
        for denial in [Denial::Nothing, Denial::Soa, Denial::UnrelatedNsec] {
            assert_bogus(cname_denial(response_code, false, denial).await);
        }
    }
}

/// A CNAME with a valid denial for its target is accepted.
#[tokio::test]
async fn secure_cname_denial() {
    subscribe();

    let response = cname_denial(ResponseCode::NoError, true, Denial::NoData)
        .await
        .unwrap();
    assert_eq!(response.answers[0].proof, Proof::Secure);

    let response = cname_denial(ResponseCode::NXDomain, true, Denial::NxDomain)
        .await
        .unwrap();
    assert_eq!(response.answers[0].proof, Proof::Secure);
}

/// A CNAME chain ending in a positive answer is accepted.
#[tokio::test]
async fn secure_cname_answer() {
    subscribe();

    let mut builder = MockHandleBuilder::new(Parent::Insecure);
    let zone = signed_zone(&mut builder);
    let owner = Name::from_ascii("_25._tcp.mx.sec.").unwrap();
    let target = Name::from_ascii("tlsa.sec.").unwrap();
    let soa = sign([unsigned_soa(zone.signer_name())], &zone);
    for name in [&owner, &target] {
        builder.respond(name, RecordType::NS, [], soa.clone());
    }

    let mut answers = sign([cname(&owner, &target)], &zone);
    answers.extend(sign([a(&target)], &zone));
    builder.respond(&owner, RecordType::A, answers, []);
    let (handle, _) = builder.build();

    let response = handle
        .lookup(
            Query::new(owner, RecordType::A),
            DnsRequestOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        response
            .answers
            .iter()
            .all(|record| record.proof == Proof::Secure)
    );
}

/// Answer an A query for `_25._tcp.mx.sec.` in the signed `sec.` zone with `response_code`, a
/// signed CNAME to `tlsa.sec.` if `with_cname` is set, and the given denial.
async fn cname_denial(
    response_code: ResponseCode,
    with_cname: bool,
    denial: Denial,
) -> Result<DnsResponse, NetError> {
    let mut builder = MockHandleBuilder::new(Parent::Insecure);
    let zone = signed_zone(&mut builder);
    let owner = Name::from_ascii("_25._tcp.mx.sec.").unwrap();
    let target = Name::from_ascii("tlsa.sec.").unwrap();
    let soa = sign([unsigned_soa(zone.signer_name())], &zone);
    for name in [&owner, &target] {
        builder.respond(name, RecordType::NS, [], soa.clone());
    }

    let nsec = |name: &str, next: &str, types: &[RecordType]| {
        sign(
            [Record::from_rdata(
                Name::from_ascii(name).unwrap(),
                TTL,
                RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                    Name::from_ascii(next).unwrap(),
                    types.iter().copied(),
                ))),
            )],
            &zone,
        )
    };

    let mut message = Message::query();
    message.metadata.response_code = response_code;
    if with_cname {
        message.add_answers(sign([cname(&owner, &target)], &zone));
    }

    match denial {
        Denial::Nothing => {}
        Denial::Soa => {
            message.add_authorities(soa);
        }
        Denial::UnrelatedNsec => {
            message.add_authorities(soa);
            // Owned by the CNAME owner, so it says nothing about the target.
            message.add_authorities(nsec(
                "_25._tcp.mx.sec.",
                "a._25._tcp.mx.sec.",
                &[RecordType::CNAME, RecordType::RRSIG, RecordType::NSEC],
            ));
        }
        Denial::NoData => {
            message.add_authorities(soa);
            message.add_authorities(nsec(
                "tlsa.sec.",
                "z.sec.",
                &[RecordType::TXT, RecordType::RRSIG, RecordType::NSEC],
            ));
        }
        Denial::NxDomain => {
            message.add_authorities(soa);
            // Covers the wildcard `*.sec.`.
            message.add_authorities(nsec(
                "sec.",
                "_25._tcp.mx.sec.",
                &[
                    RecordType::SOA,
                    RecordType::NS,
                    RecordType::DNSKEY,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ],
            ));
            // Covers `tlsa.sec.`.
            message.add_authorities(nsec(
                "_25._tcp.mx.sec.",
                "z.sec.",
                &[RecordType::CNAME, RecordType::RRSIG, RecordType::NSEC],
            ));
        }
    }

    builder
        .responses
        .insert((LowerName::from(&owner), RecordType::A), message);
    let (handle, _) = builder.build();
    handle
        .lookup(
            Query::new(owner, RecordType::A),
            DnsRequestOptions::default(),
        )
        .await
}

#[derive(Clone, Copy)]
enum Denial {
    Nothing,
    Soa,
    UnrelatedNsec,
    NoData,
    NxDomain,
}

fn assert_bogus(result: Result<DnsResponse, NetError>) {
    match result {
        Ok(response) => panic!("expected Bogus, got Ok: {:?}", response.answers),
        Err(err) => assert_matches!(
            err,
            NetError::Dns(DnsError::Nsec {
                proof: Proof::Bogus,
                ..
            })
        ),
    }
}

async fn lookup_child_a(handle: &DnssecDnsHandle<MockHandle>) -> Result<DnsResponse, NetError> {
    let name = Name::from_ascii("www.child.example.com.").unwrap();
    handle
        .lookup(
            Query::new(name, RecordType::A),
            DnsRequestOptions::default(),
        )
        .await
}

/// A signed root zone and a signed `com.` zone, delegating to `example.com.`, which in turn
/// delegates to `child.example.com.`. Both `example.com.` and `child.example.com.` are unsigned
/// zones, and `www.child.example.com.` has an A record.
///
/// If the `parent` configuration value is [`Parent::Secure`], `com.` zone will include a DS
/// record for the `example.com.` zone, establishing a secure delegation, even though the
/// `example.com.` zone's records are unsigned.
struct MockHandleBuilder {
    root: DnssecSigner,
    responses: HashMap<(LowerName, RecordType), Message>,
}

impl MockHandleBuilder {
    fn new(parent: Parent) -> Self {
        let key =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let public_key = key.to_public_key().unwrap();
        let root = DnssecSigner::new(
            DNSKEY::from_key(&public_key),
            Box::new(key),
            Name::root(),
            Duration::from_secs(86400),
        );

        let mut new = Self {
            root,
            responses: HashMap::default(),
        };

        let key =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let com_public_key = key.to_public_key().unwrap();
        let com = DnssecSigner::new(
            DNSKEY::from_key(&com_public_key),
            Box::new(key),
            Name::from_ascii("com.").unwrap(),
            Duration::from_secs(86400),
        );

        let key =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let example_public_key = key.to_public_key().unwrap();
        let example = DnssecSigner::new(
            DNSKEY::from_key(&example_public_key),
            Box::new(key),
            Name::from_ascii("example.com.").unwrap(),
            Duration::from_secs(86400),
        );

        let child = Name::from_ascii("child.example.com.").unwrap();
        let www = Name::from_ascii("www.child.example.com.").unwrap();

        new.respond(
            &new.root.signer_name().clone(),
            RecordType::DNSKEY,
            sign([dnskey(&new.root)], &new.root),
            [],
        );
        new.respond(
            com.signer_name(),
            RecordType::DS,
            sign([ds(&com, &com_public_key)], &new.root),
            [],
        );
        new.respond(
            com.signer_name(),
            RecordType::DNSKEY,
            sign([dnskey(&com)], &com),
            [],
        );
        new.respond(
            example.signer_name(),
            RecordType::NS,
            [ns(example.signer_name())],
            [],
        );

        match parent {
            Parent::Insecure => {
                let mut authorities = sign([unsigned_soa(com.signer_name())], &com);
                authorities.extend(sign(
                    [Record::from_rdata(
                        example.signer_name().clone(),
                        TTL,
                        RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                            Name::from_ascii("example0.com.").unwrap(),
                            [RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
                        ))),
                    )],
                    &com,
                ));
                new.respond(example.signer_name(), RecordType::DS, [], authorities);
            }
            Parent::Secure => {
                new.respond(
                    example.signer_name(),
                    RecordType::DS,
                    sign([ds(&example, &example_public_key)], &com),
                    [],
                );
            }
        }

        new.respond(&child, RecordType::NS, [ns(&child)], []);
        new.respond(&www, RecordType::NS, [], []);
        new.respond(&www, RecordType::A, [a(&www)], []);
        new
    }

    fn respond(
        &mut self,
        name: &Name,
        record_type: RecordType,
        answers: impl IntoIterator<Item = Record>,
        authorities: impl IntoIterator<Item = Record>,
    ) {
        let mut message = Message::query();
        message.metadata.response_code = ResponseCode::NoError;
        message.add_answers(answers);
        message.add_authorities(authorities);
        self.responses
            .insert((LowerName::from(name), record_type), message);
    }

    fn build(self) -> (DnssecDnsHandle<MockHandle>, QueryLog) {
        let Self { root, responses } = self;
        let queries = QueryLog::default();
        let handle = MockHandle {
            responses: Arc::new(responses),
            queries: queries.clone(),
        };

        let mut anchors = TrustAnchors::empty();
        anchors.insert(
            &root.key().to_public_key().unwrap(),
            LowerName::from(root.signer_name()),
        );

        (
            DnssecDnsHandle::with_trust_anchor(handle, Arc::new(anchors)),
            queries,
        )
    }
}

#[derive(Clone, Copy)]
enum Parent {
    Insecure,
    Secure,
}

/// Sign the given RRset with this zone's key, returning the records and their RRSIG.
fn sign(records: impl IntoIterator<Item = Record>, signer: &DnssecSigner) -> Vec<Record> {
    let mut records = records.into_iter().collect::<Vec<_>>();
    let first = records.first().expect("RRset must not be empty");
    let mut rrset = RecordSet::with_ttl(first.name.clone(), first.record_type(), TTL);
    for record in &records {
        rrset.insert(record.clone(), 0);
    }

    let inception = OffsetDateTime::now_utc() - Duration::from_secs(3600);
    let rrsig = RRSIG::from_rrset(&rrset, DNSClass::IN, inception, signer).unwrap();
    records.push(Record::from_rdata(
        first.name.clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
    ));
    records
}

fn ds(signer: &DnssecSigner, pub_key: &PublicKeyBuf) -> Record {
    let ds = DS::from_key(pub_key, signer.signer_name(), DigestType::SHA256).unwrap();
    Record::from_rdata(
        signer.signer_name().clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::DS(ds)),
    )
}

fn dnskey(signer: &DnssecSigner) -> Record {
    Record::from_rdata(
        signer.signer_name().clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey())),
    )
}

fn unsigned_soa(name: &Name) -> Record {
    Record::from_rdata(
        name.clone(),
        TTL,
        RData::SOA(SOA::new(
            Name::from_ascii("ns.")
                .unwrap()
                .append_domain(name)
                .unwrap(),
            Name::from_ascii("admin.")
                .unwrap()
                .append_domain(name)
                .unwrap(),
            1,
            3600,
            3600,
            3600,
            3600,
        )),
    )
}

/// Add a signed zone `sec.`, securely delegated from the signed root.
fn signed_zone(builder: &mut MockHandleBuilder) -> DnssecSigner {
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let public_key = key.to_public_key().unwrap();
    let name = Name::from_ascii("sec.").unwrap();
    let zone = DnssecSigner::new(
        DNSKEY::from_key(&public_key),
        Box::new(key),
        name.clone(),
        Duration::from_secs(86400),
    );

    let ds = sign([ds(&zone, &public_key)], &builder.root);
    builder.respond(&name, RecordType::DS, ds, []);
    builder.respond(&name, RecordType::DNSKEY, sign([dnskey(&zone)], &zone), []);
    builder.respond(&name, RecordType::NS, sign([ns(&name)], &zone), []);
    zone
}

fn ns(name: &Name) -> Record {
    Record::from_rdata(
        name.clone(),
        TTL,
        RData::NS(NS(Name::from_ascii("ns.")
            .unwrap()
            .append_domain(name)
            .unwrap())),
    )
}

fn a(name: &Name) -> Record {
    Record::from_rdata(name.clone(), TTL, RData::A(A(Ipv4Addr::new(192, 0, 2, 1))))
}

fn cname(name: &Name, target: &Name) -> Record {
    Record::from_rdata(name.clone(), TTL, RData::CNAME(CNAME(target.clone())))
}

#[derive(Clone, Default)]
struct QueryLog(Arc<Mutex<Vec<Query>>>);

impl QueryLog {
    fn count(&self, name: &Name, record_type: RecordType) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|query| &query.name == name && query.query_type == record_type)
            .count()
    }
}

#[derive(Clone)]
struct MockHandle {
    responses: Arc<HashMap<(LowerName, RecordType), Message>>,
    queries: QueryLog,
}

impl DnsHandle for MockHandle {
    type Runtime = TokioRuntimeProvider;

    fn send(
        &self,
        request: DnsRequest,
    ) -> impl Future<Output = Result<DnsResponse, NetError>> + Send {
        let query = request.queries[0].clone();
        self.queries.0.lock().unwrap().push(query.clone());

        let key = (LowerName::from(&query.name), query.query_type);
        let Some(message) = self.responses.get(&key) else {
            return future::err(NetError::from(format!("no canned response for {query}")));
        };

        let mut message = message.clone();
        message.metadata.id = request.metadata.id;
        message.add_query(query);
        future::ok(DnsResponse::from_message(message.into_response()).unwrap())
    }
}

const TTL: u32 = 3600;

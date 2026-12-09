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

use super::{DnssecDnsHandle, MAX_VALIDATIONS_PER_RRSET};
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
            rdata::{A, NS, SOA},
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

/// Invalid RRSIGs over a DNSKEY RRset count towards the validation limit, so a valid RRSIG that
/// comes after too many invalid ones is not considered.
#[tokio::test]
async fn too_many_invalid_dnskey_rrsigs() {
    subscribe();

    let com = Name::from_ascii("com.").unwrap();
    let child = Name::from_ascii("child.example.com.").unwrap();
    let parent = Name::from_ascii("example.com.").unwrap();
    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    fixture.prepend_invalid_rrsigs(&com, RecordType::DNSKEY, MAX_VALIDATIONS_PER_RRSET);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Bogus);
}

/// A valid RRSIG over a DNSKEY RRset that comes after invalid ones is still used, as long as the
/// validation limit is not exceeded.
#[tokio::test]
async fn invalid_dnskey_rrsigs_within_limit() {
    subscribe();

    let com = Name::from_ascii("com.").unwrap();
    let child = Name::from_ascii("child.example.com.").unwrap();
    let parent = Name::from_ascii("example.com.").unwrap();
    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    fixture.prepend_invalid_rrsigs(&com, RecordType::DNSKEY, MAX_VALIDATIONS_PER_RRSET - 1);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
}

/// Multiple RRSIGs from the same signer only cause a single DNSKEY lookup for that signer.
#[tokio::test]
async fn single_dnskey_lookup_per_signer() {
    subscribe();

    let com = Name::from_ascii("com.").unwrap();
    let child = Name::from_ascii("child.example.com.").unwrap();
    let parent = Name::from_ascii("example.com.").unwrap();

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    let (handle, queries) = fixture.build();
    lookup_child_a(&handle).await.unwrap();
    let expected = queries.count(&Name::root(), RecordType::DNSKEY);

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    fixture.prepend_invalid_rrsigs(&com, RecordType::DS, MAX_VALIDATIONS_PER_RRSET - 1);
    let (handle, queries) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
    assert_eq!(queries.count(&Name::root(), RecordType::DNSKEY), expected);
}

/// Only a limited number of distinct signer names is considered for an RRset, so a valid RRSIG
/// from another signer that comes after too many signers is not considered.
#[tokio::test]
async fn too_many_rrsig_signers() {
    subscribe();

    let child = Name::from_ascii("child.example.com.").unwrap();
    let parent = Name::from_ascii("example.com.").unwrap();
    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    fixture.prepend_rrsigs(&parent, RecordType::DS, RecordType::NSEC, |rrsig| {
        vec![
            invalid_rrsig(rrsig, &parent),
            invalid_rrsig(rrsig, &Name::root()),
        ]
    });
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Bogus);
}

/// A valid RRSIG from another signer is still used, as long as the signer limit is not exceeded.
#[tokio::test]
async fn rrsig_signers_within_limit() {
    subscribe();

    let child = Name::from_ascii("child.example.com.").unwrap();
    let parent = Name::from_ascii("example.com.").unwrap();
    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    fixture.prepend_rrsigs(&parent, RecordType::DS, RecordType::NSEC, |rrsig| {
        vec![invalid_rrsig(rrsig, &Name::root())]
    });
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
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

    /// Insert copies of the RRSIG in the canned answer with corrupted signatures in front of it.
    fn prepend_invalid_rrsigs(&mut self, name: &Name, record_type: RecordType, count: usize) {
        self.prepend_rrsigs(name, record_type, record_type, |rrsig| {
            vec![invalid_rrsig(rrsig, &rrsig.input().signer_name); count]
        });
    }

    /// Insert the RRSIGs returned by `f` in front of the RRSIG covering `covered` in the canned
    /// response for `name` and `record_type`.
    fn prepend_rrsigs(
        &mut self,
        name: &Name,
        record_type: RecordType,
        covered: RecordType,
        f: impl Fn(&RRSIG) -> Vec<RRSIG>,
    ) {
        let message = self
            .responses
            .get_mut(&(LowerName::from(name), record_type))
            .unwrap();

        for section in [&mut message.answers, &mut message.authorities] {
            let Some(idx) = section.iter().position(|record| {
                record
                    .try_borrow::<RRSIG>()
                    .is_some_and(|rrsig| rrsig.data().input().type_covered == covered)
            }) else {
                continue;
            };

            let record = &section[idx];
            let rrsigs = f(record.try_borrow::<RRSIG>().unwrap().data())
                .into_iter()
                .map(|rrsig| {
                    Record::from_rdata(
                        record.name.clone(),
                        TTL,
                        RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
                    )
                })
                .collect::<Vec<_>>();

            section.splice(idx..idx, rrsigs);
            return;
        }

        panic!("no RRSIG covering {covered} in response for {name} {record_type}");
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

/// Copy the given RRSIG with a different signer name and a corrupted signature.
fn invalid_rrsig(rrsig: &RRSIG, signer_name: &Name) -> RRSIG {
    let mut input = rrsig.input().clone();
    input.signer_name = signer_name.clone();
    let mut sig = rrsig.sig().to_vec();
    sig[0] ^= 0xff;
    RRSIG::from_sig(input, sig)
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

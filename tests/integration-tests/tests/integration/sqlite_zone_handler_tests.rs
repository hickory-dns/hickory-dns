#![cfg(feature = "sqlite")]

#[cfg(feature = "__dnssec")]
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::str::FromStr;
#[cfg(feature = "__dnssec")]
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::*;

use hickory_net::runtime::{Time, TokioRuntimeProvider, TokioTime};
use hickory_net::xfer::Protocol;
#[cfg(feature = "__dnssec")]
use hickory_proto::rr::TSigner;
#[cfg(feature = "__dnssec")]
use hickory_proto::rr::rdata::opt::{EdnsOption, NSIDPayload};
#[cfg(feature = "__dnssec")]
use hickory_proto::rr::rdata::tsig::{TsigAlgorithm, TsigError};
use hickory_proto::rr::rdata::{A, AAAA, NS, TXT};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
#[cfg(feature = "__dnssec")]
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
#[cfg(feature = "__dnssec")]
use hickory_proto::{Edns, LowerQuery, Message};
use hickory_proto::{
    LowerName, MessageRequest, MessageType, Metadata, Name, OpCode, Query, ResponseCode,
};
#[cfg(feature = "__dnssec")]
use hickory_server::dnssec::NxProofKind;
use hickory_server::server::Request;
use hickory_server::store::{
    AxfrPolicy,
    in_memory::InMemoryZoneHandler,
    sqlite::{Journal, SqliteZoneHandler},
};
#[cfg(feature = "__dnssec")]
use hickory_server::zone_handler::MessageResponseBuilder;
use hickory_server::zone_handler::{LookupError, LookupOptions, ZoneHandler};
use test_support::subscribe;

const TEST_METADATA: &Metadata = &Metadata::new(10, MessageType::Query, OpCode::Query);

fn create_example() -> SqliteZoneHandler {
    let mut handler = hickory_integration::example_zone::create_example();
    handler.set_axfr_policy(AxfrPolicy::AllowAll); // policy is applied in SqliteZoneHandler.
    SqliteZoneHandler::new(handler, AxfrPolicy::AllowAll, true, false)
}

#[cfg(feature = "__dnssec")]
fn create_secure_example() -> SqliteZoneHandler {
    let mut handler = hickory_integration::example_zone::create_secure_example();
    handler.set_axfr_policy(AxfrPolicy::AllowAll);
    SqliteZoneHandler::new(handler, AxfrPolicy::AllowAll, true, true)
}

#[tokio::test]
async fn test_search() {
    subscribe();
    let example = create_example();
    let origin = example.origin().clone();

    let query = Query::new(origin.into(), RecordType::A);
    let request = Request::from_message(
        MessageRequest::mock(*TEST_METADATA, query),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        Protocol::Udp,
    )
    .unwrap();

    let result = example
        .lookup(
            request.query().name(),
            request.query().query_type(),
            Some(&request),
            LookupOptions::default(),
        )
        .await
        .unwrap();
    if !result.is_empty() {
        let record = result.iter().next().unwrap();
        assert_eq!(record.record_type(), RecordType::A);
        assert_eq!(record.dns_class, DNSClass::IN);
        assert_eq!(record.data, RData::A(A::new(93, 184, 215, 14)));
    } else {
        panic!("expected a result"); // valid panic, in test
    }
}

/// this is a little more interesting b/c it requires a recursive lookup for the origin
#[tokio::test]
async fn test_search_www() {
    subscribe();
    let example = create_example();
    let www_name = Name::parse("www.example.com.", None).unwrap();

    let query = Query::new(www_name, RecordType::A);
    let request = Request::from_message(
        MessageRequest::mock(*TEST_METADATA, query),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        Protocol::Udp,
    )
    .unwrap();

    let result = example
        .lookup(
            request.query().name(),
            request.query().query_type(),
            Some(&request),
            LookupOptions::default(),
        )
        .await
        .unwrap();
    if !result.is_empty() {
        let record = result.iter().next().unwrap();
        assert_eq!(record.record_type(), RecordType::A);
        assert_eq!(record.dns_class, DNSClass::IN);
        assert_eq!(record.data, RData::A(A::new(93, 184, 215, 14)));
    } else {
        panic!("expected a result"); // valid panic, in test
    }
}

#[tokio::test]
async fn test_zone_handler() {
    subscribe();

    let handler = create_example();

    assert_eq!(
        handler
            .lookup(
                handler.origin(),
                RecordType::SOA,
                None,
                LookupOptions::default()
            )
            .await
            .unwrap()
            .iter()
            .next()
            .unwrap()
            .dns_class,
        DNSClass::IN
    );

    assert!(
        !handler
            .lookup(
                handler.origin(),
                RecordType::NS,
                None,
                LookupOptions::default()
            )
            .await
            .unwrap()
            .was_empty()
    );

    let mut lookup: Vec<_> = handler
        .lookup(
            handler.origin(),
            RecordType::NS,
            None,
            LookupOptions::default(),
        )
        .await
        .unwrap()
        .iter()
        .cloned()
        .collect();
    lookup.sort();

    assert_eq!(
        *lookup.first().unwrap(),
        Record::from_rdata(
            handler.origin().clone().into(),
            86400,
            RData::NS(NS(Name::parse("a.iana-servers.net.", None).unwrap())),
        )
    );
    assert_eq!(
        *lookup.last().unwrap(),
        Record::from_rdata(
            handler.origin().clone().into(),
            86400,
            RData::NS(NS(Name::parse("b.iana-servers.net.", None).unwrap())),
        )
    );

    assert!(
        !handler
            .lookup(
                handler.origin(),
                RecordType::TXT,
                None,
                LookupOptions::default()
            )
            .await
            .unwrap()
            .was_empty()
    );

    let mut lookup: Vec<_> = handler
        .lookup(
            handler.origin(),
            RecordType::TXT,
            None,
            LookupOptions::default(),
        )
        .await
        .unwrap()
        .iter()
        .cloned()
        .collect();
    lookup.sort();

    assert_eq!(
        *lookup.first().unwrap(),
        Record::from_rdata(
            handler.origin().clone().into(),
            60,
            RData::TXT(
                TXT::try_from(
                    "$Id: example.com 4415 2015-08-24 \
                 20:12:23Z davids $"
                        .to_string(),
                )
                .unwrap()
            ),
        )
    );

    assert_eq!(
        *handler
            .lookup(
                handler.origin(),
                RecordType::A,
                None,
                LookupOptions::default()
            )
            .await
            .unwrap()
            .iter()
            .next()
            .unwrap(),
        Record::from_rdata(
            handler.origin().clone().into(),
            86400,
            RData::A(A::new(93, 184, 215, 14)),
        )
    );
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_authorize_update() {
    use hickory_proto::serialize::binary::BinEncodable;

    subscribe();

    let handler = create_example();

    let mut message = Message::query();
    message.metadata.op_code = OpCode::Update;
    message.add_query(Query::root());

    let bytes = message.to_bytes().unwrap();
    let request =
        Request::from_bytes(bytes, SocketAddr::from(([127, 0, 0, 1], 53)), Protocol::Udp).unwrap();

    assert_eq!(
        handler
            .authorize_update(&request, TokioTime::current_time())
            .await
            .0,
        Err(ResponseCode::Refused)
    );
}

#[tokio::test]
async fn test_prerequisites() {
    subscribe();
    let not_zone = Name::from_str("not.a.domain.com").unwrap();
    let not_in_zone = Name::from_str("not.example.com").unwrap();

    let mut handler = create_example();
    handler.set_allow_update(true);

    // first check the initial negatives, ttl = 0, and the zone is the same
    assert_eq!(
        handler
            .verify_prerequisites(&[Record::update0(not_in_zone.clone(), 86400, RecordType::A)],)
            .await,
        Err(ResponseCode::FormErr)
    );
    assert_eq!(
        handler
            .verify_prerequisites(&[Record::update0(not_zone, 0, RecordType::A)],)
            .await,
        Err(ResponseCode::NotZone)
    );

    // *   ANY      ANY      empty    Name is in use
    let mut record = Record::update0(handler.origin().clone().into(), 0, RecordType::ANY);
    record.dns_class = DNSClass::ANY;
    assert!(handler.verify_prerequisites(&[record]).await.is_ok());
    let mut record = Record::from_rdata(not_in_zone.clone(), 0, RData::Update0(RecordType::ANY));
    record.dns_class = DNSClass::ANY;
    assert_eq!(
        handler.verify_prerequisites(&[record],).await,
        Err(ResponseCode::NXDomain)
    );

    // *   ANY      rrset    empty    RRset exists (value independent)
    let mut record = Record::update0(handler.origin().clone().into(), 0, RecordType::A);
    record.dns_class = DNSClass::ANY;
    assert!(handler.verify_prerequisites(&[record]).await.is_ok());
    let mut record = Record::update0(not_in_zone.clone(), 0, RecordType::A);
    record.dns_class = DNSClass::ANY;
    assert_eq!(
        handler.verify_prerequisites(&[record]).await,
        Err(ResponseCode::NXRRSet)
    );

    // *   NONE     ANY      empty    Name is not in use
    let mut record = Record::update0(not_in_zone.clone(), 0, RecordType::ANY);
    record.dns_class = DNSClass::NONE;
    assert!(handler.verify_prerequisites(&[record]).await.is_ok());
    let mut record = Record::update0(handler.origin().clone().into(), 0, RecordType::ANY);
    record.dns_class = DNSClass::NONE;
    assert_eq!(
        handler.verify_prerequisites(&[record],).await,
        Err(ResponseCode::YXDomain)
    );

    // *   NONE     rrset    empty    RRset does not exist
    let mut record = Record::update0(not_in_zone.clone(), 0, RecordType::A);
    record.dns_class = DNSClass::NONE;
    assert!(handler.verify_prerequisites(&[record]).await.is_ok());
    let mut record = Record::update0(handler.origin().clone().into(), 0, RecordType::A);
    record.dns_class = DNSClass::NONE;
    assert_eq!(
        handler.verify_prerequisites(&[record]).await,
        Err(ResponseCode::YXRRSet)
    );

    // *   zone     rrset    rr       RRset exists (value dependent)
    assert!(
        handler
            .verify_prerequisites(&[Record::from_rdata(
                handler.origin().clone().into(),
                0,
                RData::A(A::new(93, 184, 215, 14)),
            )])
            .await
            .is_ok()
    );
    // wrong class
    let mut record = Record::from_rdata(
        handler.origin().clone().into(),
        0,
        RData::A(A::new(93, 184, 215, 14)),
    );
    record.dns_class = DNSClass::CH;
    assert_eq!(
        handler.verify_prerequisites(&[record]).await,
        Err(ResponseCode::FormErr)
    );
    // wrong Name
    assert_eq!(
        handler
            .verify_prerequisites(&[Record::from_rdata(
                not_in_zone,
                0,
                RData::A(A::new(93, 184, 216, 24)),
            )],)
            .await,
        Err(ResponseCode::NXRRSet)
    );
    // wrong IP
    assert_eq!(
        handler
            .verify_prerequisites(&[Record::from_rdata(
                handler.origin().clone().into(),
                0,
                RData::A(A::new(93, 184, 216, 24)),
            )],)
            .await,
        Err(ResponseCode::NXRRSet)
    );
}

#[tokio::test]
async fn test_pre_scan() {
    subscribe();

    let up_name = Name::from_str("www.example.com").unwrap();
    let not_zone = Name::from_str("not.zone.com").unwrap();

    let handler = create_example();

    assert_eq!(
        handler
            .pre_scan(&[Record::from_rdata(
                not_zone,
                86400,
                RData::A(A::new(93, 184, 216, 24)),
            )],)
            .await,
        Err(ResponseCode::NotZone)
    );

    assert_eq!(
        handler
            .pre_scan(&[Record::update0(up_name.clone(), 86400, RecordType::ANY)])
            .await,
        Err(ResponseCode::FormErr)
    );
    assert_eq!(
        handler
            .pre_scan(&[Record::update0(up_name.clone(), 86400, RecordType::AXFR)])
            .await,
        Err(ResponseCode::FormErr)
    );
    assert_eq!(
        handler
            .pre_scan(&[Record::update0(up_name.clone(), 86400, RecordType::IXFR)])
            .await,
        Err(ResponseCode::FormErr)
    );
    assert!(
        handler
            .pre_scan(&[Record::from_rdata(
                up_name.clone(),
                86400,
                RData::A(A::new(93, 184, 216, 24)),
            )])
            .await
            .is_ok()
    );
    assert!(
        handler
            .pre_scan(&[Record::update0(up_name.clone(), 86400, RecordType::A)])
            .await
            .is_ok()
    );

    let mut record = Record::from_rdata(up_name.clone(), 86400, RData::A(A::new(93, 184, 216, 24)));
    record.dns_class = DNSClass::ANY;
    assert_eq!(
        handler.pre_scan(&[record]).await,
        Err(ResponseCode::FormErr)
    );

    let mut record = Record::from_rdata(up_name.clone(), 0, RData::A(A::new(93, 184, 216, 24)));
    record.dns_class = DNSClass::ANY;
    assert_eq!(
        handler.pre_scan(&[record]).await,
        Err(ResponseCode::FormErr)
    );

    let mut record = Record::update0(up_name.clone(), 0, RecordType::AXFR);
    record.dns_class = DNSClass::ANY;
    assert_eq!(
        handler.pre_scan(&[record]).await,
        Err(ResponseCode::FormErr),
    );
    let mut record = Record::update0(up_name.clone(), 0, RecordType::IXFR);
    record.dns_class = DNSClass::ANY;
    assert_eq!(
        handler.pre_scan(&[record]).await,
        Err(ResponseCode::FormErr),
    );
    let mut record = Record::update0(up_name.clone(), 0, RecordType::ANY);
    record.dns_class = DNSClass::ANY;
    assert!(handler.pre_scan(&[record]).await.is_ok());
    let mut record = Record::update0(up_name.clone(), 0, RecordType::A);
    record.dns_class = DNSClass::ANY;
    assert!(handler.pre_scan(&[record]).await.is_ok());

    for ty in [RecordType::ANY, RecordType::AXFR, RecordType::IXFR] {
        let mut record = Record::update0(up_name.clone(), 0, ty);
        record.dns_class = DNSClass::NONE;
        assert_eq!(
            handler.pre_scan(&[record]).await,
            Err(ResponseCode::FormErr)
        );
    }

    assert!(
        handler
            .pre_scan(&[Record::update0(up_name.clone(), 0, RecordType::A)])
            .await
            .is_ok()
    );

    let mut record = Record::from_rdata(up_name.clone(), 0, RData::A(A::new(93, 184, 216, 24)));
    record.dns_class = DNSClass::NONE;
    assert!(handler.pre_scan(&[record]).await.is_ok());

    let mut record = Record::update0(up_name, 86400, RecordType::A);
    record.dns_class = DNSClass::CH;
    assert_eq!(
        handler.pre_scan(&[record]).await,
        Err(ResponseCode::FormErr)
    );
}

#[tokio::test]
async fn test_update() {
    subscribe();
    let origin_name = Name::from_str("example.com.").unwrap();
    let new_name = Name::from_str("new.example.com.").unwrap();
    let www_name = Name::from_str("www.example.com.").unwrap();
    let mut handler = create_example();
    let serial = handler.serial().await;

    handler.set_allow_update(true);

    let mut original_vec: Vec<Record> = vec![
        Record::from_rdata(
            www_name.clone(),
            86400,
            RData::TXT(TXT::try_from("v=spf1 -all".to_string()).unwrap()),
        ),
        Record::from_rdata(www_name.clone(), 86400, RData::A(A::new(93, 184, 215, 14))),
        Record::from_rdata(
            www_name.clone(),
            86400,
            RData::AAAA(AAAA::new(
                0x2606, 0x2800, 0x21f, 0xcb07, 0x6820, 0x80da, 0xaf6b, 0x8b2c,
            )),
        ),
    ];

    original_vec.sort();

    let message_request = MessageRequest::mock(
        Metadata::new(0, MessageType::Query, OpCode::Query),
        Query::new(origin_name, RecordType::AXFR),
    );
    let request = Request::from_message(
        message_request,
        (Ipv4Addr::LOCALHOST, 30000).into(),
        Protocol::Tcp,
    )
    .unwrap();

    {
        // assert that the correct set of records is there.
        let mut www_records = handler
            .zone_transfer(
                &request,
                LookupOptions::default(),
                TokioTime::current_time(),
            )
            .await
            .unwrap()
            .0
            .unwrap()
            .iter()
            .filter(|record| record.name == www_name)
            .cloned()
            .collect::<Vec<_>>();
        www_records.sort();

        assert_eq!(www_records, original_vec);

        // assert new record doesn't exist
        assert!(
            !handler
                .zone_transfer(
                    &request,
                    LookupOptions::default(),
                    TokioTime::current_time()
                )
                .await
                .unwrap()
                .0
                .unwrap()
                .iter()
                .any(|record| record.name == new_name)
        );
    }

    //
    //  zone     rrset    rr       Add to an RRset
    let add_record = &[Record::from_rdata(
        new_name.clone(),
        86400,
        RData::A(A::new(93, 184, 216, 24)),
    )];
    assert!(
        handler
            .update_records(add_record, true,)
            .await
            .expect("update failed",)
    );
    assert_eq!(
        handler
            .zone_transfer(
                &request,
                LookupOptions::default(),
                TokioTime::current_time()
            )
            .await
            .unwrap()
            .0
            .unwrap()
            .iter()
            .filter(|record| record.name == new_name)
            .collect::<Vec<_>>(),
        add_record.iter().collect::<Vec<_>>()
    );
    assert_eq!(serial + 1, handler.serial().await);

    let add_www_record = &[Record::from_rdata(
        www_name.clone(),
        86400,
        RData::A(A::new(10, 0, 0, 1)),
    )];
    assert!(
        handler
            .update_records(add_www_record, true,)
            .await
            .expect("update failed",)
    );
    assert_eq!(serial + 2, handler.serial().await);

    {
        let mut www_records = handler
            .zone_transfer(
                &request,
                LookupOptions::default(),
                TokioTime::current_time(),
            )
            .await
            .unwrap()
            .0
            .unwrap()
            .iter()
            .filter(|record| record.name == www_name)
            .cloned()
            .collect::<Vec<_>>();
        www_records.sort();

        let mut plus_10 = original_vec.clone();
        plus_10.push(add_www_record[0].clone());
        plus_10.sort();
        assert_eq!(www_records, plus_10);
    }

    //
    //  NONE     rrset    rr       Delete an RR from an RRset
    let mut del_record =
        Record::from_rdata(new_name.clone(), 86400, RData::A(A::new(93, 184, 216, 24)));
    del_record.dns_class = DNSClass::NONE;

    assert!(
        handler
            .update_records(&[del_record], true)
            .await
            .expect("update failed",)
    );
    assert_eq!(serial + 3, handler.serial().await);
    {
        let records = handler
            .zone_transfer(
                &request,
                LookupOptions::default(),
                TokioTime::current_time(),
            )
            .await
            .unwrap()
            .0
            .unwrap()
            .iter()
            .filter(|record| record.name == new_name)
            .cloned()
            .collect::<Vec<_>>();

        println!("after delete of specific record: {records:?}");
        assert!(records.is_empty());
    }

    // remove one from www
    let mut del_record = Record::from_rdata(www_name.clone(), 86400, RData::A(A::new(10, 0, 0, 1)));
    del_record.dns_class = DNSClass::NONE;
    assert!(
        handler
            .update_records(&[del_record], true)
            .await
            .expect("update failed",)
    );
    assert_eq!(serial + 4, handler.serial().await);
    {
        let mut www_records = handler
            .zone_transfer(
                &request,
                LookupOptions::default(),
                TokioTime::current_time(),
            )
            .await
            .unwrap()
            .0
            .unwrap()
            .iter()
            .filter(|record| record.name == www_name)
            .cloned()
            .collect::<Vec<_>>();
        www_records.sort();

        assert_eq!(www_records, original_vec);
    }

    //
    //  ANY      rrset    empty    Delete an RRset
    let mut del_record = Record::update0(www_name.clone(), 86400, RecordType::A);
    del_record.dns_class = DNSClass::ANY;
    assert!(
        handler
            .update_records(&[del_record], true)
            .await
            .expect("update failed",)
    );
    assert_eq!(serial + 5, handler.serial().await);
    let mut removed_a_vec: Vec<_> = vec![
        Record::from_rdata(
            www_name.clone(),
            86400,
            RData::TXT(TXT::try_from("v=spf1 -all".to_string()).unwrap()),
        ),
        Record::from_rdata(
            www_name.clone(),
            86400,
            RData::AAAA(AAAA::new(
                0x2606, 0x2800, 0x21f, 0xcb07, 0x6820, 0x80da, 0xaf6b, 0x8b2c,
            )),
        ),
    ];
    removed_a_vec.sort();

    {
        let mut www_records = handler
            .zone_transfer(
                &request,
                LookupOptions::default(),
                TokioTime::current_time(),
            )
            .await
            .unwrap()
            .0
            .unwrap()
            .iter()
            .filter(|record| record.name == www_name)
            .cloned()
            .collect::<Vec<_>>();
        www_records.sort();

        assert_eq!(www_records, removed_a_vec);
    }

    //
    //  ANY      ANY      empty    Delete all RRsets from a name
    println!("deleting all records");
    let mut del_record = Record::update0(www_name.clone(), 86400, RecordType::ANY);
    del_record.dns_class = DNSClass::ANY;

    assert!(
        handler
            .update_records(&[del_record], true,)
            .await
            .expect("update failed",)
    );

    assert!(
        !handler
            .zone_transfer(
                &request,
                LookupOptions::default(),
                TokioTime::current_time()
            )
            .await
            .unwrap()
            .0
            .unwrap()
            .iter()
            .any(|record| record.name == www_name)
    );

    assert_eq!(serial + 6, handler.serial().await);
}

#[tokio::test]
async fn test_update_delete_all_rrsets() {
    subscribe();
    let origin = Name::from_str("example.com.").unwrap();
    let sub_name = Name::from_str("sub.example.com.").unwrap();
    let mut handler = create_example();
    handler.set_allow_update(true);

    let delegation = Record::from_rdata(
        sub_name.clone(),
        86400,
        RData::NS(NS(Name::from_str("ns.sub.example.com.").unwrap())),
    );
    assert!(handler.update_records(&[delegation], true).await.unwrap());

    //  ANY      ANY      empty    Delete all RRsets from a name
    let mut del_origin = Record::update0(origin.clone(), 0, RecordType::ANY);
    del_origin.dns_class = DNSClass::ANY;
    let mut del_sub = Record::update0(sub_name.clone(), 0, RecordType::ANY);
    del_sub.dns_class = DNSClass::ANY;
    assert!(
        handler
            .update_records(&[del_origin, del_sub], true)
            .await
            .expect("update failed")
    );

    let origin = LowerName::from(&origin);
    let sub_name = LowerName::from(&sub_name);
    let records = handler.records().await;
    let mut origin_types = records
        .keys()
        .filter(|key| key.name == origin)
        .map(|key| key.record_type)
        .collect::<Vec<_>>();
    origin_types.sort();

    // SOA and NS at the zone apex are kept, see RFC 2136 section 3.4.2.3
    assert_eq!(origin_types, [RecordType::NS, RecordType::SOA]);
    assert!(!records.keys().any(|key| key.name == sub_name));
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_update_tsig_valid() {
    subscribe();

    // First, we construct a test TSIG signer.
    let signer = test_tsig_signer(Name::from_str("test-tsig-key").unwrap());

    // Next we construct a zone handler, configured to allow updates authenticated with the signer.
    let mut handler = create_example();
    handler.set_allow_update(true);
    handler.set_tsig_signers(vec![signer.clone()]);

    // We want to add a new A record for a name. Let's first verify it doesn't exist yet.
    let new_name = Name::from_str("new.example.com.").unwrap();
    let origin_name = Name::from_str("example.com.").unwrap();
    let message_request = MessageRequest::mock(
        Metadata::new(0, MessageType::Query, OpCode::Query),
        Query::new(origin_name, RecordType::AXFR),
    );
    let request = Request::from_message(
        message_request,
        (Ipv4Addr::LOCALHOST, 30000).into(),
        Protocol::Tcp,
    )
    .unwrap();
    assert!(
        !handler
            .zone_transfer(
                &request,
                LookupOptions::default(),
                TokioTime::current_time()
            )
            .await
            .unwrap()
            .0
            .unwrap()
            .iter()
            .any(|record| record.name == new_name)
    );

    // Now we construct an update message to add a new A record for the name.
    let mut message = test_update_message(new_name.clone());

    // Before we serialize it into a MessageRequest, we need to sign it.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .unwrap();
    let (sig, _) = signer.sign_message(&message, now).unwrap();
    // Save the MAC of the request so we can verify the response.
    let request_mac = sig.data.mac.clone();
    message.set_signature(sig);

    // TODO(@cpu): add and use a MessageRequestBuilder type?
    // Round-trip the Message bytes into a MessageRequest.
    let bytes = message.to_bytes().unwrap();
    let request =
        Request::from_bytes(bytes, SocketAddr::from(([127, 0, 0, 1], 53)), Protocol::Udp).unwrap();

    // The update should succeed.
    let (resp, resp_signer) = handler.update(&request, TokioTime::current_time()).await;
    assert!(resp.unwrap());

    // We should have produced a resp_signer.
    let resp_signer = resp_signer.expect("missing expected TSIG response signer");

    // Build an initial unsigned response for the update.
    // The catalog handles this in normal operation, but we're testing at the level of the
    // SqliteZoneHandler and so have to do this ourselves. Provide a response EDNS
    // with an option to ensure the response signature handles this correctly.
    let mut edns = Edns::new();
    edns.options_mut().insert(EdnsOption::NSID(
        NSIDPayload::new([0xC0, 0xFF, 0xEE]).unwrap(),
    ));
    let response =
        MessageResponseBuilder::new(&request.queries, Some(&edns), Some(request.max_payload()));
    let mut response_header =
        Metadata::new(request.metadata.id, MessageType::Response, OpCode::Update);
    response_header.response_code = ResponseCode::NoError;
    let mut response = response.build_no_records(response_header);

    // Serialize the unsigned response to get the TBS bytes to sign with the signer.
    let mut tbs_response_buf = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut tbs_response_buf);
    let mut response_header =
        Metadata::new(request.metadata.id, MessageType::Response, OpCode::Update);
    response_header.response_code = ResponseCode::NoError;
    let tbs_response =
        MessageResponseBuilder::new(&request.queries, Some(&edns), Some(request.max_payload()))
            .build_no_records(response_header);
    tbs_response.destructive_emit(&mut encoder).unwrap();

    // Update the response with the produced signature.
    let resp_sig = resp_signer.sign(&tbs_response_buf).unwrap();
    response.set_signature(resp_sig.clone());

    // Serialize the now-signed response.
    let mut response_buf = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut response_buf);
    response.destructive_emit(&mut encoder).unwrap();

    // We should be able to verify the signature and confirm the signing time is within the
    // validity range based on the fudge factor.
    let (_, _, range) = signer
        .verify_message_byte(&response_buf, Some(&request_mac), true)
        .unwrap();
    assert!(range.contains(&now));

    // And we should now be able to look up the new record.
    let records = handler
        .zone_transfer(
            &request,
            LookupOptions::default(),
            TokioTime::current_time(),
        )
        .await
        .unwrap()
        .0
        .unwrap()
        .iter()
        .filter(|record| record.name == new_name)
        .cloned()
        .collect::<Vec<_>>();

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].name, new_name);
    let RData::A(a) = records[0].data else {
        panic!("unexpected record data");
    };
    assert_eq!(a.0, IpAddr::from([192, 168, 1, 10]));
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_update_tsig_invalid_unknown_signer() {
    subscribe();

    // Create a zone handler, configured to allow updates authenticated with a test signer.
    let mut handler = create_example();
    handler.set_allow_update(true);
    handler.set_tsig_signers(vec![test_tsig_signer(
        Name::from_str("test-tsig-key").unwrap(),
    )]);

    // Now, construct an update message but sign it with a **different** TSIG signer that
    // has a different key name.
    let new_name = Name::from_str("new.example.com.").unwrap();
    let mut message = test_update_message(new_name.clone());
    let bad_signer = test_tsig_signer(Name::from_str("some-other-tsig-key").unwrap());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .unwrap();
    let (sig, _) = bad_signer.sign_message(&message, now).unwrap();
    message.set_signature(sig);

    // TODO(@cpu): add and use a MessageRequestBuilder type?
    // Round-trip the Message bytes into a MessageRequest.
    let bytes = message.to_bytes().unwrap();
    let request =
        Request::from_bytes(bytes, SocketAddr::from(([127, 0, 0, 1], 53)), Protocol::Udp).unwrap();

    let (res, resp_signer) = handler.update(&request, TokioTime::current_time()).await;

    // The update should have been rejected as not authorized.
    assert_eq!(res, Err(ResponseCode::NotAuth));

    // We should have received a response signer that when invoked, produces an
    // unsigned TSIG RR with the expected TSIG error RCODE.
    let resp_signer = resp_signer.expect("missing expected response signer");
    // We don't need to pass in a response here - it's not used for this error case.
    let tsig_rr = resp_signer.sign(&[]).unwrap();
    let tsig_rr = tsig_rr.data;

    // The TSIG RR should be unsigned.
    assert_eq!(tsig_rr.mac, &[]);
    // The TSIG RR should have the expected TSIG error RCODE.
    assert_eq!(tsig_rr.error, Some(TsigError::BadKey));
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_update_tsig_invalid_sig() {
    subscribe();

    // Create a zone handler, configured to allow updates authenticated with a test signer.
    let signer_name = Name::from_str("test-tsig-key").unwrap();
    let mut handler = create_example();
    handler.set_allow_update(true);
    handler.set_tsig_signers(vec![test_tsig_signer(signer_name.clone())]);

    // Now, construct an update message but sign it with a **different** TSIG signer that
    // has a different MAC key but the same key name.
    let new_name = Name::from_str("new.example.com.").unwrap();
    let mut message = test_update_message(new_name.clone());
    let bad_signer = TSigner::new(
        [0_u8; 32].to_vec(),
        TsigAlgorithm::HmacSha256,
        signer_name,
        300,
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .unwrap();
    let (sig, _) = bad_signer.sign_message(&message, now).unwrap();
    message.set_signature(sig);

    // TODO(@cpu): add and use a MessageRequestBuilder type?
    // Round-trip the Message bytes into a MessageRequest.
    let bytes = message.to_bytes().unwrap();
    let request =
        Request::from_bytes(bytes, SocketAddr::from(([127, 0, 0, 1], 53)), Protocol::Udp).unwrap();

    let (res, resp_signer) = handler.update(&request, TokioTime::current_time()).await;

    // The update should have been rejected as not authorized.
    assert_eq!(res, Err(ResponseCode::NotAuth));

    // We should have received a response signer that when invoked, produces an
    // unsigned TSIG RR with the expected TSIG error RCODE.
    let resp_signer = resp_signer.expect("missing expected response signer");
    // We don't need to pass in a response here - it's not used for this error case.
    let tsig_rr = resp_signer.sign(&[]).unwrap();
    let tsig_rr = tsig_rr.data;

    // The TSIG RR should be unsigned.
    assert_eq!(tsig_rr.mac, &[]);
    // The TSIG RR should have the expected TSIG error RCODE.
    assert_eq!(tsig_rr.error, Some(TsigError::BadSig));
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_update_tsig_invalid_stale_sig() {
    subscribe();

    // Create a zone handler, configured to allow updates authenticated with a test signer.
    let signer = test_tsig_signer(Name::from_labels(["test-tsig-key"]).unwrap());
    let mut handler = create_example();
    handler.set_allow_update(true);
    handler.set_tsig_signers(vec![signer.clone()]);

    // Now, construct an update message and sign it with the correct signer, but providing a
    // timestamp that's too far in the past based on the signer's fudge value.
    let new_name = Name::from_str("new.example.com.").unwrap();
    let mut message = test_update_message(new_name.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .unwrap();
    let too_stale = now - (signer.fudge() as u64) - 1;
    let (sig, _) = signer.sign_message(&message, too_stale).unwrap();
    // Save the MAC of the request so we can verify the response.
    let request_mac = sig.data.mac.clone();
    message.set_signature(sig);

    // TODO(@cpu): add and use a MessageRequestBuilder type?
    // Round-trip the Message bytes into a MessageRequest.
    let bytes = message.to_bytes().unwrap();
    let request =
        Request::from_bytes(bytes, SocketAddr::from(([127, 0, 0, 1], 53)), Protocol::Udp).unwrap();

    // The update should have been rejected as not authorized.
    let (resp, resp_signer) = handler.update(&request, TokioTime::current_time()).await;
    assert_eq!(resp, Err(ResponseCode::NotAuth));

    // We should have produced a resp_signer.
    let resp_signer = resp_signer.expect("missing expected TSIG response signer");

    // Build an initial unsigned response for the update.
    // The catalog handles this in normal operation, but we're testing at the level of the
    // SqliteZoneHandler and so have to do this ourselves.
    let response = MessageResponseBuilder::new(&request.queries, None, Some(request.max_payload()));
    let mut response_header =
        Metadata::new(request.metadata.id, MessageType::Response, OpCode::Update);
    response_header.response_code = ResponseCode::NotAuth;
    let mut response = response.build_no_records(response_header);

    // Serialize the unsigned response to get the TBS bytes to sign with the signer.
    let mut tbs_response_buf = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut tbs_response_buf);
    let mut response_header =
        Metadata::new(request.metadata.id, MessageType::Response, OpCode::Update);
    response_header.response_code = ResponseCode::NotAuth;
    let tbs_response =
        MessageResponseBuilder::new(&request.queries, None, Some(request.max_payload()))
            .build_no_records(response_header);
    tbs_response.destructive_emit(&mut encoder).unwrap();

    // Update the response with the produced signature.
    let resp_sig = resp_signer.sign(&tbs_response_buf).unwrap();
    let error = resp_sig.data.error;
    response.set_signature(resp_sig);

    // Serialize the now-signed response.
    let mut response_buf = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut response_buf);
    response.destructive_emit(&mut encoder).unwrap();

    // We should be able to verify the signature and confirm the signing time is within the
    // validity range based on the fudge factor.
    let (_, _, range) = signer
        .verify_message_byte(&response_buf, Some(&request_mac), true)
        .unwrap();
    assert!(range.contains(&now));

    // The TSIG RR should indicate the correct TSIG error RCODE based on our
    // request TSIG being expired.
    assert_eq!(error, Some(TsigError::BadTime))
}

#[cfg(feature = "__dnssec")]
fn test_tsig_signer(key_name: Name) -> TSigner {
    // openssl rand -hex 32
    let test_key = vec![
        0x7a, 0xbc, 0x3d, 0x45, 0xf2, 0x01, 0x9e, 0x8b, 0xc5, 0x67, 0x12, 0x34, 0xab, 0xcd, 0xef,
        0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xab, 0xcd,
        0xef, 0x01,
    ];

    TSigner::new(test_key, TsigAlgorithm::HmacSha256, key_name, 300).unwrap()
}

#[cfg(feature = "__dnssec")]
fn test_update_message(name: Name) -> Message {
    let q = Query::new(name.clone(), RecordType::SOA);

    let add_rec = Record::from_rdata(name, 3600, RData::A(A::new(192, 168, 1, 10)));
    let mut message = Message::query();
    message.metadata.op_code = OpCode::Update;
    message.add_query(q).add_authority(add_rec);
    message
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_zone_signing() {
    use hickory_proto::{dnssec::rdata::RRSIG, rr::RecordData};

    subscribe();

    let handler = create_secure_example();

    let message_request = MessageRequest::mock(
        Metadata::new(0, MessageType::Query, OpCode::Query),
        Query::new(handler.origin().clone().into(), RecordType::AXFR),
    );
    let request = Request::from_message(
        message_request,
        (Ipv4Addr::LOCALHOST, 30000).into(),
        Protocol::Tcp,
    )
    .unwrap();
    let (results, _) = handler
        .zone_transfer(
            &request,
            LookupOptions::for_dnssec(),
            TokioTime::current_time(),
        )
        .await
        .unwrap();
    let records = results.unwrap();

    assert!(
        records
            .iter()
            .any(|r| r.record_type() == RecordType::DNSKEY),
        "must contain a DNSKEY"
    );

    for record in records.iter() {
        if record.record_type() == RecordType::RRSIG {
            continue;
        }
        if record.record_type() == RecordType::DNSKEY {
            continue;
        }

        // validate all records have associated RRSIGs after signing
        assert!(
            records
                .iter()
                .filter_map(|r| {
                    match r.record_type() {
                        RecordType::RRSIG if r.name == record.name => RRSIG::try_borrow(&r.data),
                        _ => None,
                    }
                })
                .any(|rrsig| rrsig.input().type_covered == record.record_type()),
            "record type not covered: {record:?}"
        );
    }
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_get_nsec() {
    subscribe();
    let name = Name::from_str("zzz.example.com.").unwrap();
    let handler = create_secure_example();
    let lower_name = LowerName::from(name.clone());

    let results = handler
        .nsec_records(&lower_name, false, LookupOptions::for_dnssec())
        .await
        .unwrap();

    for record in &results {
        assert!(record.name < name);
    }
}

#[tokio::test]
async fn test_journal() {
    subscribe();
    // test that this message can be inserted
    let conn = Connection::open_in_memory().expect("could not create in memory DB");
    let mut journal = Journal::new(conn).unwrap();
    journal.schema_up().unwrap();

    let mut handler = create_example();
    handler.set_journal(journal).await;
    handler.persist_to_journal().await.unwrap();

    let new_name = Name::from_str("new.example.com.").unwrap();
    let delete_name = Name::from_str("www.example.com.").unwrap();
    let new_record =
        Record::from_rdata(new_name.clone(), 0, RData::A(A::new(10, 11, 12, 13))).clone();
    let mut delete_record =
        Record::from_rdata(delete_name.clone(), 0, RData::A(A::new(93, 184, 215, 14)));
    delete_record.dns_class = DNSClass::NONE;
    handler
        .update_records(&[new_record.clone(), delete_record], true)
        .await
        .unwrap();

    // assert that the correct set of records is there.
    let new_rrset: Vec<Record> = handler
        .lookup(
            &new_name.clone().into(),
            RecordType::A,
            None,
            LookupOptions::default(),
        )
        .await
        .unwrap()
        .iter()
        .cloned()
        .collect();
    assert!(new_rrset.iter().all(|r| *r == new_record));
    let lower_delete_name = LowerName::from(delete_name);

    let delete_rrset = handler
        .lookup(
            &lower_delete_name,
            RecordType::A,
            None,
            LookupOptions::default(),
        )
        .await
        .unwrap();
    assert!(delete_rrset.was_empty());

    // that record should have been recorded... let's reload the journal and see if we get it.
    let in_memory = InMemoryZoneHandler::empty(
        handler.origin().clone().into(),
        AxfrPolicy::Deny,
        #[cfg(feature = "__dnssec")]
        Some(NxProofKind::Nsec),
    );

    let mut recovered_handler =
        SqliteZoneHandler::<TokioRuntimeProvider>::new(in_memory, AxfrPolicy::Deny, false, false);
    recovered_handler
        .recover_with_journal(handler.journal().await.as_ref().expect("journal not Some"))
        .await
        .expect("recovery");

    // assert that the correct set of records is there.
    let new_rrset: Vec<Record> = recovered_handler
        .lookup(
            &new_name.into(),
            RecordType::A,
            None,
            LookupOptions::default(),
        )
        .await
        .unwrap()
        .iter()
        .cloned()
        .collect();
    assert!(new_rrset.iter().all(|r| *r == new_record));

    let delete_rrset = handler
        .lookup(
            &lower_delete_name,
            RecordType::A,
            None,
            LookupOptions::default(),
        )
        .await
        .unwrap();
    assert!(delete_rrset.was_empty());
}

#[tokio::test]
async fn test_recovery() {
    subscribe();
    // test that this message can be inserted
    let conn = Connection::open_in_memory().expect("could not create in memory DB");
    let mut journal = Journal::new(conn).unwrap();
    journal.schema_up().unwrap();

    let mut handler = create_example();
    handler.set_journal(journal).await;
    handler.persist_to_journal().await.unwrap();

    let journal = handler.journal().await;
    let journal = journal
        .as_ref()
        .expect("test should have associated journal");
    let in_memory = InMemoryZoneHandler::empty(
        handler.origin().clone().into(),
        AxfrPolicy::Deny,
        #[cfg(feature = "__dnssec")]
        Some(NxProofKind::Nsec),
    );

    let mut recovered_handler =
        SqliteZoneHandler::<TokioRuntimeProvider>::new(in_memory, AxfrPolicy::Deny, false, false);

    recovered_handler
        .recover_with_journal(journal)
        .await
        .expect("recovery");

    assert_eq!(
        recovered_handler.records().await.len(),
        handler.records().await.len()
    );

    assert!(
        recovered_handler
            .lookup(
                handler.origin(),
                RecordType::SOA,
                None,
                LookupOptions::default()
            )
            .await
            .unwrap()
            .iter()
            .zip(
                handler
                    .lookup(
                        handler.origin(),
                        RecordType::SOA,
                        None,
                        LookupOptions::default()
                    )
                    .await
                    .unwrap()
                    .iter()
            )
            .all(|(r1, r2)| r1 == r2)
    );

    let recovered_records = recovered_handler.records().await;
    let records = handler.records().await;

    assert!(recovered_records.iter().all(|(rr_key, rr_set)| {
        let other_rr_set = records
            .get(rr_key)
            .unwrap_or_else(|| panic!("key doesn't exist: {rr_key:?}"));
        rr_set
            .records_without_rrsigs()
            .zip(other_rr_set.records_without_rrsigs())
            .all(|(record, other_record)| {
                record.ttl == other_record.ttl && record.data == other_record.data
            })
    },));

    assert!(records.iter().all(|(rr_key, rr_set)| {
        let other_rr_set = recovered_records
            .get(rr_key)
            .unwrap_or_else(|| panic!("key doesn't exist: {rr_key:?}"));
        rr_set
            .records_without_rrsigs()
            .zip(other_rr_set.records_without_rrsigs())
            .all(|(record, other_record)| {
                record.ttl == other_record.ttl && record.data == other_record.data
            })
    }));
}

#[tokio::test]
async fn test_axfr_allow_all() {
    subscribe();
    let mut handler = create_example();
    handler.set_axfr_policy(AxfrPolicy::AllowAll);

    let request = Request::from_message(
        MessageRequest::mock(
            *TEST_METADATA,
            Query::new(Name::from_str("example.com.").unwrap(), RecordType::AXFR),
        ),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        Protocol::Udp,
    )
    .unwrap();

    let result = handler
        .zone_transfer(
            &request,
            LookupOptions::default(),
            TokioTime::current_time(),
        )
        .await
        .unwrap()
        .0
        .unwrap();

    // just update this if the count goes up in the zone
    assert_eq!(result.iter().count(), 12);
}

#[tokio::test]
async fn test_axfr_deny_all() {
    subscribe();
    let mut handler = create_example();
    handler.set_axfr_policy(AxfrPolicy::Deny);

    let request = Request::from_message(
        MessageRequest::mock(
            *TEST_METADATA,
            Query::new(Name::from_str("example.com.").unwrap(), RecordType::AXFR),
        ),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        Protocol::Udp,
    )
    .unwrap();

    let err = handler
        .zone_transfer(
            &request,
            LookupOptions::default(),
            TokioTime::current_time(),
        )
        .await
        .unwrap()
        .0
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(
        err,
        LookupError::ResponseCode(ResponseCode::Refused)
    ))
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_axfr_deny_unsigned() {
    subscribe();
    let mut handler = create_example();
    handler.set_axfr_policy(AxfrPolicy::AllowSigned);

    let query = LowerQuery::from(Query::new(
        Name::from_str("example.com.").unwrap(),
        RecordType::AXFR,
    ));
    let request = Request::from_message(
        MessageRequest::mock(*TEST_METADATA, query),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        Protocol::Udp,
    )
    .unwrap();

    let err = handler
        .zone_transfer(
            &request,
            LookupOptions::default(),
            TokioTime::current_time(),
        )
        .await
        .unwrap()
        .0
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(
        err,
        LookupError::ResponseCode(ResponseCode::Refused)
    ))
}

#[cfg(feature = "__dnssec")]
#[tokio::test]
async fn test_axfr_allow_tsig_signed() {
    subscribe();

    let signer = test_tsig_signer(Name::from_str("test-tsig-key").unwrap());

    let mut handler = create_example();
    handler.set_axfr_policy(AxfrPolicy::AllowSigned);
    handler.set_tsig_signers(vec![signer.clone()]);

    let query = Query::new(Name::from_str("example.com.").unwrap(), RecordType::AXFR);
    let mut message = Message::query();
    message.add_query(query);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .unwrap();

    let (sig, _) = signer.sign_message(&message, now).unwrap();
    message.set_signature(sig);

    // Round-trip the Message bytes into a MessageRequest.
    let bytes = message.to_bytes().unwrap();
    let request =
        Request::from_bytes(bytes, SocketAddr::from(([127, 0, 0, 1], 53)), Protocol::Udp).unwrap();

    let (resp, resp_signer) = handler
        .zone_transfer(
            &request,
            LookupOptions::default(),
            TokioTime::current_time(),
        )
        .await
        .unwrap();

    // We should get results back.
    assert_eq!(resp.unwrap().iter().count(), 12);
    // And there should be a signer returned. See `test_update_tsig_valid` for
    // testing that the response signer works as expected - the logic is the same
    // between updates + AXFR.
    assert!(resp_signer.is_some());
}

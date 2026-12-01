#![cfg(feature = "__dnssec")]

//! These tests exercise DNSSEC validation of responses involving CNAMEs, and confirm validation
//! fails when omitting necessary NSEC/NSEC3 records.
//!
//! See conformance/dns-test/examples/cname.rs for interactive experimentation with the same zone
//! files.
//!
//! Note that the responses for some of these tests do not contain any NSEC or NSEC3 records. We
//! retain them for completeness, and to check that the unmodified response validates correctly.
//!
//! # Limitations
//!
//! * In these tests, wildcard names only get expanded with one additional label so far.
//! * QTYPE=ANY is not tested here.
//! * None of the NODATA tests are at empty non-terminal names, they all involve a name that has
//!   records of some other type.
//! * These tests currently assume that every NSEC/NSEC3 record included in a response is necessary
//!   for validation. It's possible that this is not the case, and some records that do get included
//!   by the name server's algorithm are not necessary for validation.

use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{Arc, LazyLock},
    time::Duration,
};

use async_trait::async_trait;
use hickory_integration::{generate_key, mock_request_handler::encode_response, print_response};
use hickory_net::{
    DnsError, NetError,
    client::{Client, ClientHandle, DnssecClient},
    runtime::{Time, TokioRuntimeProvider},
    udp::UdpClientStream,
};
use hickory_proto::{
    dnssec::{
        DnssecSigner, Nsec3HashAlgorithm, Proof, TrustAnchors,
        rdata::{DNSKEY, DNSSECRData},
    },
    op::{DnsResponse, Message, MessageType, Metadata, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, LowerName, Name, RData, Record, RecordType, RrKey,
        rdata::{A, CNAME, SOA},
    },
};
use hickory_server::{
    Server,
    dnssec::NxProofKind,
    server::{Request, RequestHandler, ResponseInfo, Udp},
    store::in_memory::InMemoryZoneHandler,
    zone_handler::{AxfrPolicy, MessageResponseBuilder, ZoneHandler},
};
use test_support::subscribe;
use tokio::net::UdpSocket;
use tracing::error;

#[tokio::test]
async fn nsec_alias_nsec_target_positive() {
    run_test(
        RecordType::A,
        "exists.to-nsec.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "exists.to-nsec.alias-nsec.example."),
            (RecordType::A, "a.b.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_alias_nsec_target_nodata() {
    run_test(
        RecordType::MX,
        "exists.to-nsec.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "exists.to-nsec.alias-nsec.example."),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "a.b.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_alias_nsec_target_nxdomain() {
    run_test(
        RecordType::A,
        "nx.to-nsec.alias-nsec.example.",
        ResponseCode::NXDomain,
        &[
            (RecordType::CNAME, "nx.to-nsec.alias-nsec.example."),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
            (RecordType::NSEC, "target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec_alias_nsec_target_wildcard_positive() {
    run_test(
        RecordType::A,
        "wildcard.to-nsec.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "wildcard.to-nsec.alias-nsec.example."),
            (RecordType::A, "w.w.target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_alias_nsec_target_wildcard_nodata() {
    run_test(
        RecordType::MX,
        "wildcard.to-nsec.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "wildcard.to-nsec.alias-nsec.example."),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec_wildcard_alias_nsec_target_positive() {
    run_test(
        RecordType::A,
        "w.exists.wildcards.to-nsec.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.exists.wildcards.to-nsec.alias-nsec.example.",
            ),
            (RecordType::A, "a.b.target-nsec.example."),
            (
                RecordType::NSEC,
                "*.exists.wildcards.to-nsec.alias-nsec.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_wildcard_alias_nsec_target_nodata() {
    run_test(
        RecordType::MX,
        "w.exists.wildcards.to-nsec.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.exists.wildcards.to-nsec.alias-nsec.example.",
            ),
            (
                RecordType::NSEC,
                "*.exists.wildcards.to-nsec.alias-nsec.example.",
            ),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "a.b.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_wildcard_alias_nsec_target_nxdomain() {
    run_test(
        RecordType::A,
        "w.nx.wildcards.to-nsec.alias-nsec.example.",
        ResponseCode::NXDomain,
        &[
            (
                RecordType::CNAME,
                "w.nx.wildcards.to-nsec.alias-nsec.example.",
            ),
            (
                RecordType::NSEC,
                "*.nx.wildcards.to-nsec.alias-nsec.example.",
            ),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
            (RecordType::NSEC, "target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec_wildcard_alias_nsec_target_wildcard_positive() {
    run_test(
        RecordType::A,
        "w.wildcard.wildcards.to-nsec.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.wildcard.wildcards.to-nsec.alias-nsec.example.",
            ),
            (RecordType::A, "w.w.target-nsec.example."),
            (
                RecordType::NSEC,
                "*.wildcard.wildcards.to-nsec.alias-nsec.example.",
            ),
            (RecordType::NSEC, "*.w.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_wildcard_alias_nsec_target_wildcard_nodata() {
    run_test(
        RecordType::MX,
        "w.wildcard.wildcards.to-nsec.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.wildcard.wildcards.to-nsec.alias-nsec.example.",
            ),
            (
                RecordType::NSEC,
                "*.wildcard.wildcards.to-nsec.alias-nsec.example.",
            ),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec_alias_nsec3_target_positive() {
    run_test(
        RecordType::A,
        "exists.to-nsec3.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "exists.to-nsec3.alias-nsec.example."),
            (RecordType::A, "a.b.target-nsec3.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_alias_nsec3_target_nodata() {
    run_test(
        RecordType::MX,
        "exists.to-nsec3.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "exists.to-nsec3.alias-nsec.example."),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "qpl2u0t1fabj4gv5o3fjrjvqf09tp3b3.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_alias_nsec3_target_nxdomain() {
    run_test(
        RecordType::A,
        "nx.to-nsec3.alias-nsec.example.",
        ResponseCode::NXDomain,
        &[
            (RecordType::CNAME, "nx.to-nsec3.alias-nsec.example."),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "g1n5j8nm2u3biqfv912oda8734u251f9.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec_alias_nsec3_target_wildcard_positive() {
    run_test(
        RecordType::A,
        "wildcard.to-nsec3.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "wildcard.to-nsec3.alias-nsec.example."),
            (RecordType::A, "w.w.target-nsec3.example."),
            (
                RecordType::NSEC3,
                "2nic23oseosuq4foabvkeuhpvgaae32f.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_alias_nsec3_target_wildcard_nodata() {
    run_test(
        RecordType::MX,
        "wildcard.to-nsec3.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "wildcard.to-nsec3.alias-nsec.example."),
            (
                RecordType::NSEC3,
                "2nic23oseosuq4foabvkeuhpvgaae32f.target-nsec3.example.",
            ),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "t0h2jkda210nr91ljsrg9teek0dovh42.target-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "1qa888ts92dtmpa9k064rc1r18bj4tcv.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec_wildcard_alias_nsec3_target_positive() {
    run_test(
        RecordType::A,
        "w.exists.wildcards.to-nsec3.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.exists.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (RecordType::A, "a.b.target-nsec3.example."),
            (
                RecordType::NSEC,
                "*.exists.wildcards.to-nsec3.alias-nsec.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_wildcard_alias_nsec3_target_nodata() {
    run_test(
        RecordType::MX,
        "w.exists.wildcards.to-nsec3.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.exists.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (
                RecordType::NSEC,
                "*.exists.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "qpl2u0t1fabj4gv5o3fjrjvqf09tp3b3.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_wildcard_alias_nsec3_target_nxdomain() {
    run_test(
        RecordType::A,
        "w.nx.wildcards.to-nsec3.alias-nsec.example.",
        ResponseCode::NXDomain,
        &[
            (
                RecordType::CNAME,
                "w.nx.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (
                RecordType::NSEC,
                "*.nx.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "g1n5j8nm2u3biqfv912oda8734u251f9.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec_wildcard_alias_nsec3_target_wildcard_positive() {
    run_test(
        RecordType::A,
        "w.wildcard.wildcards.to-nsec3.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.wildcard.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (RecordType::A, "w.w.target-nsec3.example."),
            (
                RecordType::NSEC,
                "*.wildcard.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (
                RecordType::NSEC3,
                "2nic23oseosuq4foabvkeuhpvgaae32f.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec_wildcard_alias_nsec3_target_wildcard_nodata() {
    run_test(
        RecordType::MX,
        "w.wildcard.wildcards.to-nsec3.alias-nsec.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.wildcard.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (
                RecordType::NSEC,
                "*.wildcard.wildcards.to-nsec3.alias-nsec.example.",
            ),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "2nic23oseosuq4foabvkeuhpvgaae32f.target-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "t0h2jkda210nr91ljsrg9teek0dovh42.target-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "1qa888ts92dtmpa9k064rc1r18bj4tcv.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec3_alias_nsec_target_positive() {
    run_test(
        RecordType::A,
        "exists.to-nsec.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "exists.to-nsec.alias-nsec3.example."),
            (RecordType::A, "a.b.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_alias_nsec_target_nodata() {
    run_test(
        RecordType::MX,
        "exists.to-nsec.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "exists.to-nsec.alias-nsec3.example."),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "a.b.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_alias_nsec_target_nxdomain() {
    run_test(
        RecordType::A,
        "nx.to-nsec.alias-nsec3.example.",
        ResponseCode::NXDomain,
        &[
            (RecordType::CNAME, "nx.to-nsec.alias-nsec3.example."),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
            (RecordType::NSEC, "target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec3_alias_nsec_target_wildcard_positive() {
    run_test(
        RecordType::A,
        "wildcard.to-nsec.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "wildcard.to-nsec.alias-nsec3.example."),
            (RecordType::A, "w.w.target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_alias_nsec_target_wildcard_nodata() {
    run_test(
        RecordType::MX,
        "wildcard.to-nsec.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "wildcard.to-nsec.alias-nsec3.example."),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec3_wildcard_alias_nsec_target_positive() {
    run_test(
        RecordType::A,
        "w.exists.wildcards.to-nsec.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.exists.wildcards.to-nsec.alias-nsec3.example.",
            ),
            (RecordType::A, "a.b.target-nsec.example."),
            (
                RecordType::NSEC3,
                "sbe5gai2cbmeb8k19j5s2iec0fl4rei5.alias-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_wildcard_alias_nsec_target_nodata() {
    run_test(
        RecordType::MX,
        "w.exists.wildcards.to-nsec.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.exists.wildcards.to-nsec.alias-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "sbe5gai2cbmeb8k19j5s2iec0fl4rei5.alias-nsec3.example.",
            ),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "a.b.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_wildcard_alias_nsec_target_nxdomain() {
    run_test(
        RecordType::A,
        "w.nx.wildcards.to-nsec.alias-nsec3.example.",
        ResponseCode::NXDomain,
        &[
            (
                RecordType::CNAME,
                "w.nx.wildcards.to-nsec.alias-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "r9j25n6ier3373lfjjf2tc23b3ao298b.alias-nsec3.example.",
            ),
            (RecordType::SOA, "target-nsec3.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
            (RecordType::NSEC, "target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec3_wildcard_alias_nsec_target_wildcard_positive() {
    run_test(
        RecordType::A,
        "w.wildcard.wildcards.to-nsec.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.wildcard.wildcards.to-nsec.alias-nsec3.example.",
            ),
            (RecordType::A, "w.w.target-nsec.example."),
            (
                RecordType::NSEC3,
                "nb08c00vs3fki7pgs1435vput2gc5l3k.alias-nsec3.example.",
            ),
            (RecordType::NSEC, "*.w.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_wildcard_alias_nsec_target_wildcard_nodata() {
    run_test(
        RecordType::MX,
        "w.wildcard.wildcards.to-nsec.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.wildcard.wildcards.to-nsec.alias-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "nb08c00vs3fki7pgs1435vput2gc5l3k.alias-nsec3.example.",
            ),
            (RecordType::SOA, "target-nsec.example."),
            (RecordType::NSEC, "*.w.target-nsec.example."),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec3_alias_nsec3_target_positive() {
    run_test(
        RecordType::A,
        "exists.to-nsec3.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "exists.to-nsec3.alias-nsec3.example."),
            (RecordType::A, "a.b.target-nsec3.example."),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_alias_nsec3_target_nodata() {
    run_test(
        RecordType::MX,
        "exists.to-nsec3.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "exists.to-nsec3.alias-nsec3.example."),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "qpl2u0t1fabj4gv5o3fjrjvqf09tp3b3.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_alias_nsec3_target_nxdomain() {
    run_test(
        RecordType::A,
        "nx.to-nsec3.alias-nsec3.example.",
        ResponseCode::NXDomain,
        &[
            (RecordType::CNAME, "nx.to-nsec3.alias-nsec3.example."),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "g1n5j8nm2u3biqfv912oda8734u251f9.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec3_alias_nsec3_target_wildcard_positive() {
    run_test(
        RecordType::A,
        "wildcard.to-nsec3.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "wildcard.to-nsec3.alias-nsec3.example."),
            (RecordType::A, "w.w.target-nsec3.example."),
            (
                RecordType::NSEC3,
                "2nic23oseosuq4foabvkeuhpvgaae32f.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_alias_nsec3_target_wildcard_nodata() {
    run_test(
        RecordType::MX,
        "wildcard.to-nsec3.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (RecordType::CNAME, "wildcard.to-nsec3.alias-nsec3.example."),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "2nic23oseosuq4foabvkeuhpvgaae32f.target-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "t0h2jkda210nr91ljsrg9teek0dovh42.target-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "1qa888ts92dtmpa9k064rc1r18bj4tcv.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec3_wildcard_alias_nsec3_target_positive() {
    run_test(
        RecordType::A,
        "w.exists.wildcards.to-nsec3.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.exists.wildcards.to-nsec3.alias-nsec3.example.",
            ),
            (RecordType::A, "a.b.target-nsec3.example."),
            (
                RecordType::NSEC3,
                "mptdq98029nvp3n87eoh878rd91jukcg.alias-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_wildcard_alias_nsec3_target_nodata() {
    run_test(
        RecordType::MX,
        "w.exists.wildcards.to-nsec3.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.exists.wildcards.to-nsec3.alias-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "mptdq98029nvp3n87eoh878rd91jukcg.alias-nsec3.example.",
            ),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "qpl2u0t1fabj4gv5o3fjrjvqf09tp3b3.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_wildcard_alias_nsec3_target_nxdomain() {
    run_test(
        RecordType::A,
        "w.nx.wildcards.to-nsec3.alias-nsec3.example.",
        ResponseCode::NXDomain,
        &[
            (
                RecordType::CNAME,
                "w.nx.wildcards.to-nsec3.alias-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "5obie68n8ehobsg31te4aqgj4t5jtivi.alias-nsec3.example.",
            ),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "g1n5j8nm2u3biqfv912oda8734u251f9.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn nsec3_wildcard_alias_nsec3_target_wildcard_positive() {
    run_test(
        RecordType::A,
        "w.wildcard.wildcards.to-nsec3.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.wildcard.wildcards.to-nsec3.alias-nsec3.example.",
            ),
            (RecordType::A, "w.w.target-nsec3.example."),
            (
                RecordType::NSEC3,
                "22gl844nkehl6i1i4c7qirb495pm9n1l.alias-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "2nic23oseosuq4foabvkeuhpvgaae32f.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn nsec3_wildcard_alias_nsec3_target_wildcard_nodata() {
    run_test(
        RecordType::MX,
        "w.wildcard.wildcards.to-nsec3.alias-nsec3.example.",
        ResponseCode::NoError,
        &[
            (
                RecordType::CNAME,
                "w.wildcard.wildcards.to-nsec3.alias-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "22gl844nkehl6i1i4c7qirb495pm9n1l.alias-nsec3.example.",
            ),
            (RecordType::SOA, "target-nsec3.example."),
            (
                RecordType::NSEC3,
                "2nic23oseosuq4foabvkeuhpvgaae32f.target-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "t0h2jkda210nr91ljsrg9teek0dovh42.target-nsec3.example.",
            ),
            (
                RecordType::NSEC3,
                "1qa888ts92dtmpa9k064rc1r18bj4tcv.target-nsec3.example.",
            ),
        ],
    )
    .await;
}

async fn run_test(
    query_type: RecordType,
    query_name: &str,
    rcode: ResponseCode,
    response_rrsets: &[(RecordType, &str)],
) {
    // Setup
    subscribe();
    let query_name = Name::from_ascii(query_name).unwrap();
    static ZONES: LazyLock<SignedZones> = LazyLock::new(SignedZones::new);
    let target_nsec_records = ZONES.target_nsec_zone.records().await;
    let target_nsec3_records = ZONES.target_nsec3_zone.records().await;
    let alias_nsec_records = ZONES.alias_nsec_zone.records().await;
    let alias_nsec3_records = ZONES.alias_nsec3_zone.records().await;

    // Assemble response
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    message.add_query(Query::new(query_name.clone(), query_type));
    message.metadata.response_code = rcode;
    for (rr_type, rr_name) in response_rrsets {
        let rr_name = Name::from_ascii(rr_name).unwrap();
        let rrset_opt = [&rr_name, &rr_name.clone().into_wildcard()]
            .into_iter()
            .find_map(|candidate_name| {
                let key = RrKey::new(LowerName::from(candidate_name), *rr_type);
                target_nsec_records
                    .get(&key)
                    .or_else(|| target_nsec3_records.get(&key))
                    .or_else(|| alias_nsec_records.get(&key))
                    .or_else(|| alias_nsec3_records.get(&key))
            });
        let Some(rrset) = rrset_opt else {
            panic!("could not find RRset in zones for {rr_name} {rr_type}");
        };
        let records = rrset
            .records_with_rrsigs()
            .map(|r| Record::from_rdata(rr_name.clone(), r.ttl, r.data.clone()));
        match rr_type {
            RecordType::A | RecordType::CNAME => message.add_answers(records),
            RecordType::SOA | RecordType::NSEC | RecordType::NSEC3 => {
                message.add_authorities(records)
            }
            _ => panic!("unexpected record type: {rr_type}"),
        };
    }

    // Validate unmodified response
    let response = do_request(
        &query_name,
        query_type,
        DnsResponse::from_message(message.clone()).unwrap(),
        &ZONES,
    )
    .await
    .expect("unmodified response was rejected");
    print_response(&response);
    assert_eq!(response.metadata.response_code, rcode);

    // Try validating with NSEC/NSEC3 record excluded
    for (rr_type, rr_name) in response_rrsets {
        if *rr_type != RecordType::NSEC && *rr_type != RecordType::NSEC3 {
            continue;
        }

        let rr_name = Name::from_ascii(rr_name).unwrap();
        let mut message = message.clone();

        let predicate = |record: &Record| {
            if record.name != rr_name {
                return true;
            }
            if record.record_type() == *rr_type {
                return false;
            }
            if let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = &record.data {
                if rrsig.input().type_covered == *rr_type {
                    return false;
                }
            }
            true
        };
        message.answers.retain(predicate);
        message.authorities.retain(predicate);

        let result = do_request(
            &query_name,
            query_type,
            DnsResponse::from_message(message).unwrap(),
            &ZONES,
        )
        .await;
        let error = match result {
            Err(error) => error,
            Ok(resp) => panic!("request succeeded when excluding {rr_name} {rr_type}\n{resp:?}"),
        };
        let NetError::Dns(DnsError::Nsec { proof, .. }) = error else {
            panic!("unexpected error kind {error}");
        };
        assert_eq!(proof, Proof::Bogus);
    }
}

async fn do_request(
    query_name: &Name,
    query_type: RecordType,
    response: DnsResponse,
    zones: &SignedZones,
) -> Result<DnsResponse, NetError> {
    let handler = MockHandler {
        query_name: query_name.into(),
        query_type,
        response,
        dnskey_responses: zones.dnskey_responses.clone(),
    };

    // Server setup
    let udp_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_addr = udp_socket.local_addr().unwrap();
    let mut server = Server::builder(handler).build();
    server.register(Udp::new(udp_socket));

    // Client setup
    let stream = UdpClientStream::builder(local_addr, TokioRuntimeProvider::new()).build();
    let (client, bg) = Client::from_sender(stream);
    let mut client = DnssecClient::from_client(client, zones.trust_anchors.clone());
    tokio::spawn(bg);

    client
        .query(query_name.clone(), DNSClass::IN, query_type)
        .await
}

/// Contains records for the four signed zones used in these tests.
struct SignedZones {
    target_nsec_zone: InMemoryZoneHandler,
    target_nsec3_zone: InMemoryZoneHandler,
    alias_nsec_zone: InMemoryZoneHandler,
    alias_nsec3_zone: InMemoryZoneHandler,

    trust_anchors: Arc<TrustAnchors>,
    dnskey_responses: Arc<BTreeMap<LowerName, DnsResponse>>,
}

impl SignedZones {
    fn new() -> Self {
        let target_nsec_zone_name = Name::from_ascii("target-nsec.example.").unwrap();
        let mut target_nsec_zone = InMemoryZoneHandler::empty(
            target_nsec_zone_name.clone(),
            AxfrPolicy::Deny,
            Some(NxProofKind::Nsec),
        );

        target_nsec_zone.upsert_mut(
            Record::from_rdata(
                target_nsec_zone_name.clone(),
                TTL,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns1.example.").unwrap(),
                    Name::from_ascii("root.ns1.example.").unwrap(),
                    0,
                    3600,
                    300,
                    3600000,
                    3600,
                )),
            ),
            0,
        );

        // These records act as targets of aliases.
        target_nsec_zone.upsert_mut(
            Record::from_rdata(
                Name::from_ascii("a.b.target-nsec.example.").unwrap(),
                TTL,
                RData::A(A::new(10, 0, 0, 1)),
            ),
            0,
        );
        target_nsec_zone.upsert_mut(
            Record::from_rdata(
                Name::from_ascii("*.w.target-nsec.example.").unwrap(),
                TTL,
                RData::A(A::new(10, 0, 0, 1)),
            ),
            0,
        );

        let (target_nsec_key, target_nsec_public_key) = generate_key();
        target_nsec_zone
            .add_zone_signing_key_mut(DnssecSigner::new(
                DNSKEY::from_key(&target_nsec_public_key),
                target_nsec_key,
                target_nsec_zone_name.clone(),
                SIG_DURATION,
            ))
            .unwrap();
        target_nsec_zone.secure_zone_mut().unwrap();

        let target_nsec3_zone_name = Name::from_ascii("target-nsec3.example.").unwrap();
        let mut target_nsec3_zone = InMemoryZoneHandler::empty(
            target_nsec3_zone_name.clone(),
            AxfrPolicy::Deny,
            Some(NxProofKind::Nsec3 {
                algorithm: Nsec3HashAlgorithm::SHA1,
                salt: (*b"").into(),
                iterations: 0,
                opt_out: false,
            }),
        );

        target_nsec3_zone.upsert_mut(
            Record::from_rdata(
                target_nsec3_zone_name.clone(),
                TTL,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns2.example.").unwrap(),
                    Name::from_ascii("root.ns2.example.").unwrap(),
                    0,
                    3600,
                    300,
                    3600000,
                    3600,
                )),
            ),
            0,
        );

        // These records act as targets of aliases.
        target_nsec3_zone.upsert_mut(
            Record::from_rdata(
                Name::from_ascii("a.b.target-nsec3.example.").unwrap(),
                TTL,
                RData::A(A::new(10, 0, 0, 1)),
            ),
            0,
        );
        target_nsec3_zone.upsert_mut(
            Record::from_rdata(
                Name::from_ascii("*.w.target-nsec3.example.").unwrap(),
                TTL,
                RData::A(A::new(10, 0, 0, 1)),
            ),
            0,
        );

        let (nsec3_key, target_nsec3_public_key) = generate_key();
        target_nsec3_zone
            .add_zone_signing_key_mut(DnssecSigner::new(
                DNSKEY::from_key(&target_nsec3_public_key),
                nsec3_key,
                target_nsec3_zone_name.clone(),
                SIG_DURATION,
            ))
            .unwrap();
        target_nsec3_zone.secure_zone_mut().unwrap();

        let alias_nsec_zone_name = Name::from_ascii("alias-nsec.example.").unwrap();
        let mut alias_nsec_zone = InMemoryZoneHandler::empty(
            alias_nsec_zone_name.clone(),
            AxfrPolicy::Deny,
            Some(NxProofKind::Nsec),
        );

        alias_nsec_zone.upsert_mut(
            Record::from_rdata(
                alias_nsec_zone_name.clone(),
                TTL,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns3.example.").unwrap(),
                    Name::from_ascii("root.ns3.example.").unwrap(),
                    0,
                    3600,
                    300,
                    3600000,
                    3600,
                )),
            ),
            0,
        );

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
            alias_nsec_zone.upsert_mut(
                Record::from_rdata(
                    Name::from_ascii(alias).unwrap(),
                    TTL,
                    RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
                ),
                0,
            );
        }

        let (alias_nsec_key, alias_nsec_public_key) = generate_key();
        alias_nsec_zone
            .add_zone_signing_key_mut(DnssecSigner::new(
                DNSKEY::from_key(&alias_nsec_public_key),
                alias_nsec_key,
                alias_nsec_zone_name.clone(),
                SIG_DURATION,
            ))
            .unwrap();
        alias_nsec_zone.secure_zone_mut().unwrap();

        let alias_nsec3_zone_name = Name::from_ascii("alias-nsec3.example.").unwrap();
        let mut alias_nsec3_zone = InMemoryZoneHandler::empty(
            alias_nsec3_zone_name.clone(),
            AxfrPolicy::Deny,
            Some(NxProofKind::Nsec3 {
                algorithm: Nsec3HashAlgorithm::SHA1,
                salt: (*b"").into(),
                iterations: 0,
                opt_out: false,
            }),
        );

        alias_nsec3_zone.upsert_mut(
            Record::from_rdata(
                alias_nsec3_zone_name.clone(),
                TTL,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns4.example.").unwrap(),
                    Name::from_ascii("root.ns4.example.").unwrap(),
                    0,
                    3600,
                    300,
                    3600000,
                    3600,
                )),
            ),
            0,
        );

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
            alias_nsec3_zone.upsert_mut(
                Record::from_rdata(
                    Name::from_ascii(alias).unwrap(),
                    TTL,
                    RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
                ),
                0,
            );
        }

        let (alias_nsec3_key, alias_nsec3_public_key) = generate_key();
        alias_nsec3_zone
            .add_zone_signing_key_mut(DnssecSigner::new(
                DNSKEY::from_key(&alias_nsec3_public_key),
                alias_nsec3_key,
                alias_nsec3_zone_name.clone(),
                SIG_DURATION,
            ))
            .unwrap();
        alias_nsec3_zone.secure_zone_mut().unwrap();

        let mut trust_anchors = TrustAnchors::empty();
        trust_anchors.insert(
            &target_nsec_public_key,
            LowerName::from(&target_nsec_zone_name),
        );
        trust_anchors.insert(
            &target_nsec3_public_key,
            LowerName::from(&target_nsec3_zone_name),
        );
        trust_anchors.insert(
            &alias_nsec_public_key,
            LowerName::from(&alias_nsec_zone_name),
        );
        trust_anchors.insert(
            &alias_nsec3_public_key,
            LowerName::from(&alias_nsec3_zone_name),
        );

        let dnskey_responses = BTreeMap::from([
            (
                target_nsec_zone_name.into(),
                make_dnskey_response(&mut target_nsec_zone),
            ),
            (
                target_nsec3_zone_name.into(),
                make_dnskey_response(&mut target_nsec3_zone),
            ),
            (
                alias_nsec_zone_name.into(),
                make_dnskey_response(&mut alias_nsec_zone),
            ),
            (
                alias_nsec3_zone_name.into(),
                make_dnskey_response(&mut alias_nsec3_zone),
            ),
        ]);

        Self {
            target_nsec_zone,
            target_nsec3_zone,
            alias_nsec_zone,
            alias_nsec3_zone,
            trust_anchors: Arc::new(trust_anchors),
            dnskey_responses: Arc::new(dnskey_responses),
        }
    }
}

fn make_dnskey_response(handler: &mut InMemoryZoneHandler) -> DnsResponse {
    let name = handler.origin().clone();
    let key = RrKey::new(name.clone(), RecordType::DNSKEY);
    let rrset = handler.records_get_mut().get(&key).unwrap();
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    message.add_query(Query::new(name.into(), RecordType::DNSKEY));
    message.add_answers(rrset.records_with_rrsigs().cloned());
    DnsResponse::from_message(message).unwrap()
}

struct MockHandler {
    query_name: LowerName,
    query_type: RecordType,
    response: DnsResponse,
    dnskey_responses: Arc<BTreeMap<LowerName, DnsResponse>>,
}

#[async_trait]
impl RequestHandler for MockHandler {
    async fn handle_request<T: Time>(&self, request: &Request) -> ResponseInfo {
        let query = request.query();
        if query.name() == &self.query_name && query.query_type() == self.query_type {
            return encode_response(request, &self.response);
        } else if query.query_type() == RecordType::DNSKEY {
            if let Some(response) = self.dnskey_responses.get(query.name()) {
                return encode_response(request, response);
            }
        }

        error!(%query, "unexpected request");
        let response_builder = MessageResponseBuilder::from_message_request(request);
        let mut response_metadata = Metadata::response_from_request(&request.metadata);
        response_metadata.response_code = ResponseCode::ServFail;
        response_builder
            .build_no_records(response_metadata)
            .encode(request.protocol())
    }
}

const TTL: u32 = 3600;
const SIG_DURATION: Duration = Duration::from_secs(86400);

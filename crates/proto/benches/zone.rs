// Copyright 2015-2026 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

#![cfg(nightly)]
#![feature(test)]

extern crate test;

use std::fmt::Write;

use test::Bencher;

use hickory_proto::serialize::txt::Parser;

const SMALL_ZONE: &str = r#"$ORIGIN example.com.
$TTL 3600

; the start of authority
@   IN  SOA  ns1.example.com. hostmaster.example.com. (
                2026122801 ; serial
                7200       ; refresh
                900        ; retry
                1209600    ; expire
                300 )      ; minimum

; name servers
        IN  NS   ns1.example.com.
        IN  NS   ns2

; mail
@       IN  MX   10 mail
@       IN  MX   20 mail2.example.net.

; hosts
ns1     IN  A     192.0.2.1
ns2     IN  A     192.0.2.2
        IN  AAAA  2001:db8::2
mail    300 IN A  192.0.2.25
www     IN  A     192.0.2.80
        IN  AAAA  2001:db8::80
ftp     IN  CNAME www
api     60  IN CNAME www.example.com.

; text
@       IN  TXT  "v=spf1 mx a:mail.example.com -all"
_dmarc  IN  TXT  "v=DMARC1; p=reject; rua=mailto:postmaster@example.com"
note    IN  TXT  "a \"quoted\" word" "back\\slash" "semi;colon"
"#;

fn large_zone() -> String {
    let mut zone = String::with_capacity(64 * 1024);
    zone.push_str("$ORIGIN example.com.\n$TTL 3600\n");
    zone.push_str(
        "@ IN SOA ns1.example.com. hostmaster.example.com. (\n\
         \t2026122801 ; serial\n\
         \t7200       ; refresh\n\
         \t900        ; retry\n\
         \t1209600    ; expire\n\
         \t300 )      ; minimum\n",
    );
    zone.push_str("@ IN NS ns1\n@ IN NS ns2.example.net.\n\n");

    // each iteration emits 8 records
    for i in 0..125 {
        let (hi, lo) = (i / 250, i % 250 + 1);
        writeln!(zone, "; host group {i}").unwrap();
        writeln!(zone, "host{i}\tIN\tA\t10.0.{hi}.{lo}").unwrap();
        writeln!(zone, "\t\tIN\tAAAA\t2001:db8::{i:x}").unwrap();
        writeln!(
            zone,
            "\t\t300 IN TXT \"host {i}; rack=r{lo}\" \"owner=\\\"ops\\\"\""
        )
        .unwrap();
        writeln!(zone, "www{i} 600 IN CNAME host{i} ; alias").unwrap();
        writeln!(zone, "mail{i}.sub IN A 10.1.{hi}.{lo}").unwrap();
        writeln!(zone, "dept{i} IN MX 10 mail{i}.sub").unwrap();
        writeln!(zone, "        IN MX 20 backup.example.net.").unwrap();
        writeln!(zone, "txt{i} in txt \"v=spf1 ip4:10.0.{hi}.{lo} -all\"\n").unwrap();
    }

    zone
}

#[bench]
fn bench_parse_zone_small(b: &mut Bencher) {
    // sanity check, 5 names: @ (SOA, NS, MX, TXT), ns1, ns2 (A, AAAA), ...
    let (_, records) = Parser::new(SMALL_ZONE, None, None).parse().unwrap();
    assert_eq!(records.len(), 14);

    b.iter(|| {
        let result = Parser::new(test::black_box(SMALL_ZONE), None, None).parse();
        test::black_box(result.unwrap())
    });
}

#[bench]
fn bench_parse_zone_large(b: &mut Bencher) {
    let zone = large_zone();
    let (_, records) = Parser::new(zone.as_str(), None, None).parse().unwrap();
    let count = records
        .values()
        .map(|rrset| rrset.records_without_rrsigs().count())
        .sum::<usize>();
    assert_eq!(count, 3 + 125 * 8);

    b.iter(|| {
        let result = Parser::new(test::black_box(zone.as_str()), None, None).parse();
        test::black_box(result.unwrap())
    });
}

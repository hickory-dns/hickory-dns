// Copyright 2015-2017 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

#![allow(clippy::dbg_macro, clippy::print_stdout)]

use alloc::{string::ToString, vec::Vec};
use core::{
    cmp::Ordering,
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};
#[cfg(feature = "std")]
use std::{collections::hash_map::DefaultHasher, println};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use super::{IntoName, Name};
use crate::error::ProtoError;
use crate::serialize::binary::{
    BinDecodable, BinDecoder, BinEncodable, BinEncoder, DecodeError,
    bin_tests::{test_emit_data_set, test_read_data_set},
};

fn get_data() -> Vec<(Name, Vec<u8>)> {
    vec![
        (Name::from_str(".").unwrap(), vec![0]), // base case, only the root
        (Name::from_str("a.").unwrap(), vec![1, b'a', 0]), // a single 'a' label
        (
            Name::from_str("a.bc.").unwrap(),
            vec![1, b'a', 2, b'b', b'c', 0],
        ), // two labels, 'a.bc'
        (
            Name::from_str("a.♥.").unwrap(),
            vec![1, b'a', 7, b'x', b'n', b'-', b'-', b'g', b'6', b'h', 0],
        ), // two labels utf8, 'a.♥'
    ]
}

#[test]
fn test_num_labels() {
    assert_eq!(Name::from_str("*").unwrap().num_labels(), 0);
    assert_eq!(Name::from_str("a").unwrap().num_labels(), 1);
    assert_eq!(Name::from_str("*.b").unwrap().num_labels(), 1);
    assert_eq!(Name::from_str("a.b").unwrap().num_labels(), 2);
    assert_eq!(Name::from_str("*.b.c").unwrap().num_labels(), 2);
    assert_eq!(Name::from_str("a.b.c").unwrap().num_labels(), 3);
}

#[test]
fn test_read() {
    test_read_data_set(get_data(), |mut d| Name::read(&mut d));
}

#[test]
fn test_write_to() {
    test_emit_data_set(get_data(), |e, n| n.emit(e));
}

#[test]
fn test_pointer() {
    let mut bytes = Vec::with_capacity(512);

    let first = Name::from_str("ra.rb.rc.").unwrap();
    let second = Name::from_str("rb.rc.").unwrap();
    let third = Name::from_str("rc.").unwrap();
    let fourth = Name::from_str("z.ra.rb.rc.").unwrap();

    {
        let mut e = BinEncoder::new(&mut bytes);

        first.emit(&mut e).unwrap();
        assert_eq!(e.len(), 10); // should be 7 u8s...

        second.emit(&mut e).unwrap();
        // if this wrote the entire thing, then it would be +5... but a pointer should be +2
        assert_eq!(e.len(), 12);

        third.emit(&mut e).unwrap();
        assert_eq!(e.len(), 14);

        fourth.emit(&mut e).unwrap();
        assert_eq!(e.len(), 18);
    }

    // now read them back
    let mut d = BinDecoder::new(&bytes);

    let r_test = Name::read(&mut d).unwrap();
    assert_eq!(first, r_test);

    let r_test = Name::read(&mut d).unwrap();
    assert_eq!(second, r_test);

    let r_test = Name::read(&mut d).unwrap();
    assert_eq!(third, r_test);

    let r_test = Name::read(&mut d).unwrap();
    assert_eq!(fourth, r_test);
}

#[test]
fn test_pointer_with_pointer_ending_labels() {
    let mut bytes: Vec<u8> = Vec::with_capacity(512);

    let first = Name::from_str("ra.rb.rc.").unwrap();
    let second = Name::from_str("ra.rc.").unwrap();
    let third = Name::from_str("ra.rc.").unwrap();

    {
        let mut e = BinEncoder::new(&mut bytes);

        first.emit(&mut e).unwrap();
        assert_eq!(e.len(), 10);

        second.emit(&mut e).unwrap();
        // +5 with the first +3 being the text form of "ra" and +2 for the pointer to "rc".
        assert_eq!(e.len(), 15);

        // +2 with the pointer to "ra.rc" as previously seen.
        third.emit(&mut e).unwrap();
        assert_eq!(e.len(), 17);
    }

    // now read them back
    let mut d = BinDecoder::new(&bytes);

    let r_test = Name::read(&mut d).unwrap();
    assert_eq!(first, r_test);

    let r_test = Name::read(&mut d).unwrap();
    assert_eq!(second, r_test);

    let r_test = Name::read(&mut d).unwrap();
    assert_eq!(third, r_test);
}

#[test]
fn test_recursive_pointer() {
    // points to an invalid beginning label marker
    let bytes = vec![0xC0, 0x01];
    let mut d = BinDecoder::new(&bytes);

    assert!(Name::read(&mut d).is_err());

    // formerly a stack overflow, recursing back on itself
    let bytes = vec![0xC0, 0x00];
    let mut d = BinDecoder::new(&bytes);

    assert!(Name::read(&mut d).is_err());

    // formerly a stack overflow, recursing back on itself
    let bytes = vec![0x01, 0x41, 0xC0, 0x00];
    let mut d = BinDecoder::new(&bytes);

    assert!(Name::read(&mut d).is_err());

    // formerly a stack overflow, recursing by going past the end, then back to the beginning.
    //   this is disallowed based on the rule that all labels must be "prior" to the current label.
    let bytes = vec![0xC0, 0x02, 0xC0, 0x00];
    let mut d = BinDecoder::new(&bytes);

    assert!(Name::read(&mut d).is_err());
}

#[test]
#[cfg(feature = "std")]
fn test_long_pointer_chain_small_stack() {
    // Build a buffer of the form: [0x00, ptr->0, ptr->prev, ptr->prev, ...]
    let mut bytes = vec![0x00, 0xC0, 0x00];
    let mut last_ptr_offset: u16 = 1;
    for _ in 1..8000 {
        last_ptr_offset = bytes.len() as u16 - 2;
        bytes.extend(&u16::to_be_bytes(0xC000 | last_ptr_offset));
    }

    // Formerly a stack overflow
    let name = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut decoder = BinDecoder::new(&bytes).clone(last_ptr_offset);
            Name::read(&mut decoder).unwrap()
        })
        .unwrap()
        .join()
        .unwrap();

    assert_eq!(name, Name::root());
}

#[test]
fn test_bin_overlap_enforced() {
    let mut bytes: Vec<u8> = Vec::with_capacity(512);
    let n: u8 = 31;
    for _ in 0..=5 {
        bytes.extend(core::iter::repeat_n(n, n as usize));
    }
    bytes.push(n + 1);
    for b in 0..n {
        bytes.push(1 + n + b);
    }
    bytes.extend_from_slice(&[1, 0]);
    for b in 0..n {
        bytes.extend_from_slice(&[0xC0, b]);
    }
    let mut d = BinDecoder::new(&bytes);
    d.read_slice(n as usize).unwrap();
    assert!(Name::read(&mut d).is_err());
}

#[test]
fn test_bin_max_octets() {
    let mut bytes = Vec::with_capacity(512);
    for _ in 0..256 {
        bytes.extend_from_slice(&[1, b'a']);
    }
    bytes.push(0);

    let mut d = BinDecoder::new(&bytes);
    assert!(Name::read(&mut d).is_err());
}

#[test]
fn test_base_name() {
    let zone = Name::from_str("example.com.").unwrap();

    assert_eq!(zone.base_name(), Name::from_str("com.").unwrap());
    assert!(zone.base_name().base_name().is_root());
    assert!(zone.base_name().base_name().base_name().is_root());
}

#[test]
fn test_zone_of() {
    let zone = Name::from_str("example.com").unwrap();
    let www = Name::from_str("www.example.com").unwrap();
    let none = Name::from_str("none.com").unwrap();
    let root = Name::root();

    assert!(zone.zone_of(&zone));
    assert!(zone.zone_of(&www));
    assert!(!zone.zone_of(&none));
    assert!(root.zone_of(&zone));
    assert!(!zone.zone_of(&root));
}

#[test]
fn test_zone_of_case() {
    let zone = Name::from_ascii("examplE.cOm").unwrap();
    let www = Name::from_str("www.example.com").unwrap();
    let none = Name::from_str("none.com").unwrap();

    assert!(zone.zone_of(&zone));
    assert!(zone.zone_of(&www));
    assert!(!zone.zone_of(&none))
}

#[test]
fn test_partial_cmp_eq() {
    let root = Some(Name::from_labels(Vec::<&str>::new()).unwrap());
    let comparisons: Vec<(Name, Name)> = vec![
        (root.clone().unwrap(), root.clone().unwrap()),
        (
            Name::parse("example.", root.as_ref()).unwrap(),
            Name::parse("example", root.as_ref()).unwrap(),
        ),
    ];

    for (left, right) in comparisons {
        #[cfg(feature = "std")]
        println!("left: {left}, right: {right}");
        assert_eq!(left.partial_cmp(&right), Some(Ordering::Equal));
    }
}

#[test]
fn test_partial_cmp() {
    let comparisons: Vec<(Name, Name)> = vec![
        (
            Name::from_str("example.").unwrap(),
            Name::from_str("a.example.").unwrap(),
        ),
        (
            Name::from_str("a.example.").unwrap(),
            Name::from_str("yljkjljk.a.example.").unwrap(),
        ),
        (
            Name::from_str("yljkjljk.a.example.").unwrap(),
            Name::from_ascii("Z.a.example.").unwrap(),
        ),
        (
            Name::from_ascii("Z.a.example").unwrap(),
            Name::from_ascii("zABC.a.EXAMPLE.").unwrap(),
        ),
        (
            Name::from_ascii("zABC.a.EXAMPLE.").unwrap(),
            Name::from_str("z.example.").unwrap(),
        ),
        (
            Name::from_str("z.example").unwrap(),
            Name::from_labels(vec![&[1u8] as &[u8], b"z", b"example."]).unwrap(),
        ),
        (
            Name::from_labels(vec![&[1u8] as &[u8], b"z", b"example"]).unwrap(),
            Name::from_str("*.z.example.").unwrap(),
        ),
        (
            Name::from_str("*.z.example").unwrap(),
            Name::from_labels(vec![&[200u8] as &[u8], b"z", b"example."]).unwrap(),
        ),
    ];

    for (left, right) in comparisons {
        #[cfg(feature = "std")]
        println!("left: {left}, right: {right}");
        assert_eq!(left.cmp(&right), Ordering::Less);
    }
}

#[test]
fn test_cmp_ignore_case() {
    let comparisons: Vec<(Name, Name)> = vec![
        (
            Name::from_ascii("ExAmPle.").unwrap(),
            Name::from_ascii("example.").unwrap(),
        ),
        (
            Name::from_ascii("A.example.").unwrap(),
            Name::from_ascii("a.example.").unwrap(),
        ),
    ];

    for (left, right) in comparisons {
        #[cfg(feature = "std")]
        println!("left: {left}, right: {right}");
        assert_eq!(left, right);
    }
}

#[test]
fn test_from_ipv4() {
    let ip = IpAddr::V4(Ipv4Addr::new(26, 3, 0, 103));
    let name = Name::from_str("103.0.3.26.in-addr.arpa.").unwrap();

    assert_eq!(Into::<Name>::into(ip), name);
}

#[test]
fn test_from_ipv6() {
    let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x1));
    let name =
        Name::from_str("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")
            .unwrap();

    assert_eq!(Into::<Name>::into(ip), name);
}

#[test]
fn test_from_str() {
    assert_eq!(
        Name::from_str("www.example.com.").unwrap(),
        Name::from_labels(vec![b"www" as &[u8], b"example", b"com"]).unwrap()
    );
    assert_eq!(
        Name::from_str(".").unwrap(),
        Name::from_labels(Vec::<&str>::new()).unwrap()
    );
}

#[test]
fn test_fqdn() {
    assert!(Name::root().is_fqdn());
    assert!(Name::from_str(".").unwrap().is_fqdn());
    assert!(Name::from_str("www.example.com.").unwrap().is_fqdn());
    assert!(
        Name::from_labels(vec![b"www" as &[u8], b"example", b"com"])
            .unwrap()
            .is_fqdn()
    );

    assert!(!Name::new().is_fqdn());
    assert!(!Name::from_str("www.example.com").unwrap().is_fqdn());
    assert!(!Name::from_str("www.example").unwrap().is_fqdn());
    assert!(!Name::from_str("www").unwrap().is_fqdn());
}

#[test]
fn test_to_string() {
    assert_eq!(
        Name::from_str("www.example.com.").unwrap().to_string(),
        "www.example.com."
    );
    assert_eq!(
        Name::from_str("www.example.com").unwrap().to_string(),
        "www.example.com"
    );
}

#[test]
fn test_from_ascii() {
    let bytes_name = Name::from_labels(vec![b"WWW" as &[u8], b"example", b"COM"]).unwrap();
    let ascii_name = Name::from_ascii("WWW.example.COM.").unwrap();
    let lower_name = Name::from_ascii("www.example.com.").unwrap();

    assert!(bytes_name.eq_case(&ascii_name));
    assert!(!lower_name.eq_case(&ascii_name));
}

#[test]
fn test_from_utf8() {
    let bytes_name = Name::from_labels(vec![b"WWW" as &[u8], b"example", b"COM"]).unwrap();
    let utf8_name = Name::from_utf8("WWW.example.COM.").unwrap();
    let lower_name = Name::from_utf8("www.example.com.").unwrap();

    assert!(!bytes_name.eq_case(&utf8_name));
    assert!(lower_name.eq_case(&utf8_name));
}

#[test]
fn test_into_name() {
    let name = Name::from_utf8("www.example.com").unwrap();
    assert_eq!(Name::from_utf8("www.example.com").unwrap(), name);
    assert_eq!(
        Name::from_utf8("www.example.com").unwrap(),
        Name::from_utf8("www.example.com")
            .unwrap()
            .into_name()
            .unwrap()
    );
    assert_eq!(
        Name::from_utf8("www.example.com").unwrap(),
        "www.example.com".into_name().unwrap()
    );
    assert_eq!(
        Name::from_utf8("www.example.com").unwrap(),
        "www.example.com".to_string().into_name().unwrap()
    );
}

#[test]
fn test_encoding() {
    assert_eq!(
        Name::from_ascii("WWW.example.COM.").unwrap().to_ascii(),
        "WWW.example.COM."
    );
    assert_eq!(
        Name::from_utf8("WWW.example.COM.").unwrap().to_ascii(),
        "www.example.com."
    );
    assert_eq!(
        Name::from_ascii("WWW.example.COM.").unwrap().to_utf8(),
        "WWW.example.COM."
    );
}

#[test]
fn test_excessive_encoding_len() {
    use crate::error::ProtoError;

    // u16 max value is where issues start being tickled...
    let mut buf = Vec::with_capacity(u16::MAX as usize);
    let mut encoder = BinEncoder::new(&mut buf);

    let mut result = Ok(());
    for i in 0..10000 {
        let name = Name::from_ascii(format!("name{i}.example.com.")).unwrap();
        result = name.emit(&mut encoder);
        if result.is_err() {
            break;
        }
    }

    match result.unwrap_err() {
        ProtoError::MaxBufferSizeExceeded(_) => (),
        _ => panic!(),
    }
}

#[test]
fn test_underscore() {
    Name::from_str("_begin.example.com").expect("failed at beginning");
    Name::from_str_relaxed("mid_dle.example.com").expect("failed in the middle");
    Name::from_str_relaxed("end_.example.com").expect("failed at the end");
}

#[test]
fn test_parse_arpa_name() {
    assert!(
        Name::from_ascii("168.192.in-addr.arpa")
            .unwrap()
            .parse_arpa_name()
            .is_err()
    );
    assert!(
        Name::from_ascii("host.example.com.")
            .unwrap()
            .parse_arpa_name()
            .is_err()
    );
    assert!(
        Name::from_ascii("caffee.ip6.arpa.")
            .unwrap()
            .parse_arpa_name()
            .is_err()
    );
    assert!(
        Name::from_ascii(
            "1.4.3.3.7.0.7.3.0.E.2.A.8.9.1.3.1.3.D.8.0.3.A.5.8.8.B.D.0.1.0.0.2.ip6.arpa."
        )
        .unwrap()
        .parse_arpa_name()
        .is_err()
    );
    assert!(
        Name::from_ascii("caffee.in-addr.arpa.")
            .unwrap()
            .parse_arpa_name()
            .is_err()
    );
    assert!(
        Name::from_ascii("1.2.3.4.5.in-addr.arpa.")
            .unwrap()
            .parse_arpa_name()
            .is_err()
    );
    assert!(
        Name::from_ascii("1.2.3.4.home.arpa.")
            .unwrap()
            .parse_arpa_name()
            .is_err()
    );
    assert_eq!(
        Name::from_ascii("168.192.in-addr.arpa.")
            .unwrap()
            .parse_arpa_name()
            .unwrap(),
        IpNet::V4(Ipv4Net::new("192.168.0.0".parse().unwrap(), 16).unwrap())
    );
    assert_eq!(
        Name::from_ascii("1.0.168.192.in-addr.arpa.")
            .unwrap()
            .parse_arpa_name()
            .unwrap(),
        IpNet::V4(Ipv4Net::new("192.168.0.1".parse().unwrap(), 32).unwrap())
    );
    assert_eq!(
        Name::from_ascii("0.1.0.0.2.ip6.arpa.")
            .unwrap()
            .parse_arpa_name()
            .unwrap(),
        IpNet::V6(Ipv6Net::new("2001::".parse().unwrap(), 20).unwrap())
    );
    assert_eq!(
        Name::from_ascii("D.0.1.0.0.2.ip6.arpa.")
            .unwrap()
            .parse_arpa_name()
            .unwrap(),
        IpNet::V6(Ipv6Net::new("2001:d00::".parse().unwrap(), 24).unwrap())
    );
    assert_eq!(
        Name::from_ascii("B.D.0.1.0.0.2.ip6.arpa.")
            .unwrap()
            .parse_arpa_name()
            .unwrap(),
        IpNet::V6(Ipv6Net::new("2001:db0::".parse().unwrap(), 28).unwrap())
    );
    assert_eq!(
        Name::from_ascii("8.B.D.0.1.0.0.2.ip6.arpa.")
            .unwrap()
            .parse_arpa_name()
            .unwrap(),
        IpNet::V6(Ipv6Net::new("2001:db8::".parse().unwrap(), 32).unwrap())
    );
    assert_eq!(
        Name::from_ascii(
            "4.3.3.7.0.7.3.0.E.2.A.8.9.1.3.1.3.D.8.0.3.A.5.8.8.B.D.0.1.0.0.2.ip6.arpa."
        )
        .unwrap()
        .parse_arpa_name()
        .unwrap(),
        IpNet::V6(
            Ipv6Net::new("2001:db8:85a3:8d3:1319:8a2e:370:7334".parse().unwrap(), 128).unwrap()
        )
    );
}

#[test]
fn test_prepend_label() {
    for name in ["foo.com", "foo.com."] {
        let name = Name::from_ascii(name).unwrap();

        for label in ["bar", "baz", "quux"] {
            let sub = name.clone().prepend_label(label).unwrap();
            let expected = Name::from_ascii(format!("{label}.{name}")).unwrap();
            assert_eq!(expected, sub);
        }
    }

    for name in ["", "."] {
        let name = Name::from_ascii(name).unwrap();

        for label in ["bar", "baz", "quux"] {
            let sub = name.clone().prepend_label(label).unwrap();
            let expected = Name::from_ascii(format!("{label}{name}")).unwrap();
            assert_eq!(expected, sub);
        }
    }
}

#[test]
fn test_name_too_long_with_prepend() {
    let n = Name::from_ascii("Llocainvannnnnnaxgtezqzqznnnnnn1na.nnntnninvannnnnnaxgtezqzqznnnnnn1na.nnntnnnnnnnaxgtezqzqznnnnnn1na.nnntnaaaaaaaaaaaaaaaaaaaaaaaaiK.iaaaaaaaaaaaaaaaaaaaaaaaaiKa.innnnnaxgtezqzqznnnnnn1na.nnntnaaaaaaaaaaaaaaaaaaaaaaaaiK.iaaaaaaaaaaaaaaaaaaaaaaaaiKa.in").unwrap();
    let sfx = "xxxxxxx.yyyyy.zzz";

    let error = n
        .prepend_label(sfx)
        .expect_err("should have errored, too long");

    match error {
        ProtoError::Decode(DecodeError::DomainNameTooLong(_)) => (),
        _ => panic!("expected too long message"),
    }
}

#[test]
fn test_name_too_long_with_append() {
    // from https://github.com/hickory-dns/hickory-dns/issues/1447
    let n = Name::from_ascii("Llocainvannnnnnaxgtezqzqznnnnnn1na.nnntnninvannnnnnaxgtezqzqznnnnnn1na.nnntnnnnnnnaxgtezqzqznnnnnn1na.nnntnaaaaaaaaaaaaaaaaaaaaaaaaiK.iaaaaaaaaaaaaaaaaaaaaaaaaiKa.innnnnaxgtezqzqznnnnnn1na.nnntnaaaaaaaaaaaaaaaaaaaaaaaaiK.iaaaaaaaaaaaaaaaaaaaaaaaaiKa.in").unwrap();
    let sfx = Name::from_ascii("xxxxxxx.yyyyy.zzz").unwrap();

    let error = n
        .append_name(&sfx)
        .expect_err("should have errored, too long");

    match error {
        ProtoError::Decode(DecodeError::DomainNameTooLong(_)) => (),
        _ => panic!("expected too long message"),
    }
}

#[test]
fn test_encoded_len() {
    for name in [
        // FQDN
        Name::parse("www.example.com.", None).unwrap(),
        // Non-FQDN
        Name::parse("www", None).unwrap(),
        // Root (FQDN)
        Name::root(),
        // Empty (non-FQDN)
        Name::new(),
    ] {
        let mut buffer = Vec::new();
        let mut encoder = BinEncoder::new(&mut buffer);
        name.emit(&mut encoder).unwrap();

        assert_eq!(
            name.encoded_len(),
            buffer.len(),
            "encoded_len() was incorrect for {name:?}"
        );
    }
}

#[test]
fn test_length_limits() {
    // Labels are limited to 63 bytes, and names are limited to 255 bytes.
    // This name is composed of three labels of length 63, a label of length 61, and a label of
    // length 0 for the root zone. There are a total of five length bytes. Thus, the total
    // length is 63 + 63 + 63 + 61 + 5 = 255.
    let encoded_name_255_bytes: [u8; 255] = [
        63, b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', 63, b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', 63, b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', 61, b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
        b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', 0,
    ];
    let expected_name_str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.\
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.\
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.\
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.";

    let mut decoder = BinDecoder::new(&encoded_name_255_bytes);
    let decoded_name = Name::read(&mut decoder).unwrap();
    assert!(decoder.is_empty());

    assert_eq!(decoded_name.to_string(), expected_name_str);

    // Should not be able to construct a longer name from a string.
    let long_label_error = Name::parse(&format!("a{expected_name_str}"), None).unwrap_err();
    assert!(matches!(
        long_label_error,
        ProtoError::Decode(DecodeError::LabelBytesTooLong(64))
    ));
    let long_name_error = Name::parse(&format!("a.{}", &expected_name_str[1..]), None).unwrap_err();
    assert!(matches!(
        long_name_error,
        ProtoError::Decode(DecodeError::DomainNameTooLong(256))
    ))
}

#[test]
fn test_double_ended_iterator() {
    let name = Name::from_ascii("www.example.com").unwrap();
    let mut iter = name.iter();

    assert_eq!(iter.next().unwrap(), b"www");
    assert_eq!(iter.next_back().unwrap(), b"com");
    assert_eq!(iter.next().unwrap(), b"example");
    assert!(iter.next_back().is_none());
    assert!(iter.next().is_none());
}

#[test]
fn test_size_hint() {
    let name = Name::from_ascii("www.example.com").unwrap();
    let mut iter = name.iter();

    assert_eq!(iter.size_hint().0, 3);
    assert_eq!(iter.next().unwrap(), b"www");
    assert_eq!(iter.size_hint().0, 2);
    assert_eq!(iter.next_back().unwrap(), b"com");
    assert_eq!(iter.size_hint().0, 1);
    assert_eq!(iter.next().unwrap(), b"example");
    assert_eq!(iter.size_hint().0, 0);
    assert!(iter.next_back().is_none());
    assert_eq!(iter.size_hint().0, 0);
    assert!(iter.next().is_none());
    assert_eq!(iter.size_hint().0, 0);
}

#[test]
#[cfg(feature = "std")]
fn test_label_randomization() {
    let mut name = Name::root();
    name.randomize_label_case();
    assert!(name.eq_case(&Name::root()));

    for qname in [
        "x",
        "0",
        "aaaaaaaaaaaaaaaa",
        "AAAAAAAAAAAAAAAA",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.",
        "abcdefghijklmnopqrstuvwxyz0123456789A.",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.",
        "www01.example-site.com",
        "1234567890.e-1204089_043820-5.com.",
    ] {
        let mut name = Name::from_ascii(qname).unwrap();
        let name2 = name.clone();
        name.randomize_label_case();
        assert_eq!(name, name2);
        println!("{name2} == {name}: {}", name == name2);
    }

    // 50k iterations gets us very close to a 50/50 uppercase/lowercase distribution in testing
    // without a long test runtime.
    let iterations = 50_000;

    // This is a max length name (255 bytes) with the maximum number of possible flippable bytes
    // (nominal label length 63, except the last, with all label characters ASCII alpha)
    let test_str = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.lmnopqrstuvwxyzabcdefghjijklmnopqrstuvwxyzabcdefghijklmnopqrstu.vwxyzABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZABCDEF.GHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNO";
    let mut name = Name::from_ascii(test_str).unwrap();
    let name2 = name.clone();

    let len = name.label_data.len();
    let mut cap_table: [u32; 255] = [0; 255];
    let mut lower_table: [u32; 255] = [0; 255];
    let mut mean_table: [f64; 255] = [0.0; 255];

    for _ in 0..iterations {
        name.randomize_label_case();
        assert_eq!(name, name2);

        for (j, &cbyte) in name.label_data.iter().enumerate() {
            if cbyte.is_ascii_lowercase() {
                lower_table[j] += 1;
            } else if cbyte.is_ascii_uppercase() {
                cap_table[j] += 1;
            }
        }
        name = Name::from_ascii(test_str).unwrap();
    }

    println!("Distribution of lower case values by label offset");
    println!("-------------------------------------------------");
    for i in 0..len {
        let cap_ratio = cap_table[i] as f64 / iterations as f64;
        let lower_ratio = lower_table[i] as f64 / iterations as f64;
        let total_ratio = cap_ratio + lower_ratio;
        mean_table[i] = lower_ratio;
        println!(
            "{i:03} {:.3}% {:.3}% {:.3}%",
            cap_ratio * 100.0,
            lower_ratio * 100.0,
            total_ratio * 100.0,
        );
    }
    println!("-------------------------------------------------");

    let data_mean = mean_table.iter().sum::<f64>() / len as f64;
    let data_std_deviation = std_deviation(data_mean, &mean_table);

    let mut max_zscore = 0.0;
    for elem in mean_table.iter() {
        let zscore = (elem - data_mean) / data_std_deviation;

        if zscore > max_zscore {
            max_zscore = zscore;
        }
    }

    println!("μ: {data_mean:.4} σ: {data_std_deviation:.4}, max variance: {max_zscore:.4}σ");

    // These levels are from observed test behavior; typical values for 50k iterations are:
    //
    //   mean: ~ 50% (this is the % of test iterations where the value is lower case)
    //   standard deviation: ~ 0.063
    //   largest z-score: ~ 0.10 (i.e., around 1/10 of a standard deviation)
    //
    // The values below are designed to avoid random CI test failures, but alert on any
    // significant variation from the observed randomization behavior during test development.
    //
    // Specifically, this test will fail if there is a single bit hole in the random bit stream
    assert!(data_mean > 0.485 && data_mean < 0.515);
    assert!(data_std_deviation < 0.18);
    assert!(max_zscore < 0.33);
}

#[cfg(feature = "std")]
fn std_deviation(mean: f64, data: &[f64]) -> f64 {
    match (mean, data.len()) {
        (data_mean, count) if count > 0 => {
            let variance = data
                .iter()
                .map(|value| {
                    let diff = data_mean - *value;

                    diff * diff
                })
                .sum::<f64>()
                / count as f64;

            variance.sqrt()
        }
        _ => 0.0,
    }
}

#[test]
fn test_fqdn_escaped_dot() {
    let name = Name::from_utf8("test.").unwrap();
    assert!(name.is_fqdn());

    let name = Name::from_utf8("test\\.").unwrap();
    assert!(!name.is_fqdn());

    let name = Name::from_utf8("").unwrap();
    assert!(!name.is_fqdn());

    let name = Name::from_utf8(".").unwrap();
    assert!(name.is_fqdn());
}

#[test]
#[allow(clippy::nonminimal_bool)]
fn test_name_partialeq_constraints() {
    let example_fqdn = Name::from_utf8("example.com.").unwrap();
    let example_nonfqdn = Name::from_utf8("example.com").unwrap();
    let other_fqdn = Name::from_utf8("otherdomain.com.").unwrap();

    assert_eq!(example_fqdn, example_fqdn);
    assert_eq!(example_nonfqdn, example_nonfqdn);
    assert!(example_fqdn != example_nonfqdn);

    // a != b if and only if !(a == b).
    assert!(example_fqdn != example_nonfqdn && !(example_fqdn == example_nonfqdn));
    assert!(example_nonfqdn != example_fqdn && !(example_nonfqdn == example_fqdn));
    assert!(example_fqdn != other_fqdn && !(example_fqdn == other_fqdn));
    assert!(example_nonfqdn != other_fqdn && !(example_nonfqdn == other_fqdn));
}

#[test]
fn test_name_partialord_constraints() {
    use core::cmp::Ordering::*;

    let example_fqdn = Name::from_utf8("example.com.").unwrap();
    let foo_example_fqdn = Name::from_utf8("foo.example.com.").unwrap();
    let example_nonfqdn = Name::from_utf8("example.com").unwrap();
    let foo_example_nonfqdn = Name::from_utf8("foo.example.com").unwrap();

    // 1. a == b if and only if partial_cmp(a, b) == Some(Equal).
    assert_eq!(example_fqdn.partial_cmp(&example_fqdn), Some(Equal),);
    assert!(example_fqdn.partial_cmp(&example_nonfqdn) != Some(Equal));

    // 2. a < b if and only if partial_cmp(a, b) == Some(Less)
    assert!(
        example_nonfqdn < example_fqdn && example_nonfqdn.partial_cmp(&example_fqdn) == Some(Less)
    );

    assert!(
        example_fqdn < foo_example_fqdn
            && example_fqdn.partial_cmp(&foo_example_fqdn) == Some(Less)
    );

    assert!(
        example_nonfqdn < foo_example_nonfqdn
            && example_nonfqdn.partial_cmp(&foo_example_nonfqdn) == Some(Less)
    );

    // 3. a > b) if and only if partial_cmp(a, b) == Some(Greater)
    assert!(
        example_fqdn > example_nonfqdn
            && example_fqdn.partial_cmp(&example_nonfqdn) == Some(Greater)
    );

    assert!(
        foo_example_fqdn > example_fqdn
            && foo_example_fqdn.partial_cmp(&example_fqdn) == Some(Greater)
    );

    assert!(
        foo_example_nonfqdn > example_nonfqdn
            && foo_example_nonfqdn.partial_cmp(&example_nonfqdn) == Some(Greater)
    );

    // 4. a <= b if and only if a < b || a == b
    assert!(example_nonfqdn <= example_fqdn);
    assert!(example_nonfqdn <= example_nonfqdn);
    assert!(example_fqdn <= example_fqdn);
    assert!(example_nonfqdn <= foo_example_nonfqdn);
    assert!(example_fqdn <= foo_example_fqdn);
    assert!(foo_example_nonfqdn <= foo_example_nonfqdn);
    assert!(foo_example_fqdn <= foo_example_fqdn);

    // 5. a >= b if and only if a > b || a == b
    assert!(example_fqdn >= example_nonfqdn);
    assert!(example_nonfqdn >= example_nonfqdn);
    assert!(example_fqdn >= example_fqdn);
    assert!(foo_example_nonfqdn >= example_nonfqdn);
    assert!(foo_example_fqdn >= example_fqdn);
    assert!(foo_example_nonfqdn >= foo_example_nonfqdn);
    assert!(foo_example_fqdn >= foo_example_fqdn);

    // 6. a != b if and only if !(a == b). -- Tested in test_name_partialeq_constraints.
}

#[test]
fn test_name_ord_constraints() {
    use core::cmp;

    let example_fqdn = Name::from_utf8("example.com.").unwrap();
    let foo_example_fqdn = Name::from_utf8("foo.example.com.").unwrap();
    let example_nonfqdn = Name::from_utf8("example.com").unwrap();
    let foo_example_nonfqdn = Name::from_utf8("foo.example.com").unwrap();

    // These are consistency checks between Ord and PartialOrd; therefore
    // we don't really care about picking the individual mappings and want
    // to test on all possible combinations.
    for pair in [
        (&example_fqdn, &example_fqdn),
        (&example_fqdn, &example_nonfqdn),
        (&example_fqdn, &foo_example_fqdn),
        (&example_fqdn, &foo_example_nonfqdn),
        (&example_nonfqdn, &example_nonfqdn),
        (&example_nonfqdn, &example_fqdn),
        (&example_nonfqdn, &foo_example_fqdn),
        (&example_nonfqdn, &foo_example_nonfqdn),
        (&foo_example_fqdn, &example_nonfqdn),
        (&foo_example_fqdn, &example_fqdn),
        (&foo_example_fqdn, &foo_example_fqdn),
        (&foo_example_fqdn, &foo_example_nonfqdn),
        (&foo_example_fqdn, &example_nonfqdn),
        (&foo_example_fqdn, &example_fqdn),
        (&foo_example_fqdn, &foo_example_fqdn),
        (&foo_example_fqdn, &foo_example_nonfqdn),
    ] {
        let name1 = pair.0;
        let name2 = pair.1;

        // 1. partial_cmp(a, b) == Some(cmp(a, b)).
        assert_eq!(name1.partial_cmp(name2), Some(name1.cmp(name2)));

        // 2. max(a, b) == max_by(a, b, cmp) (ensured by the default implementation).
        assert_eq!(
            name1.clone().max(name2.clone()),
            cmp::max_by(name1.clone(), name2.clone(), |x: &Name, y: &Name| x.cmp(y)),
        );

        // 3. min(a, b) == min_by(a, b, cmp) (ensured by the default implementation).
        assert_eq!(
            name1.clone().min(name2.clone()),
            cmp::min_by(name1.clone(), name2.clone(), |x: &Name, y: &Name| x.cmp(y)),
        );
    }

    // 4. For a.clamp(min, max), see the method docs (ensured by the default implementation).
    //
    // Restrict a value to a certain interval.
    // Returns max if self is greater than max, and min if self is less than min.
    // Otherwise this returns self.
    //
    // Panics if min > max -- tested in test_ord_clamp_panic
    let min_name = Name::from_utf8("com").unwrap();
    let max_name = Name::from_utf8("max.example.com.").unwrap();

    assert_eq!(
        min_name
            .clone()
            .clamp(min_name.clone(), example_nonfqdn.clone()),
        min_name.clone(),
    );

    assert_eq!(
        max_name
            .clone()
            .clamp(example_nonfqdn.clone(), example_fqdn.clone()),
        example_fqdn.clone(),
    );

    assert_eq!(
        max_name
            .clone()
            .clamp(example_nonfqdn.clone(), max_name.clone()),
        max_name.clone(),
    );

    // Transitivity tests
    // if A < B and B < C then A < C
    // if A > B and B > C then A > C
    let most_min_name = Name::from_utf8("").unwrap();
    let most_max_name = Name::from_utf8("most.max.example.com.").unwrap();
    assert_eq!(min_name.cmp(&example_nonfqdn), Ordering::Less);
    assert_eq!(most_min_name.cmp(&min_name), Ordering::Less);
    assert_eq!(most_min_name.cmp(&example_nonfqdn), Ordering::Less);
    assert_eq!(max_name.cmp(&example_fqdn), Ordering::Greater);
    assert_eq!(most_max_name.cmp(&max_name), Ordering::Greater);
    assert_eq!(most_max_name.cmp(&example_fqdn), Ordering::Greater);
}

#[test]
#[should_panic]
fn test_ord_clamp_panic() {
    let min_name = Name::from_utf8("com").unwrap();
    let max_name = Name::from_utf8("max.example.com.").unwrap();

    // this should panic since min > max
    let _ = min_name.clone().clamp(max_name, min_name);
}

#[test]
#[cfg(feature = "std")]
fn test_hash() {
    // verify that two identical names with and without the trailing dot don't hash to the same
    // value
    let with_dot = Name::from_utf8("com.").unwrap();
    let hash_with_dot = hash(&with_dot);

    let without_dot = Name::from_utf8("com").unwrap();
    let hash_without_dot = hash(&without_dot);
    assert_ne!(with_dot, without_dot);
    assert_ne!(hash_with_dot, hash_without_dot);
}

#[test]
#[cfg(feature = "std")]
fn test_name_hash_label_boundaries() {
    let ab_c = Name::parse("ab.c.", None).unwrap();
    let a_bc = Name::parse("a.bc.", None).unwrap();
    assert_ne!(ab_c, a_bc);
    assert_ne!(hash(&ab_c), hash(&a_bc));
}

#[cfg(feature = "std")]
fn hash(name: &Name) -> u64 {
    let mut hasher = DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}

#[test]
fn eq_ignore_root_tests() {
    let fqdn_name = Name::from_utf8("host.example.com.").unwrap();
    let relative_name = Name::from_utf8("host.example.com").unwrap();
    let upper_relative_name = Name::from_ascii("HOST.EXAMPLE.COM").unwrap();

    assert_ne!(fqdn_name, relative_name);
    assert!(fqdn_name.eq_ignore_root(&relative_name));
    assert!(!fqdn_name.eq_ignore_root_case(&upper_relative_name));
    assert!(fqdn_name.eq_ignore_root(&upper_relative_name));
}

#[test]
fn rfc4034_canonical_ordering_example() {
    // From section 6.1 of RFC 4034
    let names = Vec::from([
        Name::from_labels::<_, &[u8]>([b"example".as_slice()]).unwrap(),
        Name::from_labels::<_, &[u8]>([b"a".as_slice(), b"example".as_slice()]).unwrap(),
        Name::from_labels::<_, &[u8]>([
            b"yljkjljk".as_slice(),
            b"a".as_slice(),
            b"example".as_slice(),
        ])
        .unwrap(),
        Name::from_labels::<_, &[u8]>([b"Z".as_slice(), b"a".as_slice(), b"example".as_slice()])
            .unwrap(),
        Name::from_labels::<_, &[u8]>([b"zABC".as_slice(), b"a".as_slice(), b"EXAMPLE".as_slice()])
            .unwrap(),
        Name::from_labels::<_, &[u8]>([b"z".as_slice(), b"example".as_slice()]).unwrap(),
        Name::from_labels::<_, &[u8]>([b"\x01".as_slice(), b"z".as_slice(), b"example".as_slice()])
            .unwrap(),
        Name::from_labels::<_, &[u8]>([b"*".as_slice(), b"z".as_slice(), b"example".as_slice()])
            .unwrap(),
        Name::from_labels::<_, &[u8]>([b"\x80".as_slice(), b"z".as_slice(), b"example".as_slice()])
            .unwrap(),
    ]);
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
}

#[test]
fn test_lca() {
    let test_cases = [
        ("example.", "testing.", "."),
        ("example.", "EXAMPLE.", "example."),
        ("a.b.c.d.e.", "x.y.D.e.", "d.e."),
        ("x.y.D.e.", "a.b.c.d.e.", "d.e."),
        ("example.com.", "www.example.com.", "example.com."),
        ("www.example.com.", "example.com.", "example.com."),
        ("example.com.", "example.net.", "."),
        ("www.example.com.", "other.com.", "com."),
    ];
    for (a, b, result) in test_cases {
        let a = Name::from_ascii(a).unwrap();
        let b = Name::from_ascii(b).unwrap();
        let expected = Name::from_ascii(result).unwrap();
        assert_eq!(a.lowest_common_ancestor(&b), expected, "LCA of {a} and {b}");
    }
}

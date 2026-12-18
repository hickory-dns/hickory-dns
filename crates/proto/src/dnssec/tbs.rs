// Copyright 2015-2023 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! hash functions for DNSSEC operations

use alloc::{borrow::ToOwned, collections::BTreeSet, vec::Vec};

use super::rdata::sig::SigInput;
use crate::{
    error::{ProtoError, ProtoResult},
    rr::{DNSClass, Name, Record},
    serialize::binary::{BinEncodable, BinEncoder, NameEncoding},
};

/// Data To Be Signed.
pub struct TBS(Vec<u8>);

impl TBS {
    /// Returns the to-be-signed serialization of the given record set using the information
    /// provided from the SIG record.
    ///
    /// # Arguments
    ///
    /// * `name` - labels of the record to sign
    /// * `dns_class` - DNSClass of the RRSet, i.e. IN
    /// * `input` - `SigInput` data used to create the signature
    /// * `records` - RRSet records to sign with the information in the `rrsig`
    ///
    /// # Return
    ///
    /// binary hash of the RRSet with the information from the RRSIG record
    pub fn from_input<'a>(
        name: &Name,
        dns_class: DNSClass,
        input: &SigInput,
        records: impl Iterator<Item = &'a Record>,
    ) -> ProtoResult<Self> {
        Self::new(name, dns_class, input, records)
    }

    /// Returns the to-be-signed serialization of the given record set.
    ///
    /// # Arguments
    ///
    /// * `name` - RRset record name
    /// * `dns_class` - DNSClass, i.e. IN, of the records
    /// * `input` - the input data used to create the signature
    /// * `records` - RRSet to hash
    ///
    /// # Returns
    ///
    /// the binary hash of the specified RRSet and associated information
    #[allow(clippy::too_many_arguments)]
    fn new<'a>(
        name: &Name,
        dns_class: DNSClass,
        input: &SigInput,
        records: impl Iterator<Item = &'a Record>,
    ) -> ProtoResult<Self> {
        // RFC 4034 section 6.3: sort the RRset by canonical RDATA and drop duplicates. The
        // canonical form lowercases names in RDATA (RFC 4034 section 6.2, RFC 6840 section 5.1).
        let mut rrset = BTreeSet::new();
        for record in records.filter(|record| {
            dns_class == record.dns_class
                && input.type_covered == record.record_type()
                && name == &record.name
        }) {
            let mut rdata = Vec::new();
            let mut rdata_encoder = BinEncoder::new(&mut rdata);
            rdata_encoder.canonical_form = true;
            rdata_encoder.name_encoding = NameEncoding::Uncompressed;
            record.data.emit(&mut rdata_encoder)?;
            rrset.insert(rdata);
        }

        let name = determine_name(name, input.num_labels)?;

        //             RR(i) = name | type | class | OrigTTL | RDATA length | RDATA
        //
        // name, type, class and OrigTTL are the same for every RR, so encode them once.
        let mut rr_header = Vec::new();
        {
            let mut encoder = BinEncoder::new(&mut rr_header);
            //                name is calculated according to the function in the RFC 4035
            encoder.name_encoding = NameEncoding::UncompressedLowercase;
            name.emit(&mut encoder)?;
            //
            //                type is the RRset type and all RRs in the class
            input.type_covered.emit(&mut encoder)?;
            //
            //                class is the RRset's class
            dns_class.emit(&mut encoder)?;
            //
            //                OrigTTL is the value from the RRSIG Original TTL field
            input.original_ttl.emit(&mut encoder)?;
        }

        // TODO: rather than buffering here, use the Signer/Verifier? might mean fewer allocations...
        let mut buf = Vec::new();
        let mut encoder = BinEncoder::new(&mut buf);
        // Encode records using DNSSEC canonical form. This affects how names inside RDATA are
        // encoded.
        encoder.canonical_form = true;
        // Disable name compression. Encoding of other fields may switch to use lowercase names
        // as well.
        encoder.name_encoding = NameEncoding::Uncompressed;

        //          signed_data = RRSIG_RDATA | RR(1) | RR(2)...  where
        //
        //             "|" denotes concatenation
        //
        //             RRSIG_RDATA is the wire format of the RRSIG RDATA fields
        //                with the Signature field excluded and the Signer's Name
        //                in canonical form.
        input.emit(&mut encoder)?;

        // construct the rrset signing data
        for rdata in &rrset {
            encoder.emit_slice(&rr_header)?;
            let rdata_length = u16::try_from(rdata.len())
                .map_err(|_| ProtoError::from("RDATA length exceeds u16::MAX"))?;
            rdata_length.emit(&mut encoder)?;
            encoder.emit_slice(rdata)?;
        }

        Ok(Self(buf))
    }
}

impl<'a> From<&'a [u8]> for TBS {
    fn from(slice: &'a [u8]) -> Self {
        Self(slice.to_owned())
    }
}

impl AsRef<[u8]> for TBS {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

/// [RFC 4035](https://tools.ietf.org/html/rfc4035), DNSSEC Protocol Modifications, March 2005
///
/// ```text
///
/// 5.3.2.  Reconstructing the Signed Data
///             ...
///             To calculate the name:
///                let rrsig_labels = the value of the RRSIG Labels field
///
///                let fqdn = RRset's fully qualified domain name in
///                                canonical form
///
///                let fqdn_labels = Label count of the fqdn above.
///
///                if rrsig_labels = fqdn_labels,
///                    name = fqdn
///
///                if rrsig_labels < fqdn_labels,
///                   name = "*." | the rightmost rrsig_label labels of the
///                                 fqdn
///
///                if rrsig_labels > fqdn_labels
///                   the RRSIG RR did not pass the necessary validation
///                   checks and MUST NOT be used to authenticate this
///                   RRset.
///
///    The canonical forms for names and RRsets are defined in [RFC4034].
/// ```
fn determine_name(name: &Name, num_labels: u8) -> Result<Name, ProtoError> {
    //             To calculate the name:
    //                let rrsig_labels = the value of the RRSIG Labels field
    //
    //                let fqdn = RRset's fully qualified domain name in
    //                                canonical form
    //
    //                let fqdn_labels = Label count of the fqdn above.
    let fqdn_labels = name.num_labels();
    //                if rrsig_labels = fqdn_labels,
    //                    name = fqdn

    if fqdn_labels == num_labels {
        return Ok(name.clone());
    }
    //                if rrsig_labels < fqdn_labels,
    //                   name = "*." | the rightmost rrsig_label labels of the
    //                                 fqdn
    if num_labels < fqdn_labels {
        let mut star_name: Name = Name::from_labels(vec![b"*" as &[u8]]).unwrap();
        let rightmost = name.trim_to(num_labels as usize);
        if !rightmost.is_root() {
            star_name = star_name.append_name(&rightmost)?;
            return Ok(star_name);
        }
        return Ok(star_name);
    }
    //
    //                if rrsig_labels > fqdn_labels
    //                   the RRSIG RR did not pass the necessary validation
    //                   checks and MUST NOT be used to authenticate this
    //                   RRset.

    Err(format!("could not determine name from {name}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dnssec::Algorithm,
        rr::{
            RData, RecordType, SerialNumber,
            rdata::{A, MX, NS, TXT},
        },
    };

    fn sig_input(type_covered: RecordType, signer_name: &Name, num_labels: u8) -> SigInput {
        SigInput {
            type_covered,
            algorithm: Algorithm::RSASHA256,
            num_labels,
            original_ttl: 300,
            sig_expiration: SerialNumber(5),
            sig_inception: SerialNumber(0),
            key_tag: 58213,
            signer_name: signer_name.clone(),
        }
    }

    fn mx_tbs(exchanges: &[&str]) -> TBS {
        let origin = Name::from_ascii("tcs.com.").unwrap();
        let input = sig_input(RecordType::MX, &origin, origin.num_labels());
        let rrset = exchanges
            .iter()
            .map(|exchange| {
                Record::from_rdata(
                    origin.clone(),
                    300,
                    RData::MX(MX::new(10, Name::from_ascii(exchange).unwrap())),
                )
            })
            .collect::<Vec<_>>();
        TBS::from_input(&origin, DNSClass::IN, &input, rrset.iter()).unwrap()
    }

    // RDATA names differing only in case sort by their lowercased canonical form (RFC 4034 6.3)
    #[test]
    fn test_canonical_order_ignores_rdata_name_case() {
        let mixed = mx_tbs(&[
            "inblrg01.tcs.com.",
            "Inblrg04.tcs.com.",
            "inblrg03.tcs.com.",
        ]);
        let lower = mx_tbs(&[
            "inblrg01.tcs.com.",
            "inblrg03.tcs.com.",
            "inblrg04.tcs.com.",
        ]);
        assert_eq!(mixed.as_ref(), lower.as_ref());
    }

    // records with identical canonical RDATA are signed once (RFC 4034 6.3)
    #[test]
    fn test_canonical_rrset_drops_duplicates() {
        let duplicated = mx_tbs(&[
            "inblrg03.tcs.com.",
            "Inblrg01.tcs.com.",
            "inblrg01.tcs.com.",
        ]);
        let unique = mx_tbs(&["inblrg01.tcs.com.", "inblrg03.tcs.com."]);
        assert_eq!(duplicated.as_ref(), unique.as_ref());
    }

    // signed data as built before RRsets were ordered by canonical RDATA, correct when RDATA names are lowercase
    fn reference_tbs(name: &Name, input: &SigInput, records: &[Record]) -> Vec<u8> {
        let mut rrset = records
            .iter()
            .filter(|record| input.type_covered == record.record_type() && name == &record.name)
            .collect::<Vec<_>>();
        rrset.sort();
        let name = determine_name(name, input.num_labels).unwrap();
        let mut buf = Vec::new();
        let mut encoder = BinEncoder::new(&mut buf);
        encoder.canonical_form = true;
        encoder.name_encoding = NameEncoding::Uncompressed;
        input.emit(&mut encoder).unwrap();
        for record in rrset {
            {
                let mut encoder_name =
                    encoder.with_name_encoding(NameEncoding::UncompressedLowercase);
                name.emit(&mut encoder_name).unwrap();
            }
            input.type_covered.emit(&mut encoder).unwrap();
            DNSClass::IN.emit(&mut encoder).unwrap();
            input.original_ttl.emit(&mut encoder).unwrap();
            let place = encoder.place::<u16>().unwrap();
            record.data.emit(&mut encoder).unwrap();
            let length = u16::try_from(encoder.len_since_place(&place)).unwrap();
            place.replace(&mut encoder, length).unwrap();
        }
        buf
    }

    // the signed data matches the reference for lowercase RDATA across types, owner case and wildcards
    #[test]
    fn test_tbs_matches_reference() {
        let zone = Name::from_ascii("example.com.").unwrap();
        let owner = Name::from_ascii("WWW.Example.com.").unwrap();
        let other = Name::from_ascii("mail.example.com.").unwrap();
        let rdatas = [
            RData::A(A::new(192, 0, 2, 7)),
            RData::A(A::new(192, 0, 2, 1)),
            RData::A(A::new(10, 0, 0, 1)),
            RData::MX(MX::new(20, Name::from_ascii("b.example.com.").unwrap())),
            RData::MX(MX::new(10, Name::from_ascii("z.example.com.").unwrap())),
            RData::MX(MX::new(10, Name::from_ascii("a.example.net.").unwrap())),
            RData::NS(NS(Name::from_ascii("ns2.example.com.").unwrap())),
            RData::NS(NS(Name::from_ascii("ns1.example.com.").unwrap())),
            RData::TXT(TXT::new(["v=spf1 -all", "x"].into_iter().map(str::as_bytes)).unwrap()),
            RData::TXT(TXT::new(["abc"].into_iter().map(str::as_bytes)).unwrap()),
        ];
        let records = rdatas
            .iter()
            .flat_map(|rdata| {
                [&owner, &other].map(|name| Record::from_rdata(name.clone(), 300, rdata.clone()))
            })
            .collect::<Vec<_>>();

        for record_type in [
            RecordType::A,
            RecordType::MX,
            RecordType::NS,
            RecordType::TXT,
        ] {
            for num_labels in [owner.num_labels(), owner.num_labels() - 1] {
                let input = sig_input(record_type, &zone, num_labels);
                let tbs = TBS::from_input(&owner, DNSClass::IN, &input, records.iter()).unwrap();
                assert_eq!(
                    tbs.as_ref(),
                    reference_tbs(&owner, &input, &records).as_slice(),
                    "{record_type} with {num_labels} labels"
                );
            }
        }
    }
}

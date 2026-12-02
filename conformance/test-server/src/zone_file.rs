use std::{fs, path::Path, str::FromStr};

use anyhow::Context;
use data_encoding::{BASE32_DNSSEC, BASE64, HEXUPPER_PERMISSIVE};
use hickory_proto::{
    dnssec::{
        Algorithm, DigestType, Nsec3HashAlgorithm, PublicKeyBuf,
        rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, NSEC3PARAM, RRSIG, SigInput},
    },
    rr::{RData, Record, RecordType, domain::Name, rdata},
};
use time::{PrimitiveDateTime, macros::format_description};

// Minimal zone file parser for NSEC3 not covered test.  This will go away once there are record
// decoders for the DNSSEC record types in the RDataParser interface.
pub(crate) fn parse_zone_file(path: &Path) -> anyhow::Result<Vec<Record>> {
    let buf =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;

    let mut records = vec![];

    for (i, rec) in buf.lines().enumerate() {
        let tokens = rec.split_whitespace().collect::<Vec<&str>>();
        if tokens.len() < 4 {
            return Err(anyhow::Error::msg(format!(
                "Error on line {i}: only {} tokens",
                tokens.len()
            )));
        }
        match tokens[3] {
            "A" => {
                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("A record name error")?,
                    tokens[1].parse().context("A record TTL error")?,
                    RData::A(rdata::A(tokens[4].parse().context("A record IP error")?)),
                ));
            }
            "NS" => {
                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("NS record name error")?,
                    tokens[1].parse().context("NS record TTL error")?,
                    RData::NS(rdata::NS(
                        Name::from_ascii(tokens[4]).context("NS record name error")?,
                    )),
                ));
            }
            "SOA" => {
                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("SOA record name error")?,
                    tokens[1].parse().context("SOA record TTL error")?,
                    RData::SOA(rdata::SOA::new(
                        Name::from_ascii(tokens[4]).context("SOA record mname error")?,
                        Name::from_ascii(tokens[5]).context("SOA record rname error")?,
                        tokens[6].parse().context("SOA record serial error")?,
                        tokens[7].parse().context("SOA record refresh error")?,
                        tokens[8].parse().context("SOA record retry error")?,
                        tokens[9].parse().context("SOA record expire error")?,
                        tokens[10].parse().context("SOA record minimum error")?,
                    )),
                ));
            }
            "RRSIG" => {
                let date_format = format_description!("[year][month][day][hour][minute][second]");
                let sig_base64 = tokens[12..].join("");
                let sig_bytes = &BASE64
                    .decode(sig_base64.as_bytes())
                    .context("RRSIG signature decode error")?;

                let type_covered =
                    RecordType::from_str(&tokens[4].to_uppercase()).with_context(|| {
                        format!("RRSIG covered type error: unexpected type {}", tokens[4])
                    })?;

                let rrsig = RRSIG::from_sig(
                    SigInput {
                        type_covered,
                        algorithm: Algorithm::from_u8(
                            tokens[5].parse().context("RRSIG algorithm error")?,
                        ),
                        num_labels: tokens[6].parse().context("RRSIG num labels errors")?,
                        original_ttl: tokens[7].parse().context("RRSIG original ttl error")?,
                        sig_expiration: (PrimitiveDateTime::parse(tokens[8], &date_format)
                            .context("RRSIG sig expiration error")?
                            .as_utc()
                            .unix_timestamp() as u32)
                            .into(),
                        sig_inception: (PrimitiveDateTime::parse(tokens[9], &date_format)
                            .context("RRSIG sig inception error")?
                            .as_utc()
                            .unix_timestamp() as u32)
                            .into(),
                        key_tag: tokens[10].parse().context("RRSIG key tag error")?,
                        signer_name: Name::from_ascii(tokens[11])
                            .context("RRSIG signer name error")?,
                    },
                    sig_bytes.to_vec(),
                );

                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("RRSIG name error")?,
                    tokens[1].parse().context("RRSIG ttl error")?,
                    RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
                ));
            }
            "NSEC" => {
                let mut types = vec![];

                for rtype in &tokens[5..] {
                    types.push(
                        RecordType::from_str(&rtype.to_uppercase())
                            .with_context(|| format!("NSEC unexpected covered type: {rtype}"))?,
                    );
                }

                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("NSEC name error")?,
                    tokens[1].parse().context("NSEC ttl error")?,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                        Name::from_ascii(tokens[4]).context("NSEC next domain name error")?,
                        types,
                    ))),
                ))
            }
            "NSEC3" => {
                let mut types = vec![];

                for rtype in &tokens[9..] {
                    types.push(
                        RecordType::from_str(&rtype.to_uppercase())
                            .with_context(|| format!("NSEC3 unexpected covered type: {rtype}"))?,
                    );
                }

                let salt = if tokens[7] == "-" {
                    vec![]
                } else {
                    HEXUPPER_PERMISSIVE
                        .decode(tokens[7].as_bytes())
                        .context("NSEC3 unable to decode salt")?
                };

                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("NSEC3 name error")?,
                    tokens[1].parse().context("NSEC3 ttl error")?,
                    RData::DNSSEC(DNSSECRData::NSEC3(
                        NSEC3::new(
                            Nsec3HashAlgorithm::try_from(
                                tokens[4].parse::<u8>().context("NSEC3 algorithm error")?,
                            )
                            .context("NSEC3 algorithm error")?,
                            tokens[5] == "1",
                            tokens[6].parse().context("NSEC3 iterations error")?,
                            salt,
                            BASE32_DNSSEC
                                .decode(tokens[8].as_bytes())
                                .context("NSEC3 base32 decode error")?,
                            types,
                        )
                        .context("NSEC3 error")?,
                    )),
                ));
            }
            "DNSKEY" => {
                let key_base64 = tokens[7..].join("");
                let key_bytes = &BASE64
                    .decode(key_base64.as_bytes())
                    .with_context(|| format!("DNSKEY base64 key decode error for {key_base64}"))?;

                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("DNSKEY name error")?,
                    tokens[1].parse().context("DNSKEY ttl error")?,
                    RData::DNSSEC(DNSSECRData::DNSKEY(DNSKEY::new(
                        true,
                        tokens[4] == "257",
                        false,
                        PublicKeyBuf::new(
                            key_bytes.to_vec(),
                            Algorithm::from_u8(
                                tokens[6].parse().context("DNSKEY algorithm error")?,
                            ),
                        ),
                    ))),
                ));
            }
            "DS" => {
                let mut digest = Vec::new();
                for token in &tokens[7..] {
                    digest.append(
                        &mut HEXUPPER_PERMISSIVE
                            .decode(token.as_bytes())
                            .context("DS digest error")?,
                    );
                }
                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("DS name error")?,
                    tokens[1].parse().context("DS ttl error")?,
                    RData::DNSSEC(DNSSECRData::DS(DS::new(
                        tokens[4].parse().context("DS key tag error")?,
                        Algorithm::from_u8(tokens[5].parse().context("DS algorithm error")?),
                        DigestType::from(tokens[6].parse::<u8>().context("DS digest type error")?),
                        digest,
                    ))),
                ))
            }
            "NSEC3PARAM" => {
                records.push(Record::from_rdata(
                    Name::from_ascii(tokens[0]).context("NSEC3PARAM name error")?,
                    tokens[1].parse().context("NSEC3PARAM ttl error")?,
                    RData::DNSSEC(DNSSECRData::NSEC3PARAM(
                        NSEC3PARAM::new(
                            Nsec3HashAlgorithm::try_from(
                                tokens[4]
                                    .parse::<u8>()
                                    .context("NSEC3PARAM algorithm error")?,
                            )
                            .context("NSEC3PARAM algorithm error")?,
                            tokens[5] == "1",
                            tokens[6].parse().context("NSEC3PARAM iterations error")?,
                            if tokens[7] == "-" {
                                vec![]
                            } else {
                                HEXUPPER_PERMISSIVE
                                    .decode(tokens[7].as_bytes())
                                    .context("NSEC3PARAM unable to decode salt")?
                            },
                        )
                        .context("NSEC3PARAM error")?,
                    )),
                ));
            }
            _ => {
                return Err(anyhow::Error::msg(format!(
                    "unexpected record type: {}",
                    tokens[3]
                )));
            }
        }
    }

    Ok(records)
}

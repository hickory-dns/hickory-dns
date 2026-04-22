// Copyright 2015-2023 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! Extended DNS options

use core::fmt;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use tracing::{trace, warn};

#[cfg(feature = "__dnssec")]
use crate::dnssec::{Algorithm, SupportedAlgorithms};
use crate::{
    error::*,
    op::ResponseCode,
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{
            EdnsOptions,
            opt::{EdnsCode, EdnsOption, NSIDPayload},
        },
    },
    serialize::binary::{BinEncodable, BinEncoder},
};

/// Edns implements the higher level concepts for working with extended dns as it is used to create or be
/// created from OPT record data.
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
pub struct Edns {
    /// Max payload size, minimum of 512, (from RR CLASS)
    pub udp_payload_size: u16,
    /// High 8 bits that make up the 12 bit total result code
    pub extended_rcode: u8,
    /// Indicates the implementation level of the setter
    pub version: u8,
    /// Flags for EDNS (currently only DNSSEC OK)
    pub flags: EdnsFlags,
    /// Options for EDNS, these are the variable length portion of the OPT record
    pub options: EdnsOptions,
}

impl Edns {
    /// Creates a new extended DNS object.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an EDNS object suitable for a response, based on the request EDNS.
    pub fn for_response(
        &self,
        max_payload_size: u16,
        nsid: Option<&NSIDPayload>,
    ) -> (Self, Result<(), ResponseCode>) {
        let mut resp_edns = Self::default();

        // check our version against the request
        // TODO: what version are we?
        let our_version = 0;
        #[cfg(feature = "__dnssec")]
        resp_edns.set_dnssec_ok(self.flags().dnssec_ok);
        resp_edns.set_max_payload(max_payload_size);
        resp_edns.set_version(our_version);

        if self.version() > our_version {
            warn!(
                "request edns version greater than {}: {}",
                our_version,
                self.version()
            );
            return (resp_edns, Err(ResponseCode::BADVERS));
        }

        // RFC 5001 "DNS Name Server Identifier (NSID) Option" handling.
        match (self.option(EdnsCode::NSID), nsid) {
            // NSID was requested, and we have a payload to reply with. Add it to the
            // response EDNS.
            (Some(request_option), Some(payload)) => {
                // "The name server MUST ignore any NSID payload data that might be
                //  present in the query message."
                if !request_option.is_empty() {
                    warn!("ignoring non-empty EDNS NSID request payload")
                }
                resp_edns
                    .options_mut()
                    .insert(EdnsOption::NSID(payload.clone()));
            }
            // NSID was requested, but we don't have a payload configured.
            (Some(_), None) => {
                trace!("ignoring EDNS NSID request - no response payload configured")
            }
            // "A name server MUST NOT send an NSID option back to a resolver which
            // did not request it."
            (None, _) => {}
        };

        (resp_edns, Ok(()))
    }

    /// The high order bytes for the response code in the DNS Message
    pub fn rcode_high(&self) -> u8 {
        self.extended_rcode
    }

    /// Returns the EDNS version
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Returns the [`EdnsFlags`] portion of EDNS
    pub fn flags(&self) -> &EdnsFlags {
        &self.flags
    }

    /// Returns a mutable reference to the [`EdnsFlags`]
    pub fn flags_mut(&mut self) -> &mut EdnsFlags {
        &mut self.flags
    }

    /// Maximum supported size of the DNS payload
    pub fn max_payload(&self) -> u16 {
        self.udp_payload_size
    }

    /// Returns the Option associated with the code
    pub fn option(&self, code: EdnsCode) -> Option<&EdnsOption> {
        self.options.get(code)
    }

    /// Returns the options portion of EDNS
    pub fn options(&self) -> &EdnsOptions {
        &self.options
    }

    /// Returns a mutable options portion of EDNS
    pub fn options_mut(&mut self) -> &mut EdnsOptions {
        &mut self.options
    }

    /// Set the high order bits for the result code.
    pub fn set_rcode_high(&mut self, rcode_high: u8) -> &mut Self {
        self.extended_rcode = rcode_high;
        self
    }

    /// Set the EDNS version
    pub fn set_version(&mut self, version: u8) -> &mut Self {
        self.version = version;
        self
    }

    /// Creates a new extended DNS object prepared for DNSSEC messages.
    #[cfg(feature = "__dnssec")]
    pub fn enable_dnssec(&mut self) {
        self.set_dnssec_ok(true);
        self.set_default_algorithms();
    }

    /// Set the default algorithms which are supported by this handle
    #[cfg(feature = "__dnssec")]
    pub fn set_default_algorithms(&mut self) -> &mut Self {
        let mut algorithms = SupportedAlgorithms::new();

        for algorithm in [
            Algorithm::RSASHA256,
            Algorithm::RSASHA512,
            Algorithm::ECDSAP256SHA256,
            Algorithm::ECDSAP384SHA384,
            Algorithm::ED25519,
        ] {
            if algorithm.is_supported() {
                algorithms.set(algorithm);
            }
        }

        let dau = EdnsOption::DAU(algorithms);

        self.options_mut().insert(dau);
        self
    }

    /// Set to true if DNSSEC is supported
    pub fn set_dnssec_ok(&mut self, dnssec_ok: bool) -> &mut Self {
        self.flags.dnssec_ok = dnssec_ok;
        self
    }

    /// Set the maximum payload which can be supported
    /// From RFC 6891: `Values lower than 512 MUST be treated as equal to 512`
    pub fn set_max_payload(&mut self, max_payload: u16) -> &mut Self {
        self.udp_payload_size = max_payload.max(512);
        self
    }
}

// FIXME: this should be a TryFrom
impl<'a> From<&'a Record> for Edns {
    fn from(value: &'a Record) -> Self {
        assert!(value.record_type() == RecordType::OPT);

        let extended_rcode = ((value.ttl & 0xFF00_0000u32) >> 24) as u8;
        let version = ((value.ttl & 0x00FF_0000u32) >> 16) as u8;
        let flags = EdnsFlags::from((value.ttl & 0x0000_FFFFu32) as u16);
        let udp_payload_size = u16::from(value.dns_class);

        let options = match &value.data {
            RData::Update0(..) | RData::NULL(..) => {
                // NULL, there was no data in the OPT
                EdnsOptions::default()
            }
            RData::OPT(option_data) => {
                option_data.clone() // TODO: Edns should just refer to this, have the same lifetime as the Record
            }
            _ => {
                // this should be a coding error, as opposed to a parsing error.
                panic!("rr_type doesn't match the RData: {:?}", value.data) // valid panic, never should happen
            }
        };

        Self {
            udp_payload_size,
            extended_rcode,
            version,
            flags,
            options,
        }
    }
}

impl<'a> From<&'a Edns> for Record {
    /// This returns a Resource Record that is formatted for Edns(0).
    /// Note: the rcode_high value is only part of the rcode, the rest is part of the base
    fn from(value: &'a Edns) -> Self {
        // rebuild the TTL field
        let mut ttl: u32 = u32::from(value.rcode_high()) << 24;
        ttl |= u32::from(value.version()) << 16;
        ttl |= u32::from(u16::from(value.flags));

        // now for each option, write out the option array
        //  also, since this is a hash, there is no guarantee that ordering will be preserved from
        //  the original binary format.
        // maybe switch to: https://crates.io/crates/linked-hash-map/
        let mut record = Self::from_rdata(Name::root(), ttl, RData::OPT(value.options().clone()));
        record.dns_class = DNSClass::for_opt(value.max_payload());
        record
    }
}

impl BinEncodable for Edns {
    fn emit(&self, encoder: &mut BinEncoder<'_>) -> ProtoResult<()> {
        0u8.emit(encoder)?; // Name::root
        RecordType::OPT.emit(encoder)?; //self.rr_type.emit(encoder)?;
        DNSClass::for_opt(self.max_payload()).emit(encoder)?; // self.dns_class.emit(encoder)?;

        // rebuild the TTL field
        let mut ttl = u32::from(self.rcode_high()) << 24;
        ttl |= u32::from(self.version()) << 16;
        ttl |= u32::from(u16::from(self.flags));

        ttl.emit(encoder)?;

        // write the opts as rdata...
        let place = encoder.place::<u16>()?;
        self.options.emit(encoder)?;
        let len = encoder.len_since_place(&place);
        assert!(len <= u16::MAX as usize);

        place.replace(encoder, len as u16)?;
        Ok(())
    }
}

impl fmt::Display for Edns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        let version = self.version;
        let dnssec_ok = self.flags.dnssec_ok;
        let z_flags = self.flags.z;
        let max_payload = self.udp_payload_size;

        write!(
            f,
            "version: {version} dnssec_ok: {dnssec_ok} z_flags: {z_flags} max_payload: {max_payload} opts: {opts_len}",
            opts_len = self.options().as_ref().len()
        )
    }
}

impl Default for Edns {
    fn default() -> Self {
        Self {
            udp_payload_size: DEFAULT_MAX_PAYLOAD_LEN,
            extended_rcode: 0,
            version: 0,
            flags: EdnsFlags::default(),
            options: EdnsOptions::default(),
        }
    }
}

/// EDNS flags
///
/// <https://www.rfc-editor.org/rfc/rfc6891#section-6.1.4>
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
pub struct EdnsFlags {
    /// DNSSEC OK bit as defined by RFC 3225
    pub dnssec_ok: bool,
    /// Remaining bits in the flags field
    ///
    /// Note that the most significant bit in this value is represented by the `dnssec_ok` field.
    /// As such, it will be zero when decoding and will not be encoded.
    ///
    /// Unless you have a specific need to set this value, we recommend leaving this as zero.
    pub z: u16,
}

impl From<u16> for EdnsFlags {
    fn from(flags: u16) -> Self {
        Self {
            dnssec_ok: flags & 0x8000 == 0x8000,
            z: flags & 0x7FFF,
        }
    }
}

impl From<EdnsFlags> for u16 {
    fn from(flags: EdnsFlags) -> Self {
        match flags.dnssec_ok {
            true => 0x8000 | flags.z,
            false => 0x7FFF & flags.z,
        }
    }
}

/// Default maximum payload length for EDNS messages.
///
/// Per 2020 DNS flag day, default to 1232 bytes.
///
/// <https://www.dnsflagday.net/2020/>
pub const DEFAULT_MAX_PAYLOAD_LEN: u16 = 1232;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "__dnssec")]
    fn test_encode_decode() {
        let mut edns = Edns::default();

        let flags = edns.flags_mut();
        flags.dnssec_ok = true;
        flags.z = 1;
        edns.set_max_payload(0x8008);
        edns.set_version(0x40);
        edns.set_rcode_high(0x01);
        edns.options_mut()
            .insert(EdnsOption::DAU(SupportedAlgorithms::all()));

        let record = Record::from(&edns);
        let edns_decode = Edns::from(&record);

        assert_eq!(edns.flags().dnssec_ok, edns_decode.flags().dnssec_ok);
        assert_eq!(edns.flags().z, edns_decode.flags().z);
        assert_eq!(edns.max_payload(), edns_decode.max_payload());
        assert_eq!(edns.version(), edns_decode.version());
        assert_eq!(edns.rcode_high(), edns_decode.rcode_high());
        assert_eq!(edns.options(), edns_decode.options());

        // re-insert and remove using mut
        edns.options_mut()
            .insert(EdnsOption::DAU(SupportedAlgorithms::all()));
        edns.options_mut().remove(EdnsCode::DAU);
        assert!(edns.option(EdnsCode::DAU).is_none());
    }

    // Test that requesting NSID produces no NSID response when a payload isn't configured.
    #[test]
    fn test_nsid_disabled_requested() {
        let (response, result) = nsid_request().for_response(DEFAULT_MAX_PAYLOAD_LEN, None);
        assert_eq!(result, Ok(()));
        assert!(
            response.option(EdnsCode::NSID).is_none(),
            "unexpected NSID in reply EDNS"
        );
    }

    // Test that **not** requesting NSID produces no NSID response, even when a payload is configured.
    #[test]
    fn test_nsid_enabled_not_requested() {
        let nsid = NSIDPayload::new(vec![0xC0, 0xFF, 0xEE]).unwrap();
        let (response, result) = Edns::default().for_response(DEFAULT_MAX_PAYLOAD_LEN, Some(&nsid));
        assert_eq!(result, Ok(()));
        assert!(
            response.option(EdnsCode::NSID).is_none(),
            "unexpected NSID in reply EDNS"
        );
    }

    // Test that requesting NSID when a payload is configured produces the expected payload
    // in the response.
    #[test]
    fn test_nsid_enabled_and_requested() {
        let nsid = NSIDPayload::new(vec![0xC0, 0xFF, 0xEE]).unwrap();
        let (response, result) = nsid_request().for_response(DEFAULT_MAX_PAYLOAD_LEN, Some(&nsid));
        assert_eq!(result, Ok(()));
        assert_eq!(
            response.option(EdnsCode::NSID),
            Some(&EdnsOption::NSID(nsid))
        );
    }

    fn nsid_request() -> Edns {
        let mut edns = Edns::default();
        edns.options_mut()
            .insert(EdnsOption::NSID(NSIDPayload::new([]).unwrap()));
        edns
    }
}

// Copyright 2015-2019 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! Module for `Catalog` of `ZoneHandler` zones which are responsible for storing `RRSet` records.

use std::{io, sync::Arc};

use cfg_if::cfg_if;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(feature = "__dnssec")]
use crate::dnssec::NxProofKind;
use crate::net::{DnsError, NetError, NoRecords};
#[cfg(feature = "__dnssec")]
use crate::proto::Name;
#[cfg(feature = "__dnssec")]
use crate::proto::dnssec::crypto::Digest;
#[cfg(feature = "__dnssec")]
use crate::proto::dnssec::{DnsSecResult, DnssecSigner, Nsec3HashAlgorithm};
use crate::proto::rr::{
    Record, RecordSet, RecordType, RrsetRecords, TSigResponseContext, rdata::SOA,
};
use crate::proto::{Edns, LowerName, ProtoError, ResponseCode};
#[cfg(feature = "recursor")]
use crate::resolver::recursor::RecursorError;
use crate::server::Request;

mod auth_lookup;
mod catalog;
mod message_response;

pub use self::auth_lookup::{
    AuthLookup, AuthLookupIter, AxfrRecords, AxfrRecordsIter, LookupRecords, LookupRecordsIter,
    ZoneTransfer,
};
pub use self::catalog::Catalog;
pub use self::message_response::{MessageResponse, MessageResponseBuilder};

/// A zone stored in a [`Catalog`]
#[allow(clippy::exhaustive_enums)]
#[derive(Clone)]
pub enum Zone {
    /// A zone that this server is authoritative for
    Authoritative(Arc<dyn ZoneHandler>),
    /// A zone that is resolved by querying other name servers
    External(Arc<dyn ExternalHandler>),
}

impl Zone {
    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request: Option<&Request>,
        lookup_options: LookupOptions,
    ) -> Result<AuthLookup, LookupError> {
        match self {
            Self::Authoritative(handler) => {
                handler.lookup(name, rtype, request, lookup_options).await
            }
            Self::External(handler) => handler.lookup(name, rtype, request, lookup_options).await,
        }
    }

    fn origin(&self) -> &LowerName {
        match self {
            Self::Authoritative(handler) => handler.origin(),
            Self::External(handler) => handler.origin(),
        }
    }

    #[cfg(feature = "metrics")]
    pub(crate) fn metrics_label(&self) -> &'static str {
        match self {
            Self::Authoritative(handler) => handler.metrics_label(),
            Self::External(handler) => handler.metrics_label(),
        }
    }

    #[cfg(feature = "metrics")]
    pub(crate) fn zone_type(&self) -> ZoneType {
        match self {
            Self::Authoritative(_) => ZoneType::Authoritative,
            Self::External(_) => ZoneType::External,
        }
    }
}

/// ZoneHandler implementations can be used with a `Catalog`
#[async_trait::async_trait]
pub trait ZoneHandler: Send + Sync {
    /// Looks up all Resource Records matching the given `Name` and `RecordType`.
    ///
    /// # Arguments
    ///
    /// * `name` - The name to look up.
    /// * `rtype` - The `RecordType` to look up. `RecordType::ANY` will return all records matching
    ///             `name`. `RecordType::AXFR` will return all record types except `RecordType::SOA`
    ///             due to the requirements that on zone transfers the `RecordType::SOA` must both
    ///             precede and follow all other records.
    /// * `request` - The `Request`, if it is available.
    /// * `lookup_options` - Query-related lookup options (e.g., DNSSEC DO bit, supported hash
    ///                      algorithms, etc.)
    ///
    /// # Return value
    ///
    /// A `Result` containing the lookup that should be returned to the client.
    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request: Option<&Request>,
        lookup_options: LookupOptions,
    ) -> Result<AuthLookup, LookupError>;

    /// Returns all records in the zone
    async fn zone_transfer(
        &self,
        _request: &Request,
        _lookup_options: LookupOptions,
        _now: u64,
    ) -> (
        Result<ZoneTransfer, LookupError>,
        Option<TSigResponseContext>,
    ) {
        (Err(LookupError::from(ResponseCode::NotImp)), None)
    }

    /// Perform a dynamic update of a zone
    async fn update(
        &self,
        _update: &Request,
        _now: u64,
    ) -> (Result<bool, ResponseCode>, Option<TSigResponseContext>) {
        (Err(ResponseCode::NotImp), None)
    }

    /// Return the NSEC records based on the given name
    ///
    /// # Arguments
    ///
    /// * `name` - given this name (i.e. the lookup name), return the NSEC record that is less than
    ///            this
    /// * `has_wildcard_match` - whether the response is a wildcard answer, which needs only the
    ///                          proof that no closer match exists (RFC 4035 section 3.1.3.3)
    /// * `lookup_options` - Query-related lookup options (e.g., DNSSEC DO bit, supported hash
    ///                      algorithms, etc.)
    async fn nsec_records(
        &self,
        name: &LowerName,
        has_wildcard_match: bool,
        lookup_options: LookupOptions,
    ) -> Result<AuthLookup, LookupError>;

    /// Return the NSEC3 records based on the information available for a query.
    #[cfg(feature = "__dnssec")]
    async fn nsec3_records(
        &self,
        info: Nsec3QueryInfo<'_>,
        lookup_options: LookupOptions,
    ) -> Result<AuthLookup, LookupError>;

    /// Get the origin of this zone, i.e. example.com is the origin for www.example.com
    fn origin(&self) -> &LowerName;

    /// Returns the kind of non-existence proof used for this zone.
    #[cfg(feature = "__dnssec")]
    fn nx_proof_kind(&self) -> Option<&NxProofKind>;

    /// Returns the zone handler metrics label.
    fn metrics_label(&self) -> &'static str;

    /// What type is this zone
    fn zone_type(&self) -> ZoneType;

    /// Whether the zone handler can perform DNSSEC validation
    fn can_validate_dnssec(&self) -> bool {
        false
    }
}

/// Extension to ZoneHandler to allow for DNSSEC features
#[cfg(feature = "__dnssec")]
#[async_trait::async_trait]
pub trait DnssecZoneHandler: ZoneHandler {
    /// Add Signer
    async fn add_zone_signing_key(&self, signer: DnssecSigner) -> DnsSecResult<()>;

    /// Sign the zone for DNSSEC
    async fn secure_zone(&self) -> DnsSecResult<()>;
}

/// Answers queries for a zone by querying other name servers
#[async_trait::async_trait]
pub trait ExternalHandler: Send + Sync {
    /// Looks up all Resource Records matching the given `Name` and `RecordType`
    ///
    /// # Arguments
    ///
    /// * `name` - The name to look up.
    /// * `rtype` - The `RecordType` to look up.
    /// * `request` - The `Request`, if it is available.
    /// * `lookup_options` - Query-related lookup options (e.g., DNSSEC DO bit, supported hash
    ///                      algorithms, etc.)
    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request: Option<&Request>,
        lookup_options: LookupOptions,
    ) -> Result<AuthLookup, LookupError>;

    /// Get the origin of this zone, i.e. example.com is the origin for www.example.com
    fn origin(&self) -> &LowerName;

    /// Returns the zone handler metrics label
    fn metrics_label(&self) -> &'static str;

    /// Whether the zone handler can perform DNSSEC validation
    fn can_validate_dnssec(&self) -> bool;
}

/// A query could not be fulfilled
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LookupError {
    /// A record at the same Name as the query exists, but not of the queried RecordType
    #[error("The name exists, but not for the record requested")]
    NameExists,
    /// A CNAME chain led to a non-existent name (RFC 6604 §3); the CNAMEs
    /// followed are returned alongside the NXDOMAIN
    #[error("The name does not exist, following a CNAME chain to a non-existent name")]
    NxDomainWithAnswers(LookupRecords),
    /// There was an error performing the lookup
    #[error("Error performing lookup: {0}")]
    ResponseCode(ResponseCode),
    /// Proto error
    #[error("net error: {0}")]
    NetError(#[from] NetError),
    /// Recursive Resolver Error
    #[cfg(feature = "recursor")]
    #[error("Recursive resolution error: {0}")]
    RecursiveError(#[from] RecursorError),
    /// An underlying IO error occurred
    #[error("io error: {0}")]
    Io(io::Error),
}

impl LookupError {
    /// Create a lookup error, specifying that a name exists at the location, but no matching RecordType
    pub fn for_name_exists() -> Self {
        Self::NameExists
    }

    /// This is a non-existent domain name
    pub fn is_nx_domain(&self) -> bool {
        match self {
            Self::NetError(e) => e.is_nx_domain(),
            Self::ResponseCode(ResponseCode::NXDomain) => true,
            Self::NxDomainWithAnswers(_) => true,
            #[cfg(feature = "recursor")]
            Self::RecursiveError(e) if e.is_nx_domain() => true,
            _ => false,
        }
    }

    /// Returns true if no records were returned
    pub fn is_no_records_found(&self) -> bool {
        match self {
            Self::NetError(e) => e.is_no_records_found(),
            #[cfg(feature = "recursor")]
            Self::RecursiveError(e) if e.is_no_records_found() => true,
            _ => false,
        }
    }

    /// Returns the SOA record, if the error contains one
    pub fn into_soa(self) -> Option<Box<Record<SOA>>> {
        match self {
            Self::NetError(e) => e.into_soa(),
            #[cfg(feature = "recursor")]
            Self::RecursiveError(e) => e.into_soa(),
            _ => None,
        }
    }

    /// Return answer records
    pub fn answers(&self) -> Option<&Arc<[Record]>> {
        match self {
            Self::NetError(NetError::Dns(DnsError::NoRecordsFound(NoRecords {
                answers, ..
            }))) => answers.as_ref(),
            #[cfg(feature = "recursor")]
            Self::RecursiveError(RecursorError::Negative(fwd)) => fwd.answers.as_ref(),
            #[cfg(feature = "recursor")]
            Self::RecursiveError(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                NoRecords { answers, .. },
            )))) => answers.as_ref(),
            _ => None,
        }
    }

    /// Return authority records
    pub fn authorities(&self) -> Option<&Arc<[Record]>> {
        match self {
            Self::NetError(NetError::Dns(DnsError::NoRecordsFound(NoRecords {
                authorities,
                ..
            }))) => authorities.as_ref(),
            Self::NetError(_) => None,
            #[cfg(feature = "recursor")]
            Self::RecursiveError(RecursorError::Negative(fwd)) => fwd.authorities.as_ref(),
            #[cfg(feature = "recursor")]
            Self::RecursiveError(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                NoRecords { authorities, .. },
            )))) => authorities.as_ref(),
            _ => None,
        }
    }
}

impl From<ResponseCode> for LookupError {
    fn from(code: ResponseCode) -> Self {
        // this should never be a NoError
        debug_assert!(code != ResponseCode::NoError);
        Self::ResponseCode(code)
    }
}

impl From<io::Error> for LookupError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<LookupError> for io::Error {
    fn from(e: LookupError) -> Self {
        Self::other(Box::new(e))
    }
}

impl From<ProtoError> for LookupError {
    fn from(e: ProtoError) -> Self {
        NetError::from(e).into()
    }
}

/// Information required to compute the NSEC3 records that should be sent for a query.
#[cfg(feature = "__dnssec")]
#[non_exhaustive]
pub struct Nsec3QueryInfo<'q> {
    /// The queried name.
    pub qname: &'q LowerName,
    /// The queried record type.
    pub qtype: RecordType,
    /// Whether there was a wildcard match for `qname` regardless of `qtype`.
    pub has_wildcard_match: bool,
    /// The algorithm used to hash the names.
    pub algorithm: Nsec3HashAlgorithm,
    /// The salt used for hashing.
    pub salt: &'q [u8],
    /// The number of hashing iterations.
    pub iterations: u16,
}

#[cfg(feature = "__dnssec")]
impl Nsec3QueryInfo<'_> {
    /// Computes the hash of a given name.
    pub(crate) fn hash_name(&self, name: &Name) -> Result<Digest, ProtoError> {
        self.algorithm.hash(self.salt, name, self.iterations)
    }

    /// Computes the hashed owner name from a given name. That is, the hash of the given name,
    /// followed by the zone name.
    pub(crate) fn hashed_owner_name(
        &self,
        name: &LowerName,
        zone: &Name,
    ) -> Result<LowerName, ProtoError> {
        let hash = self.hash_name(name)?;
        let label = data_encoding::BASE32_DNSSEC.encode(hash.as_ref());
        Ok(LowerName::new(&zone.prepend_label(label)?))
    }
}

/// Options from the client to include or exclude various records in the response.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default)]
pub struct LookupOptions {
    /// Whether the client is interested in `RRSIG` records (DNSSEC DO bit).
    pub dnssec_ok: bool,
}

impl LookupOptions {
    /// Create [`LookupOptions`] from the given EDNS options.
    #[cfg_attr(not(feature = "__dnssec"), allow(unused_variables))]
    pub fn from_edns(edns: Option<&Edns>) -> Self {
        #[cfg_attr(not(feature = "__dnssec"), allow(unused_mut))]
        let mut new = Self::default();
        #[cfg(feature = "__dnssec")]
        if let Some(edns) = edns {
            new.dnssec_ok = edns.flags().dnssec_ok;
        }
        new
    }

    /// Create [`LookupOptions`] with `dnssec_ok` enabled.
    #[cfg(feature = "__dnssec")]
    pub fn for_dnssec() -> Self {
        Self { dnssec_ok: true }
    }

    /// Returns the rrset's records with or without RRSIGs, depending on the DO flag.
    pub fn rrset_with_rrigs<'r>(&self, record_set: &'r RecordSet) -> RrsetRecords<'r> {
        cfg_if! {
            if #[cfg(feature = "__dnssec")] {
                record_set.records(self.dnssec_ok)
            } else {
                record_set.records_without_rrsigs()
            }
        }
    }
}

/// The type of zone stored in a Catalog
#[allow(clippy::exhaustive_enums)]
#[derive(Serialize, Deserialize, Hash, PartialEq, Eq, Debug, Clone, Copy)]
pub enum ZoneType {
    /// This authority for a zone
    Authoritative,
    /// A cached zone that queries other nameservers
    External,
}

// Copyright 2015-2020 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! Error types for the crate

#![deny(missing_docs)]

#[cfg(target_os = "android")]
use core::error::Error;
use core::num::ParseIntError;
use std::borrow::Cow;
use std::io;
use std::sync::Arc;

#[cfg(any(feature = "__https", feature = "__h3"))]
use http::StatusCode;
#[cfg(any(feature = "__https", feature = "__h3"))]
use http::header::ToStrError;
use thiserror::Error;
use tracing::debug;

use crate::proto::ProtoError;
#[cfg(feature = "__dnssec")]
use crate::proto::dnssec::Proof;
use crate::proto::op::{DnsResponse, Query, ResponseCode};
use crate::proto::rr::RData;
use crate::proto::rr::{DNSClass, Name, Record, RecordType, rdata::SOA};
use crate::proto::serialize::binary::DecodeError;

/// The error type for network protocol errors (UDP, TCP, QUIC, H2, H3)
#[non_exhaustive]
#[derive(Error, Clone, Debug)]
pub enum NetError {
    /// The underlying resource is too busy
    ///
    /// This is a signal that an internal resource is too busy. The intended action should be tried
    /// again, ideally after waiting for a little while for the situation to improve. Alternatively,
    /// the action could be tried on another resource (for example, in a name server pool).
    #[error("resource too busy")]
    Busy,

    /// The connection carrying a request went away before it could be answered.
    #[error("connection closed before a response was received")]
    ConnectionClosed,

    /// Unable to decode HTTP header value to string
    #[cfg(any(feature = "__https", feature = "__h3"))]
    #[error("header decode error: {0}")]
    Decode(Arc<ToStrError>),

    /// Semantic DNS errors
    #[error("DNS error: {0}")]
    Dns(#[from] DnsError),

    /// An upstream response contained a record whose class did not match the IN query class.
    #[error("foreign class record in response: {record_name} {record_class} {record_type}")]
    ForeignClassRecord {
        /// The name of the offending record.
        record_name: Name,
        /// The class of the offending record.
        record_class: DNSClass,
        /// The type of the offending record.
        record_type: RecordType,
    },

    /// An HTTP error occurred
    #[cfg(any(feature = "__https", feature = "__h3"))]
    #[error("HTTP error {status}: {body}")]
    Http {
        /// The HTTP status code of the response.
        status: StatusCode,
        /// The response body.
        body: String,
    },

    /// An HTTP/2 related error
    #[error("H2 error: {0}")]
    #[cfg(feature = "__https")]
    H2(Arc<h2::Error>),

    /// An HTTP/3 related error
    #[error("H3 error: {0}")]
    #[cfg(feature = "__h3")]
    H3(Arc<h3::error::StreamError>),

    /// An Invalid HTTP content type header
    #[cfg(any(feature = "__https", feature = "__h3"))]
    #[error("invalid content type: {0}")]
    InvalidContentType(String),

    // foreign
    /// An error got returned from IO
    #[error("io error: {0}")]
    Io(Arc<io::Error>),

    /// Error from JNI calls on Android
    #[cfg(target_os = "android")]
    #[error("JNI error: {0}")]
    Jni(Arc<dyn Error + Send + Sync>),

    /// An error with an arbitrary message
    #[error("{0}")]
    Message(Cow<'static, str>),

    /// A mismatched message ID was encountered
    #[error("message ID mismatch")]
    MessageIdMismatch,

    /// No connections available
    #[error("no connections available")]
    NoConnections,

    /// Unable to parse header value as number
    #[error("unable to parse number: {0}")]
    ParseInt(#[from] ParseIntError),

    /// Protocol error from higher layers
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    /// Case randomization is enabled, and a server did not echo a query name back with the same
    /// case.
    #[error("case of query name in response did not match")]
    QueryCaseMismatch,

    /// A quic message id should always be 0
    #[cfg(feature = "__quic")]
    #[error("quic messages should always be 0, got: {0}")]
    QuicMessageIdNot0(u16),

    /// A Quinn (QUIC) configuration error occurred
    #[cfg(feature = "__quic")]
    #[error("error constructing quic configuration: {0}")]
    QuinnConfigError(#[from] quinn::ConfigError),

    /// A Quinn (Quic) connection error occurred
    #[cfg(feature = "__quic")]
    #[error("error creating quic connection: {0}")]
    QuinnConnect(#[from] quinn::ConnectError),

    /// A Quinn (QUIC) connection error occurred
    #[cfg(feature = "__quic")]
    #[error("error with quic connection: {0}")]
    QuinnConnection(#[from] quinn::ConnectionError),

    /// A Quinn (QUIC) read error occurred
    #[cfg(feature = "__quic")]
    #[error("error writing to quic read: {0}")]
    QuinnReadError(#[from] quinn::ReadExactError),

    /// A Quinn (QUIC) stream error occurred
    #[cfg(feature = "__quic")]
    #[error("referenced a closed QUIC stream: {0}")]
    QuinnStreamError(#[from] quinn::ClosedStream),

    /// QUIC TLS config must include an AES-128-GCM cipher suite
    #[cfg(feature = "__quic")]
    #[error("QUIC TLS config must include an AES-128-GCM cipher suite")]
    QuinnTlsConfigError(#[from] quinn::crypto::rustls::NoInitialCipherSuite),

    /// Unknown QUIC stream used
    #[cfg(feature = "__quic")]
    #[error("an unknown quic stream was used")]
    QuinnUnknownStreamError,

    /// A Quinn (QUIC) write error occurred
    #[cfg(feature = "__quic")]
    #[error("error writing to quic connection: {0}")]
    QuinnWriteError(#[from] quinn::WriteError),

    /// A request was too large
    #[cfg(any(feature = "__https", feature = "__h3"))]
    #[error("request too large")]
    RequestTooLarge,

    /// A Rustls error occurred
    #[cfg(feature = "__tls")]
    #[error("rustls construction error: {0}")]
    RustlsError(#[from] rustls::Error),

    /// A request timed out
    #[error("request timed out")]
    Timeout,

    /// Received a truncated response
    #[error("response was truncated; TCP already tried or no other transport available")]
    Truncated,
}

impl NetError {
    /// Returns true if the domain does not exist
    #[inline]
    pub fn is_nx_domain(&self) -> bool {
        matches!(
            self,
            Self::Dns(DnsError::NoRecordsFound(NoRecords {
                response_code: ResponseCode::NXDomain,
                ..
            }))
        )
    }

    /// Returns true if the error represents NoRecordsFound
    #[inline]
    pub fn is_no_records_found(&self) -> bool {
        matches!(self, Self::Dns(DnsError::NoRecordsFound { .. }))
    }

    /// Returns true if the error indicates a failure at the transport layer.
    ///
    /// The match is exhaustive so a new variant cannot silently change how a
    /// name server is penalized. Errors from the query, the response contents,
    /// or local state are not transport errors.
    pub fn is_transport_error(&self) -> bool {
        match self {
            // Internal resource pressure, not a server property.
            Self::Busy => false,

            // The connection carrying the request closed before a response arrived.
            Self::ConnectionClosed => true,

            // A response header that does not decode as a string.
            #[cfg(any(feature = "__https", feature = "__h3"))]
            Self::Decode(_) => false,

            // A response from the server, whatever its contents.
            Self::Dns(_) => false,
            Self::ForeignClassRecord { .. } => false,
            Self::QueryCaseMismatch => false,
            Self::Truncated => false,

            // An HTTP/2 or HTTP/3 connection or stream failure.
            #[cfg(any(feature = "__https", feature = "__h3"))]
            Self::Http { .. } => true,
            #[cfg(feature = "__https")]
            Self::H2(_) => true,
            #[cfg(feature = "__h3")]
            Self::H3(_) => true,
            #[cfg(any(feature = "__https", feature = "__h3"))]
            Self::InvalidContentType(_) => true,

            Self::Io(_) => true,

            // Local failures that no server choice can avoid.
            #[cfg(target_os = "android")]
            Self::Jni(_) => false,
            Self::Message(_) => false,
            Self::MessageIdMismatch => false,
            Self::NoConnections => true,

            // A response header value that does not parse as a number.
            Self::ParseInt(_) => false,

            // Usually RDATA our code cannot transform, so the zone contents decide
            // the failure rather than the server or protocol.
            Self::Proto(_) => false,

            // A DoQ protocol violation by the server.
            #[cfg(feature = "__quic")]
            Self::QuicMessageIdNot0(_) => true,

            // A QUIC configuration or connection failure.
            #[cfg(feature = "__quic")]
            Self::QuinnConfigError(_) => true,
            #[cfg(feature = "__quic")]
            Self::QuinnConnect(_) => true,
            #[cfg(feature = "__quic")]
            Self::QuinnConnection(_) => true,
            #[cfg(feature = "__quic")]
            Self::QuinnReadError(_) => true,
            #[cfg(feature = "__quic")]
            Self::QuinnStreamError(_) => true,
            #[cfg(feature = "__quic")]
            Self::QuinnTlsConfigError(_) => true,
            #[cfg(feature = "__quic")]
            Self::QuinnUnknownStreamError => true,
            #[cfg(feature = "__quic")]
            Self::QuinnWriteError(_) => true,

            // The server responded; only the body exceeded our size limit.
            #[cfg(any(feature = "__https", feature = "__h3"))]
            Self::RequestTooLarge => false,

            // A TLS handshake failure.
            #[cfg(feature = "__tls")]
            Self::RustlsError(_) => true,

            Self::Timeout => true,
        }
    }

    /// Returns true for a transport-level connection error: the connection was
    /// closed, reset, or refused, as opposed to a timeout or a server-side (DNS)
    /// error.
    pub fn is_connection_closed(&self) -> bool {
        match self {
            #[cfg(feature = "__https")]
            Self::H2(err) => {
                err.is_io() || err.is_go_away() || err.reason() == Some(h2::Reason::REFUSED_STREAM)
            }
            #[cfg(feature = "__h3")]
            Self::H3(err) => err.is_h3_no_error(),
            Self::ConnectionClosed => true,
            Self::Io(err) => matches!(
                err.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::UnexpectedEof
            ),
            #[cfg(feature = "__quic")]
            Self::QuinnConnection(err) => matches!(
                err,
                quinn::ConnectionError::ConnectionClosed(_)
                    | quinn::ConnectionError::ApplicationClosed(_)
                    | quinn::ConnectionError::Reset
            ),
            _ => false,
        }
    }

    /// Returns the SOA record, if the error contains one
    #[inline]
    pub fn into_soa(self) -> Option<Box<Record<SOA>>> {
        match self {
            Self::Dns(DnsError::NoRecordsFound(NoRecords { soa, .. })) => soa,
            _ => None,
        }
    }

    /// Returns a representative string of the error for use as a metrics label.
    pub fn as_metrics_label(&self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::ConnectionClosed => "connection_closed",
            #[cfg(any(feature = "__https", feature = "__h3"))]
            Self::Decode(_) => "http_header_decode",
            Self::Dns(dns_err) => dns_err.as_metrics_label(),
            #[cfg(any(feature = "__https", feature = "__h3"))]
            Self::Http { .. } => "http",
            #[cfg(feature = "__https")]
            Self::H2(_) => "http2",
            #[cfg(feature = "__h3")]
            Self::H3(_) => "http3",
            Self::MessageIdMismatch => "invalid_message_id",
            Self::ParseInt(_) => "parse_header_value",
            Self::NoConnections => "no_connections",
            Self::Proto(_) => "proto",
            Self::Io(e) => {
                use std::io::ErrorKind::*;
                match e.kind() {
                    NotFound => "io_not_found",
                    PermissionDenied => "io_permission_denied",
                    ConnectionRefused => "io_connection_refused",
                    ConnectionReset => "io_connection_reset",
                    HostUnreachable => "io_host_unreachable",
                    NetworkUnreachable => "io_network_unreachable",
                    ConnectionAborted => "io_connection_aborted",
                    NotConnected => "io_not_connected",
                    AddrInUse => "io_addr_in_use",
                    AddrNotAvailable => "io_addr_not_available",
                    NetworkDown => "io_network_down",
                    BrokenPipe => "io_broken_pipe",
                    AlreadyExists => "io_already_exists",
                    WouldBlock => "io_would_block",
                    InvalidInput => "io_invalid_input",
                    InvalidData => "io_invalid_data",
                    TimedOut => "io_timed_out",
                    WriteZero => "io_write_zero",
                    QuotaExceeded => "io_quota_exceeded",
                    ResourceBusy => "io_resource_busy",
                    Deadlock => "io_deadlock",
                    Interrupted => "io_interrupted",
                    Unsupported => "io_unsupported",
                    OutOfMemory => "io_out_of_memory",
                    Other => "io_other",

                    // It's highly unlikely that any of these would actually be returned.
                    NotADirectory => "io_not_a_directory",
                    IsADirectory => "io_is_a_directory",
                    DirectoryNotEmpty => "io_directory_not_empty",
                    ReadOnlyFilesystem => "io_read_only_filesystem",
                    StaleNetworkFileHandle => "io_stale_network_file_handle",
                    StorageFull => "io_storage_full",
                    NotSeekable => "io_not_seekable",
                    FileTooLarge => "io_file_too_large",
                    ExecutableFileBusy => "io_executable_file_busy",
                    CrossesDevices => "io_crosses_devices",
                    TooManyLinks => "io_too_many_links",
                    InvalidFilename => "io_invalid_filename",
                    ArgumentListTooLong => "io_argument_list_too_long",
                    UnexpectedEof => "io_unexpected_eof",

                    _ => "io_unknown",
                }
            }
            #[cfg(any(feature = "__https", feature = "__h3"))]
            Self::InvalidContentType(_) => "invalid_content_type",
            #[cfg(target_os = "android")]
            Self::Jni(_) => "jni",
            #[cfg(any(feature = "__https", feature = "__h3"))]
            Self::RequestTooLarge => "request_too_large",
            Self::Timeout => "timeout",
            #[cfg(feature = "__quic")]
            Self::QuinnConnect(_) => "quic_connect",
            #[cfg(feature = "__quic")]
            Self::QuinnConnection(_) => "quic_connection",
            #[cfg(feature = "__quic")]
            Self::QuinnWriteError(_) => "quic_write",
            #[cfg(feature = "__quic")]
            Self::QuinnReadError(_) => "quic_read",
            #[cfg(feature = "__quic")]
            Self::QuinnStreamError(_) => "quic_stream",
            #[cfg(feature = "__quic")]
            Self::QuinnConfigError(_) => "quic_config",
            #[cfg(feature = "__quic")]
            Self::QuinnTlsConfigError(_) => "quic_tls_config_error",
            #[cfg(feature = "__quic")]
            Self::QuinnUnknownStreamError => "quic_unknown_stream",
            #[cfg(feature = "__quic")]
            Self::QuicMessageIdNot0(_) => "quic_message_id_not_0",
            #[cfg(feature = "__tls")]
            Self::RustlsError(_) => "tls",
            Self::QueryCaseMismatch => "query_case_mismatch",
            Self::ForeignClassRecord { .. } => "foreign_class_record",
            Self::Truncated => "truncated",

            // Don't report these because the format is arbitrary, and possibly dynamic.
            Self::Message(_) => "message",
        }
    }
}

impl From<NoRecords> for NetError {
    fn from(no_records: NoRecords) -> Self {
        Self::Dns(DnsError::NoRecordsFound(no_records))
    }
}

impl From<DecodeError> for NetError {
    fn from(e: DecodeError) -> Self {
        Self::Proto(e.into())
    }
}

#[cfg(feature = "__h3")]
impl From<h3::error::StreamError> for NetError {
    fn from(e: h3::error::StreamError) -> Self {
        Self::H3(Arc::new(e))
    }
}

#[cfg(feature = "__https")]
impl From<h2::Error> for NetError {
    fn from(e: h2::Error) -> Self {
        Self::H2(Arc::new(e))
    }
}

#[cfg(any(feature = "__https", feature = "__h3"))]
impl From<ToStrError> for NetError {
    fn from(e: ToStrError) -> Self {
        Self::Decode(Arc::new(e))
    }
}

impl From<io::Error> for NetError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Io(Arc::new(e)),
        }
    }
}

impl From<String> for NetError {
    fn from(msg: String) -> Self {
        Self::Message(msg.into())
    }
}

impl From<&'static str> for NetError {
    fn from(msg: &'static str) -> Self {
        Self::Message(msg.into())
    }
}

/// Semantic DNS errors
#[derive(Clone, Debug, Error)]
#[non_exhaustive]
pub enum DnsError {
    /// Received an error response code from the server
    #[error("error response: {0}")]
    ResponseCode(ResponseCode),
    /// No records were found for a query
    #[error("no records found for {:?}", .0.query)]
    NoRecordsFound(NoRecords),
    /// No Records and there is a corresponding DNSSEC Proof for NSEC
    #[cfg(feature = "__dnssec")]
    #[non_exhaustive]
    #[error("DNSSEC Negative Record Response for {query}, {proof}")]
    Nsec {
        /// Query for which the NSEC was returned
        query: Box<Query>,
        /// Response for which the NSEC was returned
        response: Box<DnsResponse>,
        /// DNSSEC proof of the record
        proof: Proof,
    },
    /// DNSSEC validation failure
    #[error("DNSSEC validation failed")]
    DnssecBogus,
}

impl DnsError {
    /// A conversion to determine if the response is an error
    ///
    /// # Arguments
    ///
    /// * `response` - The response message.
    /// * `recursion_desired` - Whether a recursive answer was requested. This affects
    ///   classification of responses, particularly for referral responses from authoritative
    ///   servers.
    pub fn from_response(
        response: DnsResponse,
        recursion_desired: bool,
    ) -> Result<DnsResponse, Self> {
        use ResponseCode::*;
        debug!("response: {}", *response);

        let response_code = response.response_code;
        match response_code {
            Refused | ServFail | FormErr | NotImp | YXDomain | YXRRSet | NXRRSet | NotAuth
            | NotZone | BADVERS | BADSIG | BADKEY | BADTIME | BADMODE | BADNAME | BADALG
            | BADTRUNC | BADCOOKIE => return Err(Self::ResponseCode(response.response_code)),
            NXDomain | NoError => {}
            Unknown(_) | _ => return Ok(response),
        };

        // Do not transform truncated negative responses into an error, as this could lose the TC
        // flag.
        if response.truncation {
            return Ok(response);
        }

        // Return `Ok` for positive responses. Note that some NXDOMAIN and NODATA responses contain
        // CNAME records in the answer section. We will return `Ok` for those as well.
        if response.contains_answer() {
            return Ok(response);
        }

        // If we are looking for an authoritative response and got a referral, do not try to
        // transform it into an error.
        if !recursion_desired
            && !response.authoritative
            && response
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NS)
        {
            return Ok(response);
        }

        // Collect any referral nameservers and associated glue records
        let mut referral_name_servers = vec![];
        for ns in response
            .authorities
            .iter()
            .filter(|ns| ns.record_type() == RecordType::NS)
        {
            let glue = response
                .additionals
                .iter()
                .filter_map(|record| {
                    if let RData::NS(ns_data) = &ns.data {
                        if record.name == **ns_data
                            && matches!(&record.data, RData::A(_) | RData::AAAA(_))
                        {
                            return Some(Record::to_owned(record));
                        }
                    }

                    None
                })
                .collect::<Vec<Record>>();
            referral_name_servers.push(ForwardNSData {
                ns: Record::to_owned(ns),
                glue: glue.into(),
            })
        }

        Err(Self::NoRecordsFound(NoRecords {
            soa: response.soa().as_ref().map(|soa| Box::new(soa.to_owned())),
            ns: (!referral_name_servers.is_empty()).then(|| Arc::from(referral_name_servers)),
            negative_ttl: response.negative_ttl(),
            answers: (!response.answers.is_empty()).then(|| Arc::from(response.answers.to_owned())),
            authorities: (!response.authorities.is_empty())
                .then(|| Arc::from(response.authorities.to_owned())),
            query: Box::new(
                response
                    .into_message()
                    .queries
                    .drain(..)
                    .next()
                    .unwrap_or_else(Query::root),
            ),
            response_code,
        }))
    }

    /// Returns the DNS error as a representative string for use as a metrics label.
    pub fn as_metrics_label(&self) -> &'static str {
        use hickory_proto::op::ResponseCode::*;
        match self {
            Self::ResponseCode(NoError) => "dns_response_code_noerror",
            Self::ResponseCode(FormErr) => "dns_response_code_formerror",
            Self::ResponseCode(ServFail) => "dns_response_code_servfail",
            Self::ResponseCode(NXDomain) => "dns_response_code_nxdomain",
            Self::ResponseCode(NotImp) => "dns_response_code_notimp",
            Self::ResponseCode(Refused) => "dns_response_code_refused",
            Self::ResponseCode(YXDomain) => "dns_response_code_yxdomain",
            Self::ResponseCode(YXRRSet) => "dns_response_code_yxrrset",
            Self::ResponseCode(NXRRSet) => "dns_response_code_nxrrset",
            Self::ResponseCode(NotAuth) => "dns_response_code_notauth",
            Self::ResponseCode(NotZone) => "dns_response_code_notzone",
            Self::ResponseCode(BADVERS) => "dns_response_code_badvers",
            Self::ResponseCode(BADSIG) => "dns_response_code_badsig",
            Self::ResponseCode(BADKEY) => "dns_response_code_badkey",
            Self::ResponseCode(BADTIME) => "dns_response_code_badtime",
            Self::ResponseCode(BADMODE) => "dns_response_code_badmode",
            Self::ResponseCode(BADNAME) => "dns_response_code_badname",
            Self::ResponseCode(BADALG) => "dns_response_code_badalg",
            Self::ResponseCode(BADTRUNC) => "dns_response_code_badtrunc",
            Self::ResponseCode(BADCOOKIE) => "dns_response_code_badcookie",
            Self::NoRecordsFound(_) => "dns_no_records",
            #[cfg(feature = "__dnssec")]
            Self::Nsec { .. } => "dns_nsec",
            Self::DnssecBogus => "dns_dnssec_bogus",
            Self::ResponseCode(Unknown(_)) | Self::ResponseCode(_) => "dns_response_code_unknown",
        }
    }
}

/// Response where no records were found
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NoRecords {
    /// The query for which no records were found.
    pub query: Box<Query>,
    /// If an SOA is present, then this is an authoritative response or a referral to another nameserver, see the negative_type field.
    pub soa: Option<Box<Record<SOA>>>,
    /// Nameservers may be present in addition to or in lieu of an SOA for a referral
    /// The tuple struct layout is vec[(Nameserver, [vec of glue records])]
    pub ns: Option<Arc<[ForwardNSData]>>,
    /// negative ttl, as determined from DnsResponse::negative_ttl
    ///  this will only be present if the SOA was also present.
    pub negative_ttl: Option<u32>,
    /// ResponseCode, if `NXDOMAIN`, the domain does not exist (and no other types).
    ///   If `NoError`, then the domain exists but there exist either other types at the same label, or subzones of that label.
    pub response_code: ResponseCode,
    /// Answer section records from the response. These may be necessary for a CNAME chain.
    pub answers: Option<Arc<[Record]>>,
    /// Authority records from the query. These are important to preserve for DNSSEC validation.
    pub authorities: Option<Arc<[Record]>>,
}

impl NoRecords {
    /// Construct a new [`NoRecords`] from a query and a response code
    pub fn new(query: impl Into<Box<Query>>, response_code: ResponseCode) -> Self {
        Self {
            query: query.into(),
            soa: None,
            ns: None,
            negative_ttl: None,
            response_code,
            answers: None,
            authorities: None,
        }
    }
}

/// Data needed to process a NS-record-based referral.
#[allow(clippy::exhaustive_structs)]
#[derive(Clone, Debug)]
pub struct ForwardNSData {
    /// The referant NS record
    pub ns: Record,
    /// Any glue records associated with the referant NS record.
    pub glue: Arc<[Record]>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_connection_closed_io_kinds() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::NotConnected,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert!(
                NetError::from(io::Error::from(kind)).is_connection_closed(),
                "{kind:?}"
            );
        }

        assert!(
            !NetError::from(io::Error::from(io::ErrorKind::PermissionDenied))
                .is_connection_closed()
        );
        assert!(!NetError::Timeout.is_connection_closed());
        assert!(!NetError::from("server error").is_connection_closed());
    }

    #[cfg(feature = "__https")]
    #[test]
    fn is_connection_closed_h2() {
        // REFUSED_STREAM: the server never processed the request, so it's safe to retry.
        assert!(NetError::from(h2::Error::from(h2::Reason::REFUSED_STREAM)).is_connection_closed());
        // A protocol error mid-exchange is not a clean connection-closed signal.
        assert!(
            !NetError::from(h2::Error::from(h2::Reason::INTERNAL_ERROR)).is_connection_closed()
        );
    }

    #[cfg(feature = "__quic")]
    #[test]
    fn is_connection_closed_quic_excludes_timeout() {
        assert!(NetError::QuinnConnection(quinn::ConnectionError::Reset).is_connection_closed());
        assert!(
            !NetError::QuinnConnection(quinn::ConnectionError::TimedOut).is_connection_closed()
        );
    }
}

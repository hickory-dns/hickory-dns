// Copyright 2015-2021 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

// TODO, I've implemented this as a separate entity from the cache, but I wonder if the cache
//  should be the only "front-end" for lookups, where if that misses, then we go to the catalog
//  then, if requested, do a recursive lookup... i.e. the catalog would only point to files.
use std::{collections::HashMap, iter, sync::Arc};

use tracing::{debug, error, info, trace, warn};

#[cfg(feature = "metrics")]
use crate::metrics::CatalogMetrics;
#[cfg(feature = "__dnssec")]
use crate::net::{DnsError, NetError};
#[cfg(all(feature = "__dnssec", feature = "recursor"))]
use crate::resolver::recursor;
#[cfg(feature = "__dnssec")]
use crate::{
    dnssec::NxProofKind,
    proto::{
        dnssec::{DnssecSummary, Proof, rdata::DNSSECRData},
        rr::RData,
        serialize::binary::BinEncoder,
    },
    zone_handler::Nsec3QueryInfo,
};
use crate::{
    net::runtime::Time,
    proto::{
        op::{Edns, Message, MessageType, Metadata, OpCode, ResponseCode},
        rr::{LowerName, Record, RecordType},
    },
    server::{Request, RequestHandler, ResponseInfo},
    zone_handler::{
        AuthLookup, LookupControlFlow, LookupError, LookupOptions, LookupRecords,
        MessageResponseBuilder, ZoneHandler, ZoneType,
    },
};

/// Set of zones and zone handlers available to this server.
#[derive(Default)]
pub struct Catalog {
    handlers: HashMap<LowerName, Vec<Arc<dyn ZoneHandler>>>,
    #[cfg(feature = "metrics")]
    metrics: CatalogMetrics,
}

#[async_trait::async_trait]
impl RequestHandler for Catalog {
    /// Determines what needs to happen given the type of request, i.e. Query or Update.
    ///
    /// # Arguments
    ///
    /// * `request` - the requested action to perform.
    async fn handle_request<T: Time>(&self, request: &Request) -> ResponseInfo {
        trace!("request: {:?}", request);

        let now = T::current_time();
        match request.metadata.message_type {
            // TODO think about threading query lookups for multiple lookups, this could be a huge improvement
            //  especially for recursive lookups
            MessageType::Query => match request.metadata.op_code {
                OpCode::Query => {
                    debug!("query received: {}", request.metadata.id);
                    self.lookup(request, now).await
                }
                OpCode::Update => {
                    debug!("update received: {}", request.metadata.id);
                    self.update(request, now).await
                }
                c => {
                    warn!("unimplemented op_code: {:?}", c);
                    error_response(request, ResponseCode::NotImp)
                }
            },
            MessageType::Response => {
                warn!(
                    "got a response as a request from id: {}",
                    request.metadata.id
                );
                error_response(request, ResponseCode::FormErr)
            }
        }
    }
}

impl Catalog {
    /// Constructs a new Catalog
    pub fn new() -> Self {
        Self {
            handlers: HashMap::new(),
            #[cfg(feature = "metrics")]
            metrics: CatalogMetrics::default(),
        }
    }

    /// Insert or update the provided zone handlers
    ///
    /// # Arguments
    ///
    /// * `name` - zone name, e.g. example.com.
    /// * `handlers` - a vec of zone handler objects
    pub fn upsert(&mut self, name: LowerName, handlers: Vec<Arc<dyn ZoneHandler>>) {
        #[cfg(feature = "metrics")]
        for handler in handlers.iter() {
            self.metrics.add_handler(handler.as_ref())
        }

        self.handlers.insert(name, handlers);
    }

    /// Remove a zone from the catalog
    pub fn remove(&mut self, name: &LowerName) -> Option<Vec<Arc<dyn ZoneHandler>>> {
        // NOTE: metrics are not removed to avoid dropping counters that are potentially still
        // being used by other zone handlers having the same labels
        self.handlers.remove(name)
    }

    /// Update the zone given the Update request.
    ///
    /// [RFC 2136](https://tools.ietf.org/html/rfc2136), DNS Update, April 1997
    ///
    /// ```text
    /// 3.1 - Process Zone Section
    ///
    ///   3.1.1. The Zone Section is checked to see that there is exactly one
    ///   RR therein and that the RR's ZTYPE is SOA, else signal FORMERR to the
    ///   requestor.  Next, the ZNAME and ZCLASS are checked to see if the zone
    ///   so named is one of this server's authority zones, else signal NOTAUTH
    ///   to the requestor.  If the server is a zone Secondary, the request will be
    ///   forwarded toward the Primary Zone Server.
    ///
    ///   3.1.2 - Pseudocode For Zone Section Processing
    ///
    ///      if (zcount != 1 || ztype != SOA)
    ///           return (FORMERR)
    ///      if (zone_type(zname, zclass) == SECONDARY)
    ///           return forward()
    ///      if (zone_type(zname, zclass) == PRIMARY)
    ///           return update()
    ///      return (NOTAUTH)
    ///
    ///   Sections 3.2 through 3.8 describe the primary's behaviour,
    ///   whereas Section 6 describes a forwarder's behaviour.
    ///
    /// 3.8 - Response
    ///
    ///   At the end of UPDATE processing, a response code will be known.  A
    ///   response message is generated by copying the ID and Opcode fields
    ///   from the request, and either copying the ZOCOUNT, PRCOUNT, UPCOUNT,
    ///   and ADCOUNT fields and associated sections, or placing zeros (0) in
    ///   the these "count" fields and not including any part of the original
    ///   update.  The QR bit is set to one (1), and the response is sent back
    ///   to the requestor.  If the requestor used UDP, then the response will
    ///   be sent to the requestor's source UDP port.  If the requestor used
    ///   TCP, then the response will be sent back on the requestor's open TCP
    ///   connection.
    /// ```
    ///
    /// The "request" should be an update formatted message.
    ///  The response will be in the alternate, all 0's format described in RFC 2136 section 3.8
    ///  as this is more efficient.
    ///
    /// # Arguments
    ///
    /// * `request` - an update message
    /// * `response_edns` an optional `Edns` value for the response message
    pub async fn update(&self, update: &Request, now: u64) -> ResponseInfo {
        // 2.3 - Zone Section
        //
        //  All records to be updated must be in the same zone, and
        //  therefore the Zone Section is allowed to contain exactly one record.
        //  The ZNAME is the zone name, the ZTYPE must be SOA, and the ZCLASS is
        //  the zone's class.

        let query = update.query();
        let ztype = query.query_type();

        if ztype != RecordType::SOA {
            warn!("invalid update request zone type must be SOA, ztype: {ztype}");
            return error_response(update, ResponseCode::FormErr);
        }

        // verify the zone type and number of zones in request, then find the zone to update
        if let Some(handlers) = self.find(query.name()) {
            #[allow(clippy::never_loop)]
            for handler in handlers {
                #[cfg_attr(not(feature = "__dnssec"), expect(unused))]
                let (response_code, signer) = match handler.zone_type() {
                    ZoneType::Authoritative => {
                        let (update_result, signer) = handler.update(update, now).await;
                        match update_result {
                            // successful update
                            Ok(_) => (ResponseCode::NoError, signer),
                            Err(response_code) => (response_code, signer),
                        }
                    }
                    _ => (ResponseCode::NotAuth, None),
                };

                let response = MessageResponseBuilder::new(
                    &update.queries,
                    update.response_edns.as_ref(),
                    Some(update.max_payload()),
                );
                let mut response_meta =
                    Metadata::new(update.metadata.id, MessageType::Response, OpCode::Update);
                response_meta.response_code = response_code;
                #[cfg_attr(not(feature = "__dnssec"), expect(unused_mut))]
                let mut response = response.build_no_records(response_meta);

                #[cfg(feature = "__dnssec")]
                if let Some(signer) = signer {
                    let mut tbs_response_buf = Vec::with_capacity(512);
                    let mut encoder = BinEncoder::new(&mut tbs_response_buf);
                    let mut response_meta =
                        Metadata::new(update.metadata.id, MessageType::Response, OpCode::Update);
                    response_meta.response_code = response_code;
                    let tbs_response = MessageResponseBuilder::new(
                        &update.queries,
                        update.response_edns.as_ref(),
                        Some(update.max_payload()),
                    )
                    .build_no_records(response_meta);
                    if let Err(error) = tbs_response.destructive_emit(&mut encoder) {
                        error!(%error, "error encoding response");
                        return error_response(update, ResponseCode::ServFail);
                    }
                    match signer.sign(&tbs_response_buf) {
                        Ok(signature) => response.set_signature(signature),
                        Err(error) => {
                            error!(%error, "error signing response");
                            return error_response(update, ResponseCode::ServFail);
                        }
                    }
                }

                return response.encode(update.protocol());
            }
        };

        error_response(update, ResponseCode::ServFail)
    }

    /// Checks whether the `Catalog` contains DNS records for `name`
    ///
    /// Use this when you know the exact `LowerName` that was used when
    /// adding a zone handler and you don't care about the zone handler it
    /// contains. For public domain names, `LowerName` is usually the
    /// top level domain name like `example.com.`.
    ///
    /// If you do not know the exact domain name to use or you actually
    /// want to use the zone handler it contains, use `find` instead.
    pub fn contains(&self, name: &LowerName) -> bool {
        self.handlers.contains_key(name)
    }

    /// Given the requested query, lookup and return any matching results.
    ///
    /// # Arguments
    ///
    /// * `request` - the query message.
    /// * `response_edns` an optional `Edns` value for the response message
    pub async fn lookup(&self, request: &Request, now: u64) -> ResponseInfo {
        let query = request.query();
        let handlers = self.find(query.name());

        let Some(handlers) = handlers else {
            // There are no zone handlers registered that can handle the request
            return error_response(request, ResponseCode::Refused);
        };

        if query.query_type() == RecordType::AXFR {
            zone_transfer(handlers, request, now).await
        } else {
            lookup(
                handlers,
                request,
                #[cfg(feature = "metrics")]
                &self.metrics,
            )
            .await
        }
    }

    /// Recursively searches the catalog for a matching zone handler
    pub fn find(&self, name: &LowerName) -> Option<&Vec<Arc<dyn ZoneHandler + 'static>>> {
        debug!("searching zone handlers for: {name}");
        self.handlers.get(name).or_else(|| {
            if !name.is_root() {
                let name = name.base_name();
                self.find(&name)
            } else {
                None
            }
        })
    }
}

async fn lookup(
    handlers: &[Arc<dyn ZoneHandler>],
    request: &Request,
    #[cfg(feature = "metrics")] metrics: &CatalogMetrics,
) -> ResponseInfo {
    let edns = request.edns.as_ref();
    let lookup_options = LookupOptions::from_edns(edns);
    let request_id = request.metadata.id;

    if lookup_options.dnssec_ok {
        info!("request: {request_id} lookup_options: {lookup_options:?}");
    }

    let query = request.query();
    for (index, handler) in handlers.iter().enumerate() {
        debug!(
            "performing {query} on zone handler {origin} with request id {request_id}",
            origin = handler.origin(),
        );

        // Wait so we can determine if we need to fire a request to the next zone handler in a
        // chained configuration if the current zone handler declines to answer.
        #[cfg_attr(not(feature = "__dnssec"), expect(unused))]
        let (mut result, mut signer) = handler.search(request, lookup_options).await;
        #[cfg(feature = "metrics")]
        metrics.update_zone_lookup(handler.as_ref(), &result);

        if let LookupControlFlow::Skip = result {
            trace!("catalog::lookup: zone handler did not handle request");
            continue;
        } else if result.is_continue() {
            trace!("catalog::lookup: zone handler did handle request with continue");

            // For LookupControlFlow::Continue results, we'll call consult on every
            // zone handler, except the zone handler that returned the Continue result.
            for (continue_index, consult_handler) in handlers.iter().enumerate() {
                if continue_index == index {
                    trace!("skipping current zone handler consult (index {continue_index})");
                    continue;
                } else {
                    trace!("calling zone handler consult (index {continue_index})");
                }

                let (new_result, new_signer) = consult_handler
                    .consult(
                        query.name(),
                        query.query_type(),
                        Some(request),
                        LookupOptions::from_edns(request.response_edns.as_ref()),
                        result,
                    )
                    .await;
                #[cfg_attr(not(feature = "__dnssec"), expect(unused))]
                if let Some(new_signer) = new_signer {
                    signer = Some(new_signer);
                }
                result = new_result;
            }
        } else {
            trace!("catalog::lookup: zone handler did handle request with break");
        }

        // We no longer need the context from LookupControlFlow, so decompose into a standard Result
        // to clean up the rest of the match conditions
        let Some(result) = result.map_result() else {
            error!("impossible skip detected after final lookup result");
            return error_response(request, ResponseCode::ServFail);
        };

        let response_message = match handler.zone_type() {
            ZoneType::Authoritative => {
                build_authoritative_response(result, request, &**handler).await
            }
            ZoneType::External => {
                build_forwarded_response(
                    result,
                    request,
                    #[cfg(feature = "__dnssec")]
                    handler.can_validate_dnssec(),
                )
                .await
            }
        };

        #[cfg_attr(not(feature = "__dnssec"), expect(unused_mut))]
        let mut message_response = MessageResponseBuilder::new(
            &request.queries,
            request.response_edns.as_ref(),
            request.max_payload_size(),
        )
        .build(
            response_message.metadata,
            response_message.answers.iter(),
            response_message.authorities.iter(),
            iter::empty(),
            response_message.additionals.iter(),
        );

        #[cfg(feature = "__dnssec")]
        if let Some(signer) = signer {
            let mut tbs_response_buf = Vec::with_capacity(512);
            let mut encoder = BinEncoder::new(&mut tbs_response_buf);
            let tbs_response = MessageResponseBuilder::new(
                &request.queries,
                request.response_edns.as_ref(),
                request.max_payload_size(),
            )
            .build(
                response_message.metadata,
                response_message.answers.iter(),
                response_message.authorities.iter(),
                iter::empty(),
                response_message.additionals.iter(),
            );
            if let Err(error) = tbs_response.destructive_emit(&mut encoder) {
                error!(%error, "error encoding response");
                return error_response(request, ResponseCode::ServFail);
            }
            match signer.sign(&tbs_response_buf) {
                Ok(signature) => message_response.set_signature(signature),
                Err(error) => {
                    error!(%error, "error signing response");
                    return error_response(request, ResponseCode::ServFail);
                }
            }
        }

        #[cfg(feature = "metrics")]
        metrics.update_request_response(query, response_message.answers.iter());

        return message_response.encode(request.protocol());
    }

    error!("end of chained zone handler loop reached with all zone handlers not answering");
    error_response(request, ResponseCode::ServFail)
}

async fn zone_transfer(
    handlers: &[Arc<dyn ZoneHandler>],
    request: &Request,
    now: u64,
) -> ResponseInfo {
    // AXFR is restricted to stream transports: RFC 1035 section 4.2.1 states that "UDP is not
    // acceptable for zone transfers" and RFC 5936 section 4.2 leaves AXFR over UDP undefined.
    let query = request.query();
    if request.protocol().is_datagram() {
        warn!(
            %query,
            protocol = %request.protocol(),
            "refused zone transfer over datagram transport"
        );
        return error_response(request, ResponseCode::Refused);
    }

    let request_edns = request.edns.as_ref();
    let lookup_options = LookupOptions::from_edns(request_edns);
    for handler in handlers.iter() {
        debug!(
            %query,
            origin = %handler.origin(),
            request_id = request.metadata.id,
            "performing zone transfer"
        );
        #[cfg_attr(not(feature = "__dnssec"), expect(unused))]
        let Some((result, signer)) = handler.zone_transfer(request, lookup_options, now).await
        else {
            continue;
        };

        let mut response_meta = Metadata::response_from_request(&request.metadata);
        let zone_transfer = match result {
            Ok(zone_transfer) => {
                response_meta.response_code = ResponseCode::NoError;
                response_meta.authoritative = true;
                Some(zone_transfer)
            }
            Err(e) => {
                match e {
                    LookupError::ResponseCode(
                        rcode @ ResponseCode::Refused | rcode @ ResponseCode::NotAuth,
                    ) => {
                        response_meta.response_code = rcode;
                    }
                    _ => {
                        if e.is_nx_domain() {
                            response_meta.response_code = ResponseCode::NXDomain;
                        }
                    }
                }
                None
            }
        };

        // TODO(issue #351): Send more than one message in response as needed.
        #[cfg_attr(not(feature = "__dnssec"), expect(unused_mut))]
        let mut message_response = MessageResponseBuilder::new(
            &request.queries,
            request.response_edns.as_ref(),
            request.max_payload_size(),
        )
        .build(
            response_meta,
            zone_transfer
                .iter()
                .flat_map(|zone_transfer| zone_transfer.iter()),
            iter::empty(),
            iter::empty(),
            iter::empty(),
        );

        #[cfg(feature = "__dnssec")]
        if let Some(signer) = signer {
            let mut tbs_response_buf = Vec::with_capacity(512);
            let mut encoder = BinEncoder::new(&mut tbs_response_buf);
            let tbs_response = MessageResponseBuilder::new(
                &request.queries,
                request.response_edns.as_ref(),
                request.max_payload_size(),
            )
            .build(
                response_meta,
                zone_transfer
                    .iter()
                    .flat_map(|zone_transfer| zone_transfer.iter()),
                iter::empty(),
                iter::empty(),
                iter::empty(),
            );
            if let Err(error) = tbs_response.destructive_emit(&mut encoder) {
                error!(%error, "error encoding response");
                return error_response(request, ResponseCode::ServFail);
            }
            match signer.sign(&tbs_response_buf) {
                Ok(signature) => message_response.set_signature(signature),
                Err(error) => {
                    error!(%error, "error signing response");
                    return error_response(request, ResponseCode::ServFail);
                }
            }
        }

        return message_response.encode(request.protocol());
    }

    error!("end of chained zone handler loop with all zone handlers not answering");
    error_response(request, ResponseCode::ServFail)
}

/// Helper function to construct and encode a response message with an error response code.
fn error_response(request: &Request, response_code: ResponseCode) -> ResponseInfo {
    let mut new_edns: Edns;
    let mut response_edns = request.response_edns.as_ref();
    if response_code.high() != 0 {
        if let Some(edns) = &request.response_edns {
            new_edns = edns.clone();
            new_edns.set_rcode_high(response_code.high());
            response_edns = Some(&new_edns);
        }
    }
    MessageResponseBuilder::new(&request.queries, response_edns, Some(request.max_payload()))
        .error_msg(&request.metadata, response_code)
        .encode(request.protocol())
}

/// Prepare a response for an authoritative zone
async fn build_authoritative_response(
    response: Result<AuthLookup, LookupError>,
    request: &Request,
    handler: &dyn ZoneHandler,
) -> Message {
    let mut response_meta = Metadata::response_from_request(&request.metadata);
    response_meta.authoritative = true;

    let mut message = Message::new(
        response_meta.id,
        response_meta.message_type,
        response_meta.op_code,
    );
    let query = request.query();
    message.add_query(query.original().clone());

    // In this state we await the records, on success we transition to getting
    // NS records, which indicate an authoritative response.
    //
    // On Errors, the transition depends on the type of error.
    //
    // `cname_chain_answers` holds CNAMEs to send in the answer section of an
    // NXDOMAIN response.
    let mut cname_chain_answers: Option<LookupRecords> = None;
    let answers = match response {
        Ok(records) => {
            response_meta.response_code = ResponseCode::NoError;
            Some(records)
        }
        // TODO: there are probably other error cases that should just drop through (FormErr, ServFail)
        Err(LookupError::ResponseCode(
            rcode @ ResponseCode::Refused | rcode @ ResponseCode::NotAuth,
        )) => {
            response_meta.response_code = rcode;
            message.metadata = response_meta;
            return message;
        }
        Err(LookupError::NxDomainWithAnswers(chain)) => {
            response_meta.response_code = ResponseCode::NXDomain;
            cname_chain_answers = Some(chain);
            None
        }
        Err(e) => {
            response_meta.response_code = if e.is_nx_domain() {
                ResponseCode::NXDomain
            } else {
                ResponseCode::NoError
            };
            None
        }
    };

    let is_referral = answers
        .as_ref()
        .is_some_and(|records| is_referral(records, query.name(), query.query_type()));
    if is_referral {
        response_meta.authoritative = false;
    }

    let lookup_options = LookupOptions::from_edns(request.edns.as_ref());
    #[cfg_attr(not(feature = "__dnssec"), allow(unused_variables))]
    let (ns, soa) = if let Some(answers) = &answers {
        // SOA queries should return the NS records as well.
        if query.query_type().is_soa() && !is_referral {
            // This was a successful authoritative lookup for SOA:
            //   get the NS records as well.

            let future = handler.lookup(handler.origin(), RecordType::NS, None, lookup_options);
            match future.await.map_result() {
                Some(Ok(ns)) => (Some(ns), None),
                Some(Err(error)) => {
                    warn!(%error, "ns_lookup errored");
                    (None, None)
                }
                None => {
                    warn!("ns_lookup unexpected skip");
                    (None, None)
                }
            }
        } else {
            #[cfg(feature = "__dnssec")]
            {
                let has_wildcard_match = answers.iter().any(|rr| match &rr.data {
                    RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) => {
                        rrsig.input().num_labels < rr.name.num_labels()
                    }
                    _ => false,
                });

                match handler.nx_proof_kind() {
                    Some(nx_proof_kind) => {
                        let res = match nx_proof_kind {
                            NxProofKind::Nsec3 {
                                algorithm,
                                salt,
                                iterations,
                                opt_out: _,
                            } => handler
                                .nsec3_records(
                                    Nsec3QueryInfo {
                                        qname: query.name(),
                                        qtype: query.query_type(),
                                        has_wildcard_match,
                                        algorithm: *algorithm,
                                        salt,
                                        iterations: *iterations,
                                    },
                                    lookup_options,
                                )
                                .await
                                .map_result(),
                            NxProofKind::Nsec if has_wildcard_match => handler
                                .nsec_records(query.name(), has_wildcard_match, lookup_options)
                                .await
                                .map_result(),
                            NxProofKind::Nsec => Some(Ok(AuthLookup::Empty)),
                        };

                        match res {
                            Some(Ok(nsecs)) => (Some(nsecs), None),
                            Some(Err(error)) => {
                                warn!(%error, request_id = request.metadata.id, "failed to lookup nsecs for request");
                                (None, None)
                            }
                            None => {
                                warn!(
                                    request_id = request.metadata.id,
                                    "unexpected lookup skip for request"
                                );
                                (None, None)
                            }
                        }
                    }

                    None => (None, None),
                }
            }
            #[cfg(not(feature = "__dnssec"))]
            (None, None)
        }
    } else {
        let nsecs = if lookup_options.dnssec_ok {
            #[cfg(feature = "__dnssec")]
            {
                // in the dnssec case, nsec records should exist, we return NoError + NoData + NSec...
                debug!(
                    request_id = request.metadata.id,
                    "request non-existent adding nsecs"
                );
                match handler.nx_proof_kind() {
                    Some(nx_proof_kind) => {
                        // run the nsec lookup future, and then transition to get soa
                        let future = match nx_proof_kind {
                            NxProofKind::Nsec => {
                                handler.nsec_records(query.name(), false, lookup_options)
                            }
                            NxProofKind::Nsec3 {
                                algorithm,
                                salt,
                                iterations,
                                opt_out: _,
                            } => handler.nsec3_records(
                                Nsec3QueryInfo {
                                    qname: query.name(),
                                    qtype: query.query_type(),
                                    has_wildcard_match: false,
                                    algorithm: *algorithm,
                                    salt,
                                    iterations: *iterations,
                                },
                                lookup_options,
                            ),
                        };

                        match future.await.map_result() {
                            Some(Ok(nsecs)) => Some(nsecs),
                            Some(Err(error)) => {
                                warn!(%error, request_id = request.metadata.id, "failed to lookup nsecs for request");
                                None
                            }
                            None => {
                                warn!(
                                    request_id = request.metadata.id,
                                    "unexpected lookup skip for request"
                                );
                                None
                            }
                        }
                    }
                    None => None,
                }
            }
            #[cfg(not(feature = "__dnssec"))]
            None
        } else {
            None
        };

        let future = handler.lookup(handler.origin(), RecordType::SOA, None, lookup_options);
        match future.await.map_result() {
            Some(Ok(soa)) => (nsecs, Some(soa)),
            Some(Err(error)) => {
                warn!(%error, "failed to lookup soa");
                (nsecs, None)
            }
            None => {
                warn!("unexpected lookup skip");
                (None, None)
            }
        }
    };

    // everything is done, construct a Message with all sections.
    message.metadata = response_meta;

    if let Some(mut lookup_records) = answers {
        if let Some(adds) = lookup_records.take_additionals() {
            message.additionals.extend(adds.iter().cloned());
        }

        if is_referral {
            message.authorities.extend(lookup_records.iter().cloned());
        } else {
            message.answers.extend(lookup_records.iter().cloned());
        }
    }

    if let Some(cname_chain) = cname_chain_answers {
        message.answers.extend(cname_chain.iter().cloned());
    }

    if let Some(ns_records) = ns {
        message.authorities.extend(ns_records.iter().cloned());
    }

    if let Some(soa_records) = soa {
        message.authorities.extend(soa_records.iter().cloned());
    }

    message
}

/// Whether `records` is a referral to a child zone (RFC 1034 section 4.3.2 step 3b).
///
/// An NS RRset owned by the query name also answers an NS or ANY query,
/// so it is not treated as a referral.
fn is_referral(records: &AuthLookup, query_name: &LowerName, query_type: RecordType) -> bool {
    let Some(first) = records.iter().next() else {
        return false;
    };

    first.record_type() == RecordType::NS
        && (LowerName::from(&first.name) != *query_name
            || !matches!(query_type, RecordType::NS | RecordType::ANY))
}

/// Prepare a response for a forwarded zone.
async fn build_forwarded_response(
    response: Result<AuthLookup, LookupError>,
    request: &Request,
    #[cfg(feature = "__dnssec")] can_validate_dnssec: bool,
) -> Message {
    let mut response_meta = Metadata::response_from_request(&request.metadata);
    response_meta.recursion_available = true;
    response_meta.authoritative = false;
    let mut message = Message::new(
        response_meta.id,
        response_meta.message_type,
        response_meta.op_code,
    );
    let query = request.query();
    message.add_query(query.original().clone());

    if !request.metadata.recursion_desired {
        info!(
            id = request.metadata.id,
            "request disabled recursion, returning REFUSED"
        );

        response_meta.response_code = ResponseCode::Refused;
        message.metadata = response_meta;
        return message;
    }

    #[derive(Default)]
    struct ResponseParts {
        answers: AuthLookup,
        soa: Option<Record>,
        authorities: AuthLookup,
        additionals: AuthLookup,
        #[cfg(feature = "__dnssec")]
        nsec_proof: Option<Proof>,
    }

    #[cfg_attr(not(feature = "__dnssec"), allow(unused_mut))]
    let mut rsp = match response {
        #[cfg(feature = "resolver")]
        Ok(AuthLookup::Resolved(lookup)) => {
            // Extract each section from the Lookup to preserve section structure
            let answers =
                AuthLookup::answers(LookupRecords::Section(lookup.answers().to_vec()), None);
            let authorities =
                AuthLookup::answers(LookupRecords::Section(lookup.authorities().to_vec()), None);
            let additionals =
                AuthLookup::answers(LookupRecords::Section(lookup.additionals().to_vec()), None);

            ResponseParts {
                answers,
                authorities,
                additionals,
                ..ResponseParts::default()
            }
        }
        Ok(AuthLookup::Response(message)) => {
            // Extract each section from the Message to preserve section structure.
            ResponseParts {
                answers: AuthLookup::answers(LookupRecords::Section(message.answers.clone()), None),
                authorities: AuthLookup::answers(
                    LookupRecords::Section(message.authorities.clone()),
                    None,
                ),
                additionals: AuthLookup::answers(
                    LookupRecords::Section(message.additionals.clone()),
                    None,
                ),
                ..ResponseParts::default()
            }
        }
        Ok(answers) => ResponseParts {
            answers,
            ..ResponseParts::default()
        },
        Err(e) if e.is_no_records_found() || e.is_nx_domain() => {
            debug!(error = ?e, "error resolving");

            if e.is_nx_domain() {
                response_meta.response_code = ResponseCode::NXDomain;
            }

            let answers = match e.answers() {
                Some(answers) => AuthLookup::answers(
                    LookupRecords::Section(answers.iter().cloned().collect()),
                    None,
                ),
                None => AuthLookup::default(),
            };

            // Collect all of the authority records, except the SOA
            let authorities = match e.authorities() {
                Some(authorities) => {
                    let authorities = authorities
                        .iter()
                        .filter_map(|record| {
                            // if we have another record (probably a dnssec record) that
                            // matches the query name, but wasn't included in the answers
                            // section, change the NXDomain response to NoError
                            if record.name == **query.name() {
                                debug!(
                                    query_name = %query.name(),
                                    ?record,
                                    "changing response code from NXDomain to NoError due to other record",
                                );
                                response_meta.response_code = ResponseCode::NoError;
                            }

                            match record.record_type() {
                                RecordType::SOA => None,
                                _ => Some(record.clone()),
                            }
                        })
                        .collect();

                    AuthLookup::answers(LookupRecords::Section(authorities), None)
                }
                None => AuthLookup::default(),
            };

            match e.into_soa() {
                Some(soa) => ResponseParts {
                    answers,
                    soa: Some(soa.into_record_of_rdata()),
                    authorities,
                    ..ResponseParts::default()
                },
                None => ResponseParts {
                    answers,
                    authorities,
                    ..ResponseParts::default()
                },
            }
        }
        #[cfg(all(feature = "__dnssec", feature = "recursor"))]
        Err(LookupError::RecursiveError(recursor::RecursorError::Net(NetError::Dns(
            DnsError::Nsec {
                response, proof, ..
            },
        )))) if proof.is_insecure() => {
            response_meta.response_code = response.response_code;

            match response.soa() {
                Some(soa) => ResponseParts {
                    soa: Some(soa.to_owned().into_record_of_rdata()),
                    nsec_proof: Some(proof),
                    ..ResponseParts::default()
                },
                None => ResponseParts {
                    nsec_proof: Some(proof),
                    ..ResponseParts::default()
                },
            }
        }
        #[cfg(feature = "__dnssec")]
        Err(LookupError::NetError(NetError::Dns(DnsError::DnssecBogus))) => {
            response_meta.response_code = ResponseCode::ServFail;
            ResponseParts {
                nsec_proof: Some(Proof::Bogus),
                ..ResponseParts::default()
            }
        }
        Err(e) => {
            response_meta.response_code = ResponseCode::ServFail;
            debug!(error = ?e, "error resolving");
            ResponseParts::default()
        }
    };

    // If DNSSEC is disabled, we ignore the CD bit and do not set the AD bit.
    let lookup_options = LookupOptions::from_edns(request.edns.as_ref());
    #[cfg(feature = "__dnssec")]
    if can_validate_dnssec {
        // section 3.2.2 ("the CD bit") of RFC4035 is a bit underspecified because it does not use
        // RFC2119 vocabulary ("MUST", "MAY", etc.) in some sentences that describe the resolver's
        // behavior.
        //
        // A. it is clear that if CD=1 in the query then data that fails DNSSEC validation SHOULD
        //   be returned
        //
        // B. it also clear that if CD=0 and DNSSEC validation fails then the status MUST be
        //   SERVFAIL
        //
        // C. it's less clear if DNSSEC validation can be skipped altogether when CD=1
        //
        // the logic here follows `unbound`'s interpretation of that section
        //
        // 0. the requirements A and B are implemented
        // 1. DNSSEC validation happens regardless of the state of the CD bit
        // 2. the AD bit gets set if DNSSEC validation succeeded regardless of the state of the
        //   CD bit
        //
        // this last point can result in responses that have both AD=1 and CD=1. RFC4035 is unclear
        // whether that's a valid state but that's what `unbound` does
        //
        // we may want to interpret (B) as allowed ("MAY be skipped") as a form of optimization in
        // the future to reduce the number of network transactions that a CD=1 query needs.
        if rsp.soa.is_none() {
            match summarize_proofs(rsp.answers.iter(), rsp.nsec_proof) {
                DnssecSummary::Secure
                    if (request.metadata.authentic_data || lookup_options.dnssec_ok) =>
                {
                    trace!("setting ad header");
                    response_meta.authentic_data = true;
                }
                DnssecSummary::Bogus if !request.metadata.checking_disabled => {
                    response_meta.response_code = ResponseCode::ServFail;
                    // do not return Bogus records when CD=0
                    rsp.answers = AuthLookup::default();
                }
                _ => {}
            }
        } else {
            let dnssec_summary =
                summarize_proofs(rsp.soa.iter().chain(rsp.authorities.iter()), rsp.nsec_proof);
            match dnssec_summary {
                DnssecSummary::Secure
                    if (request.metadata.authentic_data || lookup_options.dnssec_ok) =>
                {
                    trace!("setting ad header");
                    response_meta.authentic_data = true;
                }
                DnssecSummary::Bogus if !request.metadata.checking_disabled => {
                    response_meta.response_code = ResponseCode::ServFail;
                    // do not return Bogus records when CD=0
                    trace!("clearing SOA record from response");
                    rsp.soa = None;
                }
                _ => {}
            }
        }
    }

    message.metadata = response_meta;

    message.answers.extend(rsp.answers.iter().cloned());
    if let Some(soa) = rsp.soa {
        message.authorities.push(soa);
    }
    message.authorities.extend(rsp.authorities.iter().cloned());
    message.additionals.extend(rsp.additionals.iter().cloned());

    // Strip DNSSEC records from all applicable sections based on the DNSSEC OK setting.
    message.maybe_strip_dnssec_records(lookup_options.dnssec_ok)
}

/// Summarize proofs from individual records and an optional separate nonexistence proof result.
#[cfg(feature = "__dnssec")]
fn summarize_proofs<'a>(
    records: impl Iterator<Item = &'a Record>,
    nsec_proof: Option<Proof>,
) -> DnssecSummary {
    let mut dnssec_summary = DnssecSummary::from_records(records);
    if let Some(proof) = nsec_proof {
        dnssec_summary = dnssec_summary.update(proof);
    }
    dnssec_summary
}

#[cfg(all(test, feature = "resolver"))]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        str::FromStr,
    };

    use super::*;
    use crate::net::{runtime::TokioRuntimeProvider, xfer::Protocol};
    use crate::proto::rr::rdata::NS;
    use crate::proto::{
        op::{MessageRequest, MessageType, OpCode, Query},
        rr::{
            Name, RData, Record, RecordSet, RecordType,
            rdata::{A, CNAME, SOA},
        },
    };
    use crate::resolver::lookup::Lookup;
    use crate::store::in_memory::InMemoryZoneHandler;
    use crate::zone_handler::AxfrPolicy;

    #[tokio::test]
    async fn test_build_forwarded_response_preserves_sections() {
        // Create a DNS message with records in all three sections
        let query = Query::new(Name::from_str("example.com.").unwrap(), RecordType::A);

        // Create a Lookup from the query
        let mut lookup =
            Lookup::from_rdata(query.clone(), RData::A(A(Ipv4Addr::new(192, 0, 2, 1))));

        // Add authority record (SOA)
        lookup.extend_authorities([Record::from_rdata(
            Name::from_str("example.com.").unwrap(),
            3600,
            RData::SOA(SOA::new(
                Name::from_str("ns.example.com.").unwrap(),
                Name::from_str("admin.example.com.").unwrap(),
                1,
                3600,
                1800,
                604800,
                86400,
            )),
        )]);

        // Add additional record (glue)
        lookup.extend_additionals([Record::from_rdata(
            Name::from_str("ns.example.com.").unwrap(),
            3600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 2))),
        )]);

        // Wrap it in AuthLookup::Resolved
        let auth_lookup = AuthLookup::Resolved(lookup);

        // Build the forwarded response
        let mut metadata = Metadata::new(1234, MessageType::Query, OpCode::Query);
        metadata.recursion_desired = true;
        let request = mock_request(metadata, query);

        let message = build_forwarded_response(
            Ok(auth_lookup),
            &request,
            #[cfg(feature = "__dnssec")]
            false,
        )
        .await;

        // Verify that all sections were preserved
        assert!(
            !message.answers.is_empty(),
            "Answers section should not be empty"
        );

        // Check that we have authorities
        let authorities_count = message.authorities.len();
        assert!(
            authorities_count > 0,
            "Authorities section should not be empty, got {} records",
            authorities_count
        );

        // Check that we have additionals
        let additionals_count = message.additionals.len();
        assert!(
            additionals_count > 0,
            "Additionals section should not be empty, got {} records",
            additionals_count
        );
    }

    #[tokio::test]
    async fn test_build_authoritative_response_referral() {
        let origin = Name::from_str("example.com.").unwrap();
        let sub = Name::from_str("sub.example.com.").unwrap();
        let ns_name = Name::from_str("ns.example.com.").unwrap();

        let ns_record = Record::from_rdata(sub.clone(), 3600, RData::NS(NS(ns_name)));
        let record_set = RecordSet::from(ns_record);

        let auth_lookup = AuthLookup::Records {
            answers: LookupRecords::new(LookupOptions::default(), Arc::new(record_set)),
            additionals: None,
        };

        let handler = InMemoryZoneHandler::<TokioRuntimeProvider>::empty(
            origin.clone(),
            AxfrPolicy::Deny,
            #[cfg(feature = "__dnssec")]
            None,
        );

        let request = mock_request(
            Metadata::new(0, MessageType::Query, OpCode::Query),
            Query::new(
                Name::from_str("www.sub.example.com.").unwrap(),
                RecordType::A,
            ),
        );

        let message = build_authoritative_response(Ok(auth_lookup), &request, &handler).await;

        assert!(!message.metadata.authoritative);
        assert!(message.answers.is_empty());
        assert!(!message.authorities.is_empty());
        assert_eq!(message.authorities[0].record_type(), RecordType::NS);
    }

    /// Regression test for https://github.com/hickory-dns/hickory-dns/issues/2099
    ///
    /// A CNAME chain ending at a non-existent in-zone name must give NXDOMAIN
    /// (RFC 6604 §3) while keeping the CNAMEs in the answer section.
    #[tokio::test]
    async fn test_build_authoritative_response_cname_chain_to_nxdomain() {
        let origin = Name::from_str("test.").unwrap();
        let mut handler = InMemoryZoneHandler::<TokioRuntimeProvider>::empty(
            origin.clone(),
            AxfrPolicy::Deny,
            #[cfg(feature = "__dnssec")]
            None,
        );

        handler.upsert_mut(
            Record::from_rdata(
                origin.clone(),
                3600,
                RData::SOA(SOA::new(
                    Name::from_str("ns1.outside.edu.").unwrap(),
                    Name::from_str("root.campus.edu.").unwrap(),
                    1,
                    3600,
                    3600,
                    3600,
                    3600,
                )),
            ),
            1,
        );

        let b_name = Name::from_str("b.test.").unwrap();
        let e_name = Name::from_str("e.test.").unwrap();
        let f_name = Name::from_str("f.test.").unwrap();

        // b.test. CNAME e.test.
        handler.upsert_mut(
            Record::from_rdata(b_name.clone(), 500, RData::CNAME(CNAME(e_name.clone()))),
            1,
        );
        // e.test. CNAME f.test. -- f.test. does not exist anywhere in the zone.
        handler.upsert_mut(
            Record::from_rdata(e_name, 500, RData::CNAME(CNAME(f_name))),
            1,
        );

        let request = mock_request(
            Metadata::new(0, MessageType::Query, OpCode::Query),
            Query::new(b_name, RecordType::A),
        );

        let response = handler
            .lookup(
                request.query().name(),
                RecordType::A,
                None,
                LookupOptions::default(),
            )
            .await
            .map_result()
            .expect("lookup should not be skipped");

        let message = build_authoritative_response(response, &request, &handler).await;

        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(message.answers.len(), 2);
        assert!(
            message
                .answers
                .iter()
                .all(|r| r.record_type() == RecordType::CNAME)
        );
        assert!(
            message
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::SOA)
        );
    }

    /// Regression test for https://github.com/hickory-dns/hickory-dns/issues/2810
    #[tokio::test]
    async fn test_build_authoritative_response_below_delegation() {
        let handler = delegation_zone();
        let child = Name::from_str("child.campus.edu.").unwrap();
        let glue = Name::from_str("ns.child.campus.edu.").unwrap();

        for (name, record_type) in [
            ("www.child.campus.edu.", RecordType::A),
            ("www.child.campus.edu.", RecordType::NS),
            ("www.child.campus.edu.", RecordType::SOA),
            ("www.child.campus.edu.", RecordType::ANY),
            ("child.campus.edu.", RecordType::A),
            ("child.campus.edu.", RecordType::SOA),
            ("ns.child.campus.edu.", RecordType::A),
        ] {
            let message = authoritative_response(&handler, name, record_type).await;

            assert!(!message.metadata.authoritative, "{name} {record_type}");
            assert_eq!(message.metadata.response_code, ResponseCode::NoError);
            assert!(message.answers.is_empty(), "{name} {record_type}");
            assert_eq!(message.authorities.len(), 1, "{name} {record_type}");
            assert_eq!(message.authorities[0].name, child);
            assert_eq!(message.authorities[0].record_type(), RecordType::NS);
            assert!(
                message
                    .additionals
                    .iter()
                    .any(|r| r.name == glue && r.record_type() == RecordType::A),
                "{name} {record_type}"
            );
        }
    }

    #[tokio::test]
    async fn test_build_authoritative_response_parent_side_of_delegation() {
        let handler = delegation_zone();

        let message = authoritative_response(&handler, "campus.edu.", RecordType::NS).await;
        assert!(message.metadata.authoritative);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type(), RecordType::NS);

        let message = authoritative_response(&handler, "child.campus.edu.", RecordType::DS).await;
        assert!(message.metadata.authoritative);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1);
        assert_eq!(message.authorities[0].record_type(), RecordType::SOA);
    }

    fn delegation_zone() -> InMemoryZoneHandler<TokioRuntimeProvider> {
        let origin = Name::from_str("campus.edu.").unwrap();
        let ns1 = Name::from_str("ns1.campus.edu.").unwrap();
        let child = Name::from_str("child.campus.edu.").unwrap();
        let glue = Name::from_str("ns.child.campus.edu.").unwrap();
        let www = Name::from_str("www.child.campus.edu.").unwrap();

        let mut handler = InMemoryZoneHandler::<TokioRuntimeProvider>::empty(
            origin.clone(),
            AxfrPolicy::Deny,
            #[cfg(feature = "__dnssec")]
            None,
        );

        let soa = SOA::new(
            ns1.clone(),
            Name::from_str("root.campus.edu.").unwrap(),
            8,
            6048,
            4000,
            2419200,
            6048,
        );
        let records = [
            Record::from_rdata(origin.clone(), 500, RData::SOA(soa)),
            Record::from_rdata(origin, 500, RData::NS(NS(ns1.clone()))),
            Record::from_rdata(ns1, 500, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))),
            Record::from_rdata(child, 500, RData::NS(NS(glue.clone()))),
            Record::from_rdata(glue, 500, RData::A(A(Ipv4Addr::new(192, 0, 2, 53)))),
            Record::from_rdata(www, 500, RData::A(A(Ipv4Addr::new(198, 51, 100, 5)))),
        ];
        for record in records {
            handler.upsert_mut(record, 8);
        }

        handler
    }

    async fn authoritative_response(
        handler: &InMemoryZoneHandler<TokioRuntimeProvider>,
        name: &str,
        record_type: RecordType,
    ) -> Message {
        let request = mock_request(
            Metadata::new(0, MessageType::Query, OpCode::Query),
            Query::new(Name::from_str(name).unwrap(), record_type),
        );

        let response = handler
            .lookup(
                request.query().name(),
                record_type,
                None,
                LookupOptions::default(),
            )
            .await
            .map_result()
            .expect("lookup should not be skipped");

        build_authoritative_response(response, &request, handler).await
    }

    fn mock_request(metadata: Metadata, query: Query) -> Request {
        Request::from_message(
            MessageRequest::mock(metadata, query),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
            Protocol::Udp,
        )
        .unwrap()
    }
}

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use lru_cache::LruCache;
use parking_lot::Mutex;
use tracing::{debug, trace, warn};

use super::{
    DnssecPolicy, QNameMinimization, RecursorError, RecursorOptions, error::AuthorityData,
    is_subzone,
};
#[cfg(feature = "metrics")]
use crate::metrics::recursor::RecursorMetrics;
#[cfg(feature = "__dnssec")]
use crate::proto::dnssec::rdata::DNSSECRData;
use crate::{
    cache::{ResponseCache, TtlConfig},
    config::{NameServerConfig, OpportunisticEncryption, ResolverOpts},
    connection_provider::{ConnectionProvider, TlsConfig},
    name_server::NameServer,
    name_server_pool::{NameServerPool, NameServerTransportState, PoolContext},
    net::{DnsError, DnsHandle, NetError, NoRecords},
    proto::{
        access_control::{AccessControlSet, AccessControlSetBuilder},
        op::{DnsRequestOptions, Message, Query, ResponseCode},
        rr::{
            Name, RData,
            RData::CNAME,
            Record, RecordType,
            rdata::{A, AAAA, NS},
        },
    },
};

#[derive(Clone)]
pub(crate) struct RecursorDnsHandle<P: ConnectionProvider> {
    roots: NameServerPool<P>,
    name_server_cache: Arc<Mutex<LruCache<Name, NameServerPool<P>>>>,
    response_cache: ResponseCache,
    #[cfg(feature = "metrics")]
    pub(super) metrics: RecursorMetrics,
    recursion_limit: u8,
    ns_recursion_limit: u8,
    name_server_filter: AccessControlSet,
    pool_context: Arc<PoolContext>,
    conn_provider: P,
    connection_cache: Arc<Mutex<LruCache<IpAddr, Arc<NameServer<P>>>>>,
    request_options: DnsRequestOptions,
    ttl_config: TtlConfig,
    qname_minimization: QNameMinimization,
}

impl<P: ConnectionProvider> RecursorDnsHandle<P> {
    pub(super) fn new(
        roots: &[IpAddr],
        dnssec_policy: DnssecPolicy,
        encrypted_transport_state: Option<NameServerTransportState>,
        options: RecursorOptions,
        tls: TlsConfig,
        conn_provider: P,
    ) -> Result<Self, RecursorError> {
        assert!(!roots.is_empty(), "roots must not be empty");
        let servers = roots
            .iter()
            .copied()
            .map(|ip| name_server_config(ip, &options.opportunistic_encryption))
            .collect::<Vec<_>>();

        let RecursorOptions {
            ns_cache_size,
            response_cache_size,
            recursion_limit,
            ns_recursion_limit,
            allow_answers,
            deny_answers,
            allow_server,
            deny_server,
            avoid_local_udp_ports,
            cache_policy,
            case_randomization,
            opportunistic_encryption,
            edns_payload_len,
            qname_minimization,
        } = options;

        let avoid_local_udp_ports = Arc::new(avoid_local_udp_ports);

        debug!(
            "Using cache sizes {}/{}",
            ns_cache_size, response_cache_size
        );

        let mut pool_context = PoolContext::new(
            recursor_opts(
                avoid_local_udp_ports.clone(),
                case_randomization,
                edns_payload_len,
            ),
            tls,
        )
        .with_probe_budget(
            opportunistic_encryption
                .max_concurrent_probes()
                .unwrap_or_default(),
        )
        .with_answer_filter(
            AccessControlSetBuilder::new("answers")
                .allow(allow_answers.iter()) // no recommended exceptions
                .deny(deny_answers.iter()) // no recommend default filters
                .build()?,
        );
        pool_context.opportunistic_encryption = opportunistic_encryption;
        if let Some(state) = encrypted_transport_state {
            pool_context = pool_context.with_transport_state(state);
        }

        let pool_context = Arc::new(pool_context);
        let roots =
            NameServerPool::from_config(servers, pool_context.clone(), conn_provider.clone());

        let name_server_cache = Arc::new(Mutex::new(LruCache::new(ns_cache_size)));
        let response_cache = ResponseCache::new(response_cache_size, cache_policy.clone());

        // DnsRequestOptions to use with outbound requests made by the recursor.
        let mut request_options = DnsRequestOptions::default();
        request_options.edns_set_dnssec_ok = dnssec_policy.is_security_aware();
        // Set RD=0 in queries made by the recursive resolver. See the last figure in
        // section 2.2 of RFC 1035, for example. Failure to do so may allow for loops
        // between recursive resolvers following referrals to each other.
        request_options.recursion_desired = false;
        request_options.edns_payload_len = edns_payload_len;

        Ok(Self {
            roots,
            name_server_cache,
            response_cache,
            #[cfg(feature = "metrics")]
            metrics: RecursorMetrics::new(),
            recursion_limit,
            ns_recursion_limit,
            name_server_filter: AccessControlSetBuilder::new("name_servers")
                .allow(allow_server.iter())
                .deny(deny_server.iter())
                .build()?,
            pool_context,
            conn_provider,
            connection_cache: Arc::new(Mutex::new(LruCache::new(ns_cache_size))),
            request_options,
            ttl_config: cache_policy.clone(),
            qname_minimization,
        })
    }

    pub(crate) async fn resolve(
        &self,
        query: Query,
        request_time: Instant,
        query_has_dnssec_ok: bool,
        depth: u8,
        limits: &RequestLimits,
    ) -> Result<Message, RecursorError> {
        #[cfg(feature = "metrics")]
        let _guard = self.metrics.new_inflight_query();

        if let Some(result) = self.response_cache.get(&query, request_time) {
            let response = result?;
            if response.authoritative {
                #[cfg(feature = "metrics")]
                {
                    self.metrics.cache_hit_counter.increment(1);
                    self.metrics
                        .cache_size
                        .set(self.response_cache.entry_count() as f64);
                }

                let response = Box::pin(self.resolve_cnames(
                    response,
                    query.clone(),
                    request_time,
                    query_has_dnssec_ok,
                    depth,
                    limits,
                ))
                .await?;

                let result = response.maybe_strip_dnssec_records(query_has_dnssec_ok);
                #[cfg(feature = "metrics")]
                {
                    self.metrics
                        .cache_hit_duration
                        .record(request_time.elapsed());
                    self.metrics
                        .cache_size
                        .set(self.response_cache.entry_count() as f64);
                }
                return Ok(result);
            }
        }

        #[cfg(feature = "metrics")]
        self.metrics.cache_miss_counter.increment(1);

        // Recursively search for authoritative name servers for the queried record to build an NS
        // pool to use for queries for a given zone. By searching for the query name, (e.g.
        // 'www.example.com') we should end up with the following set of queries:
        //
        // query NS . for com. -> NS list + glue for com.
        // query NS com. for example.com. -> NS list + glue for example.com.
        // query NS example.com. for www.example.com. -> no data.
        //
        // ns_pool_for_name would then return an NS pool based the results of the last NS RRset,
        // plus any additional glue records that needed to be resolved, and the authoritative name
        // servers for example.com can be queried directly for 'www.example.com'.
        //
        // When querying zone.name() using this algorithm, you make an NS query for www.example.com
        // directed to the nameservers for example.com, which will generally result in those servers
        // returning a no data response, and an additional query being made for whatever record is
        // being queried.
        //
        // If the user is directly querying the second-level domain (e.g., an A query for example.com),
        // the following behavior will occur:
        //
        // query NS . for com. -> NS list + glue for com.
        // query NS com. for example.com. -> NS list + glue for example.com.
        //
        // ns_pool_for_name would return that as the NS pool to use for the query 'example.com'.
        // The subsequent lookup request for then ask the example.com. servers to resolve
        // A example.com.

        let zone = match query.query_type {
            RecordType::DS => query.name.base_name(),
            _ => query.name.clone(),
        };

        let (depth, ns) = match Box::pin(self.ns_pool_for_name(
            zone.clone(),
            request_time,
            depth,
            limits,
        ))
        .await
        {
            Ok((depth, ns)) => (depth, ns),
            // Handle the short circuit case for when we receive NXDOMAIN on a parent name, per RFC
            // 8020.
            Err(e) if e.is_nx_domain() => return Err(e),
            Err(e) => {
                return Err(RecursorError::from(format!(
                    "no nameserver found for {zone}: {e}"
                )));
            }
        };

        // Set the zone based on the longest delegation found by ns_pool_for_name.  This will
        // affect bailiwick filtering.
        let Some(zone) = ns.zone() else {
            return Err("no zone information in name server pool".into());
        };

        debug!(%zone, %query, "found zone for query");

        // Abort early if this query is for a zone whose delegation is a referral to a
        // nameserver with only denied glue addresses (e.g. private/loopback/reserved
        // addresses, issue #2411). `ns` is the pool built from the deepest usable
        // delegation; if the deepest delegation NS RRset points only at denied addresses
        // we can never reach the authoritative servers for `zone`, and answering from a
        // parent pool would yield an empty NOERROR (or a timeout) instead of SERVFAIL.
        if query.query_type != RecordType::NS {
            self.check_delegation_reachable(zone)?;
        }

        let cached_response = self.filtered_cache_lookup(&query, request_time);
        let response = match cached_response {
            Some(result) => result?,
            None => {
                self.lookup(query.clone(), zone, &ns, request_time, limits)
                    .await?
            }
        };

        // A bare referral as the final response to a non-NS client query means the
        // delegation below `zone` is unreachable (issue #2411) -- e.g. its glue is
        // entirely in denied address space, so no authoritative pool could be built
        // and the parent could only refer onward. Returning it would surface as an
        // empty NOERROR; SERVFAIL is correct instead. Genuine NODATA responses carry
        // an SOA and no NS referral, and are unaffected.
        if query.query_type != RecordType::NS
            && response.answers.is_empty()
            && !response.authoritative
            && response.soa().is_none()
            && response
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NS && is_subzone(zone, &r.name))
        {
            warn!(%query, %zone, "only referral received for non-NS query; delegation unreachable");
            return Err(unreachable_delegation_error(&query.name));
        }

        let response = Box::pin(self.resolve_cnames(
            response,
            query.clone(),
            request_time,
            query_has_dnssec_ok,
            depth,
            limits,
        ))
        .await?;

        // RFC 4035 section 3.2.1 if DO bit not set, strip DNSSEC records unless
        // explicitly requested
        let response = response.maybe_strip_dnssec_records(query_has_dnssec_ok);
        #[cfg(feature = "metrics")]
        {
            self.metrics
                .cache_miss_duration
                .record(request_time.elapsed());
            self.metrics
                .cache_size
                .set(self.response_cache.entry_count() as f64);
        }
        Ok(response)
    }

    pub(crate) fn pool_context(&self) -> &Arc<PoolContext> {
        &self.pool_context
    }

    /// Handle CNAME expansion for the current query
    async fn resolve_cnames(
        &self,
        mut response: Message,
        query: Query,
        now: Instant,
        query_has_dnssec_ok: bool,
        mut depth: u8,
        limits: &RequestLimits,
    ) -> Result<Message, RecursorError> {
        let query_type = query.query_type;

        // Return early if there isn't a matching CNAME in the response.
        let has_cname = response
            .answers
            .iter()
            .any(|rec| matches!(rec.data, CNAME(_)) && rec.name == query.name);
        if !has_cname {
            return Ok(response);
        }

        // Don't resolve CNAME lookups for a CNAME (or ANY) query, but still order the chain
        // the upstream returned.
        if query_type == RecordType::CNAME || query_type == RecordType::ANY {
            order_cname_chain(&mut response.answers, &query.name);
            return Ok(response);
        }

        depth += 1;
        RecursorError::recursion_exceeded(self.recursion_limit, depth, &query.name)?;

        let mut cname_chain = vec![];
        let mut cname_chain_authorities = vec![];

        let mut effective_qname = &query.name;
        let mut name_history = vec![effective_qname];
        loop {
            // Check if we are done following CNAME records.
            if response.answers.iter().any(|record| {
                record.record_type() == query.query_type && &record.name == effective_qname
            }) {
                break;
            }

            // Check if there is a CNAME record at the current effective QNAME.
            let target_name_opt = response.answers.iter().find_map(|record| {
                let CNAME(cname) = &record.data else {
                    return None;
                };
                (&record.name == effective_qname).then_some(&cname.0)
            });
            if let Some(target_name) = target_name_opt {
                if name_history.contains(&target_name) {
                    // The CNAME records form a loop.
                    debug!(%query, %target_name, "CNAME loop detected within response");
                    return Err(RecursorError::from("CNAME loop detected"));
                }
                name_history.push(target_name);
                effective_qname = target_name;
                continue;
            }

            // Try following the last CNAME record by restarting resolution.
            let cname_query = Query::new(effective_qname.clone(), query_type);

            // Refuse to follow a chain that re-enters a cname already being followed higher up
            // the stack: the chain has looped back on itself across responses.
            let _in_flight = limits
                .try_enter_cnames(effective_qname, &name_history)
                .inspect_err(|_| {
                    debug!(
                        %query,
                        %effective_qname,
                        "refusing to re-enter cname already on resolution stack"
                    );
                })?;

            // Note that we aren't worried about whether the intermediates are local or remote
            // to the original queried name, or included or not included in the original
            // response.  Resolve will either pull the intermediates out of the cache or query
            // the appropriate nameservers if necessary.
            let response = match self
                .resolve(cname_query, now, query_has_dnssec_ok, depth, limits)
                .await
            {
                Ok(cname_r) => cname_r,
                Err(RecursorError::Negative(mut authority_data)) => {
                    // Drop borrows from `response` so we can take ownership of its other fields.
                    drop(name_history);
                    drop(_in_flight);

                    // Add records from CNAME chain to negative response.
                    let negative_response_answers =
                        authority_data.answers.as_deref().unwrap_or_default();
                    let mut answers = Vec::with_capacity(
                        cname_chain.len()
                            + response.answers.len()
                            + negative_response_answers.len(),
                    );
                    answers.extend(cname_chain);
                    answers.extend(response.answers);
                    answers.extend(negative_response_answers.iter().cloned());
                    authority_data.answers = Some(Arc::from(answers));

                    let negative_response_authorities =
                        authority_data.authorities.as_deref().unwrap_or_default();
                    let mut authorities = Vec::with_capacity(
                        response.authorities.len()
                            + cname_chain_authorities.len()
                            + negative_response_authorities.len(),
                    );
                    authorities.extend(response.authorities);
                    authorities.extend(cname_chain_authorities);
                    authorities.extend(negative_response_authorities.iter().cloned());
                    authority_data.authorities = Some(Arc::from(authorities));

                    return Err(RecursorError::Negative(authority_data));
                }
                Err(e) => {
                    return Err(e);
                }
            };

            // Here, we're looking for either the terminal record type (matching the
            // original query, or another CNAME.
            cname_chain.extend(response.answers.iter().filter_map(|r| {
                if r.record_type() == query_type || r.record_type() == RecordType::CNAME {
                    return Some(r.to_owned());
                }

                #[cfg(feature = "__dnssec")]
                if let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = &r.data {
                    let type_covered = rrsig.input().type_covered;
                    if type_covered == query_type || type_covered == RecordType::CNAME {
                        return Some(r.to_owned());
                    }
                }

                None
            }));
            cname_chain_authorities.extend(response.authorities);

            break;
        }

        response.answers.extend(cname_chain);
        response.authorities.extend(cname_chain_authorities);

        // Drop referral-related records from response.
        //
        // As noted in the definition of "Referrals" from RFC 8499, responses with CNAME records may
        // include a referral to another zone closer to the CNAME's target, along with glue records.
        // The recursor should not include these in its final response.
        let name_server_names = response
            .authorities
            .iter()
            .flat_map(|record| match &record.data {
                RData::NS(NS(name)) => Some(name.clone()),
                _ => None,
            })
            .collect::<HashSet<_>>();
        response.authorities.retain(|record| match &record.data {
            rdata
                if rdata.record_type() == RecordType::NS
                    || rdata.record_type() == RecordType::DS =>
            {
                false
            }
            #[cfg(feature = "__dnssec")]
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) => {
                rrsig.input().type_covered != RecordType::NS
                    && rrsig.input().type_covered != RecordType::DS
            }
            _ => true,
        });
        response
            .additionals
            .retain(|record| !name_server_names.contains(&record.name));

        order_cname_chain(&mut response.answers, &query.name);

        Ok(response)
    }

    /// Retrieve a response from the cache, filtering out non-authoritative responses.
    fn filtered_cache_lookup(
        &self,
        query: &Query,
        now: Instant,
    ) -> Option<Result<Message, RecursorError>> {
        let response = match self.response_cache.get(query, now) {
            Some(Ok(response)) => response,
            Some(Err(e)) => return Some(Err(e.into())),
            None => return None,
        };

        if !response.authoritative {
            return None;
        }

        debug!(?response, "cached data");
        Some(Ok(response))
    }

    /// Check whether the delegation for `zone` is reachable, i.e. whether the NS RRset
    /// for `zone` (from the response cache) has at least one nameserver address that the
    /// `deny_server` filter allows. Returns a SERVFAIL-class error if every NS address
    /// is denied (issue #2411): following such a referral could only produce timeouts or
    /// empty NOERROR responses. Returns `Ok` when there is no cached NS RRset (the
    /// caller will proceed with the parent pool and the referral-only check in `lookup`
    /// will catch an unreachable-delegation response).
    ///
    /// A glueless delegation (NS hostnames with no glue in the cached response) is
    /// reachable in principle -- the addresses may be resolvable via `append_ips_from_lookup`
    /// at pool-build time -- so it is not flagged here; only delegations whose glue
    /// addresses are all denied are short-circuited. Transient lookup failures therefore
    /// still retry on the next query instead of being pinned as unreachable.
    fn check_delegation_reachable(&self, zone: &Name) -> Result<(), RecursorError> {
        if zone.is_root() {
            return Ok(());
        }
        let query = Query::new(zone.clone(), RecordType::NS);
        let Some(Ok(response)) = self.response_cache.get(&query, Instant::now()) else {
            return Ok(());
        };
        let mut glue_ips = HashMap::new();
        self.add_glue_to_map(&mut glue_ips, response.all_sections());
        let mut any_ns = false;
        let mut any_glue = false;
        for record in response.all_sections() {
            let RData::NS(ns_data) = &record.data else {
                continue;
            };
            if record.name != *zone {
                continue;
            }
            any_ns = true;
            // A cached A/AAAA answer for the NS hostname (e.g. resolved during an
            // earlier glueless chase) also counts as glue.
            let cached_glue = self
                .response_cache
                .get(
                    &Query::new(ns_data.0.clone(), RecordType::A),
                    Instant::now(),
                )
                .is_some_and(|r| r.is_ok())
                || self
                    .response_cache
                    .get(
                        &Query::new(ns_data.0.clone(), RecordType::AAAA),
                        Instant::now(),
                    )
                    .is_some_and(|r| r.is_ok());
            if glue_ips.get(&ns_data.0).is_some_and(|ips| !ips.is_empty()) || cached_glue {
                return Ok(());
            }
            // The response carries A/AAAA records for this NS hostname but every one
            // was denied by `add_glue_to_map` (which drops denied addresses).
            let has_denied_glue = response
                .all_sections()
                .any(|r| r.name == ns_data.0 && matches!(r.data, RData::A(_) | RData::AAAA(_)));
            any_glue |= has_denied_glue;
        }
        if any_ns && any_glue {
            Err(unreachable_delegation_error(zone))
        } else {
            Ok(())
        }
    }

    async fn lookup(
        &self,
        query: Query,
        zone: &Name,
        ns: &NameServerPool<P>,
        now: Instant,
        limits: &RequestLimits,
    ) -> Result<Message, RecursorError> {
        limits.try_charge_query(&query)?;

        let response = ns.lookup(query.clone(), self.request_options);

        #[cfg(feature = "metrics")]
        self.metrics.outgoing_query_counter.increment(1);

        let bailiwick_filter = |record: &Record| {
            if !is_subzone(zone, &record.name) {
                debug!(
                    %record, %zone,
                    "dropping out of bailiwick record",
                );
                return false;
            }

            true
        };

        let response = match response.await {
            Ok(r) => r,
            Err(mut error) => {
                warn!(?query, %error, "lookup error");

                // Do bailiwick filtering on records embedded in the error, if applicable.
                match &mut error {
                    NetError::Dns(DnsError::NoRecordsFound(NoRecords {
                        soa, authorities, ..
                    })) => {
                        if let Some(record) = soa {
                            // We can't reuse bailiwick_filter here because this field has type
                            // Record<SOA>, not Record<RData>.
                            if !is_subzone(zone, &record.name) {
                                debug!(
                                    %record, %zone,
                                    "dropping out of bailiwick SOA record",
                                );
                                *soa = None;
                            }
                        }
                        if let Some(authorities) = authorities {
                            if !authorities.iter().all(bailiwick_filter) {
                                *authorities = authorities
                                    .iter()
                                    .filter(|record| bailiwick_filter(record))
                                    .cloned()
                                    .collect();
                            }
                        }
                    }
                    #[cfg(feature = "__dnssec")]
                    NetError::Dns(DnsError::Nsec { response, .. }) => {
                        response.answers.retain(bailiwick_filter);
                        response.authorities.retain(bailiwick_filter);
                        response.additionals.retain(bailiwick_filter);
                    }
                    _ => {}
                }

                // Ghost domain attack mitigation: see below
                let query_type_is_ns = query.query_type == RecordType::NS;
                self.response_cache.upsert_clamped_ttl(
                    query.clone(),
                    Err(error.clone()),
                    now,
                    query_type_is_ns,
                );

                // A referral smuggled through the negative-response path (NS records in
                // AUTHORITY, no SOA, no answers) for a non-NS query means the delegation
                // below `zone` is unreachable (issue #2411). Convert it to a
                // SERVFAIL-class error instead of caching/returning an empty NOERROR.
                // Genuine NODATA responses carry an SOA and are unaffected; NXDOMAIN is
                // unaffected. NS queries are exempt (referrals are their expected reply).
                if query.query_type != RecordType::NS {
                    if let NetError::Dns(DnsError::NoRecordsFound(no_records)) = &error {
                        let is_referral = no_records.soa.is_none()
                            && no_records.response_code == ResponseCode::NoError
                            && no_records.answers.as_ref().is_none_or(|a| a.is_empty())
                            && no_records.authorities.as_ref().is_some_and(|auths| {
                                auths.iter().any(|r| {
                                    r.record_type() == RecordType::NS && is_subzone(zone, &r.name)
                                })
                            });
                        if is_referral {
                            warn!(%query, %zone, "only referral received for non-NS query; delegation unreachable");
                            return Err(unreachable_delegation_error(&query.name));
                        }
                    }
                }

                return Err(RecursorError::from(error));
            }
        };

        let mut response = response.into_message();
        let answers_len = response.answers.len();
        let authorities_len = response.authorities.len();

        response.answers.retain(bailiwick_filter);
        response.authorities.retain(bailiwick_filter);
        response.additionals.retain(bailiwick_filter);

        // A referral as the final response to a client query means the delegation below
        // `zone` is unreachable (issue #2411): we could not build a pool for the delegated
        // zone -- e.g. its glue is entirely in denied address space -- so the parent server
        // can only refer us onward. Surface this as a SERVFAIL-class error rather than
        // returning the referral (which clients see as an empty NOERROR). NS queries are
        // exempt: `ns_pool_for_name` probes parent pools with NS queries and relies on
        // receiving referrals.
        if query.query_type != RecordType::NS
            && response.answers.is_empty()
            && !response.authoritative
            && response
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NS && is_subzone(zone, &r.name))
        {
            warn!(%query, %zone, "only referral received for non-NS query; delegation unreachable");
            return Err(unreachable_delegation_error(&query.name));
        }

        // If we stripped all of the answers out, or if we stripped all of the authorities
        // out and there are no answers, return an NXDomain response.
        if response.answers.is_empty() && answers_len != 0
            || (response.answers.is_empty()
                && response.authorities.is_empty()
                && authorities_len != 0)
        {
            return Err(RecursorError::Negative(AuthorityData {
                query: Box::new(query),
                soa: None,
                no_records_found: false,
                nx_domain: true,
                answers: None,
                authorities: None,
            }));
        }

        // Ghost domain attack mitigation: Since we use NS queries to probe for referrals, and we
        // use NS answers to determine which server to connect to, use a different code path for
        // these queries. This lets us avoid extending the cache TTL of responses without consulting
        // the parent zone to check if the referral has changed. This workaround can be removed once
        // we handle caching of referrals and zone cuts differently.
        let query_type_is_ns = query.query_type == RecordType::NS;
        self.response_cache
            .upsert_clamped_ttl(query, Ok(response.clone()), now, query_type_is_ns);
        Ok(response)
    }

    /// Identify the correct NameServerPool to use to answer queries for a given name.
    pub(crate) async fn ns_pool_for_name(
        &self,
        query_name: Name,
        request_time: Instant,
        mut depth: u8,
        limits: &RequestLimits,
    ) -> Result<(u8, NameServerPool<P>), RecursorError> {
        // Iterate through zones from TLD down to the query name (not including root)
        let num_labels = query_name.num_labels();
        trace!(num_labels, %query_name, "looking for zones");

        let mut nameserver_pool = self.roots.clone().with_zone(Name::root());
        let mut zone = Name::root();

        for i in 1..=num_labels {
            let candidate_zone = query_name.trim_to(i as usize);
            let _in_flight = limits.try_enter_zone(&candidate_zone).inspect_err(|_| {
                debug!(
                    ?candidate_zone,
                    "refusing to re-enter zone already on resolution stack"
                );
            })?;
            if let Some(ns) = self.name_server_cache.lock().get_mut(&candidate_zone) {
                match ns.ttl_expired() {
                    true => debug!(?candidate_zone, "cached name server pool expired"),
                    false => {
                        debug!(
                            ?candidate_zone,
                            "already have cached name server pool for zone"
                        );
                        nameserver_pool = ns.clone();
                        zone = candidate_zone;
                        continue;
                    }
                }
            };

            trace!(
                depth,
                ?candidate_zone,
                "ns_pool_for_name: depth {depth} for {candidate_zone}"
            );
            depth += 1;
            RecursorError::recursion_exceeded(self.ns_recursion_limit, depth, &candidate_zone)?;

            let query = Query::new(candidate_zone.clone(), RecordType::NS);

            // Query for nameserver records via the pool for the parent zone.
            let lookup_res = match self.response_cache.get(&query, request_time) {
                Some(Ok(response)) => {
                    debug!(?response, "cached data");
                    Ok(response)
                }
                Some(Err(e)) => Err(e.into()),
                None => {
                    self.lookup(query, &zone, &nameserver_pool, request_time, limits)
                        .await
                }
            };

            let response = match lookup_res {
                Ok(response) => response,
                // Short-circuit on NXDOMAIN, per RFC 8020.
                // RFC 9156 also describes a relaxed mode where RFC 8020 is not enforced.
                Err(e)
                    if e.is_nx_domain() && self.qname_minimization == QNameMinimization::Strict =>
                {
                    return Err(e);
                }
                // Short-circuit on timeouts. Requesting a longer name from the same pool would likely
                // encounter them again.
                Err(e) if e.is_timeout() => return Err(e),
                // The name `candidate_zone` is not a zone cut. Try again with one more label added
                // to the iterative query name.
                Err(_) => {
                    trace!(?candidate_zone, "no zone cut at name");
                    continue;
                }
            };

            let any_ns = response.all_sections().any(|record| {
                record.record_type() == RecordType::NS && record.name == candidate_zone
            });
            if !any_ns {
                // Not a zone cut, but there is a CNAME or other record at this name. Try again with
                // a longer name.
                trace!(?candidate_zone, "no zone cut at name");
                continue;
            }

            // get all the NS records and glue
            let mut config_group = Vec::new();
            let mut need_ips_for_names = Vec::new();
            let mut glue_ips = HashMap::new();
            let (positive_min_ttl, positive_max_ttl) = self
                .ttl_config
                .positive_response_ttl_bounds(RecordType::NS)
                .into_inner();
            let mut ns_pool_ttl = u32::MAX;

            let ttl = self.add_glue_to_map(&mut glue_ips, response.all_sections());

            if ttl < ns_pool_ttl {
                ns_pool_ttl = ttl;
            }

            for zns in response.all_sections() {
                let RData::NS(ns_data) = &zns.data else {
                    continue;
                };

                if !is_subzone(&candidate_zone.base_name(), &zns.name) {
                    debug!(
                        name = ?zns.name,
                        parent = ?candidate_zone.base_name(),
                        "dropping out of bailiwick record",
                    );
                    continue;
                }

                if zns.ttl < ns_pool_ttl {
                    ns_pool_ttl = zns.ttl;
                }

                for record_type in [RecordType::A, RecordType::AAAA] {
                    if let Some(Ok(response)) = self
                        .response_cache
                        .get(&Query::new(ns_data.0.clone(), record_type), request_time)
                    {
                        let ttl = self.add_glue_to_map(&mut glue_ips, response.all_sections());
                        if ttl < ns_pool_ttl {
                            ns_pool_ttl = ttl;
                        }
                    }
                }

                match glue_ips.get(&ns_data.0) {
                    Some(glue) if !glue.is_empty() => {
                        config_group.extend(glue.iter().copied().map(|ip| {
                            name_server_config(ip, &self.pool_context.opportunistic_encryption)
                        }));
                    }
                    _ => {
                        debug!(name_server = ?ns_data, "glue not found for name server");
                        need_ips_for_names.push(ns_data.to_owned());
                    }
                }
            }

            // If we have no glue, collect missing nameserver IP addresses.
            // For non-child name servers, get a new pool by calling ns_pool_for_name recursively.
            // For child child name servers, we can use the existing pool, but we *must* use lookup
            // to avoid infinite recursion.
            if config_group.is_empty() && !need_ips_for_names.is_empty() {
                debug!(?candidate_zone, "need glue for zone");

                let ttl;
                (ttl, depth) = self
                    .append_ips_from_lookup(
                        &candidate_zone,
                        depth,
                        request_time,
                        nameserver_pool.clone(),
                        need_ips_for_names.iter().take(MAX_GLUELESS_FOLLOW),
                        &mut config_group,
                        limits,
                    )
                    .await?;

                if ttl < ns_pool_ttl {
                    ns_pool_ttl = ttl;
                }
            }

            if config_group.is_empty() {
                debug!(?zone, "no glue found for any nameservers for zone");
                return Err(RecursorError::from(
                    "no glue found for any nameservers for zone",
                ));
            }

            let servers = {
                let mut cache = self.connection_cache.lock();
                config_group
                    .iter()
                    .map(|server| {
                        if let Some(ns) = cache.get_mut(&server.ip) {
                            return ns.clone();
                        }

                        debug!(?server, "adding new name server to cache");
                        let ns = Arc::new(NameServer::new(
                            [],
                            server.clone(),
                            &self.pool_context.options,
                            self.conn_provider.clone(),
                        ));
                        cache.insert(server.ip, ns.clone());
                        ns
                    })
                    .collect()
            };

            let ns_pool_ttl =
                Duration::from_secs(ns_pool_ttl as u64).clamp(positive_min_ttl, positive_max_ttl);

            nameserver_pool = NameServerPool::from_nameservers(servers, self.pool_context.clone())
                .with_ttl(ns_pool_ttl)
                .with_zone(candidate_zone.clone());
            zone = candidate_zone.clone();

            // store in cache for future usage
            debug!(?zone, "found nameservers for {zone}");
            self.name_server_cache
                .lock()
                .insert(zone.clone(), nameserver_pool.clone());
        }

        #[cfg(feature = "metrics")]
        {
            self.metrics
                .name_server_cache_size
                .set(self.name_server_cache.lock().len() as f64);
            self.metrics
                .connection_cache_size
                .set(self.connection_cache.lock().len() as f64);
        }

        Ok((depth, nameserver_pool))
    }

    /// Helper function to add IP addresses from any A or AAAA records to a map indexed by record
    /// name.
    fn add_glue_to_map<'a>(
        &self,
        glue_map: &mut HashMap<Name, Vec<IpAddr>>,
        records: impl Iterator<Item = &'a Record>,
    ) -> u32 {
        let mut ttl = u32::MAX;

        for record in records {
            let ip = match &record.data {
                RData::A(A(ipv4)) => (*ipv4).into(),
                RData::AAAA(AAAA(ipv6)) => (*ipv6).into(),
                _ => continue,
            };
            if self.name_server_filter.denied(ip) {
                debug!(name = %record.name, %ip, "ignoring address due to do_not_query");
                continue;
            }
            if record.ttl < ttl {
                ttl = record.ttl;
            }
            let ns_glue_ips = match glue_map.get_mut(&record.name) {
                Some(ips) => ips,
                None => {
                    glue_map.insert(record.name.clone(), Vec::new());
                    glue_map.get_mut(&record.name).unwrap()
                }
            };
            if !ns_glue_ips.contains(&ip) {
                ns_glue_ips.push(ip);
            }
        }

        ttl
    }

    #[expect(clippy::too_many_arguments)] // TODO: consider extracting lookup context struct.
    async fn append_ips_from_lookup<'a, I: Iterator<Item = &'a NS>>(
        &self,
        zone: &Name,
        depth: u8,
        request_time: Instant,
        nameserver_pool: NameServerPool<P>,
        nameservers: I,
        config: &mut Vec<NameServerConfig>,
        limits: &RequestLimits,
    ) -> Result<(u32, u8), RecursorError> {
        let mut pool_queries = vec![];

        for ns in nameservers {
            let record_name = ns.0.clone();

            // For child nameservers of zone, we can reuse the pool that was passed in as
            // nameserver_pool, but for a non-child nameservers we need to get an appropriate pool.
            // To avoid incrementing the depth counter for each nameserver, we'll use the passed in
            // depth as a fixed base for the nameserver lookups
            let nameserver_pool = if !is_subzone(zone, &record_name) {
                match Box::pin(self.ns_pool_for_name(
                    record_name.clone(),
                    request_time,
                    depth,
                    limits,
                ))
                .await
                {
                    Ok((_, pool)) => pool.with_zone(zone.clone()),
                    // The NS hostname could not be resolved. This doesn't mean the
                    // original queried domain doesn't exist, only that this nameserver
                    // is unreachable. Skip it and try others. If they all fail, the
                    // empty pool will result in SERVFAIL.
                    Err(error) => {
                        debug!(?record_name, ?error, "nameserver hostname lookup failure");
                        continue;
                    }
                }
            } else {
                nameserver_pool.clone()
            };

            pool_queries.push((nameserver_pool, record_name));
        }

        let mut futures = FuturesUnordered::new();

        for (pool, query_name) in pool_queries.iter() {
            for rec_type in [RecordType::A, RecordType::AAAA] {
                let query = Query::new(query_name.clone(), rec_type);
                limits.try_charge_query(&query)?;
                futures.push(pool.lookup(query, self.request_options));
            }
        }

        let mut ttl = u32::MAX;

        while let Some(next) = futures.next().await {
            let response = match next {
                Ok(response) => response,
                Err(e) => {
                    warn!("append_ips_from_lookup: resolution failed failed: {e}");
                    continue;
                }
            };

            debug!("append_ips_from_lookup: A or AAAA response: {response:?}");
            config.extend(
                response
                    .into_message()
                    .answers
                    .into_iter()
                    .filter_map(|answer| {
                        let ip = answer.data.ip_addr()?;

                        if self.name_server_filter.denied(ip) {
                            debug!(
                                %ip,
                                "append_ips_from_lookup: ignoring address due to \
                                do_not_query"
                            );
                            return None;
                        }

                        if answer.ttl < ttl {
                            ttl = answer.ttl;
                        }

                        Some(name_server_config(
                            ip,
                            &self.pool_context.opportunistic_encryption,
                        ))
                    }),
            );
        }

        Ok((ttl, depth))
    }
}

pub(crate) struct RequestLimits {
    req_query_count: AtomicU8,
    in_flight_zones: Mutex<HashSet<Name>>,
    in_flight_cnames: Mutex<HashSet<Name>>,
}

impl RequestLimits {
    pub(crate) fn new() -> Self {
        Self {
            req_query_count: AtomicU8::new(0),
            in_flight_zones: Mutex::new(HashSet::new()),
            in_flight_cnames: Mutex::new(HashSet::new()),
        }
    }

    fn try_charge_query(&self, query: &Query) -> Result<(), RecursorError> {
        #[expect(deprecated)]
        if self
            .req_query_count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_QUERIES_PER_REQUEST).then(|| n + 1)
            })
            .is_err()
        {
            warn!(?query, "per-request query budget exceeded");
            return Err(RecursorError::QueryBudgetExceeded);
        }
        Ok(())
    }

    fn try_enter_zone<'a>(&'a self, zone: &Name) -> Result<InFlightZone<'a>, RecursorError> {
        if !self.in_flight_zones.lock().insert(zone.clone()) {
            return Err(RecursorError::from(format!(
                "zone {zone} is already on the resolution stack"
            )));
        }
        Ok(InFlightZone {
            limits: self,
            zone: zone.clone(),
        })
    }

    /// Push a CNAME chain onto the resolution stack for the lifetime of the returned guard.
    /// `chain` is the names walked within a single response, ending with `target`, the name
    /// about to be resolved via a new query. Any name already on the stack means the chain
    /// loops back across responses (e.g. `a.zone1 -> b.zone2 -> a.zone1`).
    ///
    /// `target` itself is not pushed: it is the next level's query name, and that level pushes it.
    fn try_enter_cnames<'a>(
        &'a self,
        target: &Name,
        chain: &[&'a Name],
    ) -> Result<InFlightCnames<'a>, RecursorError> {
        let mut in_flight = self.in_flight_cnames.lock();
        if let Some(name) = chain.iter().find(|name| in_flight.contains(*name)) {
            return Err(RecursorError::from(format!(
                "CNAME {name} is already on the resolution stack"
            )));
        }

        let names = chain
            .iter()
            .copied()
            .filter(|name| *name != target)
            .collect::<Vec<_>>();
        in_flight.extend(names.iter().map(|name| (*name).clone()));
        Ok(InFlightCnames {
            limits: self,
            names,
        })
    }
}

struct InFlightZone<'a> {
    limits: &'a RequestLimits,
    zone: Name,
}

impl Drop for InFlightZone<'_> {
    fn drop(&mut self) {
        self.limits.in_flight_zones.lock().remove(&self.zone);
    }
}

struct InFlightCnames<'a> {
    limits: &'a RequestLimits,
    names: Vec<&'a Name>,
}

impl Drop for InFlightCnames<'_> {
    fn drop(&mut self) {
        let mut in_flight = self.limits.in_flight_cnames.lock();
        for name in &self.names {
            in_flight.remove(*name);
        }
    }
}

#[cfg(feature = "__dnssec")]
mod for_dnssec {
    use super::*;
    use crate::{
        net::{DnsHandle, NetError},
        proto::op::{DnsRequest, DnsResponse, OpCode},
    };

    impl<P: ConnectionProvider> DnsHandle for RecursorDnsHandle<P> {
        type Runtime = P::RuntimeProvider;

        async fn send(&self, request: DnsRequest) -> Result<DnsResponse, NetError> {
            let query = if let OpCode::Query = request.op_code {
                if let Some(query) = request.queries.first().cloned() {
                    query
                } else {
                    return Err(NetError::from("no query in request"));
                }
            } else {
                return Err(NetError::from("request is not a query"));
            };

            // request the DNSSEC records; we'll strip them if not needed on the caller side
            let do_bit = true;

            let limits = RequestLimits::new();
            let future = self.resolve(query, Instant::now(), do_bit, 0, &limits);
            let response = match future.await {
                Ok(response) => response,
                Err(e) => return Err(NetError::from(e)),
            };

            let mut msg = Message::query();

            msg.add_answers(response.answers.iter().cloned());
            msg.add_authorities(response.authorities.iter().cloned());
            msg.add_additionals(response.additionals.iter().cloned());

            DnsResponse::from_message(msg.into_response()).map_err(NetError::from)
        }
    }
}

fn recursor_opts(
    avoid_local_udp_ports: Arc<HashSet<u16>>,
    case_randomization: bool,
    edns_payload_len: u16,
) -> ResolverOpts {
    ResolverOpts {
        ndots: 0,
        edns0: true,
        #[cfg(feature = "__dnssec")]
        validate: false, // we'll need to do any dnssec validation differently in a recursor (top-down rather than bottom-up)
        preserve_intermediates: true,
        recursion_desired: false,
        num_concurrent_reqs: 1,
        avoid_local_udp_ports,
        case_randomization,
        edns_payload_len,
        ..ResolverOpts::default()
    }
}

fn name_server_config(
    ip: IpAddr,
    opportunistic_encryption: &OpportunisticEncryption,
) -> NameServerConfig {
    match opportunistic_encryption {
        #[cfg(any(feature = "tls-aws-lc-rs", feature = "quic-aws-lc-rs"))]
        OpportunisticEncryption::Enabled { .. } => NameServerConfig::opportunistic_encryption(ip),
        _ => NameServerConfig::udp_and_tcp(ip),
    }
}

/// Maximum number of glueless NS targets to chase per delegation point.
const MAX_GLUELESS_FOLLOW: usize = 5;

/// Build the SERVFAIL-class error returned when a delegation is unreachable because its
/// nameserver addresses are all in denied address space (issue #2411). This is a generic
/// [`RecursorError::Message`], not a negative (NOERROR/NXDOMAIN) response, so the server
/// layer maps it to SERVFAIL.
fn unreachable_delegation_error(name: &Name) -> RecursorError {
    RecursorError::from(format!(
        "no reachable authoritative nameserver for {name}: delegation has no usable (non-denied) addresses"
    ))
}

/// Maximum number of upstream queries the recursor will issue for a single client query.
const MAX_QUERIES_PER_REQUEST: u8 = 200;

/// Sort `answers` so a CNAME chain unrolls from `query_name`.
///
/// Clients such as glibc need the chain in this order to follow it.
fn order_cname_chain(answers: &mut Vec<Record>, query_name: &Name) {
    let mut by_name = HashMap::<&Name, Vec<usize>>::new();
    for (i, record) in answers.iter().enumerate() {
        by_name.entry(&record.name).or_default().push(i);
    }

    // Records off the chain rank after it, in their original order.
    let mut rank = (answers.len()..answers.len() * 2).collect::<Vec<_>>();
    let mut next_rank = 0;
    let mut name = query_name;
    // Each name is visited once, so this ends even if the chain loops.
    while let Some(indices) = by_name.remove(name) {
        let mut target = None;
        for i in indices {
            rank[i] = next_rank;
            next_rank += 1;
            if let (None, CNAME(cname)) = (target, &answers[i].data) {
                target = Some(&cname.0);
            }
        }

        match target {
            Some(next) => name = next,
            None => break,
        }
    }

    let mut ranked = answers.drain(..).zip(rank).collect::<Vec<_>>();
    ranked.sort_unstable_by_key(|(_, rank)| *rank);
    answers.extend(ranked.into_iter().map(|(record, _)| record));
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use ipnet::IpNet;

    use crate::{
        net::runtime::TokioRuntimeProvider,
        recursor::{DnssecPolicy, Recursor, RecursorMode, RecursorOptions},
    };

    #[test]
    fn test_nameserver_filter() {
        let options = RecursorOptions {
            allow_server: [IpNet::new(IpAddr::from([192, 168, 0, 1]), 32).unwrap()].to_vec(),
            deny_server: [
                IpNet::new(IpAddr::from(Ipv4Addr::LOCALHOST), 8).unwrap(),
                IpNet::new(IpAddr::from([192, 168, 0, 0]), 23).unwrap(),
                IpNet::new(IpAddr::from([172, 17, 0, 0]), 20).unwrap(),
            ]
            .to_vec(),
            ..RecursorOptions::default()
        };

        #[cfg_attr(not(feature = "__dnssec"), allow(irrefutable_let_patterns))]
        let Recursor {
            mode: RecursorMode::NonValidating { handle },
        } = Recursor::new(
            &[IpAddr::from([192, 0, 2, 1])],
            DnssecPolicy::default(),
            None,
            options,
            TokioRuntimeProvider::default(),
        )
        .unwrap()
        else {
            panic!("unexpected DNSSEC validation mode");
        };

        for addr in [
            [127, 0, 0, 0],
            [127, 0, 0, 1],
            [192, 168, 1, 0],
            [192, 168, 1, 254],
            [172, 17, 0, 1],
        ] {
            assert!(handle.name_server_filter.denied(IpAddr::from(addr)));
        }

        for addr in [[128, 0, 0, 0], [192, 168, 2, 0], [192, 168, 0, 1]] {
            assert!(!handle.name_server_filter.denied(IpAddr::from(addr)));
        }
    }
}

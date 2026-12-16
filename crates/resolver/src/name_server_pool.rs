// Copyright 2015-2019 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::AtomicU8;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering as AtomicOrdering},
};
use std::task::{Context, Poll};
#[cfg(not(feature = "tokio"))]
use std::time::Instant;
use std::time::{Duration, SystemTime};

use futures_util::lock::{Mutex as AsyncMutex, MutexGuard};
use futures_util::stream::{FuturesUnordered, StreamExt};
use futures_util::{
    Future, FutureExt,
    future::{BoxFuture, Shared},
};
use parking_lot::Mutex;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
#[cfg(feature = "tokio")]
use tokio::time::Instant;
#[cfg(all(feature = "toml", any(feature = "__tls", feature = "__quic")))]
use tracing::info;
use tracing::{debug, error};

#[cfg(any(feature = "__tls", feature = "__quic"))]
use crate::config::OpportunisticEncryptionConfig;
use crate::{
    config::{NameServerConfig, OpportunisticEncryption, ResolverOpts, ServerOrderingStrategy},
    connection_provider::{ConnectionProvider, NetworkContext},
    name_server::{ConnectionPolicy, NameServer},
    net::{
        DnsError, NetError, NoRecords,
        runtime::{RuntimeProvider, Time},
        xfer::{DnsHandle, Protocol},
    },
    proto::{
        access_control::AccessControlSet,
        op::{DnsRequest, DnsRequestOptions, DnsResponse, OpCode, Query, ResponseCode},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{
                A, AAAA,
                opt::{ClientSubnet, EdnsCode, EdnsOption},
            },
        },
    },
};

/// Abstract interface for mocking purpose
#[derive(Clone)]
pub struct NameServerPool<P: ConnectionProvider> {
    state: Arc<PoolState<P>>,
    active_requests: Arc<Mutex<HashMap<Arc<CacheKey>, SharedLookup>>>,
    ttl: Option<Instant>,
    zone: Option<Name>,
}

impl<P: ConnectionProvider> NameServerPool<P> {
    /// Construct a NameServerPool from a set of name server configs
    pub fn from_config(
        servers: impl IntoIterator<Item = NameServerConfig>,
        cx: Arc<PoolContext>,
        conn_provider: P,
    ) -> Self {
        Self::from_nameservers(
            servers
                .into_iter()
                .map(|server| {
                    Arc::new(NameServer::new(
                        [],
                        server,
                        &cx.options,
                        conn_provider.clone(),
                    ))
                })
                .collect(),
            cx,
        )
    }

    #[doc(hidden)]
    pub fn from_nameservers(servers: Vec<Arc<NameServer<P>>>, cx: Arc<PoolContext>) -> Self {
        Self {
            state: Arc::new(PoolState {
                servers,
                cx,
                next: AtomicUsize::new(0),
            }),
            active_requests: Arc::new(Mutex::new(HashMap::new())),
            ttl: None,
            zone: None,
        }
    }

    /// Set a TTL on the NameServerPool
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(Instant::now() + ttl);
        self
    }

    /// Set the zone on the NameServerPool
    pub fn with_zone(mut self, zone: Name) -> Self {
        self.zone = Some(zone);
        self
    }

    /// Check if the TTL on the NameServerPool (if set) has expired
    pub fn ttl_expired(&self) -> bool {
        match self.ttl {
            Some(ttl) => Instant::now() > ttl,
            None => false,
        }
    }

    /// Returns the pool's options.
    pub fn context(&self) -> &Arc<PoolContext> {
        &self.state.cx
    }

    /// Return the zone associated with the pool
    pub fn zone(&self) -> Option<&Name> {
        self.zone.as_ref()
    }
}

impl<P: ConnectionProvider> DnsHandle for NameServerPool<P> {
    type Runtime = P::RuntimeProvider;

    fn lookup(
        &self,
        query: Query,
        mut options: DnsRequestOptions,
    ) -> impl Future<Output = Result<DnsResponse, NetError>> + Send {
        debug!("querying: {} {:?}", query.name, query.query_type);
        options.case_randomization = self.state.cx.options.case_randomization;
        self.send(DnsRequest::from_query(query, options))
    }

    fn send(
        &self,
        request: DnsRequest,
    ) -> impl Future<Output = Result<DnsResponse, NetError>> + Send {
        let state = self.state.clone();
        let acs = self.state.cx.answer_address_filter.clone();
        let active_requests = self.active_requests.clone();

        async move {
            debug!("sending request: {:?}", request.queries);
            let query = match request.queries.first() {
                Some(q) => q.clone(),
                None => return Err("no query in request".into()),
            };

            let key = Arc::new(CacheKey::from_request(&request));

            let (lookup, _cleanup) = {
                let mut active = active_requests.lock();
                if let Some(existing) = active.get(&key) {
                    debug!(%query, "query currently in progress - returning shared lookup");
                    (existing.clone(), None)
                } else {
                    debug!(%query, "creating new shared lookup");

                    let cleanup = Arc::new(ActiveRequestCleanup {
                        active_requests: active_requests.clone(),
                        key: Mutex::new(Some(key.clone())),
                    });
                    let finished = Arc::downgrade(&cleanup);
                    let lookup = async move {
                        let result = state.try_send(request).await;
                        if let Some(cleanup) = finished.upgrade() {
                            cleanup.remove();
                        }
                        result
                    }
                    .boxed()
                    .shared();

                    let shared_lookup = SharedLookup(lookup);
                    active.insert(key, shared_lookup.clone());
                    (shared_lookup, Some(cleanup))
                }
            };

            let response = lookup.await;
            let response = response?;

            for record in response
                .answers
                .iter()
                .chain(response.authorities.iter())
                .chain(response.additionals.iter())
            {
                if record.dns_class == query.query_class {
                    continue;
                }
                error!(
                    %query,
                    record_name = %record.name,
                    record_class = %record.dns_class,
                    record_type = %record.record_type(),
                    "rejecting response: record class does not match query class",
                );
                return Err(NetError::ForeignClassRecord {
                    record_name: record.name.clone(),
                    record_class: record.dns_class,
                    record_type: record.record_type(),
                });
            }

            if acs.allows_all() {
                return Ok(response);
            }

            let answer_filter = |record: &Record| {
                let ip = match &record.data {
                    RData::A(A(ipv4)) => (*ipv4).into(),
                    RData::AAAA(AAAA(ipv6)) => (*ipv6).into(),
                    _ => return true,
                };

                if acs.denied(ip) {
                    error!(
                        %query,
                        %ip,
                        "removing ip from response: answer filter matched"
                    );

                    false
                } else {
                    true
                }
            };

            let mut response = response.into_message();
            let answers_len = response.answers.len();
            let authorities_len = response.authorities.len();

            response.additionals.retain(answer_filter);
            response.answers.retain(answer_filter);
            response.authorities.retain(answer_filter);

            if response.answers.is_empty() && answers_len != 0
                || (response.answers.is_empty()
                    && response.authorities.is_empty()
                    && authorities_len != 0)
            {
                return Err(NoRecords::new(Box::new(query.clone()), ResponseCode::NXDomain).into());
            }

            // Since the message might have changed, create a new response from
            // the message to update the buffer.
            DnsResponse::from_message(response).map_err(NetError::from)
        }
    }
}

struct PoolState<P: ConnectionProvider> {
    servers: Vec<Arc<NameServer<P>>>,
    cx: Arc<PoolContext>,
    next: AtomicUsize,
}

impl<P: ConnectionProvider> PoolState<P> {
    async fn try_send(&self, request: DnsRequest) -> Result<DnsResponse, NetError> {
        let mut servers = self.servers.clone();
        match self.cx.options.server_ordering_strategy {
            // select the highest priority connection
            //   reorder the connections based on current view...
            //   this reorders the inner set
            ServerOrderingStrategy::QueryStatistics => {
                sort_servers_by_query_statistics(&mut servers);
            }
            ServerOrderingStrategy::UserProvidedOrder => {}
            ServerOrderingStrategy::RoundRobin => {
                let num_concurrent_reqs = if self.cx.options.num_concurrent_reqs > 1 {
                    self.cx.options.num_concurrent_reqs
                } else {
                    1
                };
                if num_concurrent_reqs < servers.len() {
                    let index = self
                        .next
                        .fetch_add(num_concurrent_reqs, AtomicOrdering::SeqCst)
                        % servers.len();
                    servers.rotate_left(index);
                }
            }
        }

        // Spread the leading servers across distinct providers and address
        // families so a single provider outage or a broken path for one IP
        // family doesn't consume the entire parallel batch.
        if self.cx.options.num_concurrent_reqs > 1
            && self.cx.options.server_ordering_strategy != ServerOrderingStrategy::UserProvidedOrder
        {
            diversify_batch(&mut servers, self.cx.options.num_concurrent_reqs);
        }

        // If the name server we're trying is giving us backpressure by returning NetErrorKind::Busy,
        // we will first try the other name servers (as for other error types). However, if the other
        // servers are also busy, we're going to wait for a little while and then retry each server that
        // returned Busy in the previous round. If the server is still Busy, this continues, while
        // the backoff increases exponentially (by a factor of 2), until it hits 300ms, in which case we
        // give up. The request might still be retried by the caller (likely the DnsRetryHandle).
        //
        // Enforce an end-to-end deadline so the total time spent in this loop never exceeds the
        // configured timeout.  Without this, the pool can spend up to N × timeout (where N is the
        // number of servers) before returning an error — well past the point where clients have
        // given up and retransmitted the query.
        let deadline = Instant::now() + self.cx.network.config.timeout;

        let mut servers = VecDeque::from(servers);
        let mut backoff = Duration::from_millis(20);
        let mut busy = SmallVec::<[Arc<NameServer<P>>; 2]>::new();
        let mut err = None;
        let mut policy = ConnectionPolicy::default();

        loop {
            // construct the parallel requests, 2 is the default
            let mut par_servers = SmallVec::<[_; 2]>::new();
            while !servers.is_empty()
                && par_servers.len() < Ord::max(self.cx.options.num_concurrent_reqs, 1)
            {
                if let Some(server) = servers.pop_front() {
                    if policy.allows_server(&server) {
                        par_servers.push(server);
                    }
                }
            }

            if par_servers.is_empty() {
                busy.retain(|ns| policy.allows_server(ns));
                if !busy.is_empty() && backoff < Duration::from_millis(300) {
                    // Cap the backoff sleep so we don't sleep past the deadline.
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(NetError::Timeout);
                    }
                    <<P as ConnectionProvider>::RuntimeProvider as RuntimeProvider>::Timer::delay_for(
                        backoff.min(remaining),
                    ).await;
                    servers.extend(busy.drain(..));
                    backoff *= 2;
                    continue;
                }
                return Err(err.unwrap_or(NetError::NoConnections));
            }

            // Check the deadline before starting a new round of server attempts.
            if Instant::now() >= deadline {
                return Err(NetError::Timeout);
            }

            // Track all servers in the parallel batch so we can penalize any
            // that are still in-flight when a winner is found.
            let in_flight = par_servers.iter().cloned().collect::<SmallVec<[_; 2]>>();

            let batch_start = Instant::now();
            let mut requests = par_servers
                .into_iter()
                .map(|server| {
                    let mut request = request.clone();

                    // Set the retry interval to 1.2 times the current decayed SRTT
                    let retry_interval =
                        Duration::from_micros((server.decayed_srtt() * 1.2) as u64);
                    request.options_mut().retry_interval = retry_interval;
                    debug!(?retry_interval, ip = ?server.ip(), "setting retry_interval");

                    let future = server.clone().send(request, policy, &self.cx);
                    async move { (server, policy, future.await) }
                })
                .collect::<FuturesUnordered<_>>();

            // Servers that have already completed (successfully or with an
            // error) — used to avoid double-penalizing them.
            let mut completed = SmallVec::<[IpAddr; 2]>::new();

            while let Some((server, sent_policy, result)) = requests.next().await {
                completed.push(server.ip());
                let e = match result {
                    Ok(response) if response.truncation => NetError::Truncated,
                    Ok(response) => {
                        // Penalize servers still in-flight (see `record_cancelled`).
                        let winner_rtt = batch_start.elapsed();
                        for abandoned in &in_flight {
                            if !completed.contains(&abandoned.ip()) {
                                debug!(ip = ?abandoned.ip(), ?winner_rtt, "recording cancelled parallel server");
                                abandoned.record_cancelled(winner_rtt);
                            }
                        }
                        return Ok(response);
                    }
                    Err(e) => e,
                };

                match &e {
                    // We assume the response is spoofed, so ignore it and avoid UDP server for this
                    // request to try and avoid further spoofing.
                    NetError::MessageIdMismatch | NetError::QueryCaseMismatch => {
                        servers.push_front(server);
                        policy.disable_udp = true;
                    }
                    NetError::Truncated if !sent_policy.disable_udp => {
                        debug!("truncated response received, retrying over TCP");
                        policy.disable_udp = true;
                        servers.push_front(server);
                    }
                    NetError::Truncated => {
                        debug!("truncated response received and UDP already disabled, giving up");
                        return Err(match err {
                            Some(previous) if ErrorRank::from(&previous) >= ErrorRank::from(&e) => {
                                previous
                            }
                            _ => e,
                        });
                    }
                    // If the server is busy, try it again later if necessary.
                    NetError::Busy => busy.push(server),
                    // If the connection failed or timed out, try another one.
                    error if error.is_transport_error() => {}
                    // Retry remaining servers on error response codes regardless of
                    // `trust_negative_responses`.
                    NetError::Dns(DnsError::ResponseCode(_)) => {}
                    // If we got a negative response (`NXDomain`, or `NODATA` -- empty `NoError`
                    // excluding pure NS-only referrals) from a server whose negative responses
                    // we don't trust, try another server.
                    NetError::Dns(DnsError::NoRecordsFound(
                        NoRecords {
                            response_code: ResponseCode::NXDomain,
                            ..
                        }
                        | NoRecords {
                            response_code: ResponseCode::NoError,
                            soa: Some(_),
                            ..
                        },
                    )) if !server.trust_negative_responses() => {}
                    NetError::Dns(DnsError::NoRecordsFound(NoRecords {
                        response_code: ResponseCode::NoError,
                        authorities,
                        ..
                    })) if !server.trust_negative_responses()
                        && authorities.as_deref().is_none_or(|records| {
                            records.iter().all(|r| r.record_type() != RecordType::NS)
                        }) => {}
                    _ => return Err(e),
                }

                err = Some(match err {
                    Some(previous) if ErrorRank::from(&previous) >= ErrorRank::from(&e) => previous,
                    _ => e,
                });
            }
        }
    }
}

/// Specificity ranking for errors returned by [`PoolState::try_send()`], ordered from
/// least to most specific.
#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ErrorRank {
    NoConnections,
    Busy,
    Other,
    Timeout,
    Transport,
    ResponseCode,
    NoRecordsFound,
}

impl From<&NetError> for ErrorRank {
    fn from(err: &NetError) -> Self {
        match err {
            NetError::NoConnections => Self::NoConnections,
            NetError::Busy => Self::Busy,
            NetError::Timeout => Self::Timeout,
            NetError::Io(io) if io.kind() == io::ErrorKind::TimedOut => Self::Timeout,
            err if err.is_transport_error() => Self::Transport,
            NetError::Dns(DnsError::ResponseCode(_)) => Self::ResponseCode,
            NetError::Dns(DnsError::NoRecordsFound(_)) => Self::NoRecordsFound,
            _ => Self::Other,
        }
    }
}

/// Sorts servers by their decayed SRTT for query-statistics-based ordering.
///
/// Uses `sort_by_cached_key` to evaluate each server's decayed SRTT exactly
/// once. This is critical because `decayed_srtt()` reads shared mutable state
/// that can change between calls due to concurrent query completions, which
/// would violate the total-order invariant required by `sort_by`.
pub(crate) fn sort_servers_by_query_statistics<P: ConnectionProvider>(
    servers: &mut [Arc<NameServer<P>>],
) {
    // Positive f64 bit patterns sort in the same order as their float values,
    // so to_bits() is a valid u64 ordering key for non-negative SRTT values.
    servers.sort_by_cached_key(|s| s.decayed_srtt().to_bits());
}

/// Reorders the servers so that the first `count` entries span distinct TLS providers and address families.
///
/// Candidates that add both rank first; ties keep the earliest.
fn diversify_batch<P: ConnectionProvider>(servers: &mut [Arc<NameServer<P>>], count: usize) {
    // The first server keeps its place; the remaining batch slots are
    // filled one at a time.
    for slot in 1..Ord::min(count, servers.len()) {
        let (picked, rest) = servers.split_at(slot);

        // A plain UDP/TCP server has no TLS name and can't conflict on
        // provider.
        let new_provider = |server: &Arc<NameServer<P>>| {
            server.provider().is_none_or(|name| {
                !picked.iter().any(|seen| {
                    seen.provider()
                        .is_some_and(|other| other.eq_ignore_ascii_case(name))
                })
            })
        };

        let new_family = |server: &Arc<NameServer<P>>| {
            !picked
                .iter()
                .any(|seen| seen.ip().is_ipv6() == server.ip().is_ipv6())
        };

        // One point for a fresh provider, two for a fresh address family.
        let score = |server: &Arc<NameServer<P>>| {
            new_provider(server) as usize + (new_family(server) as usize) * 2
        };

        // Highest score wins, ties go to the earliest candidate, so the
        // scan can stop at the first 3.
        let mut top_score = 0;
        let mut found = None;
        for (index, server) in rest.iter().enumerate() {
            let candidate_score = score(server);
            if candidate_score > top_score {
                top_score = candidate_score;
                found = Some(index);
                if top_score > 2 {
                    break;
                }
            }
        }

        let Some(found) = found else {
            // Nothing left brings anything new to the batch.
            break;
        };

        // Rotate the winner up to `slot`, keeping the skipped servers in
        // order.
        servers[slot..=slot + found].rotate_right(1);
    }
}

/// Context for a [`NameServerPool`]
#[non_exhaustive]
pub struct PoolContext {
    /// Resolver options
    pub options: ResolverOpts,
    /// Network context containing TLS and other network-related configurations
    pub network: NetworkContext,
    /// Opportunistic probe budget
    pub opportunistic_probe_budget: AtomicU8,
    /// Opportunistic encryption configuration
    pub opportunistic_encryption: OpportunisticEncryption,
    /// Opportunistic encryption name server transport state
    pub transport_state: AsyncMutex<NameServerTransportState>,
    /// Answer address filter
    pub answer_address_filter: AccessControlSet,
}

impl PoolContext {
    /// Creates a new PoolContext
    pub fn new(options: ResolverOpts, network: NetworkContext) -> Self {
        Self {
            answer_address_filter: options.answer_address_filter(),
            options,
            network,
            opportunistic_probe_budget: AtomicU8::default(),
            opportunistic_encryption: OpportunisticEncryption::default(),
            transport_state: AsyncMutex::new(NameServerTransportState::default()),
        }
    }

    /// Set the opportunistic probe budget
    pub fn with_probe_budget(self, budget: u8) -> Self {
        self.opportunistic_probe_budget
            .store(budget, AtomicOrdering::SeqCst);
        self
    }

    /// Add an answer address filter
    pub fn with_answer_filter(mut self, answer_filter: AccessControlSet) -> Self {
        self.answer_address_filter = answer_filter;
        self
    }

    /// Enables opportunistic encryption with default configuration
    #[cfg(any(feature = "__tls", feature = "__quic"))]
    pub fn with_opportunistic_encryption(mut self) -> Self {
        self.opportunistic_encryption = OpportunisticEncryption::Enabled {
            config: OpportunisticEncryptionConfig::default(),
        };
        self
    }

    /// Sets the transport state
    pub fn with_transport_state(mut self, transport_state: NameServerTransportState) -> Self {
        self.transport_state = AsyncMutex::new(transport_state);
        self
    }

    pub(crate) async fn transport_state(&self) -> MutexGuard<'_, NameServerTransportState> {
        self.transport_state.lock().await
    }
}

/// A mapping from nameserver IP address and protocol to encrypted transport state.
#[derive(Debug, Default, Clone)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct NameServerTransportState(HashMap<IpAddr, ProtocolTransportState>);

impl NameServerTransportState {
    /// Return the count of nameservers with protocol transport state.
    pub fn nameserver_count(&self) -> usize {
        self.0.len()
    }

    /// Update the transport state for the given IP and protocol to record a connection initiation.
    pub(crate) fn initiate_connection(&mut self, ip: IpAddr, protocol: Protocol) {
        let protocol_state = self.0.entry(ip).or_default();
        *protocol_state.get_mut(protocol) = TransportState::default();
    }

    /// Update the transport state for the given IP and protocol to record a connection completion.
    pub(crate) fn complete_connection(&mut self, ip: IpAddr, protocol: Protocol) {
        let protocol_state = self.0.entry(ip).or_default();
        *protocol_state.get_mut(protocol) = TransportState::Success {
            last_response: None,
        };
    }

    /// Update the successful transport state for the given IP and protocol to record a response received.
    pub(crate) fn response_received(&mut self, ip: IpAddr, protocol: Protocol) {
        let Some(protocol_state) = self.0.get_mut(&ip) else {
            return;
        };
        let TransportState::Success { last_response, .. } = protocol_state.get_mut(protocol) else {
            return;
        };
        *last_response = Some(SystemTime::now());
    }

    /// Update the transport state for the given IP and protocol to record a received error.
    pub(crate) fn error_received(&mut self, ip: IpAddr, protocol: Protocol, error: &NetError) {
        let protocol_state = self.0.entry(ip).or_default();
        *protocol_state.get_mut(protocol) = match &error {
            NetError::Timeout => TransportState::TimedOut {
                #[cfg(any(feature = "__tls", feature = "__quic"))]
                completed_at: SystemTime::now(),
            },
            _ => TransportState::Failed {
                #[cfg(any(feature = "__tls", feature = "__quic"))]
                completed_at: SystemTime::now(),
            },
        };
    }

    /// Returns true if any supported encrypted protocol had a recent success for the given IP
    /// within the damping period.
    #[cfg(any(feature = "__tls", feature = "__quic"))]
    pub(crate) fn any_recent_success(&self, ip: IpAddr, config: &OpportunisticEncryption) -> bool {
        #[allow(unused_assignments, unused_mut)]
        let mut tls_success = false;
        #[allow(unused_assignments, unused_mut)]
        let mut quic_success = false;

        #[cfg(feature = "__tls")]
        {
            tls_success = self.recent_success(ip, Protocol::Tls, config);
        }

        #[cfg(feature = "__quic")]
        {
            quic_success = self.recent_success(ip, Protocol::Quic, config);
        }

        tls_success || quic_success
    }

    /// Returns true if any encrypted protocol had a recent success for the given IP within the damping period.
    #[cfg(not(any(feature = "__tls", feature = "__quic")))]
    pub(crate) fn any_recent_success(
        &self,
        _ip: IpAddr,
        _config: &OpportunisticEncryption,
    ) -> bool {
        false
    }

    /// Returns true if there has been a successful response within the persistence period for the
    /// IP/protocol.
    ///
    /// Returns false if opportunistic encryption is disabled, or if there has not been a successful
    /// response read.
    #[cfg(any(feature = "__tls", feature = "__quic"))]
    pub(crate) fn recent_success(
        &self,
        ip: IpAddr,
        protocol: Protocol,
        config: &OpportunisticEncryption,
    ) -> bool {
        let OpportunisticEncryption::Enabled { config } = config else {
            return false;
        };

        let Some(protocol_state) = self.0.get(&ip) else {
            return false;
        };

        let TransportState::Success { last_response, .. } = protocol_state.get(protocol) else {
            return false;
        };

        let Some(last_response) = last_response else {
            return false;
        };

        last_response.elapsed().unwrap_or(Duration::MAX) <= config.persistence_period
    }

    /// Returns true if there has been a successful response within the persistence period.
    ///
    /// Returns false if opportunistic encryption is disabled, or if there has not been a successful
    /// response read.
    #[cfg(not(any(feature = "__tls", feature = "__quic")))]
    pub(crate) fn recent_success(
        &self,
        _ip: IpAddr,
        _protocol: Protocol,
        _config: &OpportunisticEncryption,
    ) -> bool {
        false
    }

    /// Returns true if we should probe encrypted transport based on RFC 9539 damping logic.
    #[cfg(any(feature = "__tls", feature = "__quic"))]
    pub(crate) fn should_probe_encrypted(
        &self,
        ip: IpAddr,
        protocol: Protocol,
        config: &OpportunisticEncryption,
    ) -> bool {
        debug_assert!(protocol.is_encrypted());

        let OpportunisticEncryption::Enabled { config, .. } = config else {
            return false;
        };

        let Some(protocol_state) = self.0.get(&ip) else {
            return true;
        };

        match protocol_state.get(protocol) {
            TransportState::Initiated => false,
            TransportState::Success { .. } => true,
            TransportState::Failed { completed_at } | TransportState::TimedOut { completed_at } => {
                completed_at.elapsed().unwrap_or(Duration::MAX) > config.damping_period
            }
        }
    }

    /// Returns true if we should probe encrypted transport based on RFC 9539 damping logic.
    #[cfg(not(any(feature = "__tls", feature = "__quic")))]
    pub(crate) fn should_probe_encrypted(
        &self,
        _ip: IpAddr,
        _protocol: Protocol,
        _config: &OpportunisticEncryption,
    ) -> bool {
        false
    }

    /// For testing, set the last response time for successful connections to the ip/protocol.
    #[cfg(all(test, feature = "__tls"))]
    pub(crate) fn set_last_response(&mut self, ip: IpAddr, protocol: Protocol, when: SystemTime) {
        let Some(protocol_state) = self.0.get_mut(&ip) else {
            return;
        };

        let TransportState::Success { last_response, .. } = protocol_state.get_mut(protocol) else {
            return;
        };

        *last_response = Some(when);
    }

    /// For testing, set the completion time for failed connections to the ip/protocol.
    #[cfg(all(test, feature = "__tls"))]
    pub(crate) fn set_failure_time(&mut self, ip: IpAddr, protocol: Protocol, when: SystemTime) {
        let protocol_state = self.0.entry(ip).or_default();
        *protocol_state.get_mut(protocol) = TransportState::Failed { completed_at: when };
    }
}

#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
struct ProtocolTransportState {
    #[cfg(feature = "__tls")]
    tls: TransportState,
    #[cfg(feature = "__quic")]
    quic: TransportState,
}

impl ProtocolTransportState {
    #[cfg_attr(not(any(feature = "__tls", feature = "__quic")), allow(dead_code))]
    fn get_mut(&mut self, protocol: Protocol) -> &mut TransportState {
        match protocol {
            #[cfg(feature = "__tls")]
            Protocol::Tls => &mut self.tls,
            #[cfg(feature = "__quic")]
            Protocol::Quic => &mut self.quic,
            _ => unreachable!("unsupported opportunistic encryption protocol: {protocol:?}"),
        }
    }

    #[cfg_attr(not(any(feature = "__tls", feature = "__quic")), allow(dead_code))]
    fn get(&self, protocol: Protocol) -> &TransportState {
        match protocol {
            #[cfg(feature = "__tls")]
            Protocol::Tls => &self.tls,
            #[cfg(feature = "__quic")]
            Protocol::Quic => &self.quic,
            _ => unreachable!("unsupported opportunistic encryption protocol: {protocol:?}"),
        }
    }
}

/// State tracked per nameserver IP/protocol to inform opportunistic encryption.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
enum TransportState {
    /// Connection attempt has been initiated.
    #[default]
    Initiated,
    /// Connection completed successfully.
    Success {
        /// The last instant at which a response was read on the connection (if any).
        last_response: Option<SystemTime>,
    },
    /// Connection failed with an error.
    Failed {
        /// The instant the connection attempt was completed at.
        #[cfg(any(feature = "__tls", feature = "__quic"))]
        completed_at: SystemTime,
    },
    /// Connection timed out.
    TimedOut {
        /// The instant the connection attempt was completed at.
        #[cfg(any(feature = "__tls", feature = "__quic"))]
        completed_at: SystemTime,
    },
}

#[cfg(all(feature = "toml", any(feature = "__tls", feature = "__quic")))]
pub use opportunistic_encryption_persistence::{
    OpportunisticEncryptionStatePersistTask, StatePersistenceError,
};

#[cfg(all(feature = "toml", any(feature = "__tls", feature = "__quic")))]
mod opportunistic_encryption_persistence {
    #[cfg(unix)]
    use std::fs::File;
    use std::{
        fs::{self, OpenOptions},
        io::{self, Write},
        marker::PhantomData,
        path::{Path, PathBuf},
    };

    use super::*;
    use crate::config::OpportunisticEncryptionPersistence;
    use crate::net::runtime::Spawn;
    use thiserror::Error;
    use tracing::trace;

    /// A background task for periodically saving opportunistic encryption state.
    pub struct OpportunisticEncryptionStatePersistTask<T> {
        cx: Arc<PoolContext>,
        path: PathBuf,
        save_interval: Duration,
        _time: PhantomData<T>,
    }

    impl<T: Time> OpportunisticEncryptionStatePersistTask<T> {
        /// Starts the persistence task based on the given configuration.
        pub async fn start<P: RuntimeProvider>(
            config: OpportunisticEncryptionPersistence,
            pool_context: &Arc<PoolContext>,
            conn_provider: P,
        ) -> Result<Option<P::Handle>, StatePersistenceError> {
            info!(
                path = %config.path.display(),
                save_interval = ?config.save_interval,
                "spawning encrypted transport state persistence task"
            );

            let new =
                OpportunisticEncryptionStatePersistTask::<P::Timer>::new(config, pool_context);

            // Try to save the state back immediately so we can surface write errors early
            // instead of when the background task runs later on.
            new.save(&*new.cx.transport_state.lock().await)
                .map_err(|source| StatePersistenceError::Save {
                    path: new.path.clone(),
                    source,
                })?;

            let mut handle = conn_provider.create_handle();
            handle.spawn_bg(new.run());
            Ok(Some(handle))
        }

        fn new(config: OpportunisticEncryptionPersistence, cx: &Arc<PoolContext>) -> Self {
            Self {
                cx: cx.clone(),
                path: config.path,
                save_interval: config.save_interval,
                _time: PhantomData,
            }
        }

        async fn run(self) {
            let Self {
                save_interval,
                path,
                cx,
                ..
            } = &self;

            loop {
                T::delay_for(*save_interval).await;
                trace!(path = %path.display(), ?save_interval, "persisting opportunistic encryption state");
                if let Err(e) = self.save(&*cx.transport_state.lock().await) {
                    error!("failed to save opportunistic encryption state: {e}");
                }
            }
        }

        fn save(&self, state: &NameServerTransportState) -> Result<(), io::Error> {
            let toml_content = toml::to_string_pretty(state).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to serialize state to TOML: {e}"),
                )
            })?;

            if let Some(parent) = parent_directory(&self.path) {
                fs::create_dir_all(parent)?;
            }

            let temp_path = {
                let mut temp = self.path.as_os_str().to_os_string();
                temp.push(".tmp");
                PathBuf::from(temp)
            };

            {
                let mut temp_file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&temp_path)?;

                temp_file.write_all(toml_content.as_bytes())?;
                temp_file.sync_all()?;
            }

            #[cfg(unix)]
            if let Some(parent) = parent_directory(&self.path) {
                File::open(parent)?.sync_all()?;
            }

            fs::rename(&temp_path, &self.path)?;
            debug!(state_file = %self.path.display(), "saved opportunistic encryption state");
            Ok(())
        }
    }

    /// Gets the parent directory of an absolute or relative path.
    fn parent_directory(path: &Path) -> Option<&Path> {
        let parent = path.parent()?;
        // Special case: if the path has only one component, `parent()` will return an empty string. We
        // should return "." instead, a relative path pointing at the current directory.
        Some(match parent == Path::new("") {
            true => Path::new("."),
            false => parent,
        })
    }

    /// An error persisting the opportunistic encryption state file.
    #[derive(Debug, Error)]
    #[non_exhaustive]
    pub enum StatePersistenceError {
        /// The state file could not be read.
        #[error("failed to read opportunistic encryption state file: {}", path.display())]
        Read {
            /// The state file path.
            path: PathBuf,
            /// The underlying error.
            #[source]
            source: io::Error,
        },

        /// The state file could not be parsed.
        #[error("failed to parse opportunistic encryption state file: {}", path.display())]
        Parse {
            /// The state file path.
            path: PathBuf,
            /// The underlying error.
            #[source]
            source: toml::de::Error,
        },

        /// The state file could not be saved.
        #[error("failed to save opportunistic encryption state file: {}", path.display())]
        Save {
            /// The state file path.
            path: PathBuf,
            /// The underlying error.
            #[source]
            source: io::Error,
        },
    }
}

/// Removes a deduplication key from `active_requests` exactly once.
///
/// The creator task (the one that inserted the key) holds the only strong
/// reference, and the shared lookup holds a weak one. The lookup removes the
/// key as soon as it finishes, before any task sees the result, so a finished
/// lookup is not reused with subsequent requests. Dropping the creator's reference removes
/// the key if the lookup has not finished, which covers cancellation and a panic in the
/// inner future (that would otherwise leave a poisoned [`SharedLookup`] in the
/// map). Taking the key out of the `Option` ensures that a later lookup
/// inserted under the same key is never removed by mistake.
struct ActiveRequestCleanup {
    active_requests: Arc<Mutex<HashMap<Arc<CacheKey>, SharedLookup>>>,
    key: Mutex<Option<Arc<CacheKey>>>,
}

impl ActiveRequestCleanup {
    fn remove(&self) {
        if let Some(key) = self.key.lock().take() {
            self.active_requests.lock().remove(&key);
        }
    }
}

impl Drop for ActiveRequestCleanup {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Fields of a [`DnsRequest`] that are used as a key when memoizing queries.
#[derive(PartialEq, Eq, Hash)]
struct CacheKey {
    op_code: OpCode,
    recursion_desired: bool,
    checking_disabled: bool,
    queries: Vec<Query>,
    dnssec_ok: bool,
    client_subnet: Option<ClientSubnet>,
}

impl CacheKey {
    fn from_request(request: &DnsRequest) -> Self {
        let dnssec_ok;
        let client_subnet;
        if let Some(edns) = &request.edns {
            dnssec_ok = edns.flags().dnssec_ok;
            if let Some(EdnsOption::Subnet(subnet)) = edns.option(EdnsCode::Subnet) {
                client_subnet = Some(*subnet);
            } else {
                client_subnet = None;
            }
        } else {
            dnssec_ok = false;
            client_subnet = None;
        }
        Self {
            op_code: request.op_code,
            recursion_desired: request.recursion_desired,
            checking_disabled: request.checking_disabled,
            queries: request.queries.clone(),
            dnssec_ok,
            client_subnet,
        }
    }
}

#[derive(Clone)]
pub(crate) struct SharedLookup(Shared<BoxFuture<'static, Result<DnsResponse, NetError>>>);

impl Future for SharedLookup {
    type Output = Result<DnsResponse, NetError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.poll_unpin(cx)
    }
}

#[cfg(test)]
#[cfg(feature = "tokio")]
mod tests {
    use std::collections::HashSet;
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::pin::Pin;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use futures_util::future;
    use test_support::{
        DelayedBindProvider, HandleSender, MockNetworkHandler, MockProvider, MockResponse,
        MockTcpStream, MockUdpSocket, subscribe,
    };
    use tokio::runtime::Runtime;

    use super::*;
    use crate::config::{NameServerConfig, ResolverConfig, ServerOrderingStrategy};
    use crate::connection_provider::{ConnectionConfig, ConnectionProvider, NetworkConfig};
    use crate::net::runtime::{RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime};
    use crate::net::xfer::{DnsHandle, DnsRequestSender, RetryDnsHandle};
    use crate::proto::op::{DnsRequestOptions, Message, Query};
    use crate::proto::rr::{DNSClass, Name, RecordType};

    /// Servers sharing a TLS server name are pushed apart so the parallel
    /// batch spans distinct providers.
    #[cfg(feature = "__tls")]
    #[test]
    fn diversify_across_providers() {
        subscribe();

        let a1 = IpAddr::from([10, 0, 0, 1]);
        let a2 = IpAddr::from([10, 0, 0, 2]);
        let b1 = IpAddr::from([10, 0, 1, 1]);
        let provider = MockProvider::new(MockNetworkHandler::new(Vec::new()));
        let mut servers = [(a1, "a.example"), (a2, "a.example"), (b1, "b.example")]
            .map(|(ip, name)| {
                Arc::new(NameServer::new(
                    [],
                    NameServerConfig::tls(ip, Arc::from(name)),
                    &ResolverOpts::default(),
                    provider.clone(),
                ))
            })
            .to_vec();
        diversify_batch(&mut servers, 2);
        assert_eq!(
            servers.iter().map(|s| s.ip()).collect::<Vec<_>>(),
            [a1, b1, a2]
        );
    }

    /// Servers sharing an address family are pushed apart so the parallel batch
    /// spans both IPv4 and IPv6 when possible.
    #[test]
    fn diversify_across_ip_families() {
        subscribe();

        let v4a = IpAddr::from([10, 0, 0, 1]);
        let v4b = IpAddr::from([10, 0, 0, 2]);
        let v6 = IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let provider = MockProvider::new(MockNetworkHandler::new(Vec::new()));
        let mut servers = [v4a, v4b, v6]
            .map(|ip| {
                Arc::new(NameServer::new(
                    [],
                    NameServerConfig::udp(ip),
                    &ResolverOpts::default(),
                    provider.clone(),
                ))
            })
            .to_vec();
        diversify_batch(&mut servers, 2);
        assert_eq!(
            servers.iter().map(|s| s.ip()).collect::<Vec<_>>(),
            [v4a, v6, v4b]
        );
    }

    /// A fresh address family outranks a fresh provider when no candidate
    /// brings both.
    #[cfg(feature = "__tls")]
    #[test]
    fn diversify_prefers_address_family_over_provider() {
        subscribe();

        let a1 = IpAddr::from([10, 0, 0, 1]);
        let b1 = IpAddr::from([10, 0, 1, 1]);
        let a_v6 = IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let provider = MockProvider::new(MockNetworkHandler::new(Vec::new()));
        let mut servers = [(a1, "a.example"), (b1, "b.example"), (a_v6, "a.example")]
            .map(|(ip, name)| {
                Arc::new(NameServer::new(
                    [],
                    NameServerConfig::tls(ip, Arc::from(name)),
                    &ResolverOpts::default(),
                    provider.clone(),
                ))
            })
            .to_vec();

        diversify_batch(&mut servers, 2);

        // b1 brings a fresh provider (score 1). a_v6 brings a fresh family,
        // which is weighted double (score 2), so it takes the second slot.
        assert_eq!(
            servers.iter().map(|s| s.ip()).collect::<Vec<_>>(),
            [a1, a_v6, b1]
        );
    }

    /// A candidate adding both a fresh provider and family outranks an
    /// earlier partial one.
    #[cfg(feature = "__tls")]
    #[test]
    fn diversify_prefers_full_unseen_pair_later_in_list() {
        subscribe();

        let a1 = IpAddr::from([10, 0, 0, 1]);
        let a2 = IpAddr::from([10, 0, 0, 2]);
        let b = IpAddr::from([10, 0, 1, 1]);
        let b_v6 = IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let provider = MockProvider::new(MockNetworkHandler::new(Vec::new()));
        let mut servers = [
            (a1, "a.example"),
            (a2, "a.example"),
            (b, "b.example"),
            (b_v6, "b.example"),
        ]
        .map(|(ip, name)| {
            Arc::new(NameServer::new(
                [],
                NameServerConfig::tls(ip, Arc::from(name)),
                &ResolverOpts::default(),
                provider.clone(),
            ))
        })
        .to_vec();

        diversify_batch(&mut servers, 3);

        // a2: score 0. b: new provider, score 1. b_v6: new provider and
        // family, score 3, wins. Remaining candidates repeat a used
        // provider, so nothing else moves.
        assert_eq!(
            servers.iter().map(|s| s.ip()).collect::<Vec<_>>(),
            [a1, b_v6, a2, b]
        );
    }

    /// With no candidate adding both, the earliest positive scorer wins.
    #[cfg(feature = "__tls")]
    #[test]
    fn diversify_keeps_earliest_partial_unseen_candidate() {
        subscribe();

        let a1 = IpAddr::from([10, 0, 0, 1]);
        let a2 = IpAddr::from([10, 0, 0, 2]);
        let b = IpAddr::from([10, 0, 1, 1]);
        let provider = MockProvider::new(MockNetworkHandler::new(Vec::new()));
        let mut servers = [(a1, "a.example"), (a2, "a.example"), (b, "b.example")]
            .map(|(ip, name)| {
                Arc::new(NameServer::new(
                    [],
                    NameServerConfig::tls(ip, Arc::from(name)),
                    &ResolverOpts::default(),
                    provider.clone(),
                ))
            })
            .to_vec();

        diversify_batch(&mut servers, 3);

        // a2: score 0 (same provider and family as a1). b: new provider,
        // score 1, best available. After placement a2 scores 0 again, so
        // slot 2 is untouched.
        assert_eq!(
            servers.iter().map(|s| s.ip()).collect::<Vec<_>>(),
            [a1, b, a2]
        );
    }

    /// Every candidate repeating the placed provider and family leaves the
    /// list unchanged.
    #[cfg(feature = "__tls")]
    #[test]
    fn diversify_leaves_exhausted_pool_in_place() {
        subscribe();

        let a1 = IpAddr::from([10, 0, 0, 1]);
        let a2 = IpAddr::from([10, 0, 0, 2]);
        let a3 = IpAddr::from([10, 0, 0, 3]);
        let provider = MockProvider::new(MockNetworkHandler::new(Vec::new()));
        let mut servers = [(a1, "a.example"), (a2, "a.example"), (a3, "a.example")]
            .map(|(ip, name)| {
                Arc::new(NameServer::new(
                    [],
                    NameServerConfig::tls(ip, Arc::from(name)),
                    &ResolverOpts::default(),
                    provider.clone(),
                ))
            })
            .to_vec();

        diversify_batch(&mut servers, 3);

        assert_eq!(
            servers.iter().map(|s| s.ip()).collect::<Vec<_>>(),
            [a1, a2, a3]
        );
    }

    /// The pool must leave the configured order alone under `UserProvidedOrder`.
    #[tokio::test]
    async fn diversify_skips_user_provided_order() {
        subscribe();

        let v4a = Ipv4Addr::new(10, 0, 0, 1);
        let v4b = Ipv4Addr::new(10, 0, 0, 2);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses = vec![
            MockResponse::new(v4a, &query_name, RecordType::A).a(&query_name, v4a),
            MockResponse::new(v4b, &query_name, RecordType::A).a(&query_name, v4a),
            MockResponse::new(v6, &query_name, RecordType::A).a(&query_name, v4a),
        ];
        let provider = DelayedBindProvider::new(
            MockProvider::new(MockNetworkHandler::new(responses)),
            Duration::from_millis(20),
        );

        let opts = ResolverOpts {
            num_concurrent_reqs: 2,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };
        let pool = NameServerPool::from_nameservers(
            [v4a.into(), v4b.into(), v6.into()]
                .into_iter()
                .map(|ip| {
                    Arc::new(NameServer::new(
                        [],
                        NameServerConfig::udp(ip),
                        &opts,
                        provider.clone(),
                    ))
                })
                .collect(),
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        pool.lookup(
            Query::new(query_name, RecordType::A),
            DnsRequestOptions::default(),
        )
        .await
        .expect("lookup should succeed");

        // Without the delay the first server answers before the rest are polled, so a diversified
        // order could still pass this check.
        assert!(
            provider
                .new_connection_calls()
                .iter()
                .all(|(ip, _)| *ip != v6),
            "configured order must be preserved, but the v6 server was contacted"
        );
    }

    /// Diversification applies through the pool selection path: the first
    /// parallel batch spans both address families.
    #[tokio::test]
    async fn diversify_applies_through_pool_selection() {
        subscribe();

        let v4a = Ipv4Addr::new(10, 0, 0, 1);
        let v4b = Ipv4Addr::new(10, 0, 0, 2);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses = vec![
            MockResponse::new(v4a, &query_name, RecordType::A).a(&query_name, v4a),
            MockResponse::new(v4b, &query_name, RecordType::A).a(&query_name, v4a),
            MockResponse::new(v6, &query_name, RecordType::A).a(&query_name, v4a),
        ];
        let provider = DelayedBindProvider::new(
            MockProvider::new(MockNetworkHandler::new(responses)),
            Duration::from_millis(20),
        );

        let opts = ResolverOpts {
            num_concurrent_reqs: 2,
            ..ResolverOpts::default()
        };
        let pool = NameServerPool::from_nameservers(
            [v4a.into(), v4b.into(), v6.into()]
                .into_iter()
                .map(|ip| {
                    Arc::new(NameServer::new(
                        [],
                        NameServerConfig::udp(ip),
                        &opts,
                        provider.clone(),
                    ))
                })
                .collect(),
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        pool.lookup(
            Query::new(query_name, RecordType::A),
            DnsRequestOptions::default(),
        )
        .await
        .expect("lookup should succeed");

        let contacted = provider.new_connection_calls();
        assert!(
            contacted.iter().any(|(ip, _)| ip.is_ipv6()),
            "the first batch should span both families, contacted {contacted:?}"
        );
    }

    #[ignore]
    // because of there is a real connection that needs a reasonable timeout
    #[test]
    fn test_failed_then_success_pool() {
        subscribe();

        let mut config1 = NameServerConfig::udp(IpAddr::from([127, 0, 0, 252]));
        config1.trust_negative_responses = false;
        let config2 = NameServerConfig::udp(IpAddr::from([8, 8, 8, 8]));

        let resolver_config = ResolverConfig::from_name_servers(vec![config1, config2]);

        let io_loop = Runtime::new().unwrap();
        let pool = NameServerPool::from_config(
            resolver_config.name_servers,
            Arc::new(PoolContext::new(
                ResolverOpts::default(),
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
            TokioRuntimeProvider::new(),
        );

        let name = Name::parse("www.example.com.", None).unwrap();

        // TODO: it's not clear why there are two failures before the success
        for i in 0..2 {
            assert!(
                io_loop
                    .block_on(pool.lookup(
                        Query::new(name.clone(), RecordType::A),
                        DnsRequestOptions::default()
                    ))
                    .is_err(),
                "iter: {i}"
            );
        }

        for i in 0..10 {
            assert!(
                io_loop
                    .block_on(pool.lookup(
                        Query::new(name.clone(), RecordType::A),
                        DnsRequestOptions::default()
                    ))
                    .is_ok(),
                "iter: {i}"
            );
        }
    }

    #[tokio::test]
    async fn test_multi_use_conns() {
        subscribe();

        let conn_provider = TokioRuntimeProvider::default();
        let opts = ResolverOpts {
            try_tcp_on_error: true,
            ..ResolverOpts::default()
        };

        let tcp = NameServerConfig::tcp(IpAddr::from([8, 8, 8, 8]));
        let name_server = Arc::new(NameServer::new([], tcp, &opts, conn_provider));
        let name_servers = vec![name_server];
        let pool = NameServerPool::from_nameservers(
            name_servers.clone(),
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let name = Name::from_str("www.example.com.").unwrap();

        // first lookup
        let response = pool
            .lookup(
                Query::new(name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await
            .expect("lookup failed");

        assert!(!response.answers.is_empty());

        assert!(
            name_servers[0].is_connected(),
            "if this is failing then the NameServers aren't being properly shared."
        );

        // first lookup
        let response = pool
            .lookup(
                Query::new(name, RecordType::AAAA),
                DnsRequestOptions::default(),
            )
            .await
            .expect("lookup failed");

        assert!(!response.answers.is_empty());

        assert!(
            name_servers[0].is_connected(),
            "if this is failing then the NameServers aren't being properly shared."
        );
    }

    #[tokio::test]
    async fn test_pool_retries_on_error_response_code() {
        subscribe();

        let failed_ip = IpAddr::from([10, 0, 0, 1]);
        let good_ip = IpAddr::from([10, 0, 0, 2]);
        let answer_ip = [93, 188, 44, 50].into();
        let query_name = Name::from_str("example.com.").unwrap();

        for (response_code, num_concurrent_reqs) in [
            (ResponseCode::ServFail, 1),
            (ResponseCode::ServFail, 2),
            (ResponseCode::Refused, 1),
            (ResponseCode::Refused, 2),
        ] {
            let handler = MockNetworkHandler::new(
                [failed_ip, good_ip]
                    .map(|ip| {
                        MockResponse::new(ip, &query_name, RecordType::A).a(&query_name, answer_ip)
                    })
                    .to_vec(),
            )
            .with_mutation(Box::new(move |ip, _, message| {
                if ip == failed_ip {
                    message.metadata.response_code = response_code;
                    message.answers.clear();
                }
            }));
            let provider = MockProvider::new(handler);
            let opts = ResolverOpts {
                num_concurrent_reqs,
                server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
                ..ResolverOpts::default()
            };
            let pool = NameServerPool::from_nameservers(
                [failed_ip, good_ip]
                    .into_iter()
                    .map(|ip| {
                        // Ensure SERVFAIL arrives before the successful parallel response.
                        let delay = if ip == good_ip {
                            Duration::from_millis(20)
                        } else {
                            Duration::ZERO
                        };
                        Arc::new(NameServer::new(
                            [],
                            NameServerConfig::udp(ip),
                            &opts,
                            DelayedBindProvider::new(provider.clone(), delay),
                        ))
                    })
                    .collect(),
                Arc::new(PoolContext::new(
                    opts,
                    NetworkContext::new(NetworkConfig::default()).unwrap(),
                )),
            );

            let response = pool
                .lookup(
                    Query::new(query_name.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .await
                .unwrap_or_else(|e| {
                    panic!("pool should try another server after {response_code}: {e}")
                });

            assert_eq!(response.answers.len(), 1);
            assert_eq!(
                response.answers[0].data,
                RData::A(A([93, 188, 44, 50].into()))
            );
            for ip in [failed_ip, good_ip] {
                assert!(
                    !provider.queries(&ip).is_empty(),
                    "server {ip} was not queried"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_pool_all_servers_servfail() {
        subscribe();

        let ips = [IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2])];
        let query_name = Name::from_str("example.com.").unwrap();

        for num_concurrent_reqs in [1, 2] {
            let handler = MockNetworkHandler::new(
                ips.map(|ip| MockResponse::new(ip, &query_name, RecordType::A))
                    .to_vec(),
            )
            .with_mutation(Box::new(|_, _, message| {
                message.metadata.response_code = ResponseCode::ServFail;
                message.answers.clear();
            }));
            let provider = MockProvider::new(handler);
            let opts = ResolverOpts {
                num_concurrent_reqs,
                server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
                ..ResolverOpts::default()
            };
            let pool = NameServerPool::from_config(
                ips.map(NameServerConfig::udp),
                Arc::new(PoolContext::new(
                    opts,
                    NetworkContext::new(NetworkConfig::default()).unwrap(),
                )),
                provider.clone(),
            );

            let result = pool
                .lookup(
                    Query::new(query_name.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .await;

            assert!(matches!(
                result,
                Err(NetError::Dns(DnsError::ResponseCode(
                    ResponseCode::ServFail
                )))
            ));
            for ip in ips {
                assert!(
                    !provider.queries(&ip).is_empty(),
                    "server {ip} was not queried"
                );
            }
        }
    }

    /// Regression test: when the first name server in the pool times out, the pool should
    /// try the remaining servers rather than returning the timeout error immediately.
    ///
    /// Before the fix (adding `NetError::Timeout` to the retry match arm in `try_send`),
    /// a timeout from one server would cause the entire lookup to fail even when other
    /// servers in the pool could have answered successfully.
    #[tokio::test]
    async fn test_pool_retries_on_timeout() {
        subscribe();

        let timeout_ip = Ipv4Addr::new(10, 0, 0, 1);
        let good_ip = Ipv4Addr::new(10, 0, 0, 2);
        let query_name = Name::from_str("example.com.").unwrap();

        // Set up a mock handler where the good server returns a valid A record.
        let responses =
            vec![MockResponse::new(good_ip, &query_name, RecordType::A).a(&query_name, good_ip)];
        let handler = MockNetworkHandler::new(responses);
        let mock_provider = MockProvider::new(handler);

        // Wrap in TimeoutProvider so that the timeout_ip always fails with TimedOut.
        let provider = TimeoutProvider::new(mock_provider, vec![timeout_ip.into()]);

        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let pool = NameServerPool::from_nameservers(
            vec![
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp(timeout_ip.into()),
                    &opts,
                    provider.clone(),
                )),
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp(good_ip.into()),
                    &opts,
                    provider.clone(),
                )),
            ],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        // This should succeed: the pool should fall through the timeout from the first
        // server and get the answer from the second server.
        let response = pool
            .lookup(
                Query::new(query_name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await
            .expect("pool should retry on timeout and succeed with the second server");

        assert!(
            !response.answers.is_empty(),
            "expected A record in response"
        );
    }

    #[tokio::test]
    async fn pool_retries_on_connection_closed() {
        subscribe();

        let closed_ip = IpAddr::from([192, 0, 2, 1]);
        let good_ip = Ipv4Addr::new(192, 0, 2, 2);
        let query_name = Name::from_str("example.com.").expect("query name should be valid");

        let handler = MockNetworkHandler::new(vec![
            MockResponse::new(good_ip, &query_name, RecordType::A).a(&query_name, good_ip),
        ]);
        let provider = ConnectionClosedProvider {
            inner: MockProvider::new(handler),
            closed_ip,
        };
        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };
        let closed_server = Arc::new(NameServer::new(
            [],
            NameServerConfig::udp(closed_ip),
            &opts,
            provider.clone(),
        ));
        let good_server = Arc::new(NameServer::new(
            [],
            NameServerConfig::udp(good_ip.into()),
            &opts,
            provider,
        ));
        let initial_srtt = closed_server.decayed_srtt();
        let pool = NameServerPool::from_nameservers(
            vec![closed_server.clone(), good_server],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default())
                    .expect("TLS configuration should be valid"),
            )),
        );

        let response = pool
            .lookup(
                Query::new(query_name, RecordType::A),
                DnsRequestOptions::default(),
            )
            .await
            .expect("pool should try the second server after the first connection closes");

        assert_eq!(response.answers.len(), 1);
        assert!(closed_server.decayed_srtt() > initial_srtt);
    }

    #[test]
    fn connection_closed_is_more_specific_than_no_connections() {
        assert!(
            ErrorRank::from(&NetError::ConnectionClosed)
                > ErrorRank::from(&NetError::NoConnections)
        );
        assert!(NetError::ConnectionClosed.is_connection_closed());
    }

    #[derive(Clone)]
    struct ConnectionClosedProvider {
        inner: MockProvider,
        closed_ip: IpAddr,
    }

    impl ConnectionProvider for ConnectionClosedProvider {
        type FutureConn = <MockProvider as ConnectionProvider>::FutureConn;
        type RuntimeProvider = MockProvider;

        fn new_connection(
            &self,
            ip: IpAddr,
            config: &ConnectionConfig,
            cx: &NetworkContext,
        ) -> Result<Self::FutureConn, NetError> {
            if ip == self.closed_ip {
                return Ok(Box::pin(future::ready(Err(NetError::ConnectionClosed))));
            }

            self.inner.new_connection(ip, config, cx)
        }

        fn runtime_provider(&self) -> &Self::RuntimeProvider {
            &self.inner
        }
    }

    /// Regression test: when a server times out, its server-level SRTT should be penalized
    /// so that it gets deprioritized in future pool ordering.
    #[tokio::test]
    async fn test_timeout_penalizes_server_srtt() {
        subscribe();

        let timeout_ip = Ipv4Addr::new(10, 0, 0, 1);
        let good_ip = Ipv4Addr::new(10, 0, 0, 2);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses =
            vec![MockResponse::new(good_ip, &query_name, RecordType::A).a(&query_name, good_ip)];
        let handler = MockNetworkHandler::new(responses);
        let mock_provider = MockProvider::new(handler);
        let provider = TimeoutProvider::new(mock_provider, vec![timeout_ip.into()]);

        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let ns_timeout = Arc::new(NameServer::new(
            [].into_iter(),
            NameServerConfig::udp(timeout_ip.into()),
            &opts,
            provider.clone(),
        ));
        let ns_good = Arc::new(NameServer::new(
            [].into_iter(),
            NameServerConfig::udp(good_ip.into()),
            &opts,
            provider.clone(),
        ));

        let initial_srtt_timeout = ns_timeout.decayed_srtt();

        let pool = NameServerPool::from_nameservers(
            vec![ns_timeout.clone(), ns_good.clone()],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        // Perform a lookup - the first server will timeout, second will succeed.
        let _response = pool
            .lookup(
                Query::new(query_name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await
            .expect("lookup should succeed via second server");

        // The timeout server's SRTT should have been penalized (increased).
        assert!(
            ns_timeout.decayed_srtt() > initial_srtt_timeout,
            "timeout server SRTT should increase after failure: {} should be > {}",
            ns_timeout.decayed_srtt(),
            initial_srtt_timeout,
        );

        // The good server's SRTT should not have been penalized.
        // It may have changed slightly due to recording a successful RTT, but should
        // not have jumped to the failure penalty value.
        let failure_penalty = 5_000_000.0_f64; // SRTT failure penalty
        assert!(
            ns_good.decayed_srtt() < failure_penalty,
            "good server SRTT should not be penalized: {}",
            ns_good.decayed_srtt(),
        );
    }

    /// TCP connect failures surface from `connected_mut_client`, not
    /// `send_inner`'s send-error arm, so they need a separate test.
    #[tokio::test]
    async fn test_connect_failure_penalizes_server_srtt() {
        subscribe();

        let dead_ip = IpAddr::from([10, 0, 0, 1]);
        let query_name = Name::from_str("example.com.").unwrap();

        let mock_provider = MockProvider::new(MockNetworkHandler::new(Vec::new()));
        let provider =
            SlowTimeoutProvider::new(mock_provider, vec![dead_ip], Duration::from_millis(1));

        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let ns = Arc::new(NameServer::new(
            [].into_iter(),
            NameServerConfig::tcp(dead_ip),
            &opts,
            provider.clone(),
        ));
        let initial_srtt = ns.decayed_srtt();

        let pool = NameServerPool::from_nameservers(
            vec![ns.clone()],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let result = pool
            .lookup(
                Query::new(query_name, RecordType::A),
                DnsRequestOptions::default(),
            )
            .await;
        assert!(result.is_err(), "lookup should fail: no reachable server");

        assert!(
            ns.decayed_srtt() > initial_srtt,
            "connection failure should penalize server SRTT: {} should be > {}",
            ns.decayed_srtt(),
            initial_srtt,
        );
    }

    /// A [`RuntimeProvider`] wrapper that returns `io::ErrorKind::TimedOut` from `connect_udp`
    /// for a specified set of server IPs, simulating a connection-level timeout. All other
    /// IPs are delegated to the inner provider.
    #[derive(Clone)]
    struct TimeoutProvider {
        inner: MockProvider,
        timeout_ips: Arc<HashSet<IpAddr>>,
    }

    impl TimeoutProvider {
        fn new(inner: MockProvider, timeout_ips: Vec<IpAddr>) -> Self {
            Self {
                inner,
                timeout_ips: Arc::new(timeout_ips.into_iter().collect()),
            }
        }
    }

    impl RuntimeProvider for TimeoutProvider {
        type Handle = TokioHandle;
        type Timer = TokioTime;
        type Udp = MockUdpSocket;
        type Tcp = MockTcpStream;

        fn create_handle(&self) -> Self::Handle {
            self.inner.create_handle()
        }

        fn connect_tcp(
            &self,
            server_addr: SocketAddr,
            bind_addr: Option<SocketAddr>,
            timeout: Option<Duration>,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Tcp, io::Error>> + Send>> {
            if self.timeout_ips.contains(&server_addr.ip()) {
                Box::pin(future::ready(Err(io::Error::from(io::ErrorKind::TimedOut))))
            } else {
                self.inner.connect_tcp(server_addr, bind_addr, timeout)
            }
        }

        fn connect_udp(
            &self,
            local_addr: SocketAddr,
            server_addr: SocketAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Udp, io::Error>> + Send>> {
            if self.timeout_ips.contains(&server_addr.ip()) {
                Box::pin(future::ready(Err(io::Error::from(io::ErrorKind::TimedOut))))
            } else {
                self.inner.connect_udp(local_addr, server_addr)
            }
        }
    }

    /// Regression test: an unreachable server racing in parallel must be penalized.
    ///
    /// When `num_concurrent_reqs >= 2`, multiple servers are queried in parallel
    /// via `FuturesUnordered`. If a reachable server responds first, the
    /// unreachable server's future is dropped (cancelled). Before the fix, this
    /// meant `record_failure()` was never called for the unreachable server,
    /// leaving its SRTT unchanged so it would be retried on every subsequent
    /// query.
    #[tokio::test]
    async fn test_cancelled_parallel_server_is_penalized() {
        subscribe();

        let unreachable_ip = Ipv4Addr::new(10, 0, 0, 1);
        let good_ip = Ipv4Addr::new(10, 0, 0, 2);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses =
            vec![MockResponse::new(good_ip, &query_name, RecordType::A).a(&query_name, good_ip)];
        let handler = MockNetworkHandler::new(responses);
        let mock_provider = MockProvider::new(handler);
        let provider = PendingProvider::new(mock_provider, vec![unreachable_ip.into()]);

        let opts = ResolverOpts {
            // Both servers are queried in parallel — the key condition for this bug.
            num_concurrent_reqs: 2,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let ns_unreachable = Arc::new(NameServer::new(
            [].into_iter(),
            NameServerConfig::udp(unreachable_ip.into()),
            &opts,
            provider.clone(),
        ));
        let ns_good = Arc::new(NameServer::new(
            [].into_iter(),
            NameServerConfig::udp(good_ip.into()),
            &opts,
            provider.clone(),
        ));

        let initial_srtt = ns_unreachable.decayed_srtt();

        let pool = NameServerPool::from_nameservers(
            vec![ns_unreachable.clone(), ns_good.clone()],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        // The good server wins the race; the unreachable server's future is cancelled.
        let _response = pool
            .lookup(
                Query::new(query_name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await
            .expect("lookup should succeed via good server");

        // The unreachable server's SRTT must have increased despite its future
        // being cancelled (not completing with an error).
        assert!(
            ns_unreachable.decayed_srtt() > initial_srtt,
            "unreachable server SRTT should increase after being cancelled: {} should be > {}",
            ns_unreachable.decayed_srtt(),
            initial_srtt,
        );

        // The good server should not have been penalized.
        let failure_penalty = 5_000_000.0_f64;
        assert!(
            ns_good.decayed_srtt() < failure_penalty,
            "good server SRTT should not be penalized: {}",
            ns_good.decayed_srtt(),
        );
    }

    /// A [`RuntimeProvider`] wrapper where specified IPs never complete their
    /// connection — the future stays pending forever. This simulates an
    /// unreachable server (SYN sent, no SYN-ACK) where the OS TCP handshake
    /// hasn't timed out yet.
    #[derive(Clone)]
    struct PendingProvider {
        inner: MockProvider,
        pending_ips: Arc<HashSet<IpAddr>>,
    }

    impl PendingProvider {
        fn new(inner: MockProvider, pending_ips: Vec<IpAddr>) -> Self {
            Self {
                inner,
                pending_ips: Arc::new(pending_ips.into_iter().collect()),
            }
        }
    }

    impl RuntimeProvider for PendingProvider {
        type Handle = TokioHandle;
        type Timer = TokioTime;
        type Udp = MockUdpSocket;
        type Tcp = MockTcpStream;

        fn create_handle(&self) -> Self::Handle {
            self.inner.create_handle()
        }

        fn connect_tcp(
            &self,
            server_addr: SocketAddr,
            bind_addr: Option<SocketAddr>,
            timeout: Option<Duration>,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Tcp, io::Error>> + Send>> {
            if self.pending_ips.contains(&server_addr.ip()) {
                Box::pin(future::pending())
            } else {
                self.inner.connect_tcp(server_addr, bind_addr, timeout)
            }
        }

        fn connect_udp(
            &self,
            local_addr: SocketAddr,
            server_addr: SocketAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Udp, io::Error>> + Send>> {
            if self.pending_ips.contains(&server_addr.ip()) {
                Box::pin(future::pending())
            } else {
                self.inner.connect_udp(local_addr, server_addr)
            }
        }
    }

    /// Regression test: when the top-ranked servers are unreachable and block for the
    /// connect timeout duration, the pool must still have enough deadline budget remaining
    /// to try additional servers.
    ///
    /// With `connect_timeout` defaulting to 2s, a batch of slow-to-fail servers consumes
    /// at most 2s of the 5s deadline, leaving 3s for the remaining servers.
    #[tokio::test]
    async fn test_connect_timeout_leaves_budget_for_remaining_servers() {
        subscribe();

        let slow_ip_1 = Ipv4Addr::new(10, 0, 0, 1);
        let slow_ip_2 = Ipv4Addr::new(10, 0, 0, 2);
        let good_ip = Ipv4Addr::new(10, 0, 0, 3);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses =
            vec![MockResponse::new(good_ip, &query_name, RecordType::A).a(&query_name, good_ip)];
        let handler = MockNetworkHandler::new(responses);
        let mock_provider = MockProvider::new(handler);

        // The slow IPs will delay for 1.5s before returning TimedOut.
        // With num_concurrent_reqs=2, both slow servers are tried in the first batch.
        // With connect_timeout = 2s (default) and pool deadline = 5s,
        // the slow servers consume ~1.5s, leaving ~3.5s for the good server.
        let provider = SlowTimeoutProvider::new(
            mock_provider,
            vec![slow_ip_1.into(), slow_ip_2.into()],
            Duration::from_millis(1500),
        );

        let opts = ResolverOpts {
            num_concurrent_reqs: 2,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let pool = NameServerPool::from_nameservers(
            vec![
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp(slow_ip_1.into()),
                    &opts,
                    provider.clone(),
                )),
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp(slow_ip_2.into()),
                    &opts,
                    provider.clone(),
                )),
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp(good_ip.into()),
                    &opts,
                    provider.clone(),
                )),
            ],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let start = Instant::now();
        let response = pool
            .lookup(
                Query::new(query_name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await
            .expect("pool should fall through slow servers and reach the good server");

        let elapsed = start.elapsed();

        assert!(
            !response.answers.is_empty(),
            "expected A record in response"
        );

        // The lookup should complete well within the 5s deadline.
        // It should take ~1.5s (slow batch) + a small amount for the good server.
        assert!(
            elapsed < Duration::from_secs(4),
            "lookup took {elapsed:?}, which suggests the pool didn't fall through in time"
        );
    }

    /// A [`RuntimeProvider`] wrapper where specified IPs delay for a configured duration
    /// before returning `io::ErrorKind::TimedOut`. This simulates a SYN-drop scenario
    /// where the TCP connect blocks until the connect timeout fires.
    #[derive(Clone)]
    struct SlowTimeoutProvider {
        inner: MockProvider,
        slow_ips: Arc<HashSet<IpAddr>>,
        delay: Duration,
    }

    impl SlowTimeoutProvider {
        fn new(inner: MockProvider, slow_ips: Vec<IpAddr>, delay: Duration) -> Self {
            Self {
                inner,
                slow_ips: Arc::new(slow_ips.into_iter().collect()),
                delay,
            }
        }
    }

    impl RuntimeProvider for SlowTimeoutProvider {
        type Handle = TokioHandle;
        type Timer = TokioTime;
        type Udp = MockUdpSocket;
        type Tcp = MockTcpStream;

        fn create_handle(&self) -> Self::Handle {
            self.inner.create_handle()
        }

        fn connect_tcp(
            &self,
            server_addr: SocketAddr,
            bind_addr: Option<SocketAddr>,
            timeout: Option<Duration>,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Tcp, io::Error>> + Send>> {
            if self.slow_ips.contains(&server_addr.ip()) {
                let delay = self.delay;
                Box::pin(async move {
                    tokio::time::sleep(delay).await;
                    Err(io::Error::from(io::ErrorKind::TimedOut))
                })
            } else {
                self.inner.connect_tcp(server_addr, bind_addr, timeout)
            }
        }

        fn connect_udp(
            &self,
            local_addr: SocketAddr,
            server_addr: SocketAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Udp, io::Error>> + Send>> {
            if self.slow_ips.contains(&server_addr.ip()) {
                let delay = self.delay;
                Box::pin(async move {
                    tokio::time::sleep(delay).await;
                    Err(io::Error::from(io::ErrorKind::TimedOut))
                })
            } else {
                self.inner.connect_udp(local_addr, server_addr)
            }
        }
    }

    /// Regression test: `sort_servers_by_query_statistics` must not panic when
    /// SRTT values are concurrently modified.
    ///
    /// `record()` and `record_failure()` can modify a server's SRTT while
    /// another thread sorts the server list. With `sort_by`, the comparator
    /// re-evaluates `decayed_srtt()` on every comparison, observing values
    /// that change between calls and violating the total-order invariant.
    /// The fix uses `sort_by_cached_key`, which evaluates each key exactly
    /// once before sorting.
    #[test]
    fn test_sort_by_decayed_srtt_does_not_panic() {
        let opts = ResolverOpts::default();
        let mock_provider = MockProvider::new(MockNetworkHandler::new(vec![]));

        let mut servers = (1..=50)
            .map(|i| {
                let ns = Arc::new(NameServer::new(
                    [],
                    NameServerConfig::udp(IpAddr::from([10, 0, 0, i])),
                    &opts,
                    mock_provider.clone(),
                ));
                // Activate the time-based decay path by recording a failure,
                // which sets `last_update` to `Some(now)`.
                ns.test_record_failure();
                ns
            })
            .collect::<Vec<_>>();

        // Spawn a thread that continuously modifies SRTT values, simulating
        // concurrent queries completing on other threads.
        let servers_writer = servers.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_writer = stop.clone();
        let writer = thread::spawn(move || {
            while !stop_writer.load(Ordering::Relaxed) {
                for s in &servers_writer {
                    s.test_record_failure();
                }
            }
        });

        // Ensure the writer thread stops even if the test panics.
        struct StopGuard(Arc<AtomicBool>);
        impl Drop for StopGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _guard = StopGuard(stop.clone());

        // Call the production sort function many times while the writer
        // thread concurrently modifies SRTT values. With sort_by_cached_key
        // this is safe. With sort_by, the concurrent modifications cause
        // inconsistent comparisons that panic the sort.
        for _ in 0..100_000 {
            sort_servers_by_query_statistics(&mut servers);
        }

        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
    }

    #[tokio::test]
    async fn test_pool_foreign_class_records() {
        subscribe();

        struct TestCase {
            name: &'static str,
            section: ForeignSection,
            class: Option<DNSClass>,
            expect_err: bool,
        }

        let cases = [
            TestCase {
                name: "foreign class CH in answers is rejected",
                section: ForeignSection::Answer,
                class: Some(DNSClass::CH),
                expect_err: true,
            },
            TestCase {
                name: "foreign class CH in authorities is rejected",
                section: ForeignSection::Authority,
                class: Some(DNSClass::CH),
                expect_err: true,
            },
            TestCase {
                name: "foreign class HS in additionals is rejected",
                section: ForeignSection::Additional,
                class: Some(DNSClass::HS),
                expect_err: true,
            },
            TestCase {
                name: "clean IN-only response passes through",
                section: ForeignSection::None,
                class: None,
                expect_err: false,
            },
        ];

        for case in cases {
            let result = run_foreign_class_lookup(case.section, case.class).await;
            match (case.expect_err, result) {
                (true, Err(NetError::ForeignClassRecord { record_class, .. })) => {
                    assert_eq!(
                        Some(record_class),
                        case.class,
                        "{}: unexpected record_class",
                        case.name
                    );
                }
                (true, other) => {
                    panic!(
                        "{}: expected ForeignClassRecord error, got {other:?}",
                        case.name
                    )
                }
                (false, Ok(response)) => assert!(
                    !response.answers.is_empty(),
                    "{}: expected non-empty answer",
                    case.name
                ),
                (false, Err(e)) => panic!("{}: expected success, got error {e:?}", case.name),
            }
        }
    }

    async fn run_foreign_class_lookup(
        section: ForeignSection,
        class: Option<DNSClass>,
    ) -> Result<DnsResponse, NetError> {
        let server_ip = Ipv4Addr::new(10, 0, 0, 1);
        let query_name = Name::from_str("example.com.")?;
        let target_name = query_name.clone();

        let mut response =
            MockResponse::new(server_ip, &query_name, RecordType::A).a(&query_name, server_ip);
        if let Some(class) = class {
            let mut record =
                Record::from_rdata(target_name.clone(), 300, RData::A(A([6, 6, 6, 6].into())));
            record.dns_class = class;
            match section {
                ForeignSection::Answer => {
                    response.message.add_answer(record);
                }
                ForeignSection::Authority => {
                    response.message.add_authority(record);
                }
                ForeignSection::Additional => {
                    response.message.add_additional(record);
                }
                ForeignSection::None => {}
            }
        }
        let handler = MockNetworkHandler::new(vec![response]);

        let pool = NameServerPool::from_nameservers(
            vec![Arc::new(NameServer::new(
                [].into_iter(),
                NameServerConfig::udp(server_ip.into()),
                &ResolverOpts::default(),
                MockProvider::new(handler),
            ))],
            Arc::new(PoolContext::new(
                ResolverOpts::default(),
                NetworkContext::new(NetworkConfig::default())?,
            )),
        );

        pool.lookup(
            Query::new(query_name, RecordType::A),
            DnsRequestOptions::default(),
        )
        .await
    }

    #[derive(Clone, Copy)]
    enum ForeignSection {
        Answer,
        Authority,
        Additional,
        None,
    }

    /// When a TCP-only server returns a truncated response, the pool should
    /// return `NetError::Truncated` rather than retrying indefinitely.
    ///
    /// The first attempt sees truncation with `disable_udp = false` and sets
    /// `disable_udp = true` for a retry. The second attempt sees truncation
    /// with `disable_udp = true` and returns the error immediately.
    #[tokio::test]
    async fn test_truncated_tcp_only_no_infinite_retry() {
        subscribe();

        let server_ip = Ipv4Addr::new(10, 0, 0, 1);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses = vec![
            MockResponse::new(server_ip, &query_name, RecordType::A)
                .a(&query_name, server_ip)
                .with_tc(true),
        ];
        let handler = MockNetworkHandler::new(responses);
        let provider = MockProvider::new(handler);

        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let pool = NameServerPool::from_nameservers(
            vec![Arc::new(NameServer::new(
                [].into_iter(),
                NameServerConfig::tcp(server_ip.into()),
                &opts,
                provider.clone(),
            ))],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let result = pool
            .lookup(
                Query::new(query_name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await;

        assert!(
            matches!(result, Err(NetError::Truncated)),
            "expected Truncated error, got: {result:?}"
        );

        // The server should have been queried at most twice: once to discover
        // truncation and once more after disabling UDP (which is a no-op for
        // a TCP-only server, but triggers the truncation-after-retry path).
        let queries = provider.queries(&server_ip.into());
        assert!(
            queries.len() <= 2,
            "TCP-only server should not be retried more than once, got {} queries",
            queries.len()
        );
    }

    /// When a UDP+TCP server returns truncated on UDP, the pool retries over
    /// TCP. If TCP also returns truncated, the pool should return
    /// `NetError::Truncated` instead of retrying again.
    #[tokio::test]
    async fn test_truncated_udp_then_tcp_no_infinite_retry() {
        subscribe();

        let server_ip = Ipv4Addr::new(10, 0, 0, 1);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses = vec![
            MockResponse::new(server_ip, &query_name, RecordType::A)
                .a(&query_name, server_ip)
                .with_tc(true),
        ];
        let handler = MockNetworkHandler::new(responses);
        let provider = MockProvider::new(handler);

        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let pool = NameServerPool::from_nameservers(
            vec![Arc::new(NameServer::new(
                [].into_iter(),
                NameServerConfig::udp_and_tcp(server_ip.into()),
                &opts,
                provider.clone(),
            ))],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let result = pool
            .lookup(
                Query::new(query_name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await;

        assert!(
            matches!(result, Err(NetError::Truncated)),
            "expected Truncated error, got: {result:?}"
        );

        // Exactly 2 queries: one over UDP (truncated), one over TCP (truncated).
        let queries = provider.queries(&server_ip.into());
        assert!(
            queries.len() <= 2,
            "server should not be retried more than once after TCP truncation, got {} queries",
            queries.len()
        );
    }

    /// A late truncated UDP response must not abort a concurrent TCP retry.
    #[tokio::test]
    async fn test_truncated_concurrent_servers_retry_over_tcp() {
        subscribe();

        let server1_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server2_ip = Ipv4Addr::new(10, 0, 0, 2);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses = vec![
            MockResponse::new(server1_ip, &query_name, RecordType::A).a(&query_name, server1_ip),
            MockResponse::new(server2_ip, &query_name, RecordType::A).a(&query_name, server2_ip),
        ];
        let handler = MockNetworkHandler::new(responses).with_mutation(Box::new(
            |_destination: IpAddr, protocol: Protocol, msg: &mut Message| {
                if protocol == Protocol::Udp {
                    msg.metadata.truncation = true;
                }
            },
        ));
        let provider = MockProvider::new(handler);

        let opts = ResolverOpts {
            num_concurrent_reqs: 2,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let pool = NameServerPool::from_nameservers(
            vec![
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp_and_tcp(server1_ip.into()),
                    &opts,
                    provider.clone(),
                )),
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp_and_tcp(server2_ip.into()),
                    &opts,
                    provider.clone(),
                )),
            ],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let response = pool
            .lookup(
                Query::new(query_name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await
            .expect("lookup should succeed over TCP");

        assert!(!response.truncation);
        assert_eq!(response.answers.len(), 1);
    }

    /// With multiple servers all returning truncated, the pool should give up
    /// after the first server's TCP retry returns truncated, not cycle through
    /// all servers repeatedly.
    #[tokio::test]
    async fn test_truncated_multiple_servers_no_retry_storm() {
        subscribe();

        let server1_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server2_ip = Ipv4Addr::new(10, 0, 0, 2);
        let query_name = Name::from_str("example.com.").unwrap();

        let responses = vec![
            MockResponse::new(server1_ip, &query_name, RecordType::A)
                .a(&query_name, server1_ip)
                .with_tc(true),
            MockResponse::new(server2_ip, &query_name, RecordType::A)
                .a(&query_name, server2_ip)
                .with_tc(true),
        ];
        let handler = MockNetworkHandler::new(responses);
        let provider = MockProvider::new(handler);

        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        let pool = NameServerPool::from_nameservers(
            vec![
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp_and_tcp(server1_ip.into()),
                    &opts,
                    provider.clone(),
                )),
                Arc::new(NameServer::new(
                    [].into_iter(),
                    NameServerConfig::udp_and_tcp(server2_ip.into()),
                    &opts,
                    provider.clone(),
                )),
            ],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let result = pool
            .lookup(
                Query::new(query_name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await;

        assert!(
            matches!(result, Err(NetError::Truncated)),
            "expected Truncated error, got: {result:?}"
        );

        let total_queries =
            provider.queries(&server1_ip.into()).len() + provider.queries(&server2_ip.into()).len();
        assert!(
            total_queries <= 3,
            "total queries across all servers should be bounded, got {total_queries}"
        );
    }

    /// When two tasks make the same query and get deduplicated into a SharedLookup, and the second
    /// task finishes the lookup, the `active_requests` entry should be deleted immediately.
    /// Otherwise, a retry from that second task would get the same result without actually
    /// retrying, which could turn into an infinite loop. Additionally, when the first task wakes up
    /// again, it shouldn't remove a newer `active_requests` entry under the same key.
    #[tokio::test]
    async fn test_finished_shared_lookup_is_not_reused() {
        subscribe();

        let server_v4 = Ipv4Addr::new(10, 0, 0, 1);
        let server_ip = IpAddr::from(server_v4);
        let query_name = Name::from_str("example.com.").unwrap();
        let handler = MockNetworkHandler::new(vec![
            MockResponse::new(server_v4, &query_name, RecordType::A).a(&query_name, server_v4),
        ]);
        // Delay the bind so lookups remain in flight after their first poll.
        let provider =
            DelayedBindProvider::new(MockProvider::new(handler), Duration::from_millis(10));

        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };
        let pool = NameServerPool::from_nameservers(
            vec![Arc::new(NameServer::new(
                [].into_iter(),
                NameServerConfig::udp(server_ip),
                &opts,
                provider,
            ))],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let query = Query::new(query_name, RecordType::A);
        let mut creator = Box::pin(pool.lookup(query.clone(), DnsRequestOptions::default()));
        assert!(futures_util::poll!(creator.as_mut()).is_pending());
        assert_eq!(pool.active_requests.lock().len(), 1);

        let response = pool
            .lookup(query.clone(), DnsRequestOptions::default())
            .await;
        assert!(response.is_ok(), "lookup failed: {response:?}");

        assert!(
            pool.active_requests.lock().is_empty(),
            "finished shared lookup left in active_requests"
        );

        let mut next = Box::pin(pool.lookup(query, DnsRequestOptions::default()));
        assert!(futures_util::poll!(next.as_mut()).is_pending());
        drop(creator);
        assert_eq!(
            pool.active_requests.lock().len(),
            1,
            "finished creator removed a newer shared lookup"
        );
        drop(next);
        assert!(pool.active_requests.lock().is_empty());
    }

    /// A burst of identical queries against a server that answers `Busy` must not spin in
    /// `RetryDnsHandle`: once a waiter finishes the shared lookup, a resend has to start a new
    /// lookup that backs off, rather than receive the finished `Busy` result again.
    #[tokio::test(start_paused = true)]
    async fn test_busy_shared_lookup_retry_does_not_spin() {
        subscribe();

        let server_ip = IpAddr::from([10, 0, 0, 1]);
        let provider = BusyProvider {
            inner: MockProvider::new(MockNetworkHandler::new(Vec::new())),
            busy_sends: 7,
            sends: Arc::new(AtomicUsize::new(0)),
        };
        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };
        let pool = NameServerPool::from_nameservers(
            vec![Arc::new(NameServer::new(
                [].into_iter(),
                NameServerConfig::tcp(server_ip),
                &opts,
                provider.clone(),
            ))],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
        );

        let query = Query::new(Name::from_str("example.com.").unwrap(), RecordType::A);
        let mut creator = Box::pin(pool.lookup(query.clone(), DnsRequestOptions::default()));
        assert!(futures_util::poll!(creator.as_mut()).is_pending());

        let resends = Arc::new(AtomicUsize::new(0));
        let waiter = RetryDnsHandle::new(
            SpinGuard {
                pool: pool.clone(),
                resends: resends.clone(),
            },
            2,
        );
        let response = waiter.lookup(query, DnsRequestOptions::default()).await;
        assert!(response.is_ok(), "lookup failed: {response:?}");
        assert_eq!(resends.load(Ordering::SeqCst), 2);
        assert_eq!(provider.sends.load(Ordering::SeqCst), 8);

        drop(creator);
        assert!(pool.active_requests.lock().is_empty());
    }

    #[derive(Clone)]
    struct SpinGuard {
        pool: NameServerPool<BusyProvider>,
        resends: Arc<AtomicUsize>,
    }

    impl DnsHandle for SpinGuard {
        type Runtime = MockProvider;

        fn send(
            &self,
            request: DnsRequest,
        ) -> impl Future<Output = Result<DnsResponse, NetError>> + Send {
            let sends = self.resends.fetch_add(1, Ordering::SeqCst) + 1;
            assert!(
                sends <= 16,
                "RetryDnsHandle is spinning on a finished lookup"
            );
            self.pool.send(request)
        }
    }

    #[derive(Clone)]
    struct BusyProvider {
        inner: MockProvider,
        busy_sends: usize,
        sends: Arc<AtomicUsize>,
    }

    impl ConnectionProvider for BusyProvider {
        type FutureConn = future::Ready<Result<Arc<dyn DnsRequestSender>, NetError>>;
        type RuntimeProvider = MockProvider;

        fn new_connection(
            &self,
            _ip: IpAddr,
            _config: &ConnectionConfig,
            _cx: &NetworkContext,
        ) -> Result<Self::FutureConn, NetError> {
            Ok(future::ready(Ok(Arc::new(HandleSender::new(
                BusyConnection {
                    busy_sends: self.busy_sends,
                    sends: self.sends.clone(),
                },
            )))))
        }

        fn runtime_provider(&self) -> &Self::RuntimeProvider {
            &self.inner
        }
    }

    #[derive(Clone)]
    struct BusyConnection {
        busy_sends: usize,
        sends: Arc<AtomicUsize>,
    }

    impl DnsHandle for BusyConnection {
        type Runtime = MockProvider;

        fn send(
            &self,
            request: DnsRequest,
        ) -> impl Future<Output = Result<DnsResponse, NetError>> + Send {
            let busy = self.sends.fetch_add(1, Ordering::SeqCst) < self.busy_sends;
            future::ready(if busy {
                Err(NetError::Busy)
            } else {
                let mut response = Message::response(request.id, request.op_code);
                response.add_queries(request.queries.clone());
                if let Some(query) = request.queries.first() {
                    response.add_answer(Record::from_rdata(
                        query.name.clone(),
                        0,
                        RData::A(A::new(10, 0, 0, 1)),
                    ));
                }
                DnsResponse::from_message(response).map_err(Into::into)
            })
        }
    }

    #[tokio::test]
    async fn test_truncated_preserves_prior_higher_ranked_error() {
        subscribe();

        let servfail_ip = IpAddr::from([10, 0, 0, 1]);
        let trunc_ip = IpAddr::from([10, 0, 0, 2]);
        let query_name = Name::from_str("example.com.").unwrap();
        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        for with_tcp in [false, true] {
            let handler = MockNetworkHandler::new(vec![
                MockResponse::new(servfail_ip, &query_name, RecordType::A)
                    .with_response_code(ResponseCode::ServFail),
                MockResponse::new(trunc_ip, &query_name, RecordType::A)
                    .a(&query_name, Ipv4Addr::new(10, 0, 0, 2))
                    .with_tc(true),
            ]);
            let provider = MockProvider::new(handler);
            let trunc_cfg = if with_tcp {
                NameServerConfig::udp_and_tcp(trunc_ip)
            } else {
                NameServerConfig::udp(trunc_ip)
            };
            let pool = NameServerPool::from_config(
                [NameServerConfig::udp(servfail_ip), trunc_cfg],
                Arc::new(PoolContext::new(
                    opts.clone(),
                    NetworkContext::new(NetworkConfig::default()).unwrap(),
                )),
                provider.clone(),
            );

            let err = pool
                .lookup(
                    Query::new(query_name.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail))
                ),
                "with_tcp={with_tcp}: got {err:?}"
            );
            assert_eq!(
                provider.queries(&trunc_ip).len(),
                if with_tcp { 2 } else { 1 }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_pool_deadline_checks_exhaustion_first() {
        subscribe();

        let ips = [
            IpAddr::from([10, 0, 0, 1]),
            IpAddr::from([10, 0, 0, 2]),
            IpAddr::from([10, 0, 0, 3]),
        ];
        let query_name = Name::from_str("example.com.").unwrap();
        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };

        // Two 60ms servers each finish under the 100ms timeout, but exceed the pool
        // deadline combined: return ServFail if exhausted, Timeout if a 3rd remains.
        for count in [2, 3] {
            let responses = ips
                .iter()
                .map(|&ip| {
                    MockResponse::new(ip, &query_name, RecordType::A)
                        .with_response_code(ResponseCode::ServFail)
                })
                .collect();
            let provider = MockProvider::new(MockNetworkHandler::new(responses));
            let pool = NameServerPool::from_config(
                ips[..count].iter().copied().map(NameServerConfig::udp),
                Arc::new(PoolContext::new(
                    opts.clone(),
                    NetworkContext::new(NetworkConfig {
                        timeout: Duration::from_millis(100),
                        ..NetworkConfig::default()
                    })
                    .unwrap(),
                )),
                DelayedBindProvider::new(provider.clone(), Duration::from_millis(60)),
            );

            let err = pool
                .lookup(
                    Query::new(query_name.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .await
                .unwrap_err();
            if count == 3 {
                assert!(matches!(err, NetError::Timeout), "got {err:?}");
                assert!(provider.queries(&ips[2]).is_empty());
            } else {
                assert!(
                    matches!(
                        err,
                        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail))
                    ),
                    "got {err:?}"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_busy_udp_only_filtered_after_disable_udp() {
        subscribe();

        let provider = crate::name_server::mock_provider::MockProvider::default();
        provider
            .send_outcomes
            .lock()
            .extend([Some(NetError::Busy), Some(NetError::Truncated)]);
        let opts = ResolverOpts {
            num_concurrent_reqs: 1,
            server_ordering_strategy: ServerOrderingStrategy::UserProvidedOrder,
            ..ResolverOpts::default()
        };
        let pool = NameServerPool::from_config(
            [
                NameServerConfig::udp([10, 0, 0, 1].into()),
                NameServerConfig::udp([10, 0, 0, 2].into()),
            ],
            Arc::new(PoolContext::new(
                opts,
                NetworkContext::new(NetworkConfig::default()).unwrap(),
            )),
            provider.clone(),
        );

        let start = Instant::now();
        let err = pool
            .lookup(
                Query::new(Name::from_str("example.com.").unwrap(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, NetError::Truncated), "got {err:?}");
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(provider.new_connection_calls().len(), 2);
    }
}

// Copyright 2015-2022 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! Blocklist resolver related types

#![cfg(feature = "blocklist")]

use std::{
    collections::HashSet,
    fs::File,
    hash::{BuildHasher, RandomState},
    io::{self, Read},
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, Instant},
};

use anyhow::Context;
use serde::Deserialize;
use tracing::{info, trace, warn};

#[cfg(feature = "metrics")]
use crate::metrics::blocklist::BlocklistMetrics;
#[cfg(feature = "__dnssec")]
use crate::{dnssec::NxProofKind, zone_handler::Nsec3QueryInfo};
use crate::{
    proto::{
        op::Query,
        rr::{
            LowerName, Name, RData, Record, RecordType, TSigResponseContext,
            rdata::{A, AAAA, TXT},
        },
    },
    resolver::lookup::Lookup,
    server::Request,
    store::rooted,
    zone_handler::{
        AuthLookup, AxfrPolicy, LookupControlFlow, LookupError, LookupOptions, ZoneHandler,
        ZoneTransfer, ZoneType,
    },
};

// TODO:
//  * Add query-type specific results for non-address queries
//  * Add support for per-blocklist sinkhole IPs, block messages, actions
//  * Add support for an exclusion list: allow the user to configure a list of patterns that
//    will never be insert into the in-memory blocklist (such as their own domain)
//  * Add support for regex matching

/// A conditional zone handler that will resolve queries against one or more block lists and return
/// a forged response.  The typical use case will be to use this in a chained configuration before a
/// forwarding or recursive resolver in order to pre-emptively block queries for hosts that are on a
/// block list. Refer to tests/test-data/test_configs/chained_blocklist.toml for an example of this
/// configuration.
///
/// The blocklist zone handler also supports the consult interface, which allows a zone handler to
/// review a query/response that has been processed by another zone handler, and, optionally,
/// overwrite that response before returning it to the requestor.  There is an example of this
/// configuration in tests/test-data/test_configs/example_consulting_blocklist.toml.  The main
/// intended use of this feature is to allow log-only configurations, to allow administrators to see
/// if blocklist domains are being queried.  While this can be configured to overwrite responses, it
/// is not recommended to do so - it is both more efficient, and more secure, to allow the blocklist
/// to drop queries pre-emptively, as in the first example.
///
/// By default, block list entries are stored in memory as domain names.  For large block lists,
/// the bloom_filter option can be set to store a 64-bit hash of each entry instead, with a Bloom
/// filter in front of the hashes.  This uses about 10 bytes per entry instead of nearly 200, and
/// makes lookups faster, especially for names that are not on the block list.  Matching works the
/// same way in both modes.  There is an example of this configuration in
/// tests/test-data/test_configs/chained_blocklist.toml.
pub struct BlocklistZoneHandler {
    origin: LowerName,
    store: BlocklistStore,
    wildcard_match: bool,
    min_wildcard_depth: u8,
    sinkhole_ipv4: Ipv4Addr,
    sinkhole_ipv6: Ipv6Addr,
    ttl: u32,
    block_message: Option<TXT>,
    consult_action: BlocklistConsultAction,
    log_clients: bool,
    #[cfg(feature = "metrics")]
    metrics: BlocklistMetrics,
}

impl BlocklistZoneHandler {
    /// Read the ZoneHandler for the origin from the specified configuration
    pub fn try_from_config(
        origin: Name,
        config: BlocklistConfig,
        base_dir: Option<&Path>,
    ) -> anyhow::Result<Self> {
        info!("loading blocklist config: {origin}");

        let mut handler = Self {
            origin: origin.into(),
            store: if config.bloom_filter {
                BlocklistStore::Hashed(HashedBlocklist::default())
            } else {
                BlocklistStore::Names(HashSet::new())
            },
            wildcard_match: config.wildcard_match,
            min_wildcard_depth: config.min_wildcard_depth,
            sinkhole_ipv4: config.sinkhole_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED),
            sinkhole_ipv6: config.sinkhole_ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED),
            ttl: config.ttl,
            block_message: match config.block_message {
                Some(msg) => Some(
                    TXT::new([msg.into_boxed_str()].into_iter())
                        .context("unable to create TXT record from block message")?,
                ),
                None => None,
            },
            consult_action: config.consult_action,
            log_clients: config.log_clients,
            #[cfg(feature = "metrics")]
            metrics: BlocklistMetrics::new(),
        };

        // Load block lists into the block table cache for this zone handler.
        for bl in &config.lists {
            info!("adding blocklist {}", bl.display());
            let bl = rooted(bl, base_dir);
            let file = File::open(&bl)
                .with_context(|| format!("unable to open blocklist file {}", bl.display()))?;

            handler
                .add(file)
                .with_context(|| format!("unable to add data from blocklist {}", bl.display()))?;
        }

        #[cfg(feature = "metrics")]
        handler.metrics.entries.set(handler.entry_count() as f64);

        Ok(handler)
    }

    /// Add the contents of a block list to the in-memory cache. This function is normally called
    /// from try_from_config, but it can be invoked after the blocklist zone handler is created.
    ///
    /// # Arguments
    ///
    /// * `handle` - A source implementing `std::io::Read` that contains the blocklist entries
    ///   to insert into the in-memory cache.
    ///
    /// # Return value
    ///
    /// `Result<(), std::io::Error>`
    ///
    /// # Expected format of blocklist entries
    ///
    /// * One entry per line
    /// * Any character after a '\#' will be treated as a comment and stripped out.
    /// * Leading wildcard entries are supported when the user has wildcard_match set to true.
    ///   E.g., '\*.foo.com' will match any host in the foo.com domain.  Intermediate wildcard
    ///   matches, such as 'www.\*.com' are not supported. **Note: when wildcard matching is enabled,
    ///   min_wildcard_depth (default: 2) controls how many static name labels must be present for a
    ///   wildcard entry to be valid.  With the default value of 2, an entry for '\*.foo.com' would
    ///   be accepted, but an entry for '\*.com' would not.**
    /// * All entries are treated as being fully-qualified. If an entry does not contain a trailing
    ///   '.', one will be added before insertion into the cache.
    pub fn add(&mut self, mut handle: impl Read) -> Result<(), io::Error> {
        let mut contents = String::new();

        handle.read_to_string(&mut contents)?;
        for mut entry in contents.lines() {
            // Strip comments
            if let Some((item, _)) = entry.split_once('#') {
                entry = item.trim();
            }

            if entry.is_empty() {
                continue;
            }

            let name = match entry.split_once(' ') {
                Some((ip, domain)) if ip.trim() == "0.0.0.0" && !domain.trim().is_empty() => domain,
                Some(_) => {
                    warn!("invalid blocklist entry '{entry}'; skipping entry");
                    continue;
                }
                None => entry,
            };

            let Ok(mut name) = Name::from_str(name) else {
                warn!("unable to parse Name for blocklist entry '{name}'; skipping entry");
                continue;
            };

            trace!("inserting blocklist entry {name}");

            name.set_fqdn(true);
            let lower_name = LowerName::from(name);
            match &mut self.store {
                BlocklistStore::Hashed(hashed) => hashed.push(&lower_name),
                BlocklistStore::Names(names) => {
                    names.insert(lower_name);
                }
            }
        }

        if let BlocklistStore::Hashed(hashed) = &mut self.store {
            hashed.rebuild();
        }

        Ok(())
    }

    /// Number of unique blocklist entries currently loaded in memory.
    pub fn entry_count(&self) -> usize {
        match &self.store {
            BlocklistStore::Hashed(hashed) => hashed.len(),
            BlocklistStore::Names(names) => names.len(),
        }
    }

    /// Build a wildcard match list for a given host
    fn wildcards(&self, host: &Name) -> Vec<LowerName> {
        host.iter()
            .enumerate()
            .filter_map(|(i, _x)| {
                if i > ((self.min_wildcard_depth - 1) as usize) {
                    Some(host.trim_to(i + 1).into_wildcard().into())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Perform a blocklist lookup. Returns true on match, false on no match.  This is also where
    /// wildcard expansion is done, if wildcard support is enabled for the blocklist zone handler.
    fn is_blocked(&self, name: &LowerName) -> bool {
        let names = match &self.store {
            BlocklistStore::Hashed(hashed) => {
                return hashed.is_blocked(name, self.wildcard_match, self.min_wildcard_depth);
            }
            BlocklistStore::Names(names) => names,
        };

        let mut match_list = vec![name.to_owned()];

        if self.wildcard_match {
            match_list.append(&mut self.wildcards(name));
        }

        trace!("blocklist match list: {match_list:?}");

        match_list.iter().any(|entry| names.contains(entry))
    }

    /// Generate a BlocklistLookup to return on a blocklist match.  This will return a lookup with
    /// either an A or AAAA record and, if the user has configured a block message, a TXT record
    /// with the contents of that message.
    fn blocklist_response(&self, name: Name, rtype: RecordType) -> Lookup {
        let mut records = vec![];

        match rtype {
            RecordType::AAAA => records.push(Record::from_rdata(
                name.clone(),
                self.ttl,
                RData::AAAA(AAAA(self.sinkhole_ipv6)),
            )),
            _ => records.push(Record::from_rdata(
                name.clone(),
                self.ttl,
                RData::A(A(self.sinkhole_ipv4)),
            )),
        }

        if let Some(block_message) = &self.block_message {
            records.push(Record::from_rdata(
                name.clone(),
                self.ttl,
                RData::TXT(block_message.clone()),
            ));
        }

        Lookup::new_with_deadline(
            Query::new(name.clone(), rtype),
            records,
            Instant::now() + Duration::from_secs(u64::from(self.ttl)),
        )
    }
}

#[async_trait::async_trait]
impl ZoneHandler for BlocklistZoneHandler {
    fn zone_type(&self) -> ZoneType {
        ZoneType::External
    }

    fn axfr_policy(&self) -> AxfrPolicy {
        AxfrPolicy::Deny
    }

    fn origin(&self) -> &LowerName {
        &self.origin
    }

    /// Perform a blocklist lookup.  This will return LookupControlFlow::Break(Ok) on a match, or
    /// LookupControlFlow::Skip on no match.
    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request: Option<&Request>,
        _lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        use LookupControlFlow::*;

        trace!("blocklist lookup: {name} {rtype}");

        #[cfg(feature = "metrics")]
        self.metrics.total_queries.increment(1);

        if self.is_blocked(name) {
            #[cfg(feature = "metrics")]
            {
                self.metrics.total_hits.increment(1);
                self.metrics.blocked_queries.increment(1);
            }
            match request {
                Some(request) if self.log_clients => info!(
                    query = %name,
                    client = %request.src(),
                    action = "BLOCK",
                    "blocklist matched",
                ),
                _ => info!(
                    query = %name,
                    action = "BLOCK",
                    "blocklist matched",
                ),
            }
            return Break(Ok(AuthLookup::from(
                self.blocklist_response(Name::from(name), rtype),
            )));
        }

        trace!("query '{name}' is not in blocklist; returning Skip...");
        Skip
    }

    /// Optionally, perform a blocklist lookup after another zone handler has done a lookup for this
    /// query.
    async fn consult(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request: Option<&Request>,
        lookup_options: LookupOptions,
        last_result: LookupControlFlow<AuthLookup>,
    ) -> (LookupControlFlow<AuthLookup>, Option<TSigResponseContext>) {
        match self.consult_action {
            BlocklistConsultAction::Disabled => (last_result, None),
            BlocklistConsultAction::Log => {
                #[cfg(feature = "metrics")]
                self.metrics.total_queries.increment(1);

                if self.is_blocked(name) {
                    #[cfg(feature = "metrics")]
                    {
                        self.metrics.logged_queries.increment(1);
                        self.metrics.total_hits.increment(1);
                    }
                    match request {
                        Some(request) if self.log_clients => {
                            info!(
                                query = %name,
                                client = %request.src(),
                                action = "LOG",
                                "blocklist matched",
                            );
                        }
                        _ => info!(query = %name, action = "LOG", "blocklist matched"),
                    }
                }

                (last_result, None)
            }
            BlocklistConsultAction::Enforce => {
                let lookup = self.lookup(name, rtype, request, lookup_options).await;
                if lookup.is_break() {
                    (lookup, None)
                } else {
                    (last_result, None)
                }
            }
        }
    }

    async fn zone_transfer(
        &self,
        _request: &Request,
        _lookup_options: LookupOptions,
        _now: u64,
    ) -> Option<(
        Result<ZoneTransfer, LookupError>,
        Option<TSigResponseContext>,
    )> {
        None
    }

    async fn nsec_records(
        &self,
        _name: &LowerName,
        _has_wildcard_match: bool,
        _lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        LookupControlFlow::Continue(Err(LookupError::from(io::Error::other(
            "getting NSEC records is unimplemented for the blocklist",
        ))))
    }

    #[cfg(feature = "__dnssec")]
    async fn nsec3_records(
        &self,
        _info: Nsec3QueryInfo<'_>,
        _lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        LookupControlFlow::Continue(Err(LookupError::from(io::Error::other(
            "getting NSEC3 records is unimplemented for the forwarder",
        ))))
    }

    #[cfg(feature = "__dnssec")]
    fn nx_proof_kind(&self) -> Option<&NxProofKind> {
        None
    }

    fn metrics_label(&self) -> &'static str {
        "blocklist"
    }
}

/// How block list entries are stored in memory.
enum BlocklistStore {
    /// Each entry as a 64-bit hash, behind a Bloom filter.
    Hashed(HashedBlocklist),
    /// Each entry as a domain name.
    Names(HashSet<LowerName>),
}

/// Block list entries stored as hashes.  Wildcard entries are kept apart from the others, under
/// the hash of their base name: `*.foo.com` is stored as the hash of `foo.com`.
#[derive(Default)]
struct HashedBlocklist {
    hasher: NameHasher,
    exact: HashedNameSet,
    wildcards: HashedNameSet,
}

impl HashedBlocklist {
    /// Adds an entry.  `rebuild()` must be called before the block list is queried again.
    fn push(&mut self, name: &LowerName) {
        if name.is_wildcard() {
            self.wildcards.push(self.hasher.hash(&name.base_name()));
        } else {
            self.exact.push(self.hasher.hash(name));
        }
    }

    fn rebuild(&mut self) {
        self.exact.rebuild();
        self.wildcards.rebuild();
    }

    /// The name is hashed one label at a time from the root, so the hash of every suffix is
    /// available along the way: the full name is checked against the exact entries, and, if
    /// wildcard matching is enabled, each proper suffix with at least `min_wildcard_depth` labels
    /// is checked against the wildcard entries.  A wildcard query such as `*.foo.com` also
    /// matches the `*.foo.com` entry itself, as it does when entries are stored as names.
    fn is_blocked(&self, name: &LowerName, wildcard_match: bool, min_wildcard_depth: u8) -> bool {
        let num_labels = name.iter().len();
        let min_depth = usize::from(min_wildcard_depth);
        let literal_wildcard = name.is_wildcard();

        let mut hash = NameHasher::ROOT;
        if num_labels == 0 {
            return self.exact.contains(hash);
        }

        for (depth, label) in (1..).zip(name.iter().rev()) {
            hash = self.hasher.hash_label(hash, label);
            if depth == num_labels {
                return self.exact.contains(hash);
            }

            if ((wildcard_match && depth >= min_depth)
                || (literal_wildcard && depth + 1 == num_labels))
                && self.wildcards.contains(hash)
            {
                trace!("{name} matched a wildcard entry at depth {depth}");
                return true;
            }
        }

        false
    }

    fn len(&self) -> usize {
        self.exact.len() + self.wildcards.len()
    }
}

/// Hashes names to 64-bit values, label by label from the root.
///
/// The hash of a name is `H(hash of its parent, its leftmost label)`, so hashing a name yields
/// the hashes of all its suffixes for free.  `H` is the standard library's keyed hasher (SipHash
/// 1-3 at the time of writing) with a random key chosen when the zone handler is created, so the
/// hashes cannot be predicted from outside: nobody can craft names that collide with a blocked
/// name or that fill up the Bloom filter on purpose.
///
/// Names are hashed as `LowerName` labels, so matching is case-insensitive.
#[derive(Default)]
struct NameHasher(RandomState);

impl NameHasher {
    fn hash(&self, name: &LowerName) -> u64 {
        name.iter()
            .rev()
            .fold(Self::ROOT, |parent, label| self.hash_label(parent, label))
    }

    fn hash_label(&self, parent: u64, label: &[u8]) -> u64 {
        self.0.hash_one((parent, label))
    }

    /// The hash of the root name.
    const ROOT: u64 = 0;
}

/// A set of name hashes: a sorted `Vec<u64>` (8 bytes per name) with a Bloom filter in front.
///
/// Most queried names are not blocked.  The Bloom filter rejects most of them with two memory
/// reads instead of a binary search, which takes one cache miss per step on a large list.  It
/// uses at least 16 bits per name, rounded up to a power of two, and k = 2: the two bit indices
/// are the two 32-bit halves of the name's hash.  This gives about 1.4% false positives at 16 bits
/// per name.  A false positive only costs a binary search; it never blocks a name.
#[derive(Default)]
struct HashedNameSet {
    /// Sorted and deduplicated after `rebuild()`.
    hashes: Vec<u64>,
    bloom: Vec<u64>,
    /// Number of bits in `bloom` minus one; the number of bits is a power of two.
    bloom_mask: usize,
}

impl HashedNameSet {
    /// Adds a hash.  The set must be rebuilt before it is queried again.
    fn push(&mut self, hash: u64) {
        self.hashes.push(hash);
    }

    /// Sorts the hashes and rebuilds the Bloom filter after hashes were pushed.
    fn rebuild(&mut self) {
        self.hashes.sort_unstable();
        self.hashes.dedup();
        self.hashes.shrink_to_fit();

        if self.hashes.is_empty() {
            self.bloom = Vec::new();
            self.bloom_mask = 0;
            return;
        }

        let bits = (self.hashes.len() * Self::BLOOM_BITS_PER_ENTRY)
            .next_power_of_two()
            .max(64);
        self.bloom = vec![0; bits / 64];
        self.bloom_mask = bits - 1;
        for &hash in &self.hashes {
            for bit in self.bloom_bits(hash) {
                self.bloom[bit / 64] |= 1 << (bit % 64);
            }
        }
    }

    fn contains(&self, hash: u64) -> bool {
        self.bloom_contains(hash) && self.hashes.binary_search(&hash).is_ok()
    }

    fn len(&self) -> usize {
        self.hashes.len()
    }

    /// Whether both of the hash's bits are set in the Bloom filter.  If not, the set does not
    /// contain the hash.
    fn bloom_contains(&self, hash: u64) -> bool {
        !self.bloom.is_empty()
            && self
                .bloom_bits(hash)
                .iter()
                .all(|&bit| self.bloom[bit / 64] & (1 << (bit % 64)) != 0)
    }

    /// The Bloom filter bits of a hash.  Truncating each half of the hash to `usize` is lossless
    /// after masking, since the mask is below the number of bits in the filter.
    fn bloom_bits(&self, hash: u64) -> [usize; 2] {
        [
            hash as usize & self.bloom_mask,
            (hash >> 32) as usize & self.bloom_mask,
        ]
    }

    /// Minimum number of Bloom filter bits per entry.
    const BLOOM_BITS_PER_ENTRY: usize = 16;
}

/// Consult action enum.  Controls how consult lookups are handled.
#[allow(clippy::exhaustive_enums)]
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
pub enum BlocklistConsultAction {
    /// Do not log or block any request when the blocklist is called via consult
    #[default]
    Disabled,
    /// Log and block matching requests when the blocklist is called via consult
    Enforce,
    /// Log but do not block matching requests when the blocklist is called via consult
    Log,
}

/// Configuration for blocklist zones
#[non_exhaustive]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BlocklistConfig {
    /// Support wildcards?  Defaults to true. If set to true, block list entries containing
    /// asterisks will be expanded to match queries.
    pub wildcard_match: bool,

    /// Minimum wildcard depth.  Defaults to 2.  Any wildcard entries without at least this many
    /// static elements will not be expanded (e.g., *.com has a depth of 1; *.example.com has a
    /// depth of two.) This is meant as a safeguard against an errant block list entry, such as *
    /// or *.com that might block many more hosts than intended.
    pub min_wildcard_depth: u8,

    /// Block lists to load.  A relative path is relative to the server zone directory.
    pub lists: Vec<PathBuf>,

    /// IPv4 sinkhole IP. This is the IP that is returned when a blocklist entry is matched for an
    /// A query. If unspecified, an implementation-provided default will be used.
    pub sinkhole_ipv4: Option<Ipv4Addr>,

    /// IPv6 sinkhole IP.  This is the IP that is returned when a blocklist entry is matched for a
    /// AAAA query. If unspecified, an implementation-provided default will be used.
    pub sinkhole_ipv6: Option<Ipv6Addr>,

    /// Block TTL. This is the length of time a block response should be stored in the requesting
    /// resolvers cache, in seconds.  Defaults to 86,400 seconds.
    pub ttl: u32,

    /// Block message to return to the user.  This is an optional message that, if configured, will
    /// be returned as a TXT record in the additionals section when a blocklist entry is matched for
    /// a query.
    pub block_message: Option<String>,

    /// The consult action controls how the blocklist handles queries where another zone handler has
    /// already provided an answer.  By default, it ignores any such queries ("Disabled",) however
    /// it can be configured to log blocklist matches for those queries ("Log",) or can be
    /// configured to overwrite the previous responses ("Enforce".)
    pub consult_action: BlocklistConsultAction,

    /// Controls client IP logging for blocklist matches
    pub log_clients: bool,

    /// Use a Bloom filter?  Defaults to false.  If set to true, a 64-bit hash of each block list
    /// entry is stored instead of the domain name, with a Bloom filter in front of the hashes.
    /// This uses about 10 bytes per entry instead of nearly 200, which matters for block lists
    /// with hundreds of thousands of entries.  Most queries for names that are not on the block
    /// list are answered by the Bloom filter alone.  Two different names have the same hash with
    /// a probability of about 2^-64, so a name that is not on the block list is blocked by
    /// mistake with a negligible probability.
    pub bloom_filter: bool,
}

impl Default for BlocklistConfig {
    fn default() -> Self {
        Self {
            wildcard_match: true,
            min_wildcard_depth: 2,
            lists: vec![],
            sinkhole_ipv4: None,
            sinkhole_ipv6: None,
            ttl: 86_400,
            block_message: None,
            consult_action: BlocklistConsultAction::default(),
            log_clients: true,
            bloom_filter: false,
        }
    }
}

#[cfg(test)]
mod test {
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        path::{Path, PathBuf},
        str::FromStr,
        sync::Arc,
    };

    use super::*;
    use crate::{
        proto::rr::domain::Name,
        proto::rr::{
            LowerName, RData, RecordType,
            rdata::{A, AAAA},
        },
        zone_handler::LookupOptions,
    };
    use test_support::subscribe;

    #[tokio::test]
    async fn test_blocklist_basic() {
        subscribe();
        let config = BlocklistConfig {
            wildcard_match: true,
            min_wildcard_depth: 2,
            lists: vec![PathBuf::from("default/blocklist.txt")],
            sinkhole_ipv4: None,
            sinkhole_ipv6: None,
            block_message: None,
            ttl: 86_400,
            consult_action: BlocklistConsultAction::Disabled,
            log_clients: true,
            bloom_filter: false,
        };

        let h = handler(config);
        let v4 = A::new(0, 0, 0, 0);
        let v6 = AAAA::new(0, 0, 0, 0, 0, 0, 0, 0);

        use RecordType::{A as Rec_A, AAAA as Rec_AAAA};
        use TestResult::*;
        // Test: lookup a record that is in the blocklist and that should match without a wildcard.
        basic_test(&h, "foo.com.", Rec_A, Break, Some(v4), None, None).await;

        // test: lookup a record that is not in the blocklist. This test should fail.
        basic_test(&h, "test.com.", Rec_A, Skip, None, None, None).await;

        // Test: lookup a record that will match a wildcard that is in the blocklist.
        basic_test(&h, "www.foo.com.", Rec_A, Break, Some(v4), None, None).await;

        // Test: lookup a record that will match a wildcard that is in the blocklist.
        basic_test(&h, "www.com.foo.com.", Rec_A, Break, Some(v4), None, None).await;

        // Test: lookup a record that is in the blocklist and that should match without a wildcard.
        basic_test(&h, "foo.com.", Rec_AAAA, Break, None, Some(v6), None).await;

        // test: lookup a record that is not in the blocklist. This test should fail.
        basic_test(&h, "test.com.", Rec_AAAA, Skip, None, None, None).await;

        // Test: lookup a record that will match a wildcard that is in the blocklist.
        basic_test(&h, "www.foo.com.", Rec_AAAA, Break, None, Some(v6), None).await;

        // Test: lookup a record that will match a wildcard that is in the blocklist.
        basic_test(&h, "ab.cd.foo.com.", Rec_AAAA, Break, None, Some(v6), None).await;
    }

    #[tokio::test]
    async fn test_blocklist_wildcard_disabled() {
        subscribe();
        let config = BlocklistConfig {
            min_wildcard_depth: 2,
            wildcard_match: false,
            lists: vec![PathBuf::from("default/blocklist.txt")],
            sinkhole_ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            sinkhole_ipv6: Some(Ipv6Addr::new(0, 0, 0, 0, 0xc0, 0, 2, 1)),
            block_message: Some(String::from("blocked")),
            ttl: 86_400,
            consult_action: BlocklistConsultAction::Disabled,
            log_clients: true,
            bloom_filter: false,
        };

        let msg = config.block_message.clone();
        let h = handler(config);
        let v4 = A::new(192, 0, 2, 1);
        let v6 = AAAA::new(0, 0, 0, 0, 0xc0, 0, 2, 1);

        use RecordType::{A as Rec_A, AAAA as Rec_AAAA};
        use TestResult::*;

        // Test: lookup a record that is in the blocklist and that should match without a wildcard.
        basic_test(&h, "foo.com.", Rec_A, Break, Some(v4), None, msg.clone()).await;

        // Test: lookup a record that is not in the blocklist, but would match a wildcard; this
        // should fail.
        basic_test(&h, "www.foo.com.", Rec_A, Skip, None, None, msg.clone()).await;

        // Test: lookup a record that is in the blocklist and that should match without a wildcard.
        basic_test(&h, "foo.com.", Rec_AAAA, Break, None, Some(v6), msg).await;
    }

    #[tokio::test]
    #[should_panic]
    async fn test_blocklist_wrong_block_message() {
        subscribe();
        let config = BlocklistConfig {
            min_wildcard_depth: 2,
            wildcard_match: false,
            lists: vec![PathBuf::from("default/blocklist.txt")],
            sinkhole_ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            sinkhole_ipv6: Some(Ipv6Addr::new(0, 0, 0, 0, 0xc0, 0, 2, 1)),
            block_message: Some(String::from("blocked")),
            ttl: 86_400,
            consult_action: BlocklistConsultAction::Disabled,
            log_clients: true,
            bloom_filter: false,
        };

        let h = handler(config);
        let sinkhole_v4 = A::new(192, 0, 2, 1);

        // Test: lookup a record that is in the blocklist, but specify an incorrect block message to
        // match.
        basic_test(
            &h,
            "foo.com.",
            RecordType::A,
            TestResult::Break,
            Some(sinkhole_v4),
            None,
            Some(String::from("wrong message")),
        )
        .await;
    }

    #[tokio::test]
    async fn test_blocklist_hosts_format() {
        subscribe();
        let config = BlocklistConfig {
            min_wildcard_depth: 2,
            wildcard_match: true,
            lists: vec![PathBuf::from("default/blocklist3.txt")],
            sinkhole_ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            sinkhole_ipv6: Some(Ipv6Addr::new(0, 0, 0, 0, 0xc0, 0, 2, 1)),
            block_message: Some(String::from("blocked")),
            ttl: 86_400,
            consult_action: BlocklistConsultAction::Disabled,
            log_clients: true,
            bloom_filter: false,
        };

        let msg = config.block_message.clone();
        let h = handler(config);
        let v4 = A::new(192, 0, 2, 1);

        use TestResult::*;

        // Test: lookup a record from a blocklist file in plain format (only domain) which should match without a wildcard.
        basic_test(
            &h,
            "test.com.",
            RecordType::A,
            Break,
            Some(v4),
            None,
            msg.clone(),
        )
        .await;

        // Test: lookup a record from a blocklist file in hosts format (ip <space> domain) which should match without a wildcard.
        basic_test(
            &h,
            "anothertest.com.",
            RecordType::A,
            Break,
            Some(v4),
            None,
            msg.clone(),
        )
        .await;

        // Test: lookup a record from a blocklist file in hosts format (ip <space> domain) which should match with a wildcard.
        basic_test(
            &h,
            "yet.anothertest.com.",
            RecordType::A,
            Break,
            Some(v4),
            None,
            msg.clone(),
        )
        .await;
    }

    #[test]
    fn test_blocklist_entry_count() {
        subscribe();
        let config = BlocklistConfig {
            wildcard_match: true,
            min_wildcard_depth: 2,
            lists: vec![PathBuf::from("default/blocklist.txt")],
            sinkhole_ipv4: None,
            sinkhole_ipv6: None,
            block_message: None,
            ttl: 86_400,
            consult_action: BlocklistConsultAction::Disabled,
            log_clients: true,
            bloom_filter: false,
        };

        let zh = BlocklistZoneHandler::try_from_config(
            Name::root(),
            config,
            Some(Path::new("../../tests/test-data/test_configs/")),
        )
        .expect("unable to create config");

        assert_eq!(zh.entry_count(), 4);
    }

    #[test]
    fn test_blocklist_entry_count_default() {
        subscribe();
        let config = BlocklistConfig::default();

        let zh = BlocklistZoneHandler::try_from_config(
            Name::root(),
            config,
            Some(Path::new("../../tests/test-data/test_configs/")),
        )
        .expect("unable to create config");

        assert_eq!(zh.entry_count(), 0);
    }

    #[test]
    fn test_blocklist_file_absolute_path() {
        subscribe();

        let mut abs_blocklist_path =
            PathBuf::from_str(env!("CARGO_MANIFEST_DIR")).expect("valid path");
        abs_blocklist_path.push("../../tests/test-data/test_configs/default/blocklist.txt");

        let config = BlocklistConfig {
            lists: vec![abs_blocklist_path],
            ..Default::default()
        };

        BlocklistZoneHandler::try_from_config(
            Name::root(),
            config,
            Some(Path::new("/some/where/non-existent")),
        )
        .expect("configuration is valid");
    }

    #[test]
    fn test_blocklist_storage_modes_agree() {
        subscribe();
        let names = [
            ".",
            "com.",
            "foo.com.",
            "www.foo.com.",
            "www.com.foo.com.",
            "*.foo.com.",
            "example.com.",
            "www.example.com.",
            "test.com.",
            "anothertest.com.",
            "yet.anothertest.com.",
            "malware.com.",
            "not-blocked.org.",
        ];

        for wildcard_match in [false, true] {
            let [by_name, hashed] = [false, true].map(|bloom_filter| {
                let config = BlocklistConfig {
                    wildcard_match,
                    bloom_filter,
                    lists: vec![
                        PathBuf::from("default/blocklist.txt"),
                        PathBuf::from("default/blocklist2.txt"),
                        PathBuf::from("default/blocklist3.txt"),
                    ],
                    ..Default::default()
                };

                BlocklistZoneHandler::try_from_config(
                    Name::root(),
                    config,
                    Some(Path::new("../../tests/test-data/test_configs/")),
                )
                .expect("unable to create config")
            });

            assert_eq!(by_name.entry_count(), hashed.entry_count());
            assert!(blocked(&hashed, "foo.com."));
            assert_eq!(blocked(&hashed, "www.foo.com."), wildcard_match);
            for name in names {
                assert_eq!(
                    blocked(&by_name, name),
                    blocked(&hashed, name),
                    "{name} with wildcard_match: {wildcard_match}"
                );
            }
        }
    }

    #[test]
    fn test_blocklist_wildcard_semantics() {
        subscribe();
        for bloom_filter in [false, true] {
            let zh = handler_from_list("*.foo.com\n*.com\nExact.Example.ORG\n", true, bloom_filter);

            // A wildcard matches names strictly below its base name, at any depth.
            assert!(blocked(&zh, "www.foo.com."));
            assert!(blocked(&zh, "a.b.c.foo.com."));
            assert!(!blocked(&zh, "foo.com."));
            assert!(!blocked(&zh, "barfoo.com."));
            // "*.com" has fewer than min_wildcard_depth (2) static labels, so it is never expanded.
            assert!(!blocked(&zh, "bar.com."));
            // Exact entries do not block their subdomains, and matching is case-insensitive.
            assert!(blocked(&zh, "exact.example.org."));
            assert!(blocked(&zh, "EXACT.example.Org."));
            assert!(!blocked(&zh, "www.exact.example.org."));
            assert!(!blocked(&zh, "example.org."));
            assert!(!blocked(&zh, "."));

            // A query for the wildcard entry itself matches, even without wildcard expansion.
            let zh = handler_from_list("*.foo.com\n", false, bloom_filter);
            assert!(!blocked(&zh, "www.foo.com."));
            assert!(blocked(&zh, "*.foo.com."));
        }
    }

    #[test]
    fn test_blocklist_empty_and_incremental() {
        subscribe();
        for bloom_filter in [false, true] {
            let mut zh = handler_from_list("", true, bloom_filter);
            assert_eq!(zh.entry_count(), 0);
            assert!(!blocked(&zh, "foo.com."));

            zh.add("foo.com\nfoo.com.\nFOO.COM\n".as_bytes())
                .expect("unable to add blocklist entries");
            assert_eq!(zh.entry_count(), 1);
            zh.add("bar.com\n".as_bytes())
                .expect("unable to add blocklist entries");
            assert_eq!(zh.entry_count(), 2);
            assert!(blocked(&zh, "foo.com."));
            assert!(blocked(&zh, "bar.com."));
        }
    }

    #[test]
    fn test_blocklist_bloom_filter_large_list() {
        subscribe();
        const ENTRIES: usize = 50_000;
        let list = (0..ENTRIES)
            .map(|i| format!("host{i}.blocked{}.example\n", i % 97))
            .collect::<String>();
        let zh = handler_from_list(&list, true, true);
        assert_eq!(zh.entry_count(), ENTRIES);

        // No false negatives.
        for i in 0..ENTRIES {
            assert!(blocked(&zh, &format!("host{i}.blocked{}.example.", i % 97)));
        }

        // No false positives, and the Bloom filter rejects most unlisted names by itself.
        let BlocklistStore::Hashed(hashed) = &zh.store else {
            panic!("expected hashed block list storage");
        };
        let bloom_hits = (0..ENTRIES)
            .map(|i| {
                LowerName::from_str(&format!("host{i}.allowed.example."))
                    .expect("invalid test name")
            })
            .filter(|name| {
                assert!(!zh.is_blocked(name));
                hashed.exact.bloom_contains(hashed.hasher.hash(name))
            })
            .count();
        // The expected rate is under 1.4%; allow some slack.
        assert!(
            bloom_hits < ENTRIES / 40,
            "{bloom_hits} Bloom filter false positives"
        );
    }

    fn handler_from_list(
        list: &str,
        wildcard_match: bool,
        bloom_filter: bool,
    ) -> BlocklistZoneHandler {
        let config = BlocklistConfig {
            wildcard_match,
            bloom_filter,
            ..Default::default()
        };
        let mut zh = BlocklistZoneHandler::try_from_config(Name::root(), config, None)
            .expect("unable to create config");
        zh.add(list.as_bytes())
            .expect("unable to add blocklist entries");
        zh
    }

    fn blocked(zh: &BlocklistZoneHandler, name: &str) -> bool {
        zh.is_blocked(&LowerName::from_str(name).expect("invalid test name"))
    }

    async fn basic_test(
        ao: &Arc<dyn ZoneHandler>,
        query: &'static str,
        q_type: RecordType,
        r_type: TestResult,
        ipv4: Option<A>,
        ipv6: Option<AAAA>,
        msg: Option<String>,
    ) {
        let res = ao
            .lookup(
                &LowerName::from_str(query).unwrap(),
                q_type,
                None,
                LookupOptions::default(),
            )
            .await;

        use LookupControlFlow::*;
        let lookup = match r_type {
            TestResult::Break => match res {
                Break(Ok(lookup)) => lookup,
                _ => panic!("Unexpected result for {query}: {res}"),
            },
            TestResult::Skip => match res {
                Skip => return,
                _ => {
                    panic!("unexpected result for {query}; expected Skip, found {res}");
                }
            },
        };

        if !lookup.iter().all(|x| match x.record_type() {
            RecordType::TXT => {
                if let Some(msg) = &msg {
                    x.data.to_string() == *msg
                } else {
                    false
                }
            }
            RecordType::AAAA => {
                let Some(rec_ip) = ipv6 else {
                    panic!("expected to validate record IPv6, but None was passed");
                };

                x.name == Name::from_str(query).unwrap() && x.data == RData::AAAA(rec_ip)
            }
            _ => {
                let Some(rec_ip) = ipv4 else {
                    panic!("expected to validate record IPv4, but None was passed");
                };

                x.name == Name::from_str(query).unwrap() && x.data == RData::A(rec_ip)
            }
        }) {
            panic!("{query} lookup data is incorrect.");
        }
    }

    fn handler(config: BlocklistConfig) -> Arc<dyn ZoneHandler> {
        let handler = BlocklistZoneHandler::try_from_config(
            Name::root(),
            config,
            Some(Path::new("../../tests/test-data/test_configs/")),
        );

        // Test: verify the blocklist zone handler was successfully created.
        match handler {
            Ok(handler) => Arc::new(handler),
            Err(error) => panic!("error creating blocklist zone handler: {error}"),
        }
    }

    enum TestResult {
        Break,
        Skip,
    }
}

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
    io::{self, Read},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, Instant},
};

use anyhow::Context;
use serde::Deserialize;
use tracing::{info, trace, warn};

#[cfg(feature = "metrics")]
use crate::metrics::blocklist::BlocklistMetrics;
use crate::{
    proto::{
        LowerName, Name, Query,
        rr::{
            RData, Record, RecordType,
            rdata::{A, AAAA, TXT},
        },
    },
    resolver::lookup::Lookup,
    store::rooted,
};

// TODO:
//  * Add query-type specific results for non-address queries
//  * Add support for an exclusion list: allow the user to configure a list of patterns that
//    will never be insert into the in-memory blocklist (such as their own domain)
//  * Add support for regex matching

/// Blocks or logs queries for names on one or more block lists
///
/// Add it to [`Catalog::blocklists`](crate::zone_handler::Catalog::blocklists) to check every query
/// that would otherwise be passed to an external zone handler, such as a forwarder or recursor.
/// Queries for authoritative zones are never checked. Blocked queries get a forged response and are
/// not sent upstream. See tests/test-data/test_configs/blocklist.toml for an example configuration.
pub struct Blocklist {
    blocklist: HashSet<LowerName>,
    wildcard_match: bool,
    min_wildcard_depth: u8,
    sinkhole_ipv4: Ipv4Addr,
    sinkhole_ipv6: Ipv6Addr,
    ttl: u32,
    block_message: Option<TXT>,
    action: BlocklistAction,
    log_clients: bool,
    #[cfg(feature = "metrics")]
    metrics: BlocklistMetrics,
}

impl Blocklist {
    /// Load the block lists from the specified configuration
    pub fn try_from_config(
        config: BlocklistConfig,
        base_dir: Option<&Path>,
    ) -> anyhow::Result<Self> {
        if config.lists.is_empty() {
            return Err(anyhow::Error::msg(
                "`lists` must not be empty in `blocklists`",
            ));
        }

        let mut this = Self {
            blocklist: HashSet::new(),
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
            action: config.action,
            log_clients: config.log_clients,
            #[cfg(feature = "metrics")]
            metrics: BlocklistMetrics::new(),
        };

        for bl in &config.lists {
            info!("adding blocklist {}", bl.display());
            let bl = rooted(bl, base_dir);
            let file = File::open(&bl)
                .with_context(|| format!("unable to open blocklist file {}", bl.display()))?;

            this.add(file)
                .with_context(|| format!("unable to add data from blocklist {}", bl.display()))?;
        }

        Ok(this)
    }

    /// Add the contents of a block list to the in-memory cache. This function is normally called
    /// from try_from_config, but it can be invoked after the blocklist is created.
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
        #[cfg(feature = "metrics")]
        let previous = self.blocklist.len();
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
            self.blocklist.insert(lower_name);
        }

        // The gauge is shared between all blocklists, so add to it rather than setting it.
        #[cfg(feature = "metrics")]
        self.metrics
            .entries
            .increment((self.blocklist.len() - previous) as f64);

        Ok(())
    }

    /// Check a query against the blocklist, yielding the response to send if it must be blocked
    pub(crate) fn check(
        &self,
        name: &LowerName,
        rtype: RecordType,
        client: SocketAddr,
    ) -> Option<Lookup> {
        trace!("blocklist lookup: {name} {rtype}");

        #[cfg(feature = "metrics")]
        self.metrics.total_queries.increment(1);

        if !self.is_blocked(name) {
            return None;
        }

        #[cfg(feature = "metrics")]
        {
            self.metrics.total_hits.increment(1);
            match self.action {
                BlocklistAction::Block => self.metrics.blocked_queries.increment(1),
                BlocklistAction::Log => self.metrics.logged_queries.increment(1),
            }
        }

        let action = match self.action {
            BlocklistAction::Block => "BLOCK",
            BlocklistAction::Log => "LOG",
        };
        match self.log_clients {
            true => info!(query = %name, %client, action, "blocklist matched"),
            false => info!(query = %name, action, "blocklist matched"),
        }

        match self.action {
            BlocklistAction::Block => Some(self.blocklist_response(Name::from(name), rtype)),
            BlocklistAction::Log => None,
        }
    }

    /// Number of unique blocklist entries currently loaded in memory.
    pub fn entry_count(&self) -> usize {
        self.blocklist.len()
    }

    /// Build a wildcard match list for a given host
    fn wildcards(&self, host: &Name) -> Vec<LowerName> {
        host.iter()
            .enumerate()
            .filter_map(|(i, _x)| {
                if i >= usize::from(self.min_wildcard_depth) {
                    Some(host.trim_to(i + 1).into_wildcard().into())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Perform a blocklist lookup. Returns true on match, false on no match.  This is also where
    /// wildcard expansion is done, if wildcard support is enabled for the blocklist.
    fn is_blocked(&self, name: &LowerName) -> bool {
        let mut match_list = vec![name.to_owned()];

        if self.wildcard_match {
            match_list.append(&mut self.wildcards(name));
        }

        trace!("blocklist match list: {match_list:?}");

        match_list
            .iter()
            .any(|entry| self.blocklist.contains(entry))
    }

    /// Generate a `Lookup` to return on a blocklist match.
    ///
    /// This will return a lookup with either an A or AAAA record and, if the user has configured
    /// a block message, a TXT record with the contents of that message.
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

/// What to do with queries that match the blocklist
#[allow(clippy::exhaustive_enums)]
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum BlocklistAction {
    /// Log matching queries and answer them with the sinkhole addresses
    #[default]
    Block,
    /// Log matching queries, but resolve them as usual
    Log,
}

/// Configuration for a [`Blocklist`]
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

    /// What to do with queries that match.
    ///
    /// Defaults to blocking them.
    pub action: BlocklistAction,

    /// Controls client IP logging for blocklist matches
    pub log_clients: bool,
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
            action: BlocklistAction::default(),
            log_clients: true,
        }
    }
}

#[cfg(test)]
mod test {
    use std::net::IpAddr;

    use test_support::subscribe;

    use super::*;

    #[test]
    fn test_blocklist_basic() {
        subscribe();
        let config = BlocklistConfig {
            wildcard_match: true,
            min_wildcard_depth: 2,
            lists: vec![PathBuf::from("default/blocklist.txt")],
            sinkhole_ipv4: None,
            sinkhole_ipv6: None,
            block_message: None,
            ttl: 86_400,
            action: BlocklistAction::Block,
            log_clients: true,
        };

        let h = blocklist(config);
        let v4 = A::new(0, 0, 0, 0);
        let v6 = AAAA::new(0, 0, 0, 0, 0, 0, 0, 0);

        use RecordType::{A as Rec_A, AAAA as Rec_AAAA};
        // Test: lookup a record that is in the blocklist and that should match without a wildcard.
        basic_test(&h, "foo.com.", Rec_A, Some(v4), None, None);

        // test: lookup a record that is not in the blocklist. It should not be blocked.
        basic_test(&h, "test.com.", Rec_A, None, None, None);

        // Test: lookup a record that will match a wildcard that is in the blocklist.
        basic_test(&h, "www.foo.com.", Rec_A, Some(v4), None, None);

        // Test: lookup a record that will match a wildcard that is in the blocklist.
        basic_test(&h, "www.com.foo.com.", Rec_A, Some(v4), None, None);

        // Test: lookup a record that is in the blocklist and that should match without a wildcard.
        basic_test(&h, "foo.com.", Rec_AAAA, None, Some(v6), None);

        // test: lookup a record that is not in the blocklist. It should not be blocked.
        basic_test(&h, "test.com.", Rec_AAAA, None, None, None);

        // Test: lookup a record that will match a wildcard that is in the blocklist.
        basic_test(&h, "www.foo.com.", Rec_AAAA, None, Some(v6), None);

        // Test: lookup a record that will match a wildcard that is in the blocklist.
        basic_test(&h, "ab.cd.foo.com.", Rec_AAAA, None, Some(v6), None);
    }

    #[test]
    fn test_blocklist_wildcard_disabled() {
        subscribe();
        let config = BlocklistConfig {
            min_wildcard_depth: 2,
            wildcard_match: false,
            lists: vec![PathBuf::from("default/blocklist.txt")],
            sinkhole_ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            sinkhole_ipv6: Some(Ipv6Addr::new(0, 0, 0, 0, 0xc0, 0, 2, 1)),
            block_message: Some(String::from("blocked")),
            ttl: 86_400,
            action: BlocklistAction::Block,
            log_clients: true,
        };

        let msg = config.block_message.clone();
        let h = blocklist(config);
        let v4 = A::new(192, 0, 2, 1);
        let v6 = AAAA::new(0, 0, 0, 0, 0xc0, 0, 2, 1);

        use RecordType::{A as Rec_A, AAAA as Rec_AAAA};
        // Test: lookup a record that is in the blocklist and that should match without a wildcard.
        basic_test(&h, "foo.com.", Rec_A, Some(v4), None, msg.clone());

        // Test: lookup a record that is not in the blocklist, but would match a wildcard; this
        // should not be blocked.
        basic_test(&h, "www.foo.com.", Rec_A, None, None, msg.clone());

        // Test: lookup a record that is in the blocklist and that should match without a wildcard.
        basic_test(&h, "foo.com.", Rec_AAAA, None, Some(v6), msg);
    }

    #[test]
    #[should_panic]
    fn test_blocklist_wrong_block_message() {
        subscribe();
        let config = BlocklistConfig {
            min_wildcard_depth: 2,
            wildcard_match: false,
            lists: vec![PathBuf::from("default/blocklist.txt")],
            sinkhole_ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            sinkhole_ipv6: Some(Ipv6Addr::new(0, 0, 0, 0, 0xc0, 0, 2, 1)),
            block_message: Some(String::from("blocked")),
            ttl: 86_400,
            action: BlocklistAction::Block,
            log_clients: true,
        };

        let h = blocklist(config);
        let sinkhole_v4 = A::new(192, 0, 2, 1);

        // Test: lookup a record that is in the blocklist, but specify an incorrect block message to
        // match.
        basic_test(
            &h,
            "foo.com.",
            RecordType::A,
            Some(sinkhole_v4),
            None,
            Some(String::from("wrong message")),
        );
    }

    #[test]
    fn test_blocklist_hosts_format() {
        subscribe();
        let config = BlocklistConfig {
            min_wildcard_depth: 2,
            wildcard_match: true,
            lists: vec![PathBuf::from("default/blocklist3.txt")],
            sinkhole_ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            sinkhole_ipv6: Some(Ipv6Addr::new(0, 0, 0, 0, 0xc0, 0, 2, 1)),
            block_message: Some(String::from("blocked")),
            ttl: 86_400,
            action: BlocklistAction::Block,
            log_clients: true,
        };

        let msg = config.block_message.clone();
        let h = blocklist(config);
        let v4 = A::new(192, 0, 2, 1);

        // Test: lookup a record from a blocklist file in plain format (only domain) which should match without a wildcard.
        basic_test(&h, "test.com.", RecordType::A, Some(v4), None, msg.clone());

        // Test: lookup a record from a blocklist file in hosts format (ip <space> domain) which should match without a wildcard.
        basic_test(
            &h,
            "anothertest.com.",
            RecordType::A,
            Some(v4),
            None,
            msg.clone(),
        );

        // Test: lookup a record from a blocklist file in hosts format (ip <space> domain) which should match with a wildcard.
        basic_test(
            &h,
            "yet.anothertest.com.",
            RecordType::A,
            Some(v4),
            None,
            msg.clone(),
        );
    }

    #[test]
    fn test_blocklist_log() {
        subscribe();
        let blocklist = blocklist(BlocklistConfig {
            lists: vec![PathBuf::from("default/blocklist.txt")],
            action: BlocklistAction::Log,
            ..Default::default()
        });

        let name = LowerName::from_str("foo.com.").unwrap();
        assert!(blocklist.is_blocked(&name));
        assert!(blocklist.check(&name, RecordType::A, CLIENT).is_none());
    }

    #[test]
    fn test_blocklist_zero_wildcard_depth() {
        subscribe();
        let mut blocklist = blocklist(BlocklistConfig {
            min_wildcard_depth: 0,
            lists: vec![PathBuf::from("default/blocklist.txt")],
            ..Default::default()
        });

        let name = LowerName::from_str("www.test.com.").unwrap();
        assert!(!blocklist.is_blocked(&name));
        blocklist.add("*".as_bytes()).unwrap();
        assert!(blocklist.is_blocked(&name));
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
            action: BlocklistAction::Block,
            log_clients: true,
        };

        let blocklist = Blocklist::try_from_config(
            config,
            Some(Path::new("../../tests/test-data/test_configs/")),
        )
        .expect("unable to create config");

        assert_eq!(blocklist.entry_count(), 4);
    }

    #[test]
    fn test_blocklist_empty_lists() {
        subscribe();
        assert!(Blocklist::try_from_config(BlocklistConfig::default(), None).is_err());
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

        Blocklist::try_from_config(config, Some(Path::new("/some/where/non-existent")))
            .expect("configuration is valid");
    }

    fn basic_test(
        blocklist: &Blocklist,
        query: &'static str,
        q_type: RecordType,
        ipv4: Option<A>,
        ipv6: Option<AAAA>,
        msg: Option<String>,
    ) {
        let name = LowerName::from_str(query).unwrap();
        let Some(lookup) = blocklist.check(&name, q_type, CLIENT) else {
            assert!(ipv4.is_none() && ipv6.is_none(), "{query} was not blocked");
            return;
        };

        if !lookup.answers().iter().all(|x| match x.record_type() {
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

    fn blocklist(config: BlocklistConfig) -> Blocklist {
        Blocklist::try_from_config(
            config,
            Some(Path::new("../../tests/test-data/test_configs/")),
        )
        .expect("error creating blocklist")
    }

    const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
}

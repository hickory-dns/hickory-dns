use std::time::{Duration, Instant};

use moka::{Expiry, sync::Cache};

use crate::proto::{op::Message, rr::LowerName};

/// This cache stores entries for delegation points between zones.
///
/// Each entry in the cache represents a zone cut/delegation point in the distributed DNS database.
/// The key of an entry is the name of the child zone. The value of an entry includes a referral
/// response that communicates the delegation point to the resolver, plus other metadata.
///
/// Per RFC 9499, a referral response includes NS records in the authority section, indicating that
/// queries for names below the delegation point should go to the name servers listed in the NS
/// records. Currently, partial referrals in responses that also contain an authoritative response
/// are not used, and are not included in this cache. Referral responses may also include glue
/// records in the additional section, providing IP addresses for name servers, and/or DNSSEC
/// records (DS, NSEC, NSEC3, and RRSIG) to authenticate the child zone's secure entry point, or
/// lack thereof.
///
/// In the future, referral responses and cache entries may include a DELEG record, and one or more
/// DELEGPARAM records.
///
/// This cache is separate from the `ResponseCache` used for authoritative responses for multiple
/// reasons. First, this cache is keyed by zone name only, while the response cache is keyed by
/// query. Note that multiple different queries in the same zone could potentially get similar
/// referral responses. Second, authoritative answers and referrals have different levels of
/// trustworthiness, per RFC 2181 section 5.4.1. Third, it is important to separately track
/// referrals and apex NS RRsets, along with their TTLs, to avoid [ghost domain attacks][ghost].
///
/// [ghost]:
///     https://www.ndss-symposium.org/ndss2012/ndss-2012-programme/ghost-domain-names-revoked-yet-still-resolvable/
#[derive(Clone)]
pub(super) struct DelegationCache {
    cache: Cache<LowerName, DelegationEntry>,
    min_ttl: Duration,
    max_ttl: Duration,
}

impl DelegationCache {
    /// Construct a new delegation cache.
    ///
    /// Note that the capacity determines the maximum number of cache entries, not their total size
    /// in memory.
    pub(super) fn new(capacity: u64, min_ttl: Duration, max_ttl: Duration) -> Self {
        Self {
            cache: Cache::builder()
                .max_capacity(capacity)
                .expire_after(DelegationExpiry)
                .build(),
            min_ttl,
            max_ttl,
        }
    }

    /// Insert an entry for a referral response.
    pub(super) fn insert(&self, zone_name: LowerName, referral_response: Message, now: Instant) {
        let record_ttl = match referral_response.all_sections().map(|r| r.ttl).min() {
            Some(ttl) => Duration::from_secs(ttl.into()),
            None => self.min_ttl,
        };
        let clamped_ttl = Ord::clamp(record_ttl, self.min_ttl, self.max_ttl);
        self.cache.insert(
            zone_name,
            DelegationEntry {
                referral_response,
                original_time: now,
                valid_until: now + clamped_ttl,
            },
        );
    }

    /// Try to get a cached referral response for the given zone.
    pub(super) fn get(&self, zone_name: &LowerName, now: Instant) -> Option<Message> {
        let entry = self.cache.get(zone_name)?;
        if now > entry.valid_until {
            return None;
        }
        Some(entry.updated_ttl(now))
    }
}

struct DelegationExpiry;

impl Expiry<LowerName, DelegationEntry> for DelegationExpiry {
    fn expire_after_create(
        &self,
        _key: &LowerName,
        value: &DelegationEntry,
        created_at: Instant,
    ) -> Option<Duration> {
        Some(value.ttl(created_at))
    }

    fn expire_after_update(
        &self,
        _key: &LowerName,
        value: &DelegationEntry,
        updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.ttl(updated_at))
    }
}

#[derive(Clone)]
struct DelegationEntry {
    referral_response: Message,
    original_time: Instant,
    valid_until: Instant,
}

impl DelegationEntry {
    /// Return the message stored in this entry, with modified TTLs.
    fn updated_ttl(self, now: Instant) -> Message {
        let elapsed = u32::try_from(now.saturating_duration_since(self.original_time).as_secs())
            .unwrap_or(u32::MAX);
        let mut response = self.referral_response;
        for section in [
            &mut response.answers,
            &mut response.authorities,
            &mut response.additionals,
        ] {
            for record in section {
                record.decrement_ttl(elapsed);
            }
        }
        response
    }

    /// Returns the remaining time that this cache entry is valid for.
    fn ttl(&self, now: Instant) -> Duration {
        self.valid_until.saturating_duration_since(now)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ops::Deref,
        time::{Duration, Instant},
    };

    use super::DelegationCache;
    use crate::{
        net::DnsError,
        proto::{
            op::{DnsResponse, Message, OpCode, Query},
            rr::{
                LowerName, Name, RData, Record, RecordType,
                rdata::{A, NS},
            },
        },
    };

    #[test]
    fn referral_response_cache_ttl() {
        let now = Instant::now();

        let name = LowerName::from(Name::from_ascii("example.com.").unwrap());

        let mut message = Message::response(0, OpCode::Query);
        message.add_query(Query::new(name.deref().clone(), RecordType::NS));
        // Referral NS record with TTL=300
        message.add_authority(Record::from_rdata(
            name.deref().clone(),
            300,
            RData::NS(NS(Name::from_ascii("ns1.example.com.").unwrap())),
        ));
        message.authoritative = false;

        // Confirm that this response goes down the positive response code path.
        // This test may need to be updated or deleted when referral response handling is changed.
        let response = DnsResponse::from_message(message.clone()).unwrap();
        let result = DnsError::from_response(response, false);
        assert!(
            result.is_ok(),
            "expected referral response to be returned in Ok: {result:?}"
        );

        let cache = DelegationCache::new(
            1,
            Duration::from_secs(0),
            Duration::from_secs(u32::MAX.into()),
        );
        cache.insert(name.clone(), result.unwrap().into_message(), now);

        let valid_until = cache.cache.get(&name).unwrap().valid_until;
        assert_eq!(valid_until, now + Duration::from_secs(300));
    }

    #[test]
    fn test_ttl_clamping() {
        let now = Instant::now();

        let name = Name::from_ascii("example.com.").unwrap();
        let lower_name = LowerName::from(&name);

        let ns1 = Name::from_ascii("z.name-servers.net.").unwrap();
        let ns2 = Name::from_ascii("z.name-servers.com.").unwrap();

        let mut message = Message::response(0, OpCode::Query);
        message.add_query(Query::new(name.clone(), RecordType::A));
        message.add_authority(Record::from_rdata(
            name.clone(),
            300,
            RData::NS(NS(ns1.clone())),
        ));
        message.add_authority(Record::from_rdata(
            name.clone(),
            300,
            RData::NS(NS(ns2.clone())),
        ));
        message.add_additional(Record::from_rdata(
            ns1.clone(),
            500,
            RData::A(A::new(10, 0, 0, 1)),
        ));
        message.add_additional(Record::from_rdata(
            ns2.clone(),
            1,
            RData::A(A::new(10, 0, 0, 2)),
        ));
        message.authoritative = false;

        let cache = DelegationCache::new(10, Duration::from_secs(5), Duration::from_secs(400));
        cache.insert(lower_name.clone(), message.clone(), now);

        let output_1 = cache.get(&lower_name, now).unwrap();
        assert_eq!(output_1.answers, []);
        assert_eq!(output_1.authorities, message.authorities);
        assert_eq!(output_1.additionals, message.additionals);

        let output_2 = cache
            .get(&lower_name, now + Duration::from_secs(2))
            .unwrap();
        assert_eq!(output_2.answers.len(), 0);
        assert_eq!(output_2.authorities.len(), 2);
        assert_eq!(output_2.additionals.len(), 2);
        assert_eq!(output_2.authorities[0].name, message.authorities[0].name);
        assert_eq!(output_2.authorities[0].ttl, 298);
        assert_eq!(output_2.authorities[0].data, message.authorities[0].data);
        assert_eq!(output_2.authorities[1].name, message.authorities[1].name);
        assert_eq!(output_2.authorities[1].ttl, 298);
        assert_eq!(output_2.authorities[1].data, message.authorities[1].data);
        assert_eq!(output_2.additionals[0].name, message.additionals[0].name);
        assert_eq!(output_2.additionals[0].ttl, 498);
        assert_eq!(output_2.additionals[0].data, message.additionals[0].data);
        assert_eq!(output_2.additionals[1].name, message.additionals[1].name);
        assert_eq!(output_2.additionals[1].ttl, 0);
        assert_eq!(output_2.additionals[1].data, message.additionals[1].data);

        assert_eq!(cache.get(&lower_name, now + Duration::from_secs(10)), None);
    }
}

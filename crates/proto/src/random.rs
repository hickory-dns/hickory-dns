//! Random values used by the DNS protocol: query ids, UDP source ports, 0x20 case
//! randomization and the initial SRTT jitter of name servers.
//!
//! By default these come from `rand`'s thread-local generator (feature `thread-rng`, on by
//! default). An application that must draw all of its security-relevant randomness from one
//! source (for example a validated module's DRBG) installs that source once, before the first
//! query, with [`set_random_source`]; every random value in hickory-proto, hickory-net and
//! hickory-resolver is then drawn from it. Without the `thread-rng` feature a source must be
//! installed: asking for a random value without one panics instead of falling back.

use core::convert::Infallible;
use std::sync::OnceLock;

use rand::distr::uniform::{SampleRange, SampleUniform};
use rand::distr::{Distribution, StandardUniform};
use rand::{RngExt, TryRng};

/// A source of random bytes supplied by the application.
pub trait RandomSource: Send + Sync {
    /// Fills `dest` completely with random bytes.
    ///
    /// A source that cannot produce random bytes must panic rather than return, since DNS
    /// query ids and source ports must never be predictable.
    fn fill(&self, dest: &mut [u8]);
}

static SOURCE: OnceLock<&'static dyn RandomSource> = OnceLock::new();

/// Installs the process-wide random source.
///
/// Call it once, before the first query. The first call wins: a later call leaves the
/// installed source in place and returns its argument as the error.
pub fn set_random_source(
    source: &'static dyn RandomSource,
) -> Result<(), &'static dyn RandomSource> {
    SOURCE.set(source)
}

/// Returns `true` if a source has been installed with [`set_random_source`].
pub fn random_source_installed() -> bool {
    SOURCE.get().is_some()
}

/// Returns a random value of type `T`, drawn from the installed source if there is one.
pub fn random<T>() -> T
where
    StandardUniform: Distribution<T>,
{
    match SOURCE.get() {
        Some(source) => SourceRng(*source).random(),
        None => fallback::random(),
    }
}

/// Returns a random value in `range`, drawn from the installed source if there is one.
///
/// # Panics
/// If `range` is empty.
pub fn random_range<T, R>(range: R) -> T
where
    T: SampleUniform,
    R: SampleRange<T>,
{
    match SOURCE.get() {
        Some(source) => SourceRng(*source).random_range(range),
        None => fallback::random_range(range),
    }
}

/// Adapts an installed [`RandomSource`] to `rand`'s generator traits.
struct SourceRng(&'static dyn RandomSource);

impl TryRng for SourceRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.0.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.0.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill(dst);
        Ok(())
    }
}

#[cfg(feature = "thread-rng")]
mod fallback {
    pub(super) use rand::{random, random_range};
}

#[cfg(not(feature = "thread-rng"))]
mod fallback {
    use rand::distr::uniform::{SampleRange, SampleUniform};
    use rand::distr::{Distribution, StandardUniform};

    const NO_SOURCE: &str = "hickory-proto: no random source installed; call \
                             `hickory_proto::random::set_random_source` or enable the `thread-rng` feature";

    pub(super) fn random<T>() -> T
    where
        StandardUniform: Distribution<T>,
    {
        panic!("{NO_SOURCE}")
    }

    pub(super) fn random_range<T, R>(_range: R) -> T
    where
        T: SampleUniform,
        R: SampleRange<T>,
    {
        panic!("{NO_SOURCE}")
    }
}

#[cfg(all(test, feature = "thread-rng"))]
mod tests {
    use core::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A source that counts the bytes it hands out. It must still be random: other tests in this
    /// binary (label case randomization, for one) then draw from it.
    struct Counting(AtomicU64);

    impl RandomSource for Counting {
        fn fill(&self, dest: &mut [u8]) {
            self.0.fetch_add(dest.len() as u64, Ordering::Relaxed);
            rand::fill(dest);
        }
    }

    static COUNTING: Counting = Counting(AtomicU64::new(0));

    #[test]
    fn installed_source_is_the_only_one_consulted() {
        // Other tests in this binary may draw random values too; they then draw from this
        // source, which is fine: only the counter's growth is asserted here.
        let _ = set_random_source(&COUNTING);
        assert!(random_source_installed());

        let before = COUNTING.0.load(Ordering::Relaxed);
        let _: u16 = random();
        let after_id = COUNTING.0.load(Ordering::Relaxed);
        assert!(
            after_id > before,
            "random() did not draw from the installed source"
        );

        let jitter: u64 = random_range(1..32);
        assert!((1..32).contains(&jitter));
        assert!(COUNTING.0.load(Ordering::Relaxed) > after_id);

        // A second install is refused and leaves the first in place.
        static OTHER: Counting = Counting(AtomicU64::new(0));
        assert!(set_random_source(&OTHER).is_err());
        let _: u32 = random();
        assert_eq!(OTHER.0.load(Ordering::Relaxed), 0);
    }
}

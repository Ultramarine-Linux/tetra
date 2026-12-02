//! Per-address throttling for `setup.redeem`, and the doubling backoff shared
//! with the global setup-code and second-factor counters.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
};

/// Wrong codes allowed per address before its own backoff starts.
const ADDRESS_FREE_ATTEMPTS: u32 = 3;
/// First per-address wait, in seconds; it doubles with every further failure.
const ADDRESS_BASE_BACKOFF: i64 = 30;
/// Longest per-address wait, in seconds.
const ADDRESS_MAX_BACKOFF: i64 = 3600;
/// Addresses remembered at most; the least recently seen are forgotten first.
const ADDRESS_MAX_TRACKED: usize = 4096;

/// Per-address throttle for `setup.redeem`, in memory.
#[derive(Debug, Default)]
pub(super) struct AddressThrottle {
    addresses: Mutex<Addresses>,
}

/// The throttle's state, locked for one attempt by [`AddressThrottle::lock`].
#[derive(Debug, Default)]
pub(super) struct Addresses {
    entries: HashMap<String, AddressEntry>,
}

#[derive(Debug, Clone, Copy, Default)]
struct AddressEntry {
    failures: u32,
    retry_at: i64,
    last_seen: i64,
}

impl AddressThrottle {
    /// Lock the throttle for one attempt. Hold the guard from
    /// [`Addresses::check`] until the outcome is recorded, so concurrent
    /// attempts from one address cannot all pass the check before the first
    /// failure is counted.
    pub(super) fn lock(&self) -> MutexGuard<'_, Addresses> {
        self.addresses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Addresses {
    /// `Err(retry_after)` while `key` must wait.
    ///
    /// # Errors
    /// Returns the seconds `key` still has to wait.
    pub(super) fn check(&self, key: &str, now: i64) -> Result<(), i64> {
        match self.entries.get(key) {
            Some(entry) if now < entry.retry_at => Err(entry.retry_at.saturating_sub(now)),
            _ => Ok(()),
        }
    }

    /// Record a wrong code from `key`.
    pub(super) fn failed(&mut self, key: &str, now: i64) {
        let entries = &mut self.entries;
        if !entries.contains_key(key) && entries.len() >= ADDRESS_MAX_TRACKED {
            // Forget the address seen longest ago.
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(key, _)| key.clone())
            {
                entries.remove(&oldest);
            }
        }
        let entry = entries.entry(key.to_owned()).or_default();
        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen = now;
        if let Some(excess) = entry.failures.checked_sub(ADDRESS_FREE_ATTEMPTS) {
            entry.retry_at = now.saturating_add(doubling_backoff(
                excess,
                ADDRESS_BASE_BACKOFF,
                ADDRESS_MAX_BACKOFF,
            ));
        }
    }

    /// Forget `key` after it redeemed the code.
    pub(super) fn succeeded(&mut self, key: &str) {
        self.entries.remove(key);
    }
}

/// Seconds to wait after `excess` failures beyond the free attempts: `base`,
/// doubled for each further failure, at most `max`.
pub(super) fn doubling_backoff(excess: u32, base: i64, max: i64) -> i64 {
    2_i64
        .checked_pow(excess)
        .and_then(|factor| factor.checked_mul(base))
        .map_or(max, |wait| wait.min(max))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_address_is_throttled_before_the_global_counter() {
        let throttle = AddressThrottle::default();
        let mut throttle = throttle.lock();
        let mut now = 0;
        for _ in 0..ADDRESS_FREE_ATTEMPTS {
            throttle.check("192.0.2.1", now).unwrap();
            throttle.failed("192.0.2.1", now);
        }
        // Waits start well before the global counter's free attempts run
        // out, and only for this address.
        assert_eq!(throttle.check("192.0.2.1", now), Err(ADDRESS_BASE_BACKOFF));
        throttle.check("192.0.2.2", now).unwrap();
        now += ADDRESS_BASE_BACKOFF;
        throttle.check("192.0.2.1", now).unwrap();
        throttle.failed("192.0.2.1", now);
        assert_eq!(
            throttle.check("192.0.2.1", now),
            Err(2 * ADDRESS_BASE_BACKOFF)
        );
        throttle.succeeded("192.0.2.1");
        throttle.check("192.0.2.1", now).unwrap();
    }

    #[test]
    fn the_throttle_forgets_the_oldest_address_when_full() {
        let throttle = AddressThrottle::default();
        let mut throttle = throttle.lock();
        for i in 0..ADDRESS_MAX_TRACKED {
            for _ in 0..=ADDRESS_FREE_ATTEMPTS {
                throttle.failed(&format!("a{i}"), i64::try_from(i).unwrap());
            }
        }
        throttle.check("a0", 0).unwrap_err();
        throttle.failed("new", 0);
        assert_eq!(throttle.entries.len(), ADDRESS_MAX_TRACKED);
        throttle.check("a0", 0).unwrap();
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        assert_eq!(doubling_backoff(0, 1, 300), 1);
        assert_eq!(doubling_backoff(3, 1, 300), 8);
        assert_eq!(doubling_backoff(30, 1, 300), 300);
        assert_eq!(doubling_backoff(u32::MAX, 1, 300), 300);
        let address = |excess| doubling_backoff(excess, ADDRESS_BASE_BACKOFF, ADDRESS_MAX_BACKOFF);
        assert_eq!(address(0), ADDRESS_BASE_BACKOFF);
        assert_eq!(address(2), 4 * ADDRESS_BASE_BACKOFF);
        assert_eq!(address(20), ADDRESS_MAX_BACKOFF);
        // 2^62 fits, times the base does not.
        assert_eq!(address(62), ADDRESS_MAX_BACKOFF);
        assert_eq!(address(u32::MAX), ADDRESS_MAX_BACKOFF);
    }
}

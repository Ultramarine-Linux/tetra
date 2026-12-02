use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

// caps memory unauthenticated callers can make us hold
pub const MAX_PENDING: usize = 4096;
pub const MAX_PER_OWNER: usize = 16;

pub struct Pending<T> {
    entries: Mutex<HashMap<String, Entry<T>>>,
}

struct Entry<T> {
    owner: Option<String>,
    created: u64,
    expires_at: i64,
    failures: u32,
    value: T,
}

pub struct Attempt<T> {
    id: String,
    owner: Option<String>,
    expires_at: i64,
    failures: u32,
    value: T,
}

impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<T> Pending<T> {
    pub fn insert(
        &self,
        owner: Option<&str>,
        value: T,
        expires_at: i64,
        now: i64,
    ) -> Option<String> {
        let mut bytes = [0_u8; 24];
        rand::fill(&mut bytes);
        let id = URL_SAFE_NO_PAD.encode(bytes);
        self.put(id.clone(), owner, value, expires_at, 0, now)
            .then_some(id)
    }

    pub fn take(&self, id: &str, now: i64) -> Option<T> {
        self.take_attempt(id, now).map(|attempt| attempt.value)
    }

    pub fn take_attempt(&self, id: &str, now: i64) -> Option<Attempt<T>> {
        let (id, entry) = self.lock().remove_entry(id)?;
        (entry.expires_at > now).then_some(Attempt {
            id,
            owner: entry.owner,
            expires_at: entry.expires_at,
            failures: entry.failures,
            value: entry.value,
        })
    }

    pub fn retry(&self, attempt: Attempt<T>, max_failures: u32, now: i64) {
        if attempt.failures < max_failures {
            self.put(
                attempt.id,
                attempt.owner.as_deref(),
                attempt.value,
                attempt.expires_at,
                attempt.failures,
                now,
            );
        }
    }

    fn put(
        &self,
        id: String,
        owner: Option<&str>,
        value: T,
        expires_at: i64,
        failures: u32,
        now: i64,
    ) -> bool {
        let mut entries = self.lock();
        entries.retain(|_, entry| entry.expires_at > now);
        if let Some(owner) = owner {
            let mut mine: Vec<_> = entries
                .iter()
                .filter(|(_, entry)| entry.owner.as_deref() == Some(owner))
                .map(|(id, entry)| (entry.created, id.clone()))
                .collect();
            if mine.len() >= MAX_PER_OWNER {
                mine.sort_unstable();
                let excess = mine.len().saturating_sub(MAX_PER_OWNER - 1);
                for (_, oldest) in mine.into_iter().take(excess) {
                    entries.remove(&oldest);
                }
            }
        }
        if entries.len() >= MAX_PENDING {
            return false;
        }
        entries.insert(
            id,
            Entry {
                owner: owner.map(str::to_owned),
                created: next_sequence(),
                expires_at,
                failures,
                value,
            },
        );
        true
    }

    pub fn remove_where<F: Fn(&T) -> bool>(&self, select: F) {
        self.lock().retain(|_, entry| !select(&entry.value));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry<T>>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl<T> Attempt<T> {
    pub const fn failed(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }
}

impl<T> std::ops::Deref for Attempt<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

fn next_sequence() -> u64 {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    SEQUENCE.fetch_add(1, Ordering::Relaxed)
}

// only real IPs come out of this so text a client made up never reaches PAM
// (PAM_RHOST)
#[must_use]
pub(crate) fn client_ip(remote_addr: Option<&str>) -> Option<IpAddr> {
    let remote_addr = remote_addr?.trim();
    let unbracketed = remote_addr
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(remote_addr);
    let ip = unbracketed
        .parse::<IpAddr>()
        .or_else(|_| remote_addr.parse::<SocketAddr>().map(|addr| addr.ip()))
        .ok()?;
    Some(ip.to_canonical())
}

// IPv6 is grouped by /64 since that's what one host usually controls. no
// address means no owner, so callers can't mint owners from arbitrary strings
#[must_use]
pub(crate) fn source_owner(remote_addr: Option<&str>) -> Option<String> {
    Some(match client_ip(remote_addr)? {
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
        ip @ IpAddr::V4(_) => ip.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_entries_are_single_use_and_expire() {
        let pending = Pending::default();
        let id = pending.insert(Some("o"), "a", 100, 0).unwrap();
        assert_eq!(pending.take(&id, 50), Some("a"));
        assert_eq!(pending.take(&id, 50), None);

        let id = pending.insert(None, "b", 100, 0).unwrap();
        assert_eq!(pending.take(&id, 100), None);
    }

    #[test]
    fn retried_entries_keep_their_failures() {
        let pending = Pending::default();
        let id = pending.insert(Some("o"), "a", 100, 0).unwrap();
        let mut attempt = pending.take_attempt(&id, 10).unwrap();
        attempt.failed();
        pending.retry(attempt, 2, 10);
        let mut attempt = pending.take_attempt(&id, 20).unwrap();
        assert_eq!(*attempt, "a");
        attempt.failed();
        pending.retry(attempt, 2, 20);
        assert_eq!(pending.take(&id, 30), None);
    }

    #[test]
    fn pending_entries_are_bounded() {
        let pending = Pending::default();
        for _ in 0..MAX_PENDING {
            pending.insert(None, (), 100, 0).unwrap();
        }
        assert!(pending.insert(Some("new"), (), 100, 0).is_none());
        let retried = Attempt {
            id: "retried".into(),
            owner: Some("new".into()),
            expires_at: 100,
            failures: 0,
            value: (),
        };
        pending.retry(retried, 1, 0);
        assert!(pending.take("retried", 0).is_none());
        assert!(pending.insert(Some("new"), (), 200, 100).is_some());
    }

    #[test]
    fn one_owner_replaces_its_own_oldest_entries() {
        let pending = Pending::default();
        let other = pending.insert(Some("other"), 0, 100, 0).unwrap();
        let first = pending.insert(Some("flood"), 1, 100, 0).unwrap();
        for value in 0..MAX_PENDING {
            pending.insert(Some("flood"), value, 100, 0).unwrap();
        }
        assert_eq!(pending.take(&first, 1), None);
        assert_eq!(pending.take(&other, 1), Some(0));
        assert_eq!(pending.lock().len(), MAX_PER_OWNER);
    }

    #[test]
    fn login_sources_group_ipv6_by_prefix() {
        let owner = |addr| source_owner(Some(addr));
        assert_eq!(owner("192.0.2.1"), owner("192.0.2.1:443"));
        assert_ne!(owner("192.0.2.1"), owner("192.0.2.2"));
        assert_eq!(owner("2001:db8:1:2::1"), owner("2001:db8:1:2:ffff::9"));
        assert_ne!(owner("2001:db8:1:2::1"), owner("2001:db8:1:3::1"));
        assert_eq!(owner("::ffff:192.0.2.1"), owner("192.0.2.1"));
        assert_eq!(owner("198.51.100.7:51234").as_deref(), Some("198.51.100.7"));
        assert_eq!(owner("198.51.100.7:51235"), owner("198.51.100.7"));
        assert_eq!(
            owner("[2001:db8:1:2::7]:51234").as_deref(),
            Some("2001:db8:1:2::/64")
        );
        assert_eq!(owner("[2001:db8:1:2::8]"), owner("[2001:db8:1:2::7]:1"));
        assert_eq!(owner("x, 192.0.2.1"), None);
        assert_eq!(source_owner(None), None);
    }
}

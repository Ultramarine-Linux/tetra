#![allow(clippy::unwrap_in_result)]

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};

use itertools::Itertools;

use crate::prelude::*;

use super::{clock::Clock, seal::Sealer};

// only tags the blob with its name, this is not encryption
#[derive(Debug, Clone, Copy, Default)]
pub struct FakeSealer;

#[derive(Debug, Default)]
pub struct RecordingHost {
    calls: std::sync::Mutex<Vec<String>>,
    failing: std::sync::Mutex<BTreeMap<String, String>>,
}

#[derive(Debug)]
pub struct ManualClock(AtomicI64);

#[derive(Debug, Default)]
pub struct MockPasswords {
    passwords: std::sync::Mutex<BTreeMap<String, String>>,
    expired: std::sync::Mutex<HashSet<String>>,
    denied_accounts: std::sync::Mutex<HashSet<String>>,
    locked_out: std::sync::Mutex<HashSet<String>>,
    calls: std::sync::Mutex<Vec<String>>,
}

#[derive(Debug, Default)]
pub struct StaticAccounts(std::sync::Mutex<Vec<super::accounts::Account>>);

pub struct TestHost {
    pub service: super::AuthService,
    pub config: super::AuthConfig,
    pub accounts: std::sync::Arc<StaticAccounts>,
    pub passwords: std::sync::Arc<MockPasswords>,
    pub clock: std::sync::Arc<ManualClock>,
    pub host: std::sync::Arc<RecordingHost>,
}

pub const TEST_EPOCH: i64 = 1_800_000_000;

impl Sealer for FakeSealer {
    fn seal(&self, name: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok([format!("fake:{name}:").as_bytes(), plaintext].concat())
    }

    fn unseal(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        sealed
            .strip_prefix(format!("fake:{name}:").as_bytes())
            .map(<[u8]>::to_vec)
            .context("blob was not sealed under this name")
    }
}

impl RecordingHost {
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    pub fn fail(&self, command: &str) {
        self.fail_with(command, &format!("`{command}` failed"));
    }

    pub fn fail_with(&self, command: &str, message: &str) {
        self.failing
            .lock()
            .unwrap()
            .insert(command.into(), message.into());
    }

    pub fn succeed(&self, command: &str) {
        self.failing.lock().unwrap().remove(command);
    }

    pub fn clear(&self) {
        self.calls.lock().unwrap().clear();
    }
}

impl super::host::HostControl for RecordingHost {
    fn run(&self, program: &str, args: &[&str]) -> Result<()> {
        let command = std::iter::once(program)
            .chain(args.iter().copied())
            .join(" ");
        self.calls.lock().unwrap().push(command.clone());
        match self.failing.lock().unwrap().get(&command) {
            Some(message) => bail!("{message}"),
            None => Ok(()),
        }
    }
}

impl ManualClock {
    #[must_use]
    pub const fn new(now: i64) -> Self {
        Self(AtomicI64::new(now))
    }

    pub fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl MockPasswords {
    pub fn set(&self, username: &str, password: &str) {
        self.passwords
            .lock()
            .unwrap()
            .insert(username.into(), password.into());
    }

    pub fn expire(&self, username: &str) {
        self.expired.lock().unwrap().insert(username.into());
    }

    pub fn deny_account(&self, username: &str) {
        self.denied_accounts.lock().unwrap().insert(username.into());
    }

    pub fn lock_out(&self, username: &str) {
        self.locked_out.lock().unwrap().insert(username.into());
    }

    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl super::pam::PasswordBackend for MockPasswords {
    fn authenticate(
        &self,
        username: &str,
        password: &str,
        _rhost: Option<&str>,
    ) -> super::pam::PamOutcome {
        use super::pam::PamOutcome;
        self.calls.lock().unwrap().push(format!("auth:{username}"));
        if self.locked_out.lock().unwrap().contains(username) {
            return PamOutcome::Denied;
        }
        let correct = self.passwords.lock().unwrap().get(username).cloned();
        if correct.as_deref() != Some(password) || password.is_empty() {
            return PamOutcome::Denied;
        }
        if self.expired.lock().unwrap().contains(username) {
            return PamOutcome::PasswordExpired;
        }
        if self.denied_accounts.lock().unwrap().contains(username) {
            return PamOutcome::Denied;
        }
        PamOutcome::Success
    }

    fn check_account(&self, username: &str, _rhost: Option<&str>) -> super::pam::PamOutcome {
        use super::pam::PamOutcome;
        self.calls
            .lock()
            .unwrap()
            .push(format!("account:{username}"));
        if self.denied_accounts.lock().unwrap().contains(username) {
            PamOutcome::Denied
        } else {
            PamOutcome::Success
        }
    }
}

impl StaticAccounts {
    pub fn add(&self, name: &str, uid: u32, groups: &[&str]) {
        self.put(super::accounts::Account {
            uid,
            gid: uid,
            name: name.into(),
            shell: "/bin/bash".into(),
            groups: std::iter::once(name)
                .chain(groups.iter().copied())
                .map(str::to_owned)
                .collect(),
            shadow: super::accounts::ShadowState::Active,
        });
    }

    pub fn put(&self, account: super::accounts::Account) {
        let mut accounts = self.0.lock().unwrap();
        accounts.retain(|existing| existing.uid != account.uid && existing.name != account.name);
        accounts.push(account);
    }

    pub fn update<F: FnOnce(&mut super::accounts::Account)>(&self, name: &str, change: F) {
        let mut accounts = self.0.lock().unwrap();
        if let Some(account) = accounts.iter_mut().find(|account| account.name == name) {
            change(account);
        }
    }

    pub fn remove(&self, name: &str) {
        self.0
            .lock()
            .unwrap()
            .retain(|account| account.name != name);
    }
}

impl super::accounts::AccountSource for StaticAccounts {
    fn by_name(&self, name: &str) -> Result<Option<super::accounts::Account>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .find(|a| a.name == name)
            .cloned())
    }

    fn by_uid(&self, uid: u32) -> Result<Option<super::accounts::Account>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .find(|a| a.uid == uid)
            .cloned())
    }

    fn local_accounts(&self) -> Result<Vec<super::accounts::LocalAccount>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|a| super::accounts::LocalAccount {
                uid: a.uid,
                name: a.name.clone(),
                shell: a.shell.clone(),
            })
            .collect())
    }
}

impl TestHost {
    pub fn new(root: &Path) -> Result<Self> {
        Self::with_dispatcher(root, |dispatcher| dispatcher)
    }

    pub fn with_dispatcher<F>(root: &Path, customize: F) -> Result<Self>
    where
        F: FnOnce(crate::agent::Dispatcher) -> crate::agent::Dispatcher,
    {
        use std::sync::Arc;
        let config = super::AuthConfig {
            state_dir: root.join("var/lib/tetra"),
            run_dir: root.join("run/tetra"),
            issue_dir: root.join("run/issue.d"),
            caddy_sites_dir: root.join("etc/caddy/Caddyfile.d"),
            caddy_env_file: root.join("etc/caddy/tetra-dns.env"),
            caddy_root_ca: root.join("var/lib/caddy/pki/authorities/local/root.crt"),
            systemd_dir: root.join("etc/systemd/system"),
            dashboard_env_file: root.join("etc/ultramarine-dashboard/env"),
            tetra_binary: "/usr/bin/tetra".into(),
            dashboard_upstream: super::access::DEFAULT_DASHBOARD_UPSTREAM.to_owned(),
            public_dir: root.join("var/lib/tetra-public"),
            session_policy: super::sessions::SessionPolicy::default(),
        };
        let accounts = Arc::new(StaticAccounts::default());
        let passwords = Arc::new(MockPasswords::default());
        let clock = Arc::new(ManualClock::new(TEST_EPOCH));
        let host = Arc::new(RecordingHost::default());
        let queue = crate::agent::queue::DispatchQueue::spawn(
            customize(config.dispatcher().with_session_revocation(
                super::users::UserStore::new(config.auth_dir().join("users")),
                Arc::clone(&accounts) as _,
            )),
            crate::agent::queue::DEFAULT_QUEUE_CAPACITY,
        );
        let service = super::AuthService::new(
            config.clone(),
            super::Backends {
                accounts: Arc::clone(&accounts) as _,
                passwords: Arc::clone(&passwords) as _,
                sealer: Arc::new(FakeSealer),
                clock: Arc::clone(&clock) as _,
                policy: super::accounts::LoginPolicy {
                    uid_min: 1000,
                    shells: vec!["/bin/bash".into()],
                    excluded: super::accounts::DEFAULT_EXCLUDED
                        .iter()
                        .map(|name| (*name).to_owned())
                        .collect(),
                },
                host: Arc::clone(&host) as _,
            },
            queue,
        )?;
        Ok(Self {
            service,
            config,
            accounts,
            passwords,
            clock,
            host,
        })
    }

    pub fn record_setup_account(&self, session_id: &str, name: &str) -> Result<()> {
        self.service.record_setup_account(session_id, name)
    }

    pub fn restart(&self) -> Result<super::AuthService> {
        use std::sync::Arc;
        super::AuthService::new(
            self.config.clone(),
            super::Backends {
                accounts: Arc::clone(&self.accounts) as _,
                passwords: Arc::clone(&self.passwords) as _,
                sealer: Arc::new(FakeSealer),
                clock: Arc::clone(&self.clock) as _,
                policy: super::accounts::LoginPolicy {
                    uid_min: 1000,
                    shells: vec!["/bin/bash".into()],
                    excluded: vec!["ultramarine-apps".into()],
                },
                host: Arc::clone(&self.host) as _,
            },
            crate::agent::queue::DispatchQueue::spawn(
                self.config.dispatcher().with_session_revocation(
                    super::users::UserStore::new(self.config.auth_dir().join("users")),
                    Arc::clone(&self.accounts) as _,
                ),
                crate::agent::queue::DEFAULT_QUEUE_CAPACITY,
            ),
        )
    }
}

//! Who may log in, and who is an administrator.
//!
//! Identity is the host's system accounts. An account may log in to the
//! dashboard when:
//!
//! - its UID is at least `UID_MIN` from `/etc/login.defs` (default 1000),
//! - its shell is listed in `/etc/shells` and is not a `nologin`/`false` shell,
//! - its shadow entry is not locked (`!`/`*`) and has not expired, and
//! - it is not on the exclusion list (`ultramarine-apps` by default).
//!
//! This is checked on every login, including passkey logins, and again on
//! every request a session makes. Administrators are members of
//! `ultramarine-admin` or `wheel`, resolved fresh for every privileged action.

use nix::unistd::{Gid, Group, User, getgrouplist};
use std::collections::HashMap;
use std::ffi::CString;
use std::sync::Arc;

use crate::auth::store::Cached;

use crate::prelude::*;

/// Groups whose members are administrators.
const ADMIN_GROUPS: &[&str] = &["ultramarine-admin", "wheel"];
/// Accounts that never log in to the dashboard, whatever their shell.
pub const DEFAULT_EXCLUDED: &[&str] = &["ultramarine-apps"];
const DEFAULT_UID_MIN: u32 = 1000;
const SECONDS_PER_DAY: i64 = 86_400;

/// Password-state facts from `/etc/shadow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowState {
    Active,
    Locked,
    Expired,
    /// No shadow entry (for example an account from another NSS source).
    /// PAM's account stack still applies.
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShadowEntry {
    locked: bool,
    expires: Option<i64>,
}

type ShadowTable = HashMap<String, ShadowEntry>;

/// A host account as seen by Tetra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub shell: String,
    /// Names of every group the account belongs to, primary group included.
    pub groups: Vec<String>,
    pub shadow: ShadowState,
}

/// An `/etc/passwd` entry: enough to rule an account out before resolving
/// its groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAccount {
    pub uid: u32,
    pub name: String,
    pub shell: String,
}

/// Source of host accounts. [`SystemAccounts`] in production.
pub trait AccountSource: Send + Sync {
    /// # Errors
    /// Fails when the account database cannot be read.
    fn by_name(&self, name: &str) -> Result<Option<Account>>;
    /// # Errors
    /// Fails when the account database cannot be read.
    fn by_uid(&self, uid: u32) -> Result<Option<Account>>;
    /// Every local account, used to look for an eligible administrator
    /// before setup completes.
    ///
    /// # Errors
    /// Fails when the account database cannot be read.
    fn local_accounts(&self) -> Result<Vec<LocalAccount>>;
}

/// Accounts from NSS, with shadow state read from `/etc/shadow`.
#[derive(Debug, Clone)]
pub struct SystemAccounts {
    pub passwd: PathBuf,
    pub shadow: PathBuf,
    shadow_cache: Cached<ShadowTable>,
}

/// Why an account may not log in. Logged, never shown to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ineligible {
    SystemAccount,
    NoLoginShell,
    Locked,
    Expired,
    Excluded,
}

/// The login rules, loaded from `/etc/login.defs` and `/etc/shells`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginPolicy {
    pub uid_min: u32,
    pub shells: Vec<String>,
    pub excluded: Vec<String>,
}

impl ShadowEntry {
    fn state(&self, today: i64) -> ShadowState {
        if self.locked {
            ShadowState::Locked
        } else if self.expires.is_some_and(|days| today >= days) {
            ShadowState::Expired
        } else {
            ShadowState::Active
        }
    }
}

impl Account {
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.groups
            .iter()
            .any(|group| ADMIN_GROUPS.contains(&group.as_str()))
    }
}

impl Default for SystemAccounts {
    fn default() -> Self {
        Self {
            passwd: "/etc/passwd".into(),
            shadow: "/etc/shadow".into(),
            shadow_cache: Cached::new(),
        }
    }
}

impl SystemAccounts {
    fn shadow_table(&self) -> Result<Arc<ShadowTable>> {
        self.shadow_cache.get((), &self.shadow, || {
            match fs::read_to_string(&self.shadow) {
                Ok(text) => Ok(parse_shadow(&text)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(ShadowTable::new()),
                Err(error) => Err(error)
                    .with_context(|| format!("failed to read `{}`", self.shadow.display())),
            }
        })
    }
    fn account(&self, user: User) -> Result<Account> {
        let name = CString::new(user.name.as_str())?;
        let groups = getgrouplist(&name, user.gid)
            .with_context(|| format!("failed to list groups of `{}`", user.name))?
            .into_iter()
            .filter_map(|gid: Gid| Group::from_gid(gid).ok().flatten().map(|group| group.name))
            .collect();
        let shadow = self
            .shadow_table()?
            .get(&user.name)
            .map_or(ShadowState::Missing, |entry| entry.state(today()));
        Ok(Account {
            uid: user.uid.as_raw(),
            gid: user.gid.as_raw(),
            shell: user.shell.to_string_lossy().into_owned(),
            name: user.name,
            groups,
            shadow,
        })
    }
}

fn parse_shadow(text: &str) -> ShadowTable {
    let mut table = ShadowTable::new();
    for line in text.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        let password = fields.next().unwrap_or_default();
        let expires = fields.nth(5).and_then(|days| days.parse().ok());
        table.entry(name.to_owned()).or_insert_with(|| ShadowEntry {
            locked: password.starts_with(['!', '*']),
            expires,
        });
    }
    table
}

/// Entries of `/etc/passwd`. Lines without a name or numeric UID are
/// skipped, NSS would not resolve them either.
fn parse_passwd(text: &str) -> Vec<LocalAccount> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let name = *fields.first()?;
            if name.is_empty() || name.starts_with('#') {
                return None;
            }
            Some(LocalAccount {
                uid: fields.get(2)?.parse().ok()?,
                name: name.to_owned(),
                shell: fields.get(6).copied().unwrap_or_default().to_owned(),
            })
        })
        .collect()
}

impl AccountSource for SystemAccounts {
    fn by_name(&self, name: &str) -> Result<Option<Account>> {
        if name.is_empty() || name.contains('\0') {
            return Ok(None);
        }
        User::from_name(name)?
            .map(|user| self.account(user))
            .transpose()
    }

    fn by_uid(&self, uid: u32) -> Result<Option<Account>> {
        User::from_uid(uid.into())?
            .map(|user| self.account(user))
            .transpose()
    }

    fn local_accounts(&self) -> Result<Vec<LocalAccount>> {
        let text = fs::read_to_string(&self.passwd)
            .with_context(|| format!("failed to read `{}`", self.passwd.display()))?;
        Ok(parse_passwd(&text))
    }
}

impl std::fmt::Display for Ineligible {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SystemAccount => "UID is below UID_MIN",
            Self::NoLoginShell => "account has no login shell",
            Self::Locked => "account is locked",
            Self::Expired => "account has expired",
            Self::Excluded => "account is excluded from dashboard login",
        })
    }
}

impl LoginPolicy {
    /// Read `UID_MIN` and the valid shells. Missing files fall back to
    /// `UID_MIN=1000` and no valid shells (so nobody can log in rather than
    /// everybody).
    ///
    /// # Errors
    /// Fails when a file exists but cannot be read.
    pub fn load(login_defs: &Path, shells: &Path, excluded: Vec<String>) -> Result<Self> {
        let read = |path: &Path| match fs::read_to_string(path) {
            Ok(text) => Ok(text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(error) => {
                Err(error).with_context(|| format!("failed to read `{}`", path.display()))
            }
        };
        Ok(Self {
            uid_min: uid_min(&read(login_defs)?),
            shells: read(shells)?
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_owned)
                .collect(),
            excluded,
        })
    }

    /// Check whether `account` may log in.
    ///
    /// # Errors
    /// Returns the first rule the account fails.
    pub fn check(&self, account: &Account) -> Result<(), Ineligible> {
        self.check_identity(&account.name, account.uid, &account.shell)?;
        match account.shadow {
            ShadowState::Locked => Err(Ineligible::Locked),
            ShadowState::Expired => Err(Ineligible::Expired),
            ShadowState::Active | ShadowState::Missing => Ok(()),
        }
    }

    /// The rules [`Self::check`] applies before shadow state, which need
    /// neither groups nor `/etc/shadow`.
    ///
    /// # Errors
    /// Returns the first rule the account fails.
    pub fn check_local(&self, account: &LocalAccount) -> Result<(), Ineligible> {
        self.check_identity(&account.name, account.uid, &account.shell)
    }

    fn check_identity(&self, name: &str, uid: u32, shell: &str) -> Result<(), Ineligible> {
        if self.excluded.iter().any(|excluded| excluded == name) {
            return Err(Ineligible::Excluded);
        }
        if uid < self.uid_min {
            return Err(Ineligible::SystemAccount);
        }
        let no_login = shell.ends_with("/nologin") || shell.ends_with("/false");
        if no_login || !self.shells.iter().any(|valid| valid == shell) {
            return Err(Ineligible::NoLoginShell);
        }
        Ok(())
    }
}

fn uid_min(login_defs: &str) -> u32 {
    login_defs
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some("UID_MIN")).then(|| fields.next()?.parse().ok())?
        })
        .next_back()
        .unwrap_or(DEFAULT_UID_MIN)
}

/// Days since the epoch, the unit `/etc/shadow` uses.
fn today() -> i64 {
    crate::auth::clock::unix_timestamp() / SECONDS_PER_DAY
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shadow_state(shadow: &str, name: &str, today: i64) -> ShadowState {
        parse_shadow(shadow)
            .get(name)
            .map_or(ShadowState::Missing, |entry| entry.state(today))
    }

    fn policy() -> LoginPolicy {
        LoginPolicy {
            uid_min: 1000,
            shells: vec!["/bin/bash".into(), "/usr/bin/zsh".into()],
            excluded: vec!["ultramarine-apps".into()],
        }
    }

    fn account(name: &str, uid: u32, shell: &str, shadow: ShadowState) -> Account {
        Account {
            uid,
            gid: uid,
            name: name.into(),
            shell: shell.into(),
            groups: vec![name.into()],
            shadow,
        }
    }

    #[test]
    fn regular_accounts_may_log_in() {
        let alice = account("alice", 1000, "/bin/bash", ShadowState::Active);
        policy().check(&alice).unwrap();
    }

    #[test]
    fn rejects_system_nologin_locked_expired_and_excluded_accounts() {
        let policy = policy();
        let cases = [
            (
                account("daemon", 2, "/bin/bash", ShadowState::Active),
                Ineligible::SystemAccount,
            ),
            (
                account("svc", 1001, "/sbin/nologin", ShadowState::Active),
                Ineligible::NoLoginShell,
            ),
            (
                account("odd", 1001, "/bin/ksh", ShadowState::Active),
                Ineligible::NoLoginShell,
            ),
            (
                account("bob", 1002, "/bin/bash", ShadowState::Locked),
                Ineligible::Locked,
            ),
            (
                account("eve", 1003, "/bin/bash", ShadowState::Expired),
                Ineligible::Expired,
            ),
            (
                account("ultramarine-apps", 1004, "/bin/bash", ShadowState::Active),
                Ineligible::Excluded,
            ),
        ];
        for (account, reason) in cases {
            assert_eq!(policy.check(&account), Err(reason), "{}", account.name);
        }
    }

    #[test]
    fn admins_are_members_of_ultramarine_admin_or_wheel() {
        let mut alice = account("alice", 1000, "/bin/bash", ShadowState::Active);
        assert!(!alice.is_admin());
        alice.groups.push("wheel".into());
        assert!(alice.is_admin());
        alice.groups = vec!["ultramarine-admin".into()];
        assert!(alice.is_admin());
    }

    #[test]
    fn reads_uid_min_and_shells() {
        let dir = tempfile::tempdir().unwrap();
        let defs = dir.path().join("login.defs");
        let shells = dir.path().join("shells");
        fs::write(&defs, "# comment\nUID_MIN   1500\nUID_MAX 60000\n").unwrap();
        fs::write(&shells, "/bin/sh\n# comment\n/bin/bash\n").unwrap();
        let policy = LoginPolicy::load(&defs, &shells, vec![]).unwrap();
        assert_eq!(policy.uid_min, 1500);
        assert_eq!(policy.shells, ["/bin/sh", "/bin/bash"]);

        let missing = LoginPolicy::load(&dir.path().join("x"), &dir.path().join("y"), vec![]);
        assert_eq!(missing.unwrap().uid_min, DEFAULT_UID_MIN);
    }

    #[test]
    fn reads_passwd_entries() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      # comment\n\
                      alice:x:1000:1000::/home/alice:/usr/bin/zsh\n\
                      short:x:1001\n\
                      broken:x:nope:0::/:/bin/sh\n\
                      \n";
        assert_eq!(
            parse_passwd(passwd),
            [
                LocalAccount {
                    uid: 0,
                    name: "root".into(),
                    shell: "/bin/bash".into(),
                },
                LocalAccount {
                    uid: 1000,
                    name: "alice".into(),
                    shell: "/usr/bin/zsh".into(),
                },
                LocalAccount {
                    uid: 1001,
                    name: "short".into(),
                    shell: String::new(),
                },
            ]
        );
    }

    #[test]
    fn interprets_shadow_entries() {
        let shadow = "alice:$y$hash:19000:0:99999:7:::\n\
                      bob:!$y$hash:19000:0:99999:7:::\n\
                      new:!!:19000::::::\n\
                      gone:$y$hash:19000:0:99999:7::19500:\n";
        assert_eq!(shadow_state(shadow, "alice", 20000), ShadowState::Active);
        assert_eq!(shadow_state(shadow, "bob", 20000), ShadowState::Locked);
        assert_eq!(shadow_state(shadow, "new", 20000), ShadowState::Locked);
        assert_eq!(shadow_state(shadow, "gone", 19499), ShadowState::Active);
        assert_eq!(shadow_state(shadow, "gone", 19500), ShadowState::Expired);
        assert_eq!(shadow_state(shadow, "nobody", 20000), ShadowState::Missing);
    }
}

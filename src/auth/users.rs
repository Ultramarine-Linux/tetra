use std::{ffi::OsStr, sync::Arc};

use webauthn_rs::prelude::{Passkey, Uuid};

use crate::prelude::*;

use super::{
    seal::Sealed,
    store::{self, Cached, Extra, Header, Record, StoreLock},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    #[serde(flatten)]
    header: Header,
    pub uid: u32,
    pub username: String,
    #[serde(default)]
    pub session_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_codes: Vec<RecoveryCode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<PasskeyRecord>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub second_factor_failures: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub second_factor_retry_at: i64,
    #[serde(flatten)]
    extra: Extra,
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

impl Record for UserRecord {
    fn header(&self) -> &Header {
        &self.header
    }
    fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }
}

impl UserRecord {
    #[must_use]
    pub fn new(uid: u32, username: &str) -> Self {
        Self {
            header: Header::default(),
            uid,
            username: username.to_owned(),
            session_epoch: 0,
            webauthn_id: None,
            totp: None,
            recovery_codes: Vec::new(),
            passkeys: Vec::new(),
            second_factor_failures: 0,
            second_factor_retry_at: 0,
            extra: Extra::new(),
        }
    }

    #[must_use]
    pub fn recovery_codes_left(&self) -> usize {
        self.recovery_codes
            .iter()
            .filter(|code| code.used_at.is_none())
            .count()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpRecord {
    pub secret: Sealed,
    pub enrolled_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_step: Option<u64>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCode {
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at: Option<i64>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    pub passkey: Passkey,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone)]
pub struct UserStore {
    dir: PathBuf,
    cache: Cached<Option<Arc<UserRecord>>, u32>,
}

impl UserStore {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            cache: Cached::new(),
        }
    }

    fn path(&self, uid: u32) -> PathBuf {
        self.dir.join(format!("{uid}.json"))
    }

    pub fn get(&self, uid: u32, username: &str) -> Result<Option<Arc<UserRecord>>> {
        let cached = self.cache.get(uid, &self.path(uid), || {
            self.read_uid(uid).map(|record| record.map(Arc::new))
        })?;
        let Some(record) = cached.as_ref() else {
            return Ok(None);
        };
        // the username check means a reused UID never inherits someone else's second
        // factor or passkeys. a mismatch with a TOTP secret is refused instead of
        // ignored bc a rename (`usermod -l`) is as likely as a reused UID, and
        // skipping its 2fa would fail open
        if record.username == username {
            return Ok(Some(Arc::clone(record)));
        }
        ensure!(
            record.totp.is_none(),
            "the second factor for UID {uid} belongs to `{}`, not `{username}`; \
             run `tetra auth reset-2fa {username}`",
            record.username
        );
        Ok(None)
    }

    pub fn session_epoch(&self, uid: u32, username: &str) -> Result<u64> {
        Ok(self
            .get(uid, username)?
            .map_or(0, |record| record.session_epoch))
    }

    fn read_uid(&self, uid: u32) -> Result<Option<UserRecord>> {
        Ok(store::read::<UserRecord>(&self.path(uid))?.filter(|record| record.uid == uid))
    }

    pub fn update<R, F>(&self, uid: u32, username: &str, change: F) -> Result<R>
    where
        F: FnOnce(&mut UserRecord) -> Result<R>,
    {
        let _lock = StoreLock::acquire(&self.dir)?;
        let mut record = self
            .read_uid(uid)?
            // a previous owner's record gets dropped here instead of refused like in
            // `get`, so `reset-2fa` can recover a renamed account
            .filter(|record| record.username == username)
            .unwrap_or_else(|| UserRecord::new(uid, username));
        let result = change(&mut record)?;
        self.cache
            .write_through(&uid, || store::write(&self.path(uid), &mut record))?;
        Ok(result)
    }

    pub fn all(&self) -> Result<Vec<UserRecord>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to list `{}`", self.dir.display()));
            }
        };
        let mut records = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.extension().and_then(OsStr::to_str) != Some("json") {
                continue;
            }
            match store::read::<UserRecord>(&path) {
                Ok(Some(record)) => records.push(record),
                Ok(None) => {}
                Err(error) => eprintln!("skipping user record: {error:#}"),
            }
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip_and_ignore_a_previous_owner_of_the_uid() {
        let dir = tempfile::tempdir().unwrap();
        let users = UserStore::new(dir.path().join("users"));
        assert!(users.get(1000, "alice").unwrap().is_none());
        users
            .update(1000, "alice", |record| {
                record.session_epoch = 3;
                Ok(())
            })
            .unwrap();
        assert_eq!(users.get(1000, "alice").unwrap().unwrap().session_epoch, 3);

        assert!(users.get(1000, "bob").unwrap().is_none());
        let epoch = users
            .update(1000, "bob", |record| Ok(record.session_epoch))
            .unwrap();
        assert_eq!(epoch, 0);
        assert!(users.get(1000, "alice").unwrap().is_none());
    }

    #[test]
    fn a_renamed_account_does_not_lose_its_totp() {
        let dir = tempfile::tempdir().unwrap();
        let users = UserStore::new(dir.path().join("users"));
        users
            .update(1000, "alice", |record| {
                record.totp = Some(TotpRecord {
                    secret: Sealed::default(),
                    enrolled_at: 0,
                    last_step: None,
                    extra: Extra::new(),
                });
                Ok(())
            })
            .unwrap();
        users.get(1000, "alice2").unwrap_err();
        users.update(1000, "alice2", |_| Ok(())).unwrap();
        assert!(users.get(1000, "alice2").unwrap().unwrap().totp.is_none());
    }

    #[test]
    fn failed_updates_write_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let users = UserStore::new(dir.path().join("users"));
        users
            .update(1000, "alice", |record| -> Result<()> {
                record.session_epoch = 1;
                bail!("rejected")
            })
            .unwrap_err();
        assert!(users.get(1000, "alice").unwrap().is_none());
    }
}

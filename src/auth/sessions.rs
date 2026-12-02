use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use crate::prelude::*;

use super::store::{self, Extra, Header, Record, Tolerant};

// makes tokens easy to spot in logs and for secret scanners
const TOKEN_PREFIX: &str = "tts_";
const TOKEN_BYTES: usize = 32;
const PUBLIC_ID_CHARS: usize = 16;
const MAX_SESSIONS_PER_USER: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Dashboard,
    Oobe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    User,
    Setup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
    PasswordTotp,
    PasswordRecoveryCode,
    Passkey,
    SetupCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPolicy {
    pub lifetime: i64,
    pub idle: i64,
    pub setup_lifetime: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    token_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub client: ClientKind,
    pub kind: SessionKind,
    pub method: AuthMethod,
    // bumping the user's epoch (2fa reset, admin revoke) kills every older session
    #[serde(default)]
    pub epoch: u64,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_seen: i64,
    // the only accounts this setup session may set the password or SSH keys of
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub created_accounts: Vec<String>,
    #[serde(flatten)]
    extra: Extra,
}

#[derive(Debug, Clone)]
pub struct NewSession {
    pub uid: Option<u32>,
    pub username: Option<String>,
    pub client: ClientKind,
    pub kind: SessionKind,
    pub method: AuthMethod,
    pub epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    Invalid,
    Expired,
    WrongClient,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SessionsFile {
    #[serde(flatten)]
    header: Header,
    #[serde(default)]
    sessions: Vec<Tolerant<Session>>,
    #[serde(flatten)]
    extra: Extra,
}

struct State {
    sessions: HashMap<String, Session>,
    // sessions from a newer build. written back unchanged until they expire, never
    // accepted
    opaque: Vec<Value>,
    extra: Extra,
    dirty: bool,
    generation: u64,
}

struct Snapshot {
    generation: u64,
    file: SessionsFile,
}

pub struct SessionStore {
    path: PathBuf,
    policy: SessionPolicy,
    state: Mutex<State>,
    written: Mutex<u64>,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            lifetime: 12 * 3600,
            idle: 3600,
            setup_lifetime: 2 * 3600,
        }
    }
}

impl Record for SessionsFile {
    fn header(&self) -> &Header {
        &self.header
    }
    fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }
}

#[must_use]
fn hash_token(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").ok();
        out
    })
}

impl SessionStore {
    pub fn load(path: PathBuf, policy: SessionPolicy, now: i64) -> Result<Self> {
        let file = store::read::<SessionsFile>(&path)?.unwrap_or_default();
        let mut sessions = HashMap::new();
        let mut opaque = Vec::new();
        for session in file.sessions {
            match session {
                Tolerant::Known(session) => {
                    if live(&policy, &session, now) {
                        sessions.insert(session.token_hash.clone(), session);
                    }
                }
                Tolerant::Unknown(session) => {
                    if !opaque_expired(&session, now) {
                        opaque.push(session);
                    }
                }
            }
        }
        Ok(Self {
            path,
            policy,
            state: Mutex::new(State {
                sessions,
                opaque,
                extra: file.extra,
                dirty: false,
                generation: 0,
            }),
            written: Mutex::new(0),
        })
    }

    #[must_use]
    pub const fn policy(&self) -> &SessionPolicy {
        &self.policy
    }

    pub fn issue(&self, new: NewSession, now: i64) -> Result<(String, Session)> {
        let mut bytes = [0_u8; TOKEN_BYTES];
        rand::fill(&mut bytes);
        let token = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
        let token_hash = hash_token(&token);
        let lifetime = match new.kind {
            SessionKind::User => self.policy.lifetime,
            SessionKind::Setup => self.policy.setup_lifetime,
        };
        let session = Session {
            id: token_hash.chars().take(PUBLIC_ID_CHARS).collect(),
            token_hash: token_hash.clone(),
            uid: new.uid,
            username: new.username,
            client: new.client,
            kind: new.kind,
            method: new.method,
            epoch: new.epoch,
            created_at: now,
            expires_at: now.saturating_add(lifetime),
            last_seen: now,
            created_accounts: Vec::new(),
            extra: Extra::new(),
        };
        let mut state = self.lock();
        self.prune(&mut state, now);
        if let Some(uid) = session.uid {
            let mut mine: Vec<_> = state
                .sessions
                .iter()
                .filter(|(_, other)| other.uid == Some(uid))
                .map(|(hash, other)| (other.last_seen, hash.clone()))
                .collect();
            mine.sort_unstable();
            let excess = mine.len().saturating_sub(MAX_SESSIONS_PER_USER - 1);
            for (_, hash) in mine.into_iter().take(excess) {
                state.sessions.remove(&hash);
            }
        }
        state.sessions.insert(token_hash, session.clone());
        let snapshot = Self::snapshot(&mut state);
        drop(state);
        self.write(snapshot)?;
        Ok((token, session))
    }

    pub fn validate(
        &self,
        token: &str,
        client: ClientKind,
        now: i64,
    ) -> Result<Session, SessionError> {
        if !token.starts_with(TOKEN_PREFIX) {
            return Err(SessionError::Invalid);
        }
        self.checked(&mut self.lock(), &hash_token(token), client, true, now)
    }

    pub fn by_id(
        &self,
        id: &str,
        client: ClientKind,
        touch: bool,
        now: i64,
    ) -> Result<Session, SessionError> {
        let mut state = self.lock();
        let hash = state
            .sessions
            .iter()
            .find(|(_, session)| session.id == id)
            .map(|(hash, _)| hash.clone())
            .ok_or(SessionError::Invalid)?;
        let session = self.checked(&mut state, &hash, client, touch, now);
        drop(state);
        session
    }

    fn checked(
        &self,
        state: &mut State,
        hash: &str,
        client: ClientKind,
        touch: bool,
        now: i64,
    ) -> Result<Session, SessionError> {
        let session = state.sessions.get(hash).ok_or(SessionError::Invalid)?;
        if session.client != client {
            return Err(SessionError::WrongClient);
        }
        if !live(&self.policy, session, now) {
            state.sessions.remove(hash);
            state.dirty = true;
            return Err(SessionError::Expired);
        }
        let session = state.sessions.get_mut(hash).ok_or(SessionError::Invalid)?;
        if touch {
            session.last_seen = now;
            state.dirty = true;
        }
        Ok(session.clone())
    }

    pub fn revoke<F: Fn(&Session) -> bool>(&self, select: F) -> Result<usize> {
        let mut state = self.lock();
        let before = state.sessions.len();
        state.sessions.retain(|_, session| !select(session));
        let revoked = before.saturating_sub(state.sessions.len());
        let snapshot = (revoked > 0).then(|| Self::snapshot(&mut state));
        drop(state);
        if let Some(snapshot) = snapshot {
            self.write(snapshot)?;
        }
        Ok(revoked)
    }

    pub fn add_created_account(&self, id: &str, name: &str) -> Result<()> {
        let mut state = self.lock();
        let session = state
            .sessions
            .values_mut()
            .find(|session| session.id == id)
            .context("the session has ended")?;
        if !session
            .created_accounts
            .iter()
            .any(|created| created == name)
        {
            session.created_accounts.push(name.to_owned());
        }
        let snapshot = Self::snapshot(&mut state);
        drop(state);
        self.write(snapshot)
    }

    #[must_use]
    pub fn list<F: Fn(&Session) -> bool>(&self, select: F, now: i64) -> Vec<Session> {
        let mut sessions: Vec<_> = self
            .lock()
            .sessions
            .values()
            .filter(|session| live(&self.policy, session, now) && select(session))
            .cloned()
            .collect();
        sessions.sort_by_key(|session| session.created_at);
        sessions
    }

    // `last_seen` only changes in memory and the daemon flushes it periodically so
    // requests never wait on disk
    pub fn flush(&self, now: i64) -> Result<()> {
        let mut state = self.lock();
        self.prune(&mut state, now);
        let snapshot = state.dirty.then(|| Self::snapshot(&mut state));
        drop(state);
        snapshot.map_or(Ok(()), |snapshot| self.write(snapshot))
    }

    fn prune(&self, state: &mut State, now: i64) {
        let before = state.sessions.len();
        state
            .sessions
            .retain(|_, session| live(&self.policy, session, now));
        let opaque = state.opaque.len();
        state.opaque.retain(|session| !opaque_expired(session, now));
        if state.sessions.len() != before || state.opaque.len() != opaque {
            state.dirty = true;
        }
    }

    // write the snapshot after dropping the state lock so requests don't wait on
    // the fsync. a failed write marks it dirty again
    fn snapshot(state: &mut State) -> Snapshot {
        let mut sessions: Vec<_> = state.sessions.values().cloned().collect();
        sessions.sort_by_key(|session| session.created_at);
        let sessions = sessions
            .into_iter()
            .map(Tolerant::Known)
            .chain(state.opaque.iter().cloned().map(Tolerant::Unknown))
            .collect();
        state.generation = state.generation.wrapping_add(1);
        state.dirty = false;
        Snapshot {
            generation: state.generation,
            file: SessionsFile {
                header: Header::default(),
                sessions,
                extra: state.extra.clone(),
            },
        }
    }

    fn write(&self, mut snapshot: Snapshot) -> Result<()> {
        let mut written = self.written.lock().unwrap_or_else(PoisonError::into_inner);
        // a newer snapshot already won the race and has everything this one has
        if *written >= snapshot.generation {
            return Ok(());
        }
        let result = store::write(&self.path, &mut snapshot.file);
        if result.is_ok() {
            *written = snapshot.generation;
        }
        drop(written);
        if result.is_err() {
            self.lock().dirty = true;
        }
        result
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// one without a readable `expires_at` is kept for the build that wrote it
fn opaque_expired(session: &Value, now: i64) -> bool {
    session
        .get("expires_at")
        .and_then(Value::as_i64)
        .is_some_and(|expires_at| now >= expires_at)
}

const fn live(policy: &SessionPolicy, session: &Session, now: i64) -> bool {
    now < session.expires_at && now.saturating_sub(session.last_seen) < policy.idle
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_user(client: ClientKind) -> NewSession {
        NewSession {
            uid: Some(1000),
            username: Some("alice".into()),
            client,
            kind: SessionKind::User,
            method: AuthMethod::Password,
            epoch: 0,
        }
    }

    fn store(dir: &Path) -> SessionStore {
        SessionStore::load(dir.join("sessions.json"), SessionPolicy::default(), 0).unwrap()
    }

    #[test]
    fn issued_tokens_validate_and_only_hashes_are_stored() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = store(dir.path());
        let (token, session) = sessions
            .issue(new_user(ClientKind::Dashboard), 100)
            .unwrap();
        assert!(token.starts_with(TOKEN_PREFIX));
        assert_eq!(
            sessions
                .validate(&token, ClientKind::Dashboard, 101)
                .unwrap()
                .id,
            session.id
        );
        let file = fs::read_to_string(dir.path().join("sessions.json")).unwrap();
        assert!(!file.contains(&token));
        assert!(file.contains(&hash_token(&token)));
    }

    #[test]
    fn tokens_are_bound_to_their_client() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = store(dir.path());
        let (token, _) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        assert_eq!(
            sessions.validate(&token, ClientKind::Oobe, 1),
            Err(SessionError::WrongClient)
        );
    }

    #[test]
    fn sessions_expire_absolutely_and_when_idle() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = store(dir.path());
        let policy = SessionPolicy::default();
        let (token, _) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        let mut now = 0;
        while now + policy.idle / 2 < policy.lifetime {
            now += policy.idle / 2;
            sessions
                .validate(&token, ClientKind::Dashboard, now)
                .unwrap();
        }
        assert_eq!(
            sessions.validate(&token, ClientKind::Dashboard, policy.lifetime),
            Err(SessionError::Expired)
        );

        let (idle, _) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        assert_eq!(
            sessions.validate(&idle, ClientKind::Dashboard, policy.idle),
            Err(SessionError::Expired)
        );
    }

    #[test]
    fn setup_sessions_use_their_own_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = store(dir.path());
        let mut new = new_user(ClientKind::Oobe);
        new.kind = SessionKind::Setup;
        let (_, session) = sessions.issue(new, 10).unwrap();
        assert_eq!(
            session.expires_at,
            10 + SessionPolicy::default().setup_lifetime
        );
    }

    #[test]
    fn revoked_tokens_stop_working() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = store(dir.path());
        let (token, session) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        assert_eq!(sessions.revoke(|s| s.id == session.id).unwrap(), 1);
        assert_eq!(
            sessions.validate(&token, ClientKind::Dashboard, 1),
            Err(SessionError::Invalid)
        );
        assert_eq!(
            sessions.validate("not-a-token", ClientKind::Dashboard, 1),
            Err(SessionError::Invalid)
        );
    }

    #[test]
    fn last_seen_is_written_only_on_flush() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.json");
        let sessions = store(dir.path());
        let (token, _) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        let written = fs::read_to_string(&path).unwrap();
        sessions
            .validate(&token, ClientKind::Dashboard, 60)
            .unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), written);
        sessions.flush(60).unwrap();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("\"last_seen\": 60")
        );
    }

    #[test]
    fn abandoned_sessions_are_dropped_on_flush_and_issue() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.json");
        let sessions = store(dir.path());
        let idle = SessionPolicy::default().idle;
        let (abandoned, _) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        sessions.flush(idle).unwrap();
        assert!(
            !fs::read_to_string(&path)
                .unwrap()
                .contains(&hash_token(&abandoned))
        );

        let (abandoned, _) = sessions
            .issue(new_user(ClientKind::Dashboard), idle)
            .unwrap();
        let (kept, _) = sessions
            .issue(new_user(ClientKind::Dashboard), 2 * idle)
            .unwrap();
        let file = fs::read_to_string(&path).unwrap();
        assert!(!file.contains(&hash_token(&abandoned)));
        assert!(file.contains(&hash_token(&kept)));
    }

    #[test]
    fn sessions_from_a_newer_build_are_kept_but_never_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.json");
        let future = |id: &str, expires_at: i64| {
            serde_json::json!({
                "id": id, "token_hash": hash_token(&format!("{TOKEN_PREFIX}{id}")),
                "uid": 1000, "client": "dashboard", "kind": "user", "method": "future_method",
                "epoch": 0, "created_at": 0, "expires_at": expires_at, "last_seen": 0,
            })
        };
        fs::write(
            &path,
            serde_json::json!({
                "schema": 2, "compat": 1,
                "sessions": [future("current", 1000), future("old", 50), {"id": "odd", "kind": {"new": true}}],
            })
            .to_string(),
        )
        .unwrap();
        let sessions = SessionStore::load(path.clone(), SessionPolicy::default(), 100).unwrap();
        assert_eq!(
            sessions.validate(
                &format!("{TOKEN_PREFIX}current"),
                ClientKind::Dashboard,
                100
            ),
            Err(SessionError::Invalid)
        );
        assert_eq!(sessions.list(|_| true, 100), []);

        sessions
            .issue(new_user(ClientKind::Dashboard), 100)
            .unwrap();
        let written: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let written = written["sessions"].as_array().unwrap();
        assert_eq!(written.len(), 3);
        assert!(written.contains(&future("current", 1000)));
        assert!(written.contains(&serde_json::json!({"id": "odd", "kind": {"new": true}})));
        assert!(!written.contains(&future("old", 50)));
        sessions.flush(1000).unwrap();
        let written: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(
            !written["sessions"]
                .as_array()
                .unwrap()
                .contains(&future("current", 1000))
        );
    }

    #[test]
    fn each_account_keeps_its_most_recently_used_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = store(dir.path());
        let (first, _) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        let (second, _) = sessions.issue(new_user(ClientKind::Dashboard), 1).unwrap();
        sessions.validate(&first, ClientKind::Dashboard, 2).unwrap();
        for now in 3..i64::try_from(MAX_SESSIONS_PER_USER).unwrap() + 2 {
            sessions
                .issue(new_user(ClientKind::Dashboard), now)
                .unwrap();
        }
        assert_eq!(sessions.list(|_| true, 100).len(), MAX_SESSIONS_PER_USER);
        sessions
            .validate(&first, ClientKind::Dashboard, 100)
            .unwrap();
        assert_eq!(
            sessions.validate(&second, ClientKind::Dashboard, 100),
            Err(SessionError::Invalid)
        );
    }

    #[test]
    fn sessions_are_found_by_public_id() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = store(dir.path());
        let idle = SessionPolicy::default().idle;
        let (_, session) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        assert_eq!(
            sessions.by_id(&session.id, ClientKind::Oobe, false, 1),
            Err(SessionError::WrongClient)
        );
        sessions
            .by_id(&session.id, ClientKind::Dashboard, false, idle - 1)
            .unwrap();
        let touched = sessions
            .by_id(&session.id, ClientKind::Dashboard, true, idle - 1)
            .unwrap();
        assert_eq!(touched.last_seen, idle - 1);
        sessions
            .by_id(&session.id, ClientKind::Dashboard, false, 2 * idle - 2)
            .unwrap();
        assert_eq!(
            sessions.by_id(&session.id, ClientKind::Dashboard, false, 2 * idle),
            Err(SessionError::Expired)
        );
        assert_eq!(
            sessions.by_id(&session.id, ClientKind::Dashboard, false, 0),
            Err(SessionError::Invalid)
        );
    }

    #[test]
    fn sessions_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (token, _) = store(dir.path())
            .issue(new_user(ClientKind::Dashboard), 0)
            .unwrap();
        let reloaded = SessionStore::load(
            dir.path().join("sessions.json"),
            SessionPolicy::default(),
            10,
        )
        .unwrap();
        reloaded
            .validate(&token, ClientKind::Dashboard, 10)
            .unwrap();
    }

    #[test]
    fn an_older_snapshot_never_replaces_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = store(dir.path());
        let (first, _) = sessions.issue(new_user(ClientKind::Dashboard), 0).unwrap();
        let stale = SessionStore::snapshot(&mut sessions.lock());
        let (second, _) = sessions.issue(new_user(ClientKind::Dashboard), 1).unwrap();
        sessions.write(stale).unwrap();
        let reloaded = SessionStore::load(
            dir.path().join("sessions.json"),
            SessionPolicy::default(),
            2,
        )
        .unwrap();
        for token in [first, second] {
            reloaded.validate(&token, ClientKind::Dashboard, 2).unwrap();
        }
    }

    #[test]
    fn a_failed_write_leaves_the_changes_pending() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("not-a-directory");
        let sessions = store(&blocker);
        fs::write(&blocker, "").unwrap();
        sessions
            .issue(new_user(ClientKind::Dashboard), 0)
            .unwrap_err();
        assert!(sessions.lock().dirty);
        sessions.flush(1).unwrap_err();
        assert!(sessions.lock().dirty);
    }
}

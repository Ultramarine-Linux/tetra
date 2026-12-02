//! The core of [`AuthService`]: construction, routing, sessions, and the
//! helpers the operation modules share.

use std::{
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use serde_json::json;
use tokio::sync::Semaphore;
use webauthn_rs::prelude::Webauthn;

use crate::auth::{
    access::AccessConfig,
    accounts::Account,
    api::{ApiError, ApiResult, ErrorCode, Request, Response, params},
    audit::{self, AuditLog, Origin},
    authz::{self, GrantStore, Principal},
    launcher::LauncherStore,
    op::Op,
    pending::Pending,
    seal::StoreKey,
    sessions::{
        AuthMethod, ClientKind, NewSession, Session, SessionError, SessionKind, SessionStore,
    },
    setup::Setup,
    store::Cached,
    throttle::AddressThrottle,
    users::{UserRecord, UserStore},
};
use crate::{agent::queue::DispatchQueue, prelude::*};

use super::config::AuthConfig;
use super::{
    AuthService, Backends, Caller, HelloFacts, Inner, PAM_CONCURRENCY, REAUTH_WINDOW, Routed,
};

pub(super) fn require_client(client: ClientKind, expected: ClientKind) -> Result<(), ApiError> {
    if client == expected {
        Ok(())
    } else {
        Err(ApiError::new(
            ErrorCode::WrongClient,
            format!("only the {} may use this operation", client_name(expected)),
        ))
    }
}

const fn client_name(client: ClientKind) -> &'static str {
    match client {
        ClientKind::Dashboard => "dashboard",
        ClientKind::Oobe => "OOBE",
    }
}

/// Owner of pending state that belongs to a user, for
/// [`Pending`].
pub(super) fn user_owner(uid: u32) -> String {
    format!("uid:{uid}")
}

pub(super) fn totp_purpose(uid: u32) -> String {
    format!("totp-secret:{uid}")
}

fn passkeys_unavailable() -> ApiError {
    ApiError::new(
        ErrorCode::PasskeysUnavailable,
        "passkeys need the dashboard to be reached through a domain name; this server is in IP mode or has no access configuration",
    )
}

pub(super) fn session_json(session: &Session, current: Option<&Session>) -> Value {
    json!({
        "id": session.id, "client": session.client, "kind": session.kind, "method": session.method, "uid": session.uid,
        "username": session.username, "created_at": session.created_at, "expires_at": session.expires_at, "last_seen": session.last_seen,
        "current": current.is_some_and(|current| current.id == session.id),
    })
}

impl AuthService {
    /// Load stored state and the access configuration.
    ///
    /// # Errors
    /// Fails when the state directory or stored sessions cannot be read.
    pub fn new(config: AuthConfig, backends: Backends, queue: DispatchQueue) -> Result<Self> {
        let auth_dir = config.auth_dir();
        crate::auth::store::private_dir(&config.state_dir)?;
        crate::auth::store::private_dir(&auth_dir)?;
        // pam_faillock records dashboard failures here (see the PAM file).
        crate::auth::store::private_dir(&config.state_dir.join(crate::auth::pam::FAILLOCK_DIR))?;
        let now = backends.clock.now();
        let sessions =
            SessionStore::load(auth_dir.join("sessions.json"), config.session_policy, now)?;
        let access = AccessConfig::load(&config.access_path()).unwrap_or_else(|error| {
            eprintln!("ignoring the access configuration: {error:#}");
            None
        });
        let webauthn = access
            .as_ref()
            .map(AccessConfig::webauthn)
            .transpose()
            .unwrap_or_else(|error| {
                eprintln!("passkeys disabled: {error:#}");
                None
            })
            .flatten()
            .map(Arc::new);
        let launcher = LauncherStore::new(config.launcher_path(), config.public_dir.clone());
        // Bring the public page in line with the stored entries, for example
        // after a rollback or a manual edit.
        if let Err(error) = launcher.refresh_public_page(access.as_ref()) {
            eprintln!("failed to write the launcher's public page: {error:#}");
        }
        Ok(Self {
            inner: Arc::new(Inner {
                users: UserStore::new(auth_dir.join("users")),
                grants: GrantStore::new(auth_dir.join("grants.json")),
                launcher,
                setup: Setup::new(config.setup_paths()),
                redeem_throttle: AddressThrottle::default(),
                setup_promotion: tokio::sync::Mutex::new(()),
                access_lock: Mutex::new(()),
                access: Cached::new(),
                audit: AuditLog::new(config.state_dir.join("audit")),
                sessions,
                accounts: backends.accounts,
                passwords: backends.passwords,
                sealer: backends.sealer,
                clock: backends.clock,
                policy: backends.policy,
                host: backends.host,
                queue,
                config,
                key: Mutex::new(None),
                webauthn: RwLock::new(webauthn),
                logins: Pending::default(),
                enrollments: Pending::default(),
                registrations: Pending::default(),
                authentications: Pending::default(),
                shell_tickets: Pending::default(),
                pam: Semaphore::new(PAM_CONCURRENCY),
            }),
        })
    }

    /// The action log, shared with the remote-control transport.
    #[must_use]
    pub fn audit(&self) -> AuditLog {
        self.inner.audit.clone()
    }

    /// Refuse to change how the caller logs in unless their session is
    /// younger than [`REAUTH_WINDOW`].
    pub(super) fn require_recent_login(&self, caller: &Caller) -> Result<(), ApiError> {
        if self.now().saturating_sub(caller.session.created_at) <= REAUTH_WINDOW {
            Ok(())
        } else {
            Err(ApiError::new(
                ErrorCode::ReauthRequired,
                "log in again to change how you log in",
            ))
        }
    }

    pub(super) fn now(&self) -> i64 {
        self.inner.clock.now()
    }

    /// Facts for the `hello` frame, read on the blocking pool (the setup
    /// marker is a file).
    ///
    /// # Errors
    /// Fails only when the blocking task panics.
    pub async fn hello(&self) -> Result<HelloFacts> {
        let this = self.clone();
        Ok(tokio::task::spawn_blocking(move || this.hello_facts()).await?)
    }

    /// Facts for the `hello` frame.
    pub(super) fn hello_facts(&self) -> HelloFacts {
        HelloFacts {
            setup_required: !self.inner.setup.is_complete(),
            passkeys_available: self.webauthn().is_ok(),
        }
    }

    /// Write session `last_seen` updates every `interval`, forever.
    #[expect(
        clippy::infinite_loop,
        reason = "runs for the daemon's lifetime; the caller selects on it"
    )]
    pub async fn flush_sessions_every(&self, interval: Duration) {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            // Writes and syncs the session file, so off the async workers.
            let this = self.clone();
            let flushed = tokio::task::spawn_blocking(move || this.flush_sessions()).await;
            match flushed {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("failed to save sessions: {error:#}"),
                Err(error) => eprintln!("failed to save sessions: {error}"),
            }
        }
    }

    /// Write pending session updates now (for shutdown).
    ///
    /// # Errors
    /// Fails when the session file cannot be written.
    pub fn flush_sessions(&self) -> Result<()> {
        self.inner.sessions.flush(self.now())
    }

    /// Run one request from `client`.
    pub async fn handle(&self, client: ClientKind, request: Request) -> Response {
        let request = Arc::new(request);
        let result = self.route(client, &request).await;
        Response::new(request.id.clone(), result)
    }

    /// Run `request`. Logins wait for PAM and `module.dispatch` for the
    /// dispatch queue here; everything else reads and writes the stores, so
    /// it runs in one [`blocking`] call ([`Self::route_sync`]).
    async fn route(&self, client: ClientKind, request: &Arc<Request>) -> ApiResult {
        let p = &request.params;
        let op = Op::from_name(&request.op);
        match op {
            Some(Op::AuthPassword) => return self.auth_password(client, params(p)?).await,
            Some(Op::AuthPasskeyFinish) => {
                return self.auth_passkey_finish(client, params(p)?).await;
            }
            // Turns a connection into a shell stream, so the transport
            // handles it, and only as a connection's first request.
            Some(Op::ShellOpen) => {
                return Err(ApiError::bad_request(
                    "shell.open must be the first request on a new connection",
                ));
            }
            _ => {}
        }
        let this = self.clone();
        let shared = Arc::clone(request);
        match blocking(move || this.route_sync(client, op, &shared)).await?? {
            Routed::Done(value) => Ok(value),
            // Module actions are recorded by `dispatch`, with their own
            // outcome.
            Routed::Dispatch(caller) => self.dispatch(caller, &request.id, params(p)?).await,
        }
    }

    /// The synchronous part of [`Self::route`]: authenticate, authorize and
    /// run every operation but the logins that need PAM, and record the
    /// [`Op::audited`] ones before answering. `module.dispatch` comes back
    /// authenticated, for `route` to queue. `op` is `None` for a name that
    /// is not an operation.
    pub(super) fn route_sync(
        &self,
        client: ClientKind,
        op: Option<Op>,
        request: &Request,
    ) -> Result<Routed, ApiError> {
        if let Some(op) = op.filter(|op| op.unauthenticated()) {
            return self
                .route_unauthenticated(client, op, request)
                .map(Routed::Done);
        }
        let p = &request.params;
        let caller = self.authenticate(client, request.token.as_deref())?;
        if caller.principal == Principal::Setup && !op.is_some_and(Op::setup_allowed) {
            return Err(ApiError::forbidden(format!(
                "the setup session may not use `{}`",
                request.op
            )));
        }
        let Some(op) = op else {
            return Err(ApiError::new(
                ErrorCode::UnknownOperation,
                format!("unknown operation `{}`", request.op),
            ));
        };
        let result = match op {
            Op::SessionInfo => Ok(Self::session_info(&caller)),
            Op::SessionLogout => self.session_logout(&caller),
            Op::SessionList => self.session_list(&caller, params(p)?),
            Op::SessionRevoke => self.session_revoke(&caller, &params(p)?),
            Op::AccountStatus => self.account_status(&caller),
            Op::AccountTotpBegin => self.totp_begin(&caller),
            Op::AccountTotpConfirm => self.totp_confirm(&caller, &params(p)?),
            Op::AccountTotpDisable => self.totp_disable(&caller, &params(p)?),
            Op::AccountRecoveryRegenerate => self.recovery_regenerate(&caller, &params(p)?),
            Op::AccountPasskeyRegisterBegin => self.passkey_register_begin(&caller, params(p)?),
            Op::AccountPasskeyRegisterFinish => self.passkey_register_finish(&caller, params(p)?),
            Op::AccountPasskeyList => self.passkey_list(&caller),
            Op::AccountPasskeyRemove => self.passkey_remove(&caller, &params(p)?),
            Op::AuthzCatalog => Ok(authz::catalog()),
            Op::AdminGrantsGet => self.grants_get(&caller, params(p)?),
            Op::AdminGrantsSet => self.grants_set(&caller, &params(p)?),
            Op::AdminSessionsRevoke => self.admin_sessions_revoke(&caller, params(p)?),
            Op::AdminActions => self.admin_actions(&caller, params(p)?),
            Op::LauncherList => self.launcher_list(&caller),
            Op::LauncherGet => self.launcher_get(&caller, &params(p)?),
            Op::LauncherSet => self.launcher_set(&caller, params(p)?),
            Op::LauncherRemove => self.launcher_remove(&caller, &params(p)?),
            Op::LauncherPublicGet => self.launcher_public_get(&caller),
            Op::LauncherPublicSet => self.launcher_public_set(&caller, params(p)?),
            Op::AccessGet => self.access_get(),
            Op::AccessSet => self.access_set(&caller, params(p)?),
            Op::SetupComplete => self.setup_complete(&caller),
            Op::ModuleDispatch => return Ok(Routed::Dispatch(Arc::new(caller))),
            Op::ShellTicket => self.shell_ticket(&caller, params(p)?),
            Op::AuthPassword
            | Op::AuthSecondFactor
            | Op::AuthPasskeyBegin
            | Op::AuthPasskeyFinish
            | Op::SetupStatus
            | Op::SetupRedeem
            | Op::LauncherCanAccess
            | Op::ShellOpen => unreachable!("{} is routed before authentication", op.as_str()),
        };
        // Requests refused before anything changed are not recorded.
        let refused = matches!(
            &result,
            Err(ApiError {
                code: ErrorCode::BadRequest | ErrorCode::Forbidden,
                ..
            })
        );
        if !refused && op.audited() {
            let outcome = result
                .as_ref()
                .map(drop)
                .map_err(|error| error.message.as_str());
            self.record_action(&caller, &request.id, op.module(), op.action(), outcome);
        }
        result.map(Routed::Done)
    }

    /// The [`Op::unauthenticated`] operations that [`Self::route`] leaves to
    /// [`Self::route_sync`].
    fn route_unauthenticated(&self, client: ClientKind, op: Op, request: &Request) -> ApiResult {
        let p = &request.params;
        match op {
            Op::AuthSecondFactor => self.auth_second_factor(client, &params(p)?),
            Op::AuthPasskeyBegin => self.auth_passkey_begin(client, &params(p)?),
            Op::SetupStatus => self.setup_status(client, request.token.as_deref()),
            Op::SetupRedeem => self.setup_redeem(client, &params(p)?),
            Op::LauncherCanAccess => self.launcher_can_access(client, &params(p)?),
            _ => unreachable!("{} is not a synchronous login", op.as_str()),
        }
    }

    // --- Accounts and sessions ------------------------------------------

    /// The account `name`, if it exists and may log in.
    pub(super) fn eligible_by_name(&self, name: &str) -> Result<Option<Account>, ApiError> {
        Ok(self.eligible(self.inner.accounts.by_name(name)?))
    }

    /// The account `uid`, if it still has the name `username` and may log in.
    pub(super) fn eligible_by_uid(
        &self,
        uid: u32,
        username: &str,
    ) -> Result<Option<Account>, ApiError> {
        Ok(self.eligible(
            self.inner
                .accounts
                .by_uid(uid)?
                .filter(|account| account.name == username),
        ))
    }

    /// `account`, if the login policy lets it log in.
    pub(super) fn eligible(&self, account: Option<Account>) -> Option<Account> {
        let account = account?;
        match self.inner.policy.check(&account) {
            Ok(()) => Some(account),
            Err(reason) => {
                eprintln!("refusing `{}`: {reason}", account.name);
                None
            }
        }
    }

    pub(super) fn record(
        &self,
        uid: u32,
        username: &str,
    ) -> Result<Option<Arc<UserRecord>>, ApiError> {
        Ok(self.inner.users.get(uid, username)?)
    }

    pub(super) fn session_epoch(&self, uid: u32, username: &str) -> Result<u64, ApiError> {
        Ok(self.inner.users.session_epoch(uid, username)?)
    }

    pub(super) fn issue_user_session(
        &self,
        client: ClientKind,
        account: &Account,
        method: AuthMethod,
    ) -> ApiResult {
        let epoch = self.session_epoch(account.uid, &account.name)?;
        let (token, session) = self.inner.sessions.issue(
            NewSession {
                uid: Some(account.uid),
                username: Some(account.name.clone()),
                client,
                kind: SessionKind::User,
                method,
                epoch,
            },
            self.now(),
        )?;
        eprintln!(
            "issued a {} session for `{}` ({method:?})",
            client_name(client),
            account.name
        );
        Ok(json!({
            "status": "authenticated",
            "token": token,
            "session": session_json(&session, None),
            "user": { "uid": account.uid, "username": account.name, "admin": account.is_admin() },
        }))
    }

    pub(super) fn authenticate(
        &self,
        client: ClientKind,
        token: Option<&str>,
    ) -> Result<Caller, ApiError> {
        let token = token.ok_or_else(ApiError::unauthenticated)?;
        let now = self.now();
        let session = self
            .inner
            .sessions
            .validate(token, client, now)
            .map_err(session_error)?;
        let mut groups = Vec::new();
        let principal = match session.kind {
            SessionKind::Setup => {
                if self.inner.setup.is_complete() {
                    return Err(self.revoke_session(&session));
                }
                Principal::Setup
            }
            SessionKind::User => {
                let (principal, account) = self.user_principal(&session)?;
                groups = account.groups;
                principal
            }
        };
        Ok(Caller {
            client,
            session,
            principal,
            groups,
        })
    }

    /// End `session` because it may no longer be used.
    fn revoke_session(&self, session: &Session) -> ApiError {
        let id = session.id.clone();
        self.inner.sessions.revoke(|s| s.id == id).ok();
        ApiError::unauthenticated()
    }

    /// The principal of a user session, after checking that its account
    /// still exists under the same name, may still log in, and has not ended
    /// its sessions since (session epoch). Ends the session otherwise.
    pub(super) fn user_principal(
        &self,
        session: &Session,
    ) -> Result<(Principal, Account), ApiError> {
        let (Some(uid), Some(username)) = (session.uid, session.username.clone()) else {
            return Err(self.revoke_session(session));
        };
        // Account state is checked on every request, so locking or
        // deleting an account ends its sessions immediately.
        let Some(account) = self.eligible_by_uid(uid, &username)? else {
            return Err(self.revoke_session(session));
        };
        let epoch = self.session_epoch(uid, &username)?;
        if session.epoch != epoch {
            return Err(self.revoke_session(session));
        }
        let admin = account.is_admin();
        let principal = Principal::User {
            uid,
            username,
            admin,
            permissions: if admin {
                authz::Permissions::new()
            } else {
                self.inner.grants.effective(uid)?
            },
        };
        Ok((principal, account))
    }

    // --- Store key, relying party, access configuration -----------------

    pub(super) fn key(&self) -> Result<Arc<StoreKey>> {
        let mut key = self
            .inner
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(key) = key.as_ref() {
            return Ok(Arc::clone(key));
        }
        // Held while loading, so concurrent first uses create one key.
        let loaded = Arc::new(StoreKey::load_or_create(
            &self.inner.config.store_key_path(),
            self.inner.sealer.as_ref(),
        )?);
        *key = Some(Arc::clone(&loaded));
        drop(key);
        Ok(loaded)
    }

    pub(super) fn webauthn(&self) -> Result<Arc<Webauthn>, ApiError> {
        self.inner
            .webauthn
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(passkeys_unavailable)
    }

    /// The stored access configuration.
    ///
    /// # Errors
    /// Fails when `access.json` exists but cannot be read.
    pub(super) fn access_config(&self) -> Result<Option<Arc<AccessConfig>>> {
        let path = self.inner.config.access_path();
        let cached = self.inner.access.get((), &path, || {
            AccessConfig::load(&path).map(|config| config.map(Arc::new))
        })?;
        Ok(cached.as_ref().clone())
    }

    /// [`Self::access_config`] for callers that work without one: a
    /// broken file is logged and reads as none.
    pub(super) fn access(&self) -> Option<Arc<AccessConfig>> {
        self.access_config().unwrap_or_else(|error| {
            eprintln!("ignoring the access configuration: {error:#}");
            None
        })
    }

    // --- Module actions --------------------------------------------------

    pub(super) fn record_action(
        &self,
        caller: &Caller,
        command_id: &str,
        module: &str,
        action: &str,
        outcome: Result<(), &str>,
    ) {
        let (origin, uid, username) = match &caller.principal {
            Principal::User { uid, username, .. } => {
                (Origin::Local, Some(*uid), Some(username.clone()))
            }
            Principal::Setup => (Origin::Setup, None, None),
            Principal::RemoteController => (Origin::Remote, None, None),
        };
        self.inner.audit.record(&audit::Entry {
            at: self.now(),
            origin,
            client: Some(caller.client),
            uid,
            username,
            host_id: None,
            command_id: command_id.to_owned(),
            module: module.to_owned(),
            action: action.to_owned(),
            ok: outcome.is_ok(),
            error: outcome.err().map(str::to_owned),
            detail: None,
        });
    }

    /// Record that the setup session `session_id` created the account
    /// `name`, which lets it set that account's password and SSH keys.
    pub(crate) fn record_setup_account(&self, session_id: &str, name: &str) -> Result<()> {
        self.inner.sessions.add_created_account(session_id, name)
    }
}

/// The answer for a session that cannot be used.
pub(super) fn session_error(error: SessionError) -> ApiError {
    match error {
        SessionError::WrongClient => ApiError::new(
            ErrorCode::WrongClient,
            "this token was issued to the other local client",
        ),
        SessionError::Invalid | SessionError::Expired => ApiError::unauthenticated(),
    }
}

/// Run `work` on the blocking pool.
pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| anyhow::anyhow!(error).into())
}

/// A failure as reported in a result, for steps that must not stop the
/// operation.
pub(super) fn error_text<T>(result: Result<T>) -> Option<String> {
    result.err().map(|error| format!("{error:#}"))
}

pub(super) fn json_value<T: Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

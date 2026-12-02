//! [`AuthService`]: every operation of the local socket API.
//!
//! The transport ([`crate::agent::local_socket`]) identifies the client from
//! the socket's peer credentials and hands each [`Request`](crate::auth::api::Request) here together with
//! that [`ClientKind`]. This module authenticates the token, authorizes the
//! operation and runs it. See `docs/auth-protocol.md` for the operations.

use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::Semaphore;
use webauthn_rs::prelude::Webauthn;

use crate::{agent::queue::DispatchQueue, prelude::*};

use super::{
    accounts::{AccountSource, LoginPolicy},
    audit::AuditLog,
    authz::{GrantStore, Principal},
    clock::Clock,
    host::HostControl,
    launcher::LauncherStore,
    pam::PasswordBackend,
    passkey::{Authentication, Registration},
    pending::Pending,
    seal::{Sealer, StoreKey},
    sessions::{ClientKind, Session, SessionStore},
    setup::Setup,
    shell::ShellTicket,
    throttle::AddressThrottle,
    users::UserStore,
};

mod access_ops;
mod account;
mod admin;
mod caller;
mod config;
mod dispatch;
mod launcher_ops;
mod login;
mod oobe;
mod runtime;
mod shell_ops;

use runtime::{
    blocking, error_text, json_value, require_client, session_error, session_json, totp_purpose,
    user_owner,
};

pub use account::reset_second_factor;
pub use config::AuthConfig;
pub use oobe::Handoff;

/// Wrong second-factor codes allowed per password login.
const SECOND_FACTOR_ATTEMPTS: u32 = 5;
/// Concurrent PAM transactions.
const PAM_CONCURRENCY: usize = 4;
/// Operations that change the host or who may do what, recorded in the
/// action log (with the request's id) whether they succeed or fail.
const AUDITED_OPERATIONS: &[&str] = &[
    "access.set",
    "setup.complete",
    "admin.grants_set",
    "admin.sessions_revoke",
    "launcher.set",
    "launcher.remove",
    "launcher.public_set",
];
/// Root-only state: credentials, grants, sessions, the setup marker.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/tetra";
/// terra-caddy's drop-in directory, imported by its default Caddyfile as
/// `import Caddyfile.d/*.caddyfile`.
pub const CADDY_SITES_DIR: &str = "/etc/caddy/Caddyfile.d";
/// Seconds between `setup.complete` answering and the OOBE being stopped, so
/// it can show its final screen.
pub const HANDOFF_SECONDS: u32 = 5;
/// Seconds after logging in during which a session may add or remove a way
/// to log in (TOTP, passkeys). A stolen session older than this cannot
/// plant a credential that would outlive it.
pub const REAUTH_WINDOW: i64 = 600;
/// The dashboard's unit, generated from its Quadlet.
pub const DASHBOARD_UNIT: &str = "ultramarine-dashboard.service";
/// The server OOBE's unit.
pub const OOBE_UNIT: &str = "ultramarine-server-oobe.service";
/// The boot unit that publishes the setup code.
pub const SETUP_CODE_UNIT: &str = "tetra-setup-code.service";
#[cfg(feature = "reverse-proxy")]
const CADDY_UNIT: &str = "caddy.service";

/// The host-facing dependencies, swapped for fakes in tests.
pub struct Backends {
    pub accounts: Arc<dyn AccountSource>,
    pub passwords: Arc<dyn PasswordBackend>,
    pub sealer: Arc<dyn Sealer>,
    pub clock: Arc<dyn Clock>,
    pub policy: LoginPolicy,
    /// systemctl and systemd-run.
    pub host: Arc<dyn HostControl>,
}

struct PendingLogin {
    client: ClientKind,
    uid: u32,
    username: String,
    attempts: u32,
    expires_at: i64,
}

struct PendingTotp {
    client: ClientKind,
    uid: u32,
    secret: Vec<u8>,
    attempts: u32,
    expires_at: i64,
}

struct Inner {
    config: AuthConfig,
    accounts: Arc<dyn AccountSource>,
    passwords: Arc<dyn PasswordBackend>,
    sealer: Arc<dyn Sealer>,
    clock: Arc<dyn Clock>,
    policy: LoginPolicy,
    host: Arc<dyn HostControl>,
    queue: DispatchQueue,
    users: UserStore,
    grants: GrantStore,
    launcher: LauncherStore,
    sessions: SessionStore,
    setup: Setup,
    redeem_throttle: AddressThrottle,
    /// Held from the "no administrator yet" check through the dispatch of a
    /// [`authz::SETUP_ONLY_WITHOUT_ADMIN`] action, so two concurrent
    /// requests cannot both pass the check.
    setup_promotion: tokio::sync::Mutex<()>,
    /// Held for a whole `access.set`, which reads what the previous one wrote.
    access_lock: Mutex<()>,
    audit: AuditLog,
    key: Mutex<Option<Arc<StoreKey>>>,
    webauthn: RwLock<Option<Arc<Webauthn>>>,
    logins: Pending<PendingLogin>,
    enrollments: Pending<PendingTotp>,
    registrations: Pending<Registration>,
    authentications: Pending<Authentication>,
    shell_tickets: Pending<ShellTicket>,
    pam: Semaphore,
}

/// The authenticated caller of an operation.
struct Caller {
    client: ClientKind,
    session: Session,
    principal: Principal,
    /// The user's groups, for launcher visibility. Empty for other
    /// principals.
    groups: Vec<String>,
}

/// Where [`AuthService::route_sync`] leaves a request.
enum Routed {
    /// Answered.
    Done(Value),
    /// An authenticated `module.dispatch`, which waits for the dispatch
    /// queue.
    Dispatch(Arc<Caller>),
}

/// Login and authorization authority. Cheap to clone.
#[derive(Clone)]
pub struct AuthService {
    inner: Arc<Inner>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct UidParams {
    #[serde(default)]
    uid: Option<u32>,
}

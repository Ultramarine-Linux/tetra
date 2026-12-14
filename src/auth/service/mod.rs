use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::Semaphore;
use webauthn_rs::prelude::Webauthn;

use crate::{agent::queue::DispatchQueue, prelude::*};

use super::{
    access::AccessConfig,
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
    store::Cached,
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

const SECOND_FACTOR_ATTEMPTS: u32 = 5;
const PAM_CONCURRENCY: usize = 4;
pub const DEFAULT_STATE_DIR: &str = "/var/lib/tetra";
// terra-caddy's default Caddyfile does `import Caddyfile.d/*.caddyfile`
pub const CADDY_SITES_DIR: &str = "/etc/caddy/Caddyfile.d";
// gives the OOBE time to show its final screen before it gets stopped
const HANDOFF_SECONDS: u32 = 5;
// how long after login a session may add or remove a way to log in, so a
// stolen older session can't plant a credential that outlives it
pub const REAUTH_WINDOW: i64 = 600;
const DASHBOARD_UNIT: &str = "ultramarine-dashboard.service";
const OOBE_UNIT: &str = "ultramarine-server-oobe.service";
const SETUP_CODE_UNIT: &str = "tetra-setup-code.service";
#[cfg(feature = "reverse-proxy")]
pub const CADDY_UNIT: &str = "caddy.service";

pub struct Backends {
    pub accounts: Arc<dyn AccountSource>,
    pub passwords: Arc<dyn PasswordBackend>,
    pub sealer: Arc<dyn Sealer>,
    pub clock: Arc<dyn Clock>,
    pub policy: LoginPolicy,
    pub host: Arc<dyn HostControl>,
}

struct PendingLogin {
    client: ClientKind,
    uid: u32,
    username: String,
}

struct PendingTotp {
    client: ClientKind,
    uid: u32,
    secret: Vec<u8>,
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
    // held from the "no admin yet" check through dispatching a
    // `SETUP_ONLY_WITHOUT_ADMIN` action, so two concurrent requests can't both
    // pass the check
    setup_promotion: tokio::sync::Mutex<()>,
    // held for a whole `access.set` bc it reads what the last one wrote
    access_lock: Mutex<()>,
    access: Cached<Option<Arc<AccessConfig>>>,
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

struct Caller {
    client: ClientKind,
    session: Session,
    principal: Principal,
    groups: Vec<String>,
}

enum Routed {
    Answered(Value),
    Dispatch(Arc<Caller>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HelloFacts {
    pub setup_required: bool,
    pub passkeys_available: bool,
}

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

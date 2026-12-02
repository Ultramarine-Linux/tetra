use std::{collections::BTreeMap, sync::Arc};

use serde_json::json;

use crate::prelude::*;
use crate::types::{EXPORTS_PATH, SAMBA_CONFIG_PATH};

use super::store::{self, Cached, Extra, Header, Record, StoreLock, Tolerant};

use Level::{Manage, View};
use Page::{
    Apps, Containers, Launcher, Network, Settings, Sharing, Storage, SystemServices, Users,
    VirtualMachines,
};
use Requirement::{AdminOnly, Authenticated};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Page {
    Launcher,
    #[serde(alias = "services")]
    SystemServices,
    Apps,
    Containers,
    Storage,
    Sharing,
    Network,
    VirtualMachines,
    Settings,
    Users,
    Files,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    View,
    Manage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    Authenticated,
    Page(Page, Level),
    AdminOnly,
}

const TABLE: &[(&str, &str, Requirement)] = &[
    ("settings", "get_system", Authenticated),
    ("settings", "set_hostname", AdminOnly),
    ("settings", "set_keymap", AdminOnly),
    ("settings", "set_locale", AdminOnly),
    ("settings", "set_timezone", AdminOnly),
    ("power", "reboot", AdminOnly),
    ("power", "poweroff", AdminOnly),
    ("updates", "get_policy", page(Settings, View)),
    ("updates", "set_policy", AdminOnly),
    // the launcher is a session op, not a module, but it goes through this
    // table too. which entries a user actually sees is decided per entry in
    // `src/auth/launcher.rs`
    ("launcher", "list", page(Launcher, View)),
    ("launcher", "get", page(Launcher, View)),
    ("launcher", "set", AdminOnly),
    ("launcher", "remove", AdminOnly),
    ("launcher", "public_get", AdminOnly),
    ("launcher", "public_set", AdminOnly),
    // the web shell runs the user's own login shell as them, never as root
    // (elevating is `sudo` inside it), so anyone signed in gets one. it's
    // listed here so it can become a page grant later
    ("shell", "open", Authenticated),
    ("services", "list", page(SystemServices, View)),
    ("services", "status", page(SystemServices, View)),
    ("services", "logs", page(SystemServices, View)),
    ("services", "daemon_reload", AdminOnly),
    ("services", "start", AdminOnly),
    ("services", "stop", AdminOnly),
    ("services", "restart", AdminOnly),
    ("services", "enable", AdminOnly),
    ("services", "disable", AdminOnly),
    ("apps", "list", page(Apps, View)),
    ("apps", "get", page(Apps, View)),
    // apps run rootless under `ultramarine-apps` but managing them stays
    // admin-only. the payloads read recipes from host paths and relabel paths
    // as root, and every app shares the account so one app's units could read
    // another's secrets
    ("apps", "create", AdminOnly),
    ("apps", "update", AdminOnly),
    ("apps", "remove", AdminOnly),
    ("quadlets", "list", page(Apps, View)),
    // unit files hold app secrets (`Environment=MYSQL_PASSWORD=...`)
    ("quadlets", "read", AdminOnly),
    ("quadlets", "validate", page(Apps, View)),
    ("quadlets", "list_files", page(Apps, View)),
    ("quadlets", "write", AdminOnly),
    ("quadlets", "delete", AdminOnly),
    ("quadlets", "install", AdminOnly),
    // `render` and `context` read recipes and templates from any path as root
    // (and `render` can write anywhere). the inline forms take their input in
    // the payload instead
    ("recipes", "render", AdminOnly),
    // Tera loops nest, so an inline template can pin the serial dispatch
    // queue (or eat all the memory) for everyone
    ("recipes", "render_inline", AdminOnly),
    ("recipes", "context", AdminOnly),
    ("recipes", "context_inline", page(Apps, View)),
    ("podman", "containers", page(Containers, View)),
    ("podman", "inspect", page(Containers, View)),
    ("podman", "images", page(Containers, View)),
    ("podman", "volumes", page(Containers, View)),
    ("podman", "networks", page(Containers, View)),
    ("podman", "logs", page(Containers, View)),
    ("podman", "start", AdminOnly),
    ("podman", "stop", AdminOnly),
    ("podman", "restart", AdminOnly),
    ("podman", "remove", AdminOnly),
    ("storage", "list", page(Storage, View)),
    ("storage", "status", page(Storage, View)),
    ("storage", "zfs", page(Storage, View)),
    ("storage", "mount", AdminOnly),
    ("storage", "unmount", AdminOnly),
    ("storage", "configure", AdminOnly),
    ("samba", "list_shares", page(Sharing, View)),
    ("samba", "get_config", page(Sharing, View)),
    // the whole smb.conf/exports file is root-equivalent (`root preexec`,
    // `no_root_squash`) and so is its nested `selinux` relabel
    ("samba", "set_config", AdminOnly),
    ("samba", "reload", page(Sharing, Manage)),
    ("samba", "enable", AdminOnly),
    ("samba", "disable", AdminOnly),
    ("nfs", "list_exports", page(Sharing, View)),
    ("nfs", "get_config", page(Sharing, View)),
    ("nfs", "set_config", AdminOnly),
    ("nfs", "reload", page(Sharing, Manage)),
    ("nfs", "enable", AdminOnly),
    ("nfs", "disable", AdminOnly),
    ("network", "interfaces", page(Network, View)),
    ("network", "status", page(Network, View)),
    ("network", "dns", page(Network, View)),
    ("network", "routes", page(Network, View)),
    // a bad network change can cut the dashboard off, so it's admin-only.
    // `configure` rolls back unless `confirm` follows, which is why setup gets
    // that pair
    ("network", "get_config", AdminOnly),
    ("network", "set_config", AdminOnly),
    ("network", "reload", AdminOnly),
    ("network", "configure", AdminOnly),
    ("network", "confirm", AdminOnly),
    ("network", "pending", AdminOnly),
    ("network", "scan_wifi", AdminOnly),
    ("network", "connect_wifi", AdminOnly),
    ("reverse_proxy", "list", page(Network, View)),
    ("reverse_proxy", "render", page(Network, View)),
    ("reverse_proxy", "write", page(Network, Manage)),
    ("reverse_proxy", "delete", page(Network, Manage)),
    ("reverse_proxy", "reload", page(Network, Manage)),
    // remote access exposes the dashboard past the LAN and handles
    // credentials. even its status comes from root-only tools
    ("remote_access", "status", AdminOnly),
    ("remote_access", "tailscale_up", AdminOnly),
    ("remote_access", "tailscale_disable", AdminOnly),
    ("remote_access", "cloudflared_set_token", AdminOnly),
    ("remote_access", "cloudflared_disable", AdminOnly),
    ("selinux", "status", page(Settings, View)),
    ("selinux", "booleans", page(Settings, View)),
    ("selinux", "file_contexts", page(Settings, View)),
    ("selinux", "enforce", AdminOnly),
    ("selinux", "set_boolean", AdminOnly),
    ("selinux", "add_file_context", AdminOnly),
    ("selinux", "delete_file_context", AdminOnly),
    ("selinux", "restore_context", AdminOnly),
    ("users", "list", page(Users, View)),
    ("users", "status", page(Users, View)),
    ("users", "groups", page(Users, View)),
    ("users", "create", AdminOnly),
    ("users", "update", AdminOnly),
    ("users", "delete", AdminOnly),
    ("users", "set_password", AdminOnly),
    ("users", "set_authorized_keys", AdminOnly),
    ("users", "add_admin", AdminOnly),
    // reads any path as root (`/etc/shadow`, the store key)
    ("files", "read", AdminOnly),
    ("files", "write", AdminOnly),
    ("virtual_machines", "list", page(VirtualMachines, View)),
    ("virtual_machines", "status", page(VirtualMachines, View)),
    ("virtual_machines", "logs", page(VirtualMachines, View)),
    ("virtual_machines", "start", AdminOnly),
    ("virtual_machines", "stop", AdminOnly),
    ("virtual_machines", "restart", AdminOnly),
    ("virtual_machines", "create", AdminOnly),
    ("virtual_machines", "delete", AdminOnly),
];

// each action is named on its own, never a whole module. no `users.update`
// bc it can change group memberships, and with that who's an admin
pub const SETUP_ALLOWED: &[(&str, &str)] = &[
    ("agent", "capabilities"),
    ("settings", "set_hostname"),
    ("settings", "set_keymap"),
    ("settings", "set_locale"),
    ("settings", "set_timezone"),
    ("users", "create"),
    ("users", "set_password"),
    ("users", "set_authorized_keys"),
    ("users", "add_admin"),
    ("power", "reboot"),
    ("power", "poweroff"),
    ("network", "interfaces"),
    ("network", "status"),
    ("network", "scan_wifi"),
    ("network", "connect_wifi"),
    ("network", "configure"),
    ("network", "confirm"),
    ("network", "pending"),
    ("updates", "set_policy"),
    ("remote_access", "status"),
    ("remote_access", "tailscale_up"),
    ("remote_access", "tailscale_disable"),
    ("remote_access", "cloudflared_set_token"),
    ("remote_access", "cloudflared_disable"),
];

// so the setup code can't mint more admins (e.g. on a host Readymade already
// installed with one)
pub const SETUP_ONLY_WITHOUT_ADMIN: &[(&str, &str)] = &[("users", "add_admin")];

// limited to accounts `users.create` made in the same setup session, and
// never root, so the setup code can't take over an existing account or turn
// root, a service account or the installer's user into an admin
pub const SETUP_OWN_ACCOUNTS_ONLY: &[(&str, &str)] = &[
    ("users", "set_password"),
    ("users", "set_authorized_keys"),
    ("users", "add_admin"),
];

const ANY_MODULE: &str = "*";

struct RestrictedField {
    module: &'static str,
    field: &'static str,
    allowed_values: &'static [&'static str],
    otherwise_needs: Requirement,
}

const fn restricted(
    module: &'static str,
    field: &'static str,
    allowed_values: &'static [&'static str],
    otherwise_needs: Requirement,
) -> RestrictedField {
    RestrictedField {
        module,
        field,
        allowed_values,
        otherwise_needs,
    }
}

// most of these point an action at arbitrary host paths. a field can still be
// sent with an allowed value bc the documented payloads do
const RESTRICTED_FIELDS: &[RestrictedField] = &[
    restricted("reverse_proxy", "config_dir", &[], AdminOnly),
    restricted("quadlets", "base_dir", &[], AdminOnly),
    restricted("quadlets", "files_base_dir", &[], AdminOnly),
    restricted("apps", "base_dir", &[], AdminOnly),
    restricted("apps", "files_base_dir", &[], AdminOnly),
    // a new account sharing someone else's home could swap their SSH keys
    // with `set_authorized_keys`
    restricted("users", "home", &[], AdminOnly),
    // the sharing modules read and replace `path` as root, so any other path
    // would turn the Sharing page into `files.read`/`files.write`
    restricted("samba", "path", &[SAMBA_CONFIG_PATH], AdminOnly),
    restricted("nfs", "path", &[EXPORTS_PATH], AdminOnly),
    // root (or both) shows the host's view: rootful containers with their
    // env, every VM. the user's own view and the apps account's are fine
    restricted(ANY_MODULE, "run_as", &["user", "apps"], AdminOnly),
    // apps keep secrets in their containers' env
    restricted("podman", "show_env", &["false"], AdminOnly),
    // system scope is the rootful system services, which belong to that page
    // and not the apps page
    restricted("apps", "scope", &["apps"], page(SystemServices, View)),
    restricted("quadlets", "scope", &["apps"], page(SystemServices, View)),
];

pub type Permissions = BTreeMap<Page, Level>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    User {
        uid: u32,
        username: String,
        admin: bool,
        permissions: Permissions,
    },
    Setup,
    RemoteController,
}

// keyed by the page name as written, so pages and levels from a newer build
// survive a rewrite
type StoredGrants = BTreeMap<String, Tolerant<Level>>;

#[derive(Debug, Default, Serialize, Deserialize)]
struct GrantsFile {
    #[serde(flatten)]
    header: Header,
    #[serde(default)]
    pub grants: BTreeMap<u32, StoredGrants>,
    #[serde(flatten)]
    extra: Extra,
}

#[derive(Debug, Clone)]
pub struct GrantStore {
    path: PathBuf,
    cache: Cached<BTreeMap<u32, Permissions>>,
}

impl Page {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Launcher => "launcher",
            SystemServices => "system_services",
            Apps => "apps",
            Containers => "containers",
            Storage => "storage",
            Sharing => "sharing",
            Network => "network",
            VirtualMachines => "virtual_machines",
            Settings => "settings",
            Users => "users",
            Self::Files => "files",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Launcher => "Services",
            SystemServices => "System services",
            Apps => "Apps",
            Containers => "Containers",
            Storage => "Storage",
            Sharing => "Sharing",
            Network => "Network",
            VirtualMachines => "Virtual machines",
            Settings => "Settings",
            Users => "Users",
            Self::Files => "Files",
        }
    }

    const ALL: [Self; 11] = [
        Launcher,
        SystemServices,
        Apps,
        Containers,
        Storage,
        Sharing,
        Network,
        VirtualMachines,
        Settings,
        Users,
        Self::Files,
    ];
}

impl Level {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            View => "view",
            Manage => "manage",
        }
    }
}

impl std::fmt::Display for Requirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Authenticated => f.write_str("a signed-in session"),
            Self::Page(page, level) => {
                write!(f, "{} permission on {}", level.as_str(), page.as_str())
            }
            AdminOnly => f.write_str("administrator access"),
        }
    }
}

const fn page(page: Page, level: Level) -> Requirement {
    Requirement::Page(page, level)
}

fn restricted_fields<'a>(
    module: &'a str,
    payload: &'a Value,
) -> impl Iterator<Item = (&'static str, Requirement)> + 'a {
    // allowed values are strings, or other JSON written out as one (`false`)
    let is_allowed = |value: &Value, allowed_values: &[&str]| {
        allowed_values.iter().any(|allowed| {
            value.as_str() == Some(*allowed)
                || serde_json::from_str::<Value>(allowed).is_ok_and(|allowed| allowed == *value)
        })
    };
    RESTRICTED_FIELDS
        .iter()
        .filter(move |restricted| {
            (restricted.module == module || restricted.module == ANY_MODULE)
                && payload
                    .get(restricted.field)
                    .is_some_and(|value| !is_allowed(value, restricted.allowed_values))
        })
        .map(|restricted| (restricted.field, restricted.otherwise_needs))
}

#[must_use]
pub fn unmet_field(
    principal: &Principal,
    module: &str,
    payload: &Value,
) -> Option<(&'static str, Requirement)> {
    restricted_fields(module, payload).find(|(_, requirement)| !principal.meets(*requirement))
}

#[must_use]
pub fn admin_only_field(module: &str, payload: &Value) -> Option<&'static str> {
    restricted_fields(module, payload)
        .find(|(_, requirement)| *requirement == AdminOnly)
        .map(|(field, _)| field)
}

#[must_use]
pub fn requirement(module: &str, action: &str) -> Requirement {
    if matches!(action, "capabilities" | "plan") {
        return Authenticated;
    }
    // anything missing from the table is admin-only so a new action is never
    // accidentally open
    TABLE
        .iter()
        .find(|(m, a, _)| *m == module && *a == action)
        .map_or(AdminOnly, |(_, _, requirement)| *requirement)
}

#[must_use]
pub fn grantable(page: Page, level: Level) -> bool {
    TABLE
        .iter()
        .any(|(_, _, requirement)| *requirement == Requirement::Page(page, level))
}

#[must_use]
fn default_permissions() -> Permissions {
    BTreeMap::from([(Launcher, View)])
}

impl Principal {
    #[must_use]
    pub fn allows(&self, module: &str, action: &str) -> bool {
        match self {
            Self::Setup => SETUP_ALLOWED.contains(&(module, action)),
            _ => self.meets(requirement(module, action)),
        }
    }

    #[must_use]
    fn meets(&self, requirement: Requirement) -> bool {
        match self {
            Self::RemoteController => true,
            Self::Setup => requirement == Authenticated,
            Self::User {
                admin, permissions, ..
            } => {
                *admin
                    || match requirement {
                        Authenticated => true,
                        AdminOnly => false,
                        Requirement::Page(page, level) => {
                            permissions.get(&page).is_some_and(|held| *held >= level)
                        }
                    }
            }
        }
    }
}

fn parse_page(key: &str) -> Option<Page> {
    match key {
        "services" => Some(SystemServices),
        _ => Page::ALL.into_iter().find(|page| page.as_str() == key),
    }
}

#[must_use]
fn known_permissions(stored: &StoredGrants) -> Permissions {
    let mut permissions = Permissions::new();
    for (key, level) in stored {
        if let (Some(page), Some(level)) = (parse_page(key), level.known()) {
            let entry = permissions.entry(page).or_insert(*level);
            *entry = (*entry).max(*level);
        }
    }
    permissions
}

impl Record for GrantsFile {
    fn header(&self) -> &Header {
        &self.header
    }
    fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }
}

impl GrantStore {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Cached::new(),
        }
    }

    pub fn get(&self, uid: u32) -> Result<Permissions> {
        Ok(self.grants()?.get(&uid).cloned().unwrap_or_default())
    }

    pub fn all(&self) -> Result<BTreeMap<u32, Permissions>> {
        Ok(self.grants()?.as_ref().clone())
    }

    fn grants(&self) -> Result<Arc<BTreeMap<u32, Permissions>>> {
        self.cache.get((), &self.path, || {
            Ok(store::read::<GrantsFile>(&self.path)?
                .unwrap_or_default()
                .grants
                .iter()
                .map(|(uid, stored)| (*uid, known_permissions(stored)))
                .filter(|(_, permissions)| !permissions.is_empty())
                .collect::<BTreeMap<_, _>>())
        })
    }

    pub fn effective(&self, uid: u32) -> Result<Permissions> {
        let mut permissions = default_permissions();
        // a grant that isn't grantable anymore (an action went admin-only in a
        // later release) gets ignored
        for (page, level) in self
            .get(uid)?
            .into_iter()
            .filter(|(page, level)| grantable(*page, *level))
        {
            let entry = permissions.entry(page).or_insert(level);
            *entry = (*entry).max(level);
        }
        Ok(permissions)
    }

    pub fn set(&self, uid: u32, changes: &BTreeMap<Page, Option<Level>>) -> Result<Permissions> {
        for (page, level) in changes {
            if let Some(level) = level {
                ensure!(
                    grantable(*page, *level),
                    "{} cannot be granted",
                    Requirement::Page(*page, *level)
                );
            }
        }
        let dir = self.path.parent().context("grants path has no parent")?;
        let _lock = StoreLock::acquire(dir)?;
        let mut file = store::read::<GrantsFile>(&self.path)?.unwrap_or_default();
        let grants = file.grants.entry(uid).or_default();
        for (page, level) in changes {
            // also drops the page's entries under earlier names
            grants.retain(|key, _| parse_page(key) != Some(*page));
            if let Some(level) = level {
                grants.insert(page.as_str().to_owned(), Tolerant::Known(*level));
            }
        }
        let result = known_permissions(grants);
        if grants.is_empty() {
            file.grants.remove(&uid);
        }
        self.cache
            .write_through(&(), || store::write(&self.path, &mut file))?;
        Ok(result)
    }
}

#[must_use]
pub fn catalog() -> Value {
    let pages: Vec<Value> = Page::ALL
        .iter()
        .map(|page| {
            let levels: Vec<_> = [View, Manage]
                .into_iter()
                .filter(|level| grantable(*page, *level))
                .collect();
            json!({
                "page": page,
                "label": page.label(),
                "grantable": levels,
                "default": default_permissions().get(page),
            })
        })
        .collect();
    json!({ "pages": pages })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::Dispatcher;
    use crate::auth::op::Op;

    fn user(admin: bool, permissions: Permissions) -> Principal {
        Principal::User {
            uid: 1000,
            username: "alice".into(),
            admin,
            permissions,
        }
    }

    #[test]
    fn every_compiled_action_is_classified() {
        for module in Dispatcher::full().capabilities() {
            for action in module.actions {
                if matches!(*action, "capabilities" | "plan") {
                    continue;
                }
                assert!(
                    TABLE
                        .iter()
                        .any(|(m, a, _)| *m == module.name && a == action),
                    "{}.{action} is missing from the authorization table",
                    module.name
                );
            }
        }
    }

    #[test]
    fn non_admins_only_get_the_launcher_by_default() {
        let alice = user(false, default_permissions());
        assert!(alice.allows("launcher", "list"));
        assert!(alice.allows("launcher", "get"));
        assert!(!alice.allows("launcher", "set"));
        assert!(alice.allows("services", "capabilities"));
        for action in ["list", "status", "logs", "restart"] {
            assert!(!alice.allows("services", action), "services.{action}");
        }
        assert!(!alice.allows("storage", "list"));
        assert!(!alice.allows("users", "create"));
    }

    #[test]
    fn manage_implies_view_and_admins_may_do_anything() {
        let alice = user(false, BTreeMap::from([(Network, Manage)]));
        assert!(alice.allows("network", "status"));
        assert!(alice.allows("reverse_proxy", "write"));
        let admin = user(true, Permissions::new());
        assert!(admin.allows("users", "create"));
        assert!(admin.allows("unknown", "action"));
    }

    #[test]
    fn unknown_actions_are_admin_only() {
        assert_eq!(requirement("services", "format_disk"), AdminOnly);
        assert!(!user(false, default_permissions()).allows("nope", "nope"));
    }

    #[test]
    fn root_equivalent_permissions_cannot_be_granted() {
        for page in [
            Users,
            Page::Files,
            Settings,
            Launcher,
            SystemServices,
            Apps,
            Containers,
            VirtualMachines,
            Storage,
        ] {
            assert!(
                !grantable(page, Manage),
                "{page:?} manage must not be grantable"
            );
        }
        for page in Page::ALL {
            // the files module reads any path as root
            let expected = page != Page::Files;
            assert_eq!(grantable(page, View), expected, "{page:?} view");
        }
        assert_eq!(requirement("files", "read"), AdminOnly);
        assert!(grantable(Network, Manage));
        assert!(grantable(Sharing, Manage));
        let alice = user(false, BTreeMap::from([(Storage, View)]));
        assert!(alice.allows("storage", "list"));
        assert!(!alice.allows("storage", "mount"));
    }

    #[test]
    fn system_services_can_be_granted_view() {
        assert!(!default_permissions().contains_key(&SystemServices));
        assert!(grantable(SystemServices, View));
        let alice = user(false, BTreeMap::from([(SystemServices, View)]));
        assert!(alice.allows("services", "logs"));
        assert!(!alice.allows("services", "restart"));
    }

    #[test]
    fn setup_is_limited_to_oobe_actions() {
        let setup = Principal::Setup;
        assert!(setup.allows("users", "create"));
        assert!(!setup.allows("network", "set_config"));
        assert!(setup.allows("settings", "set_hostname"));
        assert!(!setup.allows("files", "write"));
        assert!(!setup.allows("services", "start"));
        assert!(!setup.allows("users", "delete"));
    }

    #[test]
    fn setup_may_only_configure_and_confirm_the_network() {
        let setup = Principal::Setup;
        assert!(setup.allows("network", "configure"));
        assert!(setup.allows("network", "confirm"));
        assert!(!setup.allows("network", "get_config"));
        assert!(!setup.allows("network", "set_config"));
        assert!(!setup.allows("network", "reload"));
    }

    #[test]
    fn setup_allowlist_names_individual_actions() {
        let setup = Principal::Setup;
        for (module, action) in [
            ("settings", "set_keymap"),
            ("settings", "set_locale"),
            ("settings", "set_timezone"),
            ("users", "set_authorized_keys"),
            ("users", "add_admin"),
            ("power", "reboot"),
            ("power", "poweroff"),
            ("network", "interfaces"),
            ("network", "status"),
            ("network", "scan_wifi"),
            ("network", "connect_wifi"),
            ("updates", "set_policy"),
            ("remote_access", "tailscale_up"),
            ("remote_access", "cloudflared_set_token"),
            ("remote_access", "status"),
        ] {
            assert!(setup.allows(module, action), "{module}.{action}");
        }
        for (module, action) in [
            ("services", "start"),
            ("services", "list"),
            ("reverse_proxy", "write"),
            ("reverse_proxy", "list"),
            ("users", "update"),
            ("users", "delete"),
            ("updates", "get_policy"),
            ("files", "read"),
            ("settings", "get_system"),
        ] {
            assert!(!setup.allows(module, action), "{module}.{action}");
        }
        assert_eq!(SETUP_ONLY_WITHOUT_ADMIN, [("users", "add_admin")]);
        for action in ["set_password", "set_authorized_keys", "add_admin"] {
            assert!(SETUP_OWN_ACCOUNTS_ONLY.contains(&("users", action)));
        }
        assert!(!SETUP_OWN_ACCOUNTS_ONLY.contains(&("users", "create")));
        assert_eq!(
            admin_only_field("users", &json!({"home": "/root"})),
            Some("home")
        );
    }

    #[test]
    fn setup_allowlist_names_real_actions() {
        let modules = Dispatcher::full().capabilities();
        for (module, action) in SETUP_ALLOWED {
            if *module == "agent" {
                continue;
            }
            // modules compiled out by features can't be checked
            if let Some(info) = modules.iter().find(|info| info.name == *module) {
                assert!(
                    info.actions.contains(action),
                    "{module}.{action} is allowed for setup but does not exist"
                );
            }
        }
    }

    #[test]
    fn page_and_level_names_match_serde() {
        for page in Page::ALL {
            assert_eq!(serde_json::to_value(page).unwrap(), page.as_str());
            assert_eq!(parse_page(page.as_str()), Some(page));
        }
        assert_eq!(parse_page("services"), Some(SystemServices));
        for level in [View, Manage] {
            assert_eq!(serde_json::to_value(level).unwrap(), level.as_str());
        }
    }

    #[test]
    fn new_host_actions_are_admin_only() {
        for (module, action) in [
            ("settings", "set_keymap"),
            ("users", "add_admin"),
            ("users", "set_authorized_keys"),
            ("power", "reboot"),
            ("updates", "set_policy"),
            ("remote_access", "tailscale_up"),
            ("remote_access", "status"),
        ] {
            assert_eq!(requirement(module, action), AdminOnly, "{module}.{action}");
        }
        assert_eq!(requirement("updates", "get_policy"), page(Settings, View));
    }

    #[test]
    fn network_configuration_is_admin_only() {
        for action in [
            "get_config",
            "set_config",
            "reload",
            "configure",
            "confirm",
            "scan_wifi",
            "connect_wifi",
        ] {
            assert_eq!(
                requirement("network", action),
                AdminOnly,
                "network.{action}"
            );
        }
        let alice = user(false, BTreeMap::from([(Network, Manage)]));
        assert!(alice.allows("network", "status"));
        assert!(!alice.allows("network", "get_config"));
        assert!(!alice.allows("network", "configure"));
        assert!(user(true, Permissions::new()).allows("network", "configure"));
    }

    #[test]
    fn every_user_may_open_their_own_shell_but_setup_may_not() {
        assert_eq!(requirement("shell", "open"), Authenticated);
        assert!(user(false, default_permissions()).allows("shell", "open"));
        assert!(user(false, Permissions::new()).allows("shell", "open"));
        assert!(!Principal::Setup.allows("shell", "open"));
        assert!(!Op::ShellTicket.setup_allowed());
        assert!(!Op::ShellOpen.setup_allowed());
    }

    #[test]
    fn remote_controllers_may_do_anything() {
        assert!(Principal::RemoteController.allows("files", "write"));
    }

    #[test]
    fn grants_are_stored_merged_and_validated() {
        let dir = tempfile::tempdir().unwrap();
        let grants = GrantStore::new(dir.path().join("grants.json"));
        grants
            .set(
                1000,
                &BTreeMap::from([(Network, Some(Manage)), (SystemServices, Some(View))]),
            )
            .unwrap();
        let effective = grants.effective(1000).unwrap();
        assert_eq!(effective.get(&Network), Some(&Manage));
        assert_eq!(effective.get(&SystemServices), Some(&View));
        assert_eq!(effective.get(&Launcher), Some(&View));
        assert_eq!(grants.effective(1001).unwrap(), default_permissions());

        grants
            .set(1000, &BTreeMap::from([(Users, Some(Manage))]))
            .unwrap_err();
        grants
            .set(1000, &BTreeMap::from([(Network, None)]))
            .unwrap();
        assert_eq!(grants.get(1000).unwrap().get(&Network), None);
    }

    #[test]
    fn grants_that_are_no_longer_grantable_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        // written by a release where `files.read` needed `files: view`
        fs::write(
            &path,
            r#"{"schema": 1, "compat": 1, "grants": {"1000": {"files": "view", "storage": "view"}}}"#,
        )
        .unwrap();
        let effective = GrantStore::new(path).effective(1000).unwrap();
        assert_eq!(effective.get(&Page::Files), None);
        assert_eq!(effective.get(&Storage), Some(&View));
    }

    #[test]
    fn grants_for_pages_and_levels_from_a_newer_build_grant_nothing_and_survive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        fs::write(
            &path,
            r#"{"schema": 2, "compat": 1, "grants": {
                "1000": {"future_page": "manage", "storage": "view", "network": "superpower"},
                "1001": {"future_page": {"level": "view", "scope": ["x"]}}
            }}"#,
        )
        .unwrap();
        let grants = GrantStore::new(path.clone());
        let effective = grants.effective(1000).unwrap();
        assert_eq!(
            effective,
            BTreeMap::from([(Launcher, View), (Storage, View)])
        );
        assert_eq!(grants.effective(1001).unwrap(), default_permissions());
        assert_eq!(
            grants.all().unwrap(),
            BTreeMap::from([(1000, BTreeMap::from([(Storage, View)]))])
        );

        grants
            .set(
                1000,
                &BTreeMap::from([(Sharing, Some(Manage)), (Storage, None)]),
            )
            .unwrap();
        let written: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            written["grants"],
            json!({
                "1000": {"future_page": "manage", "network": "superpower", "sharing": "manage"},
                "1001": {"future_page": {"level": "view", "scope": ["x"]}}
            })
        );
        assert_eq!(
            grants.get(1000).unwrap(),
            BTreeMap::from([(Sharing, Manage)])
        );
    }

    #[test]
    fn grants_of_the_old_services_page_mean_system_services() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        fs::write(
            &path,
            r#"{"schema": 1, "compat": 1, "grants": {"1000": {"services": "view"}}}"#,
        )
        .unwrap();
        let grants = GrantStore::new(path.clone());
        assert_eq!(
            grants.effective(1000).unwrap().get(&SystemServices),
            Some(&View)
        );
        grants
            .set(1000, &BTreeMap::from([(SystemServices, None)]))
            .unwrap();
        assert_eq!(grants.get(1000).unwrap(), Permissions::new());
        assert!(!fs::read_to_string(&path).unwrap().contains("services"));
    }

    #[test]
    fn path_overrides_are_admin_only_fields() {
        let payload = json!({"filename": "x", "files_base_dir": "/etc"});
        assert_eq!(
            admin_only_field("quadlets", &payload),
            Some("files_base_dir")
        );
        assert_eq!(
            admin_only_field("quadlets", &json!({"filename": "x"})),
            None
        );
        assert_eq!(requirement("recipes", "render"), AdminOnly);
    }

    #[test]
    fn system_scope_needs_the_system_services_grant() {
        let apps_only = user(false, BTreeMap::from([(Apps, View)]));
        let system = user(
            false,
            BTreeMap::from([(Apps, View), (SystemServices, View)]),
        );
        for module in ["apps", "quadlets"] {
            let default = json!({});
            let apps = json!({ "scope": "apps" });
            assert_eq!(unmet_field(&apps_only, module, &default), None);
            assert_eq!(unmet_field(&apps_only, module, &apps), None);
            for scope in ["system", "all"] {
                let payload = json!({ "scope": scope });
                assert_eq!(
                    unmet_field(&apps_only, module, &payload),
                    Some(("scope", page(SystemServices, View))),
                    "{module} {scope}"
                );
                assert_eq!(unmet_field(&system, module, &payload), None);
                assert_eq!(
                    unmet_field(&Principal::Setup, module, &payload).map(|f| f.0),
                    Some("scope")
                );
            }
            let path = json!({ "base_dir": "/etc" });
            assert_eq!(
                unmet_field(&system, module, &path).map(|f| f.0),
                Some("base_dir")
            );
        }
    }

    #[test]
    fn running_as_root_is_admin_only_in_every_module() {
        for module in ["podman", "virtual_machines", "selinux"] {
            for run_as in ["root", "both"] {
                let payload = json!({ "run_as": run_as });
                assert_eq!(admin_only_field(module, &payload), Some("run_as"));
            }
            for run_as in ["user", "apps"] {
                let payload = json!({ "run_as": run_as });
                assert_eq!(admin_only_field(module, &payload), None);
            }
        }
    }

    #[test]
    fn container_environments_are_admin_only() {
        let show = json!({ "name": "db", "show_env": true });
        assert_eq!(admin_only_field("podman", &show), Some("show_env"));
        let hide = json!({ "name": "db", "show_env": false });
        assert_eq!(admin_only_field("podman", &hide), None);
        assert_eq!(admin_only_field("podman", &json!({ "name": "db" })), None);
    }

    #[test]
    fn sharing_config_paths_are_pinned_for_non_admins() {
        let shadow = json!({"path": "/etc/shadow"});
        assert_eq!(admin_only_field("samba", &shadow), Some("path"));
        assert_eq!(admin_only_field("nfs", &shadow), Some("path"));
        let samba = json!({"path": "/etc/samba/smb.conf"});
        assert_eq!(admin_only_field("samba", &samba), None);
        let exports = json!({"path": "/etc/exports", "contents": ""});
        assert_eq!(admin_only_field("nfs", &exports), None);
        assert_eq!(admin_only_field("nfs", &samba), Some("path"));
    }
}

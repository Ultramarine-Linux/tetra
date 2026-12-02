// `settings` is always compiled — it provides the always-available `get_system`
// action that other modules and the dashboard rely on for host identification.
pub mod settings;
pub(crate) mod user_sessions;
use crate::agent::dispatcher::RunAs;
use crate::agent::module_support::ModuleInfo;
use crate::prelude::*;
pub use settings::SettingsModule;

// Declared here rather than inside `modules!` so rustfmt (and `cargo fmt
// --check` in CI) sees these files.
#[cfg(feature = "quadlets")]
mod app_scope;
#[cfg(feature = "apps")]
pub mod apps;
#[cfg(any(feature = "samba", feature = "nfs"))]
mod config_file;
#[cfg(feature = "files")]
pub mod files;
#[cfg(feature = "network")]
pub mod network;
#[cfg(feature = "nfs")]
pub mod nfs;
#[cfg(feature = "podman")]
pub mod podman;
#[cfg(feature = "power")]
pub mod power;
#[cfg(feature = "quadlets")]
pub mod quadlets;
#[cfg(feature = "recipes")]
pub mod recipes;
#[cfg(feature = "remote-access")]
pub mod remote_access;
#[cfg(feature = "reverse-proxy")]
pub mod reverse_proxy;
#[cfg(feature = "samba")]
pub mod samba;
#[cfg(feature = "selinux")]
pub mod selinux;
#[cfg(feature = "services")]
pub mod services;
#[cfg(feature = "storage")]
pub mod storage;
#[cfg(feature = "updates")]
pub mod updates;
#[cfg(feature = "users")]
pub mod users;
#[cfg(feature = "virtual-machines")]
pub mod virtual_machines;

/// Re-export each module type and register them all: `file: "feature" =>
/// Type`, one per `pub mod` above.
macro_rules! modules {
    ($($m:ident: $feature:literal => $Module:ident),+ $(,)?) => {
        $(
            #[cfg(feature = $feature)]
            pub use $m::$Module;
        )+
        /// Register every module compiled into this build.
        pub fn register_all(dispatcher: &mut super::Dispatcher) {
            dispatcher.register(SettingsModule);
            $(
                #[cfg(feature = $feature)]
                dispatcher.register($Module);
            )+
        }

        #[cfg(test)]
        fn registered() -> Vec<&'static dyn Mod> {
            vec![
                &SettingsModule,
                $(
                    #[cfg(feature = $feature)]
                    &$Module,
                )+
            ]
        }
    };
}

modules![
    apps: "apps" => AppsModule,
    files: "files" => FilesModule,
    network: "network" => NetworkModule,
    nfs: "nfs" => NfsModule,
    podman: "podman" => PodmanModule,
    power: "power" => PowerModule,
    quadlets: "quadlets" => QuadletsModule,
    recipes: "recipes" => RecipesModule,
    remote_access: "remote-access" => RemoteAccessModule,
    reverse_proxy: "reverse-proxy" => ReverseProxyModule,
    samba: "samba" => SambaModule,
    selinux: "selinux" => SelinuxModule,
    services: "services" => ServicesModule,
    storage: "storage" => StorageModule,
    updates: "updates" => UpdatesModule,
    users: "users" => UsersModule,
    virtual_machines: "virtual-machines" => VirtualMachinesModule,
];

/// A single host-management surface exposed to the dashboard.
///
/// Each module owns one slice of host state (settings, files, services,
/// quadlets, …). The [`Dispatcher`](super::Dispatcher) looks up a module by name and hands the
/// command's `action` and `payload` to its `handle` method.
///
/// Modules are stateless: `handle` takes `&self`, so the same module can be
/// invoked concurrently from multiple transport tasks. State lives in the
/// host (systemd, the filesystem, etc.), not in the module.
pub trait Mod: Send + Sync {
    /// Static metadata describing this module to the dashboard: name, feature
    /// flag, description, status, and the actions it supports.
    fn info(&self) -> ModuleInfo;

    /// Convenience defaulting `name` to the name in [`info`](Self::info).
    /// Overridable in case a module wants to register under an alias without
    /// changing its reported metadata.
    fn name(&self) -> &'static str {
        self.info().name
    }

    /// Answer the shared `capabilities`/`plan` meta-actions, which the
    /// [`Dispatcher`](super::Dispatcher) asks before [`handle`](Self::handle). `None` for every
    /// other action.
    fn metadata(&self, action: &str, payload: &Value) -> Option<Value> {
        self.info().metadata_response(action, payload)
    }

    /// Who unprivileged actions run as when the payload has no `run_as`
    /// (see [`RunAs`]): the signed-in user, unless the host state `action`
    /// reads is the apps account's (`podman`, `services` in apps scope).
    /// `payload` still has every field but `run_as`.
    fn default_run_as(&self, _action: &str, _payload: &Value) -> RunAs {
        RunAs::User
    }

    /// Handle one module-specific action.
    ///
    /// - `action` is the command's `action` field
    /// - `payload` is the command's `payload` (already parsed from JSON by the transport)
    fn handle(&self, action: &str, payload: Value, user: Option<&str>) -> Result<Value>;

    /// The actions `handle` takes, to check [`ModuleInfo::actions`] against.
    #[cfg(test)]
    fn action_names(&self) -> Option<&'static [&'static str]> {
        None
    }
}

/// One action's payload, generated by [`actions!`](crate::actions).
pub trait Act: serde::de::DeserializeOwned {
    /// The action's wire name: the payload type's name in snake case.
    const NAME: &'static str;

    fn handle(self, user: Option<&str>) -> Result<Value>;
}

/// `name` in snake case, as `#[serde(rename_all = "snake_case")]` spells a
/// variant: an underscore before every uppercase letter but the first. The
/// array holds the bytes, the `usize` how many of them are used.
///
/// # Panics
/// At compile time, when the result is longer than 64 bytes.
#[must_use]
pub const fn snake_case(name: &str) -> ([u8; 64], usize) {
    let mut snake = [0; 64];
    let mut len: usize = 0;
    let mut rest = name.as_bytes();
    while let [byte, tail @ ..] = rest {
        if byte.is_ascii_uppercase() && len > 0 {
            snake[len] = b'_';
            len = len.wrapping_add(1);
        }
        snake[len] = byte.to_ascii_lowercase();
        len = len.wrapping_add(1);
        rest = tail;
    }
    (snake, len)
}

/// Declares the typed actions supported by a module.
///
/// The macro generates one `Deserialize` payload struct for each action and an
/// enum named by `$Action` that dispatches the decoded payload to its action
/// handler. Action bodies return `anyhow::Result<serde_json::Value>` and may
/// access the payload through `$payload`, the authenticated user through
/// `$user` and, when it is named, the action's own name through `$action`.
///
/// # Syntax
///
/// ```text
/// actions!(Action [payload user action] => {
///     List => { /* return a Result<Value> */ },
///     Read: Request => { /* use payload.path */ },
///     Remove { name: String } => { /* use payload.name, action is "remove" */ },
/// });
/// ```
///
/// An action without a payload uses an empty struct, which accepts any
/// object. A typed action may use a named struct, tuple payload, or any type
/// that implements `Deserialize`. The generated action enum is deserialized
/// from an object whose key is the action name in snake case, matching the
/// wire protocol; an omitted payload (`null`) is read as `{}`, so actions
/// whose fields all have defaults accept it (see
/// [`parse_action`](super::module_support::parse_action)). `$Action::NAMES`
/// lists those names.
#[macro_export]
macro_rules! actions {
    ($Action:ident [$payload:ident $user:ident] => {$($inner:tt)*}) => {
        $crate::actions!($Action [$payload $user _action] => {$($inner)*});
    };
    ($Action:ident [$payload:ident $user:ident $action:ident] => {$($inner:tt)*}) => {
        $crate::actions!(@[$payload $user $action $Action]{$($inner)*,}[]);
    };
    (@[$($bind:ident)*]{$a:ident {$($struct:tt)*} => $body:expr, $($rest:tt)*}[$($done:ident)*]) => {
        #[derive(Debug, ::serde::Deserialize)]
        struct $a {$($struct)*}
        $crate::actions!(@impl $a [$($bind)*] [] $body);
        $crate::actions!(@[$($bind)*]{$($rest)*}[$($done)* $a]);
    };
    (@[$($bind:ident)*]{$a:ident => $body:expr, $($rest:tt)*}[$($done:ident)*]) => {
        // Takes no payload: any object (or `null`, see `parse_action`).
        #[derive(Debug, ::serde::Deserialize)]
        struct $a {}
        $crate::actions!(@impl $a [$($bind)*] [] $body);
        $crate::actions!(@[$($bind)*]{$($rest)*}[$($done)* $a]);
    };
    (@[$($bind:ident)*]{$a:ident: $t:ty => $body:expr, $($rest:tt)*}[$($done:ident)*]) => {
        #[derive(Debug, ::serde::Deserialize)]
        struct $a($t);
        $crate::actions!(@impl $a [$($bind)*] [0] $body);
        $crate::actions!(@[$($bind)*]{$($rest)*}[$($done)* $a]);
    };
    (@impl $a:ident [$payload:ident $user:ident $action:ident $Action:ident] [$($field:tt)?] $body:expr) => {
        impl $crate::agent::modules::Act for $a {
            const NAME: &'static str = {
                const SNAKE: &([u8; 64], usize) = &$crate::agent::modules::snake_case(stringify!($a));
                match ::core::str::from_utf8(SNAKE.0.split_at(SNAKE.1).0) {
                    Ok(name) => name,
                    Err(_) => panic!("action names are ASCII"),
                }
            };

            fn handle(self, user: Option<&str>) -> ::anyhow::Result<::serde_json::Value> {
                #[allow(unused_variables)]
                let ($user, $action, $payload) = (user, Self::NAME, self $(.$field)?);
                $body
            }
        }
    };
    (@[$payload:ident $user:ident $action:ident $Action:ident]{$(,)?}[$($done:ident)*]) => {
        #[derive(Debug, ::serde::Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum $Action { $( $done($done), )* }
        impl $Action {
            #[allow(dead_code)]
            const NAMES: &[&str] = &[$( <$done as $crate::agent::modules::Act>::NAME, )*];

            fn from_payload(action: &str, payload: ::serde_json::Value) -> ::anyhow::Result<Self> {
                $crate::agent::module_support::parse_action::<$Action>(action, payload)
            }

            fn handle(self, user: Option<&str>) -> ::anyhow::Result<::serde_json::Value> {
                match self {
                    $( Self::$done(a) => $crate::agent::modules::Act::handle(a, user), )*
                }
            }
        }
    };
}

/// `impl Mod for $Module` with `info` returning `$INFO` and `handle`
/// dispatching to the [`actions!`](crate::actions) enum `$Action`, plus any other `Mod`
/// methods given after a `;`.
#[macro_export]
macro_rules! module_impl {
    ($Module:ty, $INFO:expr, $Action:ident $(; $($item:item)*)?) => {
        impl $crate::agent::modules::Mod for $Module {
            fn info(&self) -> $crate::agent::module_support::ModuleInfo {
                $INFO
            }

            $($($item)*)?

            fn handle(
                &self,
                action: &str,
                payload: ::serde_json::Value,
                user: Option<&str>,
            ) -> ::anyhow::Result<::serde_json::Value> {
                $Action::from_payload(action, payload)?.handle(user)
            }

            #[cfg(test)]
            fn action_names(&self) -> Option<&'static [&'static str]> {
                Some($Action::NAMES)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    actions!(Action [payload user action] => {
        Ping => Ok(json!("pong")),
        Name => Ok(json!(action)),
        SetIpv4HTTPServer => Ok(json!(action)),
        Echo { value: i64 } => Ok(json!(payload.value)),
        Stop {
            #[serde(default)]
            dry_run: bool,
        } => Ok(json!(payload.dry_run)),
    });

    #[test]
    fn payload_less_actions_take_null_or_an_object() {
        for payload in [Value::Null, json!({}), json!({ "x": 1 })] {
            let response = Action::from_payload("ping", payload).unwrap().handle(None);
            assert_eq!(response.unwrap(), "pong");
        }
        Action::from_payload("ping", json!("")).unwrap_err();
        Action::from_payload("ping", json!([1])).unwrap_err();
        // A payload whose fields all have defaults may be left out.
        let response = Action::from_payload("stop", Value::Null)
            .unwrap()
            .handle(None);
        assert_eq!(response.unwrap(), false);
        Action::from_payload("echo", Value::Null).unwrap_err();
        let response = Action::from_payload("echo", json!({ "value": 7 }))
            .unwrap()
            .handle(None);
        assert_eq!(response.unwrap(), 7);
    }

    #[test]
    fn action_names_match_the_wire() {
        assert_eq!(
            Action::NAMES,
            ["ping", "name", "set_ipv4_h_t_t_p_server", "echo", "stop"]
        );
        assert_eq!(
            Action::NAMES,
            crate::agent::module_support::variant_names::<Action>()
        );
        for name in ["name", "set_ipv4_h_t_t_p_server"] {
            let response = Action::from_payload(name, Value::Null)
                .unwrap()
                .handle(None);
            assert_eq!(response.unwrap(), name);
        }
    }

    #[test]
    fn every_module_lists_its_actions() {
        for module in registered() {
            let info = module.info();
            let names = module
                .action_names()
                .unwrap_or_else(|| panic!("`{}` has no action names", info.name));
            let mut expected = names.to_vec();
            let mut actions: Vec<_> = info
                .actions
                .iter()
                .copied()
                .filter(|action| !matches!(*action, "capabilities" | "plan"))
                .collect();
            expected.sort_unstable();
            actions.sort_unstable();
            assert_eq!(actions, expected, "{}", info.name);
        }
    }
}

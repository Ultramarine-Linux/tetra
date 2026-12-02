//! The operations of the local socket API, named once.

use serde::Serializer;

use crate::prelude::*;

/// Declares [`Op`] from one `Variant => ("module", "action")` line per
/// operation, so its wire name, module and action can't drift apart.
macro_rules! operations {
    ($($op:ident => ($module:literal, $action:literal),)*) => {
        /// A socket operation, `module.action` on the wire.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Op {
            $($op,)*
        }

        impl Op {
            /// Every operation, in declaration order.
            pub(crate) const ALL: &[Self] = &[$(Self::$op,)*];

            /// The operation's name on the wire.
            pub(crate) const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$op => concat!($module, ".", $action),)*
                }
            }

            /// The part of the name before the dot, as recorded in the
            /// action log.
            pub(crate) const fn module(self) -> &'static str {
                match self {
                    $(Self::$op => $module,)*
                }
            }

            /// The part of the name after the dot, as recorded in the
            /// action log.
            pub(crate) const fn action(self) -> &'static str {
                match self {
                    $(Self::$op => $action,)*
                }
            }
        }
    };
}

// `ALL` is in this order, and the setup session's `operations` list follows
// it, so moving a setup operation changes that list
operations! {
    SessionInfo => ("session", "info"),
    SessionLogout => ("session", "logout"),
    SessionList => ("session", "list"),
    SessionRevoke => ("session", "revoke"),
    SetupStatus => ("setup", "status"),
    SetupRedeem => ("setup", "redeem"),
    SetupComplete => ("setup", "complete"),
    AccessGet => ("access", "get"),
    AccessSet => ("access", "set"),
    ModuleDispatch => ("module", "dispatch"),
    AuthPassword => ("auth", "password"),
    AuthSecondFactor => ("auth", "second_factor"),
    AuthPasskeyBegin => ("auth", "passkey_begin"),
    AuthPasskeyFinish => ("auth", "passkey_finish"),
    AccountStatus => ("account", "status"),
    AccountTotpBegin => ("account", "totp_begin"),
    AccountTotpConfirm => ("account", "totp_confirm"),
    AccountTotpDisable => ("account", "totp_disable"),
    AccountRecoveryRegenerate => ("account", "recovery_regenerate"),
    AccountPasskeyRegisterBegin => ("account", "passkey_register_begin"),
    AccountPasskeyRegisterFinish => ("account", "passkey_register_finish"),
    AccountPasskeyList => ("account", "passkey_list"),
    AccountPasskeyRemove => ("account", "passkey_remove"),
    AuthzCatalog => ("authz", "catalog"),
    AdminGrantsGet => ("admin", "grants_get"),
    AdminGrantsSet => ("admin", "grants_set"),
    AdminSessionsRevoke => ("admin", "sessions_revoke"),
    AdminActions => ("admin", "actions"),
    LauncherCanAccess => ("launcher", "can_access"),
    LauncherList => ("launcher", "list"),
    LauncherGet => ("launcher", "get"),
    LauncherSet => ("launcher", "set"),
    LauncherRemove => ("launcher", "remove"),
    LauncherPublicGet => ("launcher", "public_get"),
    LauncherPublicSet => ("launcher", "public_set"),
    ShellTicket => ("shell", "ticket"),
    ShellOpen => ("shell", "open"),
}

impl Op {
    /// The operation named `name`, if there is one.
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|op| op.as_str() == name)
    }

    /// Operations that change the host or who may do what, recorded in the
    /// action log (with the request's id) whether they succeed or fail.
    pub(crate) const fn audited(self) -> bool {
        matches!(
            self,
            Self::AccessSet
                | Self::SetupComplete
                | Self::AdminGrantsSet
                | Self::AdminSessionsRevoke
                | Self::LauncherSet
                | Self::LauncherRemove
                | Self::LauncherPublicSet
        )
    }

    /// The operations (other than login and `setup.redeem`) the setup
    /// session may use.
    ///
    /// `access.set` and `setup.complete` are operations rather than module
    /// actions because Tetra itself owns the dashboard's Caddy site, its
    /// credentials and the handoff to the dashboard.
    pub(crate) const fn setup_allowed(self) -> bool {
        matches!(
            self,
            Self::SessionInfo
                | Self::SessionLogout
                | Self::SetupStatus
                | Self::SetupComplete
                | Self::AccessGet
                | Self::AccessSet
                | Self::ModuleDispatch
        )
    }

    /// Operations that take no session token: the logins, the setup code,
    /// the reverse proxy's access check, and `shell.open` (which takes a
    /// ticket instead).
    pub(crate) const fn unauthenticated(self) -> bool {
        matches!(
            self,
            Self::AuthPassword
                | Self::AuthSecondFactor
                | Self::AuthPasskeyBegin
                | Self::AuthPasskeyFinish
                | Self::SetupStatus
                | Self::SetupRedeem
                | Self::LauncherCanAccess
                | Self::ShellOpen
        )
    }
}

impl Serialize for Op {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_parse_back() {
        for op in Op::ALL {
            assert_eq!(Op::from_name(op.as_str()), Some(*op));
            assert_eq!(
                op.as_str(),
                format!("{}.{}", op.module(), op.action()),
                "{op:?}"
            );
        }
        assert_eq!(Op::from_name("session"), None);
        assert_eq!(Op::from_name("nope.nope"), None);
    }

    #[test]
    fn setup_operations_keep_their_wire_order() {
        let setup: Vec<_> = Op::ALL.iter().filter(|op| op.setup_allowed()).collect();
        assert_eq!(
            serde_json::to_value(setup).unwrap(),
            serde_json::json!([
                "session.info",
                "session.logout",
                "setup.status",
                "setup.complete",
                "access.get",
                "access.set",
                "module.dispatch",
            ])
        );
    }
}

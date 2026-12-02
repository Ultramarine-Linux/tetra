use serde::Serializer;

use crate::prelude::*;

macro_rules! operations {
    ($($op:ident => ($module:literal, $action:literal),)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Op {
            $($op,)*
        }

        impl Op {
            pub(crate) const ALL: &[Self] = &[$(Self::$op,)*];

            pub(crate) const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$op => concat!($module, ".", $action),)*
                }
            }

            pub(crate) const fn module(self) -> &'static str {
                match self {
                    $(Self::$op => $module,)*
                }
            }

            pub(crate) const fn action(self) -> &'static str {
                match self {
                    $(Self::$op => $action,)*
                }
            }
        }
    };
}

// setup's `operations` list follows the order of `ALL`, so moving a setup op
// here changes that list too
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
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|op| op.as_str() == name)
    }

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

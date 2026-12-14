use crate::agent::apps_account::{APPS_USER, AppsAccount};
use crate::agent::dispatcher::RunAs;
use crate::agent::host_command::{CommandResult, HostCommand};
use crate::agent::module_support::{ModuleInfo, ModuleStatus, positional};
use crate::prelude::*;
use crate::{actions, module_impl};

use crate::types::{
    DaemonReloadRequest, ServiceListRequest, ServiceLogsRequest, ServiceRequest, ServiceScope,
    ServiceStatus,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitVerb {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
}

#[derive(Clone, Copy, Debug)]
pub struct ServicesModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "services",
    feature: "services",
    description: "Inspect and control systemd services, including logs and enablement state.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "list",
        "status",
        "logs",
        "daemon_reload",
        "start",
        "stop",
        "restart",
        "enable",
        "disable",
    ],
    privileged_actions: &[
        "daemon_reload",
        "start",
        "stop",
        "restart",
        "enable",
        "disable",
    ],
};

module_impl!(ServicesModule, INFO, Action;
    fn default_run_as(&self, action: &str, payload: &Value) -> RunAs {
        let apps_scope = payload
            .get("scope")
            .and_then(|scope| ServiceScope::deserialize(scope).ok())
            == Some(ServiceScope::Apps);
        if apps_scope && matches!(action, "list" | "status") {
            RunAs::Apps
        } else {
            RunAs::User
        }
    }
);

actions!(Action [payload user action] => {
    List: ServiceListRequest => {
        let args = payload.scope.command_args_as([
            "--no-pager",
            "--plain",
            "--legend=false",
            "list-units",
            "--type=service",
            "--all",
        ], as_apps(action, user));
        let result = HostCommand::new("systemctl")
            .args(&args)
            .for_action(&INFO, action, user)
            .run()?;
        Ok(result.into_json_with("services", ServiceStatus::parse_all))
    },
    Status: ServiceRequest => {
        let args = payload.scope.command_args_as([
            "--no-pager",
            "--plain",
            "status",
            positional("service", &payload.service)?,
        ], as_apps(action, user));
        Ok(HostCommand::new("systemctl")
            .args(&args)
            .for_action(&INFO, action, user)
            .run()?
            .into_json())
    },
    Logs: ServiceLogsRequest => {
        let lines = payload.lines.to_string();
        // not `positional` bc `-u` takes the next arg as its value and `-.mount` is a real unit
        let service = payload.service.as_str();
        // `journalctl --user` reads whoever runs it, so root matches the apps
        // account by UID instead
        let (uid, unit);
        let args = if payload.scope == ServiceScope::Apps && !as_apps(action, user) {
            uid = format!("_UID={}", AppsAccount::resolve().uid);
            unit = format!("_SYSTEMD_USER_UNIT={service}");
            vec!["--no-pager", &uid, &unit, "-n", &lines]
        } else {
            payload.scope.command_args_as(
                ["--no-pager", "-u", service, "-n", &lines],
                as_apps(action, user),
            )
        };
        Ok(HostCommand::new("journalctl")
            .args(&args)
            .for_action(&INFO, action, user)
            .run()?
            .into_json())
    },
    Start: ServiceRequest => unit_verb(UnitVerb::Start, &payload, user),
    Stop: ServiceRequest => unit_verb(UnitVerb::Stop, &payload, user),
    Restart: ServiceRequest => unit_verb(UnitVerb::Restart, &payload, user),
    Enable: ServiceRequest => unit_verb(UnitVerb::Enable, &payload, user),
    Disable: ServiceRequest => unit_verb(UnitVerb::Disable, &payload, user),
    DaemonReload: DaemonReloadRequest => {
        Ok(daemon_reload(payload.scope, payload.dry_run, user)?.into_json())
    },
});

fn as_apps(action: &str, user: Option<&str>) -> bool {
    INFO.effective_user(action, user) == Some(APPS_USER)
}

fn unit_verb(verb: UnitVerb, payload: &ServiceRequest, user: Option<&str>) -> Result<Value> {
    let units = [payload.service.as_str()];
    Ok(systemctl(payload.scope, verb, &units, payload.dry_run, user)?.into_json())
}

impl UnitVerb {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

pub fn systemctl(
    scope: ServiceScope,
    verb: UnitVerb,
    units: &[&str],
    dry_run: bool,
    user: Option<&str>,
) -> Result<CommandResult> {
    ensure!(
        !units.is_empty(),
        "`systemctl {}` needs a unit",
        verb.as_str()
    );
    let mut args = scope.command_args([verb.as_str()]);
    for unit in units {
        args.push(positional("service", unit)?);
    }
    HostCommand::new("systemctl")
        .args(&args)
        .for_action(&INFO, verb.as_str(), user)
        .dry_run(dry_run)
        .run()
}

pub fn daemon_reload(
    scope: ServiceScope,
    dry_run: bool,
    user: Option<&str>,
) -> Result<CommandResult> {
    let args = scope.command_args(["daemon-reload"]);
    HostCommand::new("systemctl")
        .args(&args)
        .for_action(&INFO, "daemon_reload", user)
        .dry_run(dry_run)
        .run()
}

#[cfg(test)]
mod tests {
    use crate::agent::modules::Act;
    use serde_json::json;

    use super::*;
    use crate::agent::modules::Mod;

    #[test]
    fn parses_systemctl_service_rows() {
        let services =
            ServiceStatus::parse_all("sshd.service loaded active running OpenSSH server daemon\n");
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].unit, "sshd.service");
        assert_eq!(services[0].description, "OpenSSH server daemon");
    }

    #[test]
    fn dry_run_start_does_not_call_systemctl() {
        let response = ServicesModule
            .handle(
                "start",
                json!({
                    "service": "sshd.service",
                    "scope": ServiceScope::System,
                    "dry_run": true,
                }),
                None,
            )
            .unwrap();

        assert_eq!(response["command"], "systemctl start sshd.service");
        assert_eq!(response["dry_run"], true);
        assert!(response["status"].is_null());
    }

    #[test]
    fn systemctl_acts_on_all_units_in_one_command() {
        let result = systemctl(
            ServiceScope::Apps,
            UnitVerb::Restart,
            &["a.service", "b.service"],
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            result.command,
            "systemctl --user -M ultramarine-apps@ restart a.service b.service"
        );
        systemctl(ServiceScope::System, UnitVerb::Stop, &[], true, None).unwrap_err();
        systemctl(ServiceScope::System, UnitVerb::Stop, &["-a"], true, None).unwrap_err();
    }

    #[test]
    fn daemon_reload_supports_dry_run() {
        let response = DaemonReload(DaemonReloadRequest {
            scope: ServiceScope::System,
            dry_run: true,
        })
        .handle(None)
        .unwrap();

        assert_eq!(response["command"], "systemctl daemon-reload");
        assert_eq!(response["dry_run"], true);
        assert!(response["status"].is_null());
    }

    #[test]
    fn user_scope_adds_systemctl_user_flag() {
        let response = ServicesModule
            .handle(
                "start",
                json!({
                    "service": "tetra-demo.service",
                    "scope": ServiceScope::User,
                    "dry_run": true,
                }),
                None,
            )
            .unwrap();

        assert_eq!(
            response["command"],
            "systemctl --user start tetra-demo.service"
        );
    }

    #[test]
    fn apps_scope_reaches_the_apps_accounts_manager() {
        let start = ServicesModule
            .handle(
                "start",
                json!({ "service": "site.service", "scope": "apps", "dry_run": true }),
                Some(APPS_USER),
            )
            .unwrap();
        assert_eq!(
            start["command"],
            "systemctl --user -M ultramarine-apps@ start site.service"
        );
        let reload = DaemonReload(DaemonReloadRequest {
            scope: ServiceScope::Apps,
            dry_run: true,
        })
        .handle(None)
        .unwrap();
        assert_eq!(
            reload["command"],
            "systemctl --user -M ultramarine-apps@ daemon-reload"
        );
        assert!(as_apps("status", Some(APPS_USER)));
        assert!(!as_apps("status", Some("alice")));
        assert!(!as_apps("restart", Some(APPS_USER)));
    }

    #[test]
    fn apps_scope_reads_default_to_the_apps_account() {
        let apps = json!({ "scope": "apps", "service": "site.service" });
        assert_eq!(ServicesModule.default_run_as("list", &apps), RunAs::Apps);
        assert_eq!(ServicesModule.default_run_as("status", &apps), RunAs::Apps);
        assert_eq!(ServicesModule.default_run_as("logs", &apps), RunAs::User);
        for payload in [
            json!({}),
            json!({ "scope": "system" }),
            json!({ "scope": "user" }),
            json!({ "scope": 7 }),
        ] {
            assert_eq!(ServicesModule.default_run_as("list", &payload), RunAs::User);
        }
        assert_eq!(ServicesModule.default_run_as("start", &apps), RunAs::User);
    }

    #[test]
    fn list_action_defaults_to_system_scope() {
        let payload: ServiceListRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(payload.scope, ServiceScope::System);
    }

    #[test]
    fn list_action_accepts_user_scope() {
        let payload: ServiceListRequest = serde_json::from_str(r#"{"scope": "user"}"#).unwrap();
        assert_eq!(payload.scope, ServiceScope::User);
    }
}

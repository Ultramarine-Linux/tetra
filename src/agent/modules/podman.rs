use crate::agent::dispatcher::RunAs;
use crate::agent::host_command::HostCommand;
use crate::agent::module_support::{ModuleInfo, ModuleStatus, REDACTED, positional};
use crate::prelude::*;
use crate::types::NamedPayload;
use crate::{actions, module_impl};

#[derive(Clone, Copy, Debug)]
pub struct PodmanModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "podman",
    feature: "podman",
    description: "Inspect and manage Podman containers, images, volumes, networks, and logs.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "containers",
        "inspect",
        "images",
        "volumes",
        "networks",
        "logs",
        "start",
        "stop",
        "restart",
        "remove",
    ],
    privileged_actions: &["start", "stop", "restart", "remove"],
};

module_impl!(PodmanModule, INFO, Action;
    fn default_run_as(&self, _: &str, _: &Value) -> RunAs {
        RunAs::Apps
    }
);

actions!(Action [payload user action] => {
    Containers => {
        HostCommand::new("podman")
            .args(["ps", "--all", "--format", "json"])
            .for_action(&INFO, action, user)
            .run()?
            .into_json_stdout()
    },
    Inspect {
        name: String,
        #[serde(default)]
        show_env: bool,
    } => {
        let mut result = HostCommand::new("podman")
            .args(["inspect", positional("name", &payload.name)?])
            .for_action(&INFO, action, user)
            .run()?
            .into_json_stdout()?;
        if !payload.show_env {
            redact_env(&mut result);
        }
        Ok(result)
    },
    Images => {
        HostCommand::new("podman")
            .args(["images", "--format", "json"])
            .for_action(&INFO, action, user)
            .run()?
            .into_json_stdout()
    },
    Volumes => {
        HostCommand::new("podman")
            .args(["volume", "ls", "--format", "json"])
            .for_action(&INFO, action, user)
            .run()?
            .into_json_stdout()
    },
    Networks => {
        HostCommand::new("podman")
            .args(["network", "ls", "--format", "json"])
            .for_action(&INFO, action, user)
            .run()?
            .into_json_stdout()
    },
    Logs {
        name: String,
        #[serde(default = "default_log_lines")]
        lines: u16,
    } => {
        Ok(HostCommand::new("podman")
            .args([
                "logs",
                "--tail",
                &payload.lines.to_string(),
                positional("name", &payload.name)?,
            ])
            .for_action(&INFO, action, user)
            .run()?
            .into_json())
    },
    Start: NamedPayload => container_verb(action, user, "start", &payload),
    Stop: NamedPayload => container_verb(action, user, "stop", &payload),
    Restart: NamedPayload => container_verb(action, user, "restart", &payload),
    Remove: NamedPayload => container_verb(action, user, "rm", &payload),
});

fn container_verb(
    action: &str,
    user: Option<&str>,
    verb: &str,
    payload: &NamedPayload,
) -> Result<Value> {
    Ok(HostCommand::new("podman")
        .args([verb, positional("name", &payload.name)?])
        .for_action(&INFO, action, user)
        .dry_run(payload.dry_run)
        .run()?
        .into_json())
}

const fn default_log_lines() -> u16 {
    100
}

fn redact_env(result: &mut Value) {
    let Some(entries) = result["data"].as_array_mut() else {
        return;
    };
    let redact = |entry: &mut Value| {
        let key = entry
            .as_str()
            .and_then(|pair| pair.split_once('='))
            .map(|(key, _)| key.to_owned());
        if let Some(key) = key {
            *entry = Value::String(format!("{key}={REDACTED}"));
        }
    };
    for entry in &mut *entries {
        let config = &mut entry["Config"];
        if let Some(env) = config.get_mut("Env").and_then(Value::as_array_mut) {
            env.iter_mut().for_each(redact);
        }
        // quadlet passes `Environment=` as `--env KEY=VALUE`
        if let Some(args) = config
            .get_mut("CreateCommand")
            .and_then(Value::as_array_mut)
        {
            let mut value_follows = false;
            for arg in &mut *args {
                let flag = arg.as_str().unwrap_or_default();
                if value_follows {
                    redact(arg);
                    value_follows = false;
                } else if matches!(flag, "--env" | "-e") {
                    value_follows = true;
                } else if let Some(pair) = flag
                    .strip_prefix("--env=")
                    .or_else(|| flag.strip_prefix("-e="))
                {
                    let key = pair.split_once('=').map_or(pair, |(key, _)| key);
                    *arg = Value::String(format!("--env={key}={REDACTED}"));
                }
            }
        }
    }
    if let Ok(stdout) = serde_json::to_string_pretty(&result["data"]) {
        result["stdout"] = Value::String(stdout);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::modules::Act;
    use crate::agent::modules::Mod;

    #[test]
    fn dry_run_remove_does_not_call_podman() {
        let response = Remove(NamedPayload {
            name: "app".into(),
            dry_run: true,
        })
        .handle(None)
        .unwrap();

        assert_eq!(response["command"], "podman rm app");
        assert_eq!(response["dry_run"], true);
        assert!(response["status"].is_null());
    }

    #[test]
    fn reads_default_to_the_apps_account() {
        assert_eq!(PodmanModule.default_run_as("ps", &Value::Null), RunAs::Apps);
    }

    #[test]
    fn inspect_hides_environment_values() {
        let data = serde_json::json!([{
            "Config": {
                "Env": ["PATH=/usr/bin", "DB_PASSWORD=hunter2", "EMPTY"],
                "CreateCommand": [
                    "/usr/bin/podman", "run", "--env", "DB_PASSWORD=hunter2",
                    "-e", "TOKEN=s3cret", "--env=KEY=v", "--name", "db",
                ],
            },
        }]);
        let mut result = serde_json::json!({ "stdout": data.to_string(), "data": data });
        redact_env(&mut result);
        let shown = result.to_string();
        assert!(
            !shown.contains("hunter2") && !shown.contains("s3cret"),
            "{shown}"
        );
        assert_eq!(
            result["data"][0]["Config"]["Env"],
            serde_json::json!(["PATH=********", "DB_PASSWORD=********", "EMPTY"])
        );
        assert_eq!(
            result["data"][0]["Config"]["CreateCommand"],
            serde_json::json!([
                "/usr/bin/podman",
                "run",
                "--env",
                "DB_PASSWORD=********",
                "-e",
                "TOKEN=********",
                "--env=KEY=********",
                "--name",
                "db",
            ])
        );
    }
}

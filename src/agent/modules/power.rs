use serde_json::json;

use crate::agent::host_command::HostCommand;
use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::prelude::*;
use crate::types::DryRunRequest;
use crate::{actions, module_impl};

#[derive(Clone, Copy, Debug)]
pub struct PowerModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "power",
    feature: "power",
    description: "Reboot or power off the host.",
    status: ModuleStatus::Available,
    actions: &["capabilities", "plan", "reboot", "poweroff"],
    privileged_actions: &["reboot", "poweroff"],
};

pub const DELAY_SECONDS: u32 = 3;

module_impl!(PowerModule, INFO, Action);

actions!(Action [payload user action] => {
    Reboot: DryRunRequest => schedule(action, payload.dry_run),
    Poweroff: DryRunRequest => schedule(action, payload.dry_run),
});

// scheduled a few seconds out so the response (and the OOBE's "rebooting"
// screen) gets out first. a second request while one's pending fails bc the
// transient unit name is taken
fn schedule(verb: &str, dry_run: bool) -> Result<Value> {
    let on_active = format!("--on-active={DELAY_SECONDS}");
    let unit = format!("--unit=tetra-power-{verb}");
    let description = format!("--description=Tetra {verb} requested through power.{verb}");
    let result = HostCommand::new("systemd-run")
        .args([
            on_active.as_str(),
            unit.as_str(),
            description.as_str(),
            "--collect",
            "systemctl",
            verb,
        ])
        .dry_run(dry_run)
        .run()?
        .into_json();
    Ok(json!({
        "action": verb,
        "in_seconds": DELAY_SECONDS,
        "dry_run": dry_run,
        "command": result,
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::agent::modules::Mod;

    #[test]
    fn reboot_and_poweroff_are_scheduled_after_the_response() {
        for verb in ["reboot", "poweroff"] {
            let response = PowerModule
                .handle(verb, json!({"dry_run": true}), None)
                .unwrap();
            assert_eq!(response["action"], verb);
            assert_eq!(response["in_seconds"], DELAY_SECONDS);
            assert_eq!(
                response["command"]["command"],
                format!(
                    "systemd-run --on-active={DELAY_SECONDS} --unit=tetra-power-{verb} \
                     --description=Tetra {verb} requested through power.{verb} --collect \
                     systemctl {verb}"
                )
            );
            assert!(INFO.is_privileged(verb));
        }
        PowerModule
            .handle("halt", json!({"dry_run": true}), None)
            .unwrap_err();
    }

    #[test]
    fn the_payload_may_be_left_out() {
        // parse only, handling it would actually reboot the box
        for verb in ["reboot", "poweroff"] {
            Action::from_payload(verb, Value::Null).unwrap();
        }
    }
}

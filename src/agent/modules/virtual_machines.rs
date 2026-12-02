use serde_json::json;

use crate::agent::host_command::HostCommand;
use crate::agent::module_support::{ModuleInfo, ModuleStatus, positional};
use crate::prelude::*;
use crate::types::NamedPayload;
use crate::types::{VirtualMachineCreateRequest, VirtualMachineLogsRequest};
use crate::{actions, module_impl};

#[derive(Clone, Copy, Debug)]
pub struct VirtualMachinesModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "virtual_machines",
    feature: "virtual-machines",
    description: "Inspect and control virtual machines, images, storage pools, and console/log access.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "list",
        "status",
        "logs",
        "start",
        "stop",
        "restart",
        "create",
        "delete",
    ],
    privileged_actions: &["start", "stop", "restart", "create", "delete"],
};

module_impl!(VirtualMachinesModule, INFO, Action);

actions!(Action [payload user action] => {
    List => {
        let result = HostCommand::new("virsh")
            .args(["list", "--all"])
            .for_action(&INFO, action, user)
            .run()?;
        Ok(result.into_json_with("domains", parse_virsh_list))
    },
    Status: NamedPayload => {
        let result = HostCommand::new("virsh")
            .args(["dominfo", positional("name", &payload.name)?])
            .for_action(&INFO, action, user)
            .run()?;
        Ok(result.into_json_with("domain", parse_virsh_dominfo))
    },
    Logs: VirtualMachineLogsRequest => {
        Ok(HostCommand::new("journalctl")
            .args([
                "--no-pager",
                "-u",
                "libvirtd.service",
                "-n",
                &payload.lines.to_string(),
            ])
            .for_action(&INFO, action, user)
            .run()?
            .into_json())
    },
    Start: NamedPayload => domain_verb(action, user, "start", &payload),

    Stop: NamedPayload => domain_verb(action, user, "shutdown", &payload),
    Restart: NamedPayload => domain_verb(action, user, "reboot", &payload),
    // `define`, not `create`, bc `virsh create` makes a transient domain that vanishes on shutdown
    Create: VirtualMachineCreateRequest  => Ok(HostCommand::new("virsh")
        .args(["define", positional("xml_path", &payload.xml_path)?])
        .for_action(&INFO, action, user)
        .dry_run(payload.dry_run)
        .run()?
        .into_json()),
    // undefine leaves the disk images alone
    Delete: NamedPayload => domain_verb(action, user, "undefine", &payload),
});

fn domain_verb(
    action: &str,
    user: Option<&str>,
    verb: &str,
    payload: &NamedPayload,
) -> Result<Value> {
    Ok(HostCommand::new("virsh")
        .args([verb, positional("name", &payload.name)?])
        .for_action(&INFO, action, user)
        .dry_run(payload.dry_run)
        .run()?
        .into_json())
}

fn parse_virsh_list(stdout: &str) -> Vec<Value> {
    stdout
        .lines()
        .skip_while(|line| !line.trim_start().starts_with("---"))
        .skip(1)
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            let mut fields = line.split_whitespace();
            let id = fields.next()?;
            let name = fields.next()?;
            Some(json!({
                "id": (id != "-").then_some(id),
                "name": name,
                "state": fields.collect::<Vec<_>>().join(" "),
            }))
        })
        .collect()
}

fn parse_virsh_dominfo(stdout: &str) -> Value {
    let mut object = serde_json::Map::new();
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        object.insert(
            key.trim().to_lowercase().replace(' ', "_"),
            Value::String(value.trim().to_owned()),
        );
    }
    Value::Object(object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::modules::Act;
    #[test]
    fn dry_run_start_does_not_call_virsh() {
        let response = Start(NamedPayload {
            name: "vm1".into(),
            dry_run: true,
        })
        .handle(None)
        .unwrap();

        assert_eq!(response["command"], "virsh start vm1");
        assert_eq!(response["dry_run"], true);
        assert!(response["status"].is_null());
    }

    #[test]
    fn parses_virsh_list_output() {
        let domains = parse_virsh_list(
            " Id   Name      State\n--------------------------\n 1    vm1       running\n -    vm2       shut off\n",
        );
        assert_eq!(domains.len(), 2);
        assert_eq!(domains[0]["name"], "vm1");
        assert_eq!(domains[1]["state"], "shut off");
    }

    #[test]
    fn parses_virsh_dominfo_output() {
        let domain = parse_virsh_dominfo("Name: vm1\nState: running\nCPU(s): 2\n");
        assert_eq!(domain["name"], "vm1");
        assert_eq!(domain["state"], "running");
        assert_eq!(domain["cpu(s)"], "2");
    }
}

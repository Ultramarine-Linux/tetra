use serde_json::json;

use crate::agent::host_command::HostCommand;
use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::agent::modules::config_file;
use crate::agent::tree::read_text;
use crate::prelude::*;
use crate::types::{DryRunRequest, NfsConfigRequest, NfsWriteConfigRequest};
use crate::{actions, module_impl};

const NFS_UNIT: &str = "nfs-server.service";

#[derive(Clone, Copy, Debug)]
pub struct NfsModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "nfs",
    feature: "nfs",
    description: "Manage NFS exports, generated configuration, and service state.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "list_exports",
        "get_config",
        "set_config",
        "reload",
        "enable",
        "disable",
    ],
    privileged_actions: &["set_config", "reload", "enable", "disable"],
};

module_impl!(NfsModule, INFO, Action);

actions!(Action [payload user action] => {
    ListExports: NfsConfigRequest => {
        Ok(json!({ "path": payload.path, "exports": parse_exports(&read_text(&payload.path)?) }))
    },
    GetConfig: NfsConfigRequest => config_file::get(&payload.path),
    SetConfig: NfsWriteConfigRequest => {
        config_file::set(&payload.path, &payload.contents, payload.selinux.as_ref(), payload.dry_run)
    },
    Reload: DryRunRequest => {
        Ok(HostCommand::new("exportfs")
            .args(["-ra"])
            .for_action(&INFO, action, user)
            .dry_run(payload.dry_run)
            .run()?
            .into_json())
    },
    Enable: DryRunRequest => config_file::unit_toggle(&INFO, action, user, NFS_UNIT, payload.dry_run),
    Disable: DryRunRequest => config_file::unit_toggle(&INFO, action, user, NFS_UNIT, payload.dry_run),
});

fn parse_exports(contents: &str) -> Vec<Value> {
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let path = fields.next()?;
            Some(json!({
                "path": path,
                "clients": fields.collect::<Vec<_>>(),
            }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::modules::Act;
    use crate::types::SelinuxOptions;

    #[test]
    fn parses_exports_file() {
        let exports = parse_exports("# comment\n/srv/media 192.168.1.0/24(rw) *(ro)\n");
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0]["path"], "/srv/media");
    }

    #[test]
    fn dry_run_set_config_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exports");
        fs::write(&path, "/srv/media *(ro)\n").unwrap();

        let response = SetConfig(NfsWriteConfigRequest {
            path: path.clone(),
            contents: "/srv/media *(rw)\n".into(),
            dry_run: true,
            selinux: None,
        })
        .handle(None)
        .unwrap();

        assert_eq!(response["written"], false);
        assert_eq!(fs::read_to_string(path).unwrap(), "/srv/media *(ro)\n");
    }

    #[test]
    fn set_config_can_apply_nfs_export_context() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exports");

        let response = SetConfig(NfsWriteConfigRequest {
            path,
            contents: "/srv/export *(rw)\n".into(),
            dry_run: true,
            selinux: Some(SelinuxOptions {
                path: Some("/srv/export".into()),
                context_type: Some("public_content_rw_t".into()),
                recursive: true,
                ..SelinuxOptions::default()
            }),
        })
        .handle(None)
        .unwrap();

        assert_eq!(
            response["selinux"][0]["command"],
            "semanage fcontext -a -t public_content_rw_t /srv/export(/.*)?"
        );
        assert_eq!(
            response["selinux"][1]["command"],
            "restorecon -R -v /srv/export"
        );
    }

    #[test]
    fn reload_dry_run_does_not_execute_exportfs() {
        let response = Reload(DryRunRequest { dry_run: true })
            .handle(None)
            .unwrap();
        assert_eq!(response["command"], "exportfs -ra");
        assert_eq!(response["dry_run"], true);
        assert!(response["status"].is_null());
    }
}

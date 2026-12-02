//! Samba share configuration module.
//!
//! Reads and replaces `/etc/samba/smb.conf`, lists configured shares by
//! scanning for `[name]` section headers, and manages the `smb.service`
//! systemd unit (reload/enable/disable). The `set_config` action also accepts
//! the shared `selinux` payload so a share directory can be labeled
//! `samba_share_t` in the same request that defines the share — otherwise
//! SELinux will deny smbd access to the path on enforcing hosts.

use serde_json::json;

use crate::actions;
use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::agent::modules::Mod;
use crate::{
    agent::module_support::{apply_selinux, run_for},
    prelude::*,
    types::{DryRunRequest, SambaConfigRequest, SambaWriteConfigRequest},
};

/// Samba module entry point registered under feature `samba`.
#[derive(Clone, Copy, Debug)]
pub struct SambaModule;

/// Static capability metadata published via `capabilities`/`plan`.
const INFO: ModuleInfo = ModuleInfo {
    name: "samba",
    feature: "samba",
    description: "Manage Samba shares, users, generated configuration, and service state.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "list_shares",
        "get_config",
        "set_config",
        "reload",
        "enable",
        "disable",
    ],
    privileged_actions: &["set_config", "reload", "enable", "disable"],
};

/// Dispatches `samba` actions. Config reads/writes target `smb.conf`;
/// service actions shell out to `systemctl` against `smb.service`.
impl Mod for SambaModule {
    fn info(&self) -> ModuleInfo {
        INFO
    }

    fn handle(&self, action: &str, payload: Value, user: Option<&str>) -> Result<Value> {
        Action::from_payload(action, payload)?.handle(user)
    }
}

actions!(Action [payload user] => {
    ListShares: SambaConfigRequest => {
        let contents = payload.read()?;
        Ok(json!({ "path": payload.path, "shares": parse_samba_shares(&contents) }))
    },
    GetConfig: SambaConfigRequest => {
        let contents = payload.read()?;
        Ok(json!({ "path": payload.path, "contents": contents }))
    },
    SetConfig: SambaWriteConfigRequest => {
        // The whole file is replaced; callers are expected to build the
        // full desired smb.conf (including `[global]`) rather than
        // patch a single share in place.
        payload.write()?;
        // The default relabel target is the config file path; callers
        // wanting to label the share directory pass an explicit `path`
        // inside the selinux object pointing at e.g. `/srv/media`.
        let selinux = apply_selinux(
            payload.selinux.as_ref(),
            Some(&payload.path),
            payload.dry_run,
        )?;
        Ok(json!({
            "path": payload.path,
            "written": !payload.dry_run,
            "dry_run": payload.dry_run,
            "selinux": selinux,
        }))
    },
    Reload: DryRunRequest => smb_unit("reload", user, &["reload-or-restart"], payload.dry_run),
    Enable: DryRunRequest => smb_unit("enable", user, &["enable", "--now"], payload.dry_run),
    Disable: DryRunRequest => smb_unit("disable", user, &["disable", "--now"], payload.dry_run),
});

fn smb_unit(action: &str, user: Option<&str>, verb: &[&str], dry_run: bool) -> Result<Value> {
    let args: Vec<&str> = verb.iter().copied().chain(["smb.service"]).collect();
    Ok(run_for(&INFO, action, user, "systemctl", &args, dry_run)?.into_json())
}

/// Extracts share section names from smb.conf contents.
///
/// Scans for `[name]` lines and returns the inner names, skipping `[global]`
/// (Samba's settings section, not a share). The rest of the file is not
/// validated — malformed lines are simply ignored, mirroring smbd's own
/// tolerant parsing posture.
fn parse_samba_shares(contents: &str) -> Vec<String> {
    contents
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('[') && line.ends_with(']'))
        .map(|line| line.trim_matches(&['[', ']'][..]).to_owned())
        .filter(|name| !name.eq_ignore_ascii_case("global"))
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::agent::module_support::SelinuxOptions;
    use crate::agent::modules::Act;
    use std::fs;

    use super::*;

    #[test]
    fn parses_samba_share_names() {
        let shares = parse_samba_shares("[global]\n[media]\n path = /srv/media\n[homes]\n");
        assert_eq!(shares, vec!["media", "homes"]);
    }

    #[test]
    fn dry_run_set_config_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smb.conf");
        fs::write(&path, "[global]\n").unwrap();

        let response = SetConfig(SambaWriteConfigRequest {
            path: path.clone(),
            contents: "[media]\n".into(),
            dry_run: true,
            selinux: None,
        })
        .handle(None)
        .unwrap();

        assert_eq!(response["written"], false);
        assert_eq!(fs::read_to_string(path).unwrap(), "[global]\n");
    }

    #[test]
    fn set_config_can_apply_samba_share_context() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smb.conf");

        let response = SetConfig(SambaWriteConfigRequest {
            path,
            contents: "[media]\npath = /srv/media\n".into(),
            dry_run: true,
            selinux: Some(SelinuxOptions {
                path: Some("/srv/media".into()),
                context_type: Some("samba_share_t".into()),
                recursive: true,
                ..SelinuxOptions::default()
            }),
        })
        .handle(None)
        .unwrap();

        assert_eq!(
            response["selinux"][0]["command"],
            "semanage fcontext -a -t samba_share_t /srv/media(/.*)?"
        );
        assert_eq!(
            response["selinux"][1]["command"],
            "restorecon -R -v /srv/media"
        );
    }

    #[test]
    fn list_shares_parses_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smb.conf");
        fs::write(&path, "[global]\n[media]\npath = /srv/media\n").unwrap();

        let response = ListShares(SambaConfigRequest { path: path.clone() })
            .handle(None)
            .unwrap();

        assert_eq!(response["path"].as_str().unwrap(), &path);
        assert_eq!(response["shares"].as_array().unwrap().len(), 1);
        assert_eq!(response["shares"][0], "media");
    }

    #[test]
    fn reload_dry_run_does_not_restart_service() {
        let response = Reload(DryRunRequest { dry_run: true })
            .handle(None)
            .unwrap();
        assert_eq!(
            response["command"],
            "systemctl reload-or-restart smb.service"
        );
        assert_eq!(response["dry_run"], true);
        assert!(response["status"].is_null());
    }
}

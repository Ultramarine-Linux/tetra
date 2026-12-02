//! Whole-file config reads/writes and unit toggles shared by the `samba` and
//! `nfs` modules.

use std::path::Path;

use serde_json::json;

use crate::agent::host_command::HostCommand;
use crate::agent::module_support::ModuleInfo;
use crate::agent::selinux::relabel_written;
use crate::agent::tree::{read_text, write_text};
use crate::prelude::*;
use crate::types::SelinuxOptions;

/// Returns `{ path, contents }` for a config file.
pub(super) fn get(path: &Path) -> Result<Value> {
    Ok(json!({ "path": path, "contents": read_text(path)? }))
}

/// Replaces a config file wholesale, then applies the optional SELinux
/// relabel. Callers send the complete desired file rather than a patch.
///
/// The default relabel target is the config file itself. Callers that want
/// to label the shared directory pass an explicit `path` in the selinux
/// object (e.g. `/srv/media`).
pub(super) fn set(
    path: &Path,
    contents: &str,
    selinux: Option<&SelinuxOptions>,
    dry_run: bool,
) -> Result<Value> {
    write_text(path, contents, dry_run)?;
    relabel_written(path, selinux, dry_run)
}

/// Runs `systemctl <action> --now <unit>` for the module's `enable` or
/// `disable` action.
pub(super) fn unit_toggle(
    info: &ModuleInfo,
    action: &str,
    user: Option<&str>,
    unit: &str,
    dry_run: bool,
) -> Result<Value> {
    Ok(HostCommand::new("systemctl")
        .args([action, "--now", unit])
        .for_action(info, action, user)
        .dry_run(dry_run)
        .run()?
        .into_json())
}

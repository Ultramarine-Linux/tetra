use std::path::Path;

use serde_json::json;

use crate::agent::host_command::HostCommand;
use crate::agent::module_support::ModuleInfo;
use crate::agent::selinux::relabel_written;
use crate::agent::tree::{read_text, write_text};
use crate::prelude::*;
use crate::types::SelinuxOptions;

pub(super) fn get(path: &Path) -> Result<Value> {
    Ok(json!({ "path": path, "contents": read_text(path)? }))
}

pub(super) fn set(
    path: &Path,
    contents: &str,
    selinux: Option<&SelinuxOptions>,
    dry_run: bool,
) -> Result<Value> {
    write_text(path, contents, dry_run)?;
    relabel_written(path, selinux, dry_run)
}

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

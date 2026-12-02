//! Shared domain types used by Tetra's agent modules
//!
//! Grouped by the module that uses them; everything is re-exported here, so
//! `crate::types::X` names any of them.

mod apps;
mod files;
mod network;
mod services;
mod shares;
mod virtual_machines;

pub use apps::*;
pub use files::*;
pub use network::*;
pub use services::*;
pub use shares::*;
pub use virtual_machines::*;

use crate::prelude::*;

#[derive(Debug, Deserialize)]
pub struct NamedPayload {
    pub name: String,
    #[serde(default)]
    pub dry_run: bool,
}

/// The shared SELinux labeling options accepted by any module that creates or
/// manages host paths.
///
/// This is the dashboard's single knob for "label this path too" — e.g. a
/// Samba share's `set_config` action can label the share directory in the same
/// call that writes `smb.conf`. See
/// [`apply_selinux`](crate::agent::selinux::apply_selinux) for the semantics.
///
/// `enabled` exists as an explicit opt-in flag so callers can pass a fully
/// populated object in JSON without triggering labeling — they'd just leave
/// `enabled` at its default `false`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SelinuxOptions {
    #[serde(default)]
    pub enabled: bool,
    pub path: Option<String>,
    pub path_pattern: Option<String>,
    pub context_type: Option<String>,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Deserialize)]
pub struct DryRunRequest {
    #[serde(default)]
    pub dry_run: bool,
}

/// `true`, for `#[serde(default = "crate::types::default_true")]`.
pub(crate) const fn default_true() -> bool {
    true
}

const fn default_log_lines() -> u16 {
    100
}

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

// `enabled` is an explicit opt-in so callers can send a fully filled-in object
// without it actually labeling anything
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

pub(crate) const fn default_true() -> bool {
    true
}

const fn default_log_lines() -> u16 {
    100
}

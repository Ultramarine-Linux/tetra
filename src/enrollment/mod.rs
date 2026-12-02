//! Host-initiated, device-code enrollment for outbound remote control.
//!
//! The host generates a key pair and a certificate signing request with the
//! `clientAuth` extended key usage. Once an administrator approves the
//! request, the controller signs it and returns the client certificate that
//! `agent-connect` (or `agent-serve` with `remote.enabled`) presents over
//! mTLS. Nothing is registered for inbound connections: the host only ever
//! dials out. See `docs/remote-enrollment.md` for the controller side.

mod enroll;
pub mod renewal;
pub mod store;
#[cfg(test)]
mod tests;

use enroll::{certificate_signing_request, check_client_certificate};
pub use enroll::{run, unenroll};

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Version of the enrollment request/response shape. See
/// `docs/remote-enrollment.md`.
const ENROLLMENT_VERSION: u32 = 2;

#[derive(Debug, Clone, clap::Args)]
pub struct Options {
    /// Controller base URL that serves the enrollment API.
    #[arg(long, env = "TETRA_DASHBOARD_URL")]
    pub dashboard_url: Option<String>,

    /// Display name for this host on the controller.
    #[arg(long)]
    pub display_name: Option<String>,

    /// Write device authorization details to this file as soon as they are created.
    #[arg(long)]
    pub approval_file: Option<PathBuf>,

    /// Browser-reachable base URL to use when printing the approval link.
    #[arg(long)]
    pub verification_url: Option<String>,

    /// Runtime config; enrollment refuses to run unless `remote.enabled` is true.
    #[arg(long = "config", env = "TETRA_CONFIG", default_value = crate::agent::config::DEFAULT_CONFIG_PATH)]
    pub runtime_config: PathBuf,

    /// Root-only directory for the client key, certificate and controller record.
    #[arg(long, env = "TETRA_ENROLLMENT_DIR", default_value = store::DEFAULT_ENROLLMENT_DIR)]
    pub enrollment_dir: PathBuf,

    #[arg(long)]
    pub hostname: Option<String>,

    /// Permit a plaintext controller URL and invalid controller TLS (development only).
    #[arg(long)]
    pub insecure: bool,

    /// Do not call systemctl after approval (useful in containers and OOBE).
    #[arg(long)]
    pub skip_service: bool,
}

#[derive(Debug, Clone)]
pub struct UnenrollOptions {
    pub enrollment_dir: PathBuf,
    pub skip_service: bool,
}

/// What `run` resolved from its options and prompts.
#[derive(Debug)]
struct Inputs {
    /// Controller base URL, without a trailing `/`.
    dashboard_url: String,
    /// Browser-reachable base URL, without a trailing `/`.
    verification_url: String,
    hostname: String,
    display_name: String,
}

#[derive(Debug, Serialize)]
struct CreateRequest<'a> {
    enrollment_version: u32,
    display_name: &'a str,
    hostname: &'a str,
    csr: &'a str,
}

#[derive(Debug, Deserialize)]
struct CreateResponse {
    device_code: String,
    user_code: String,
    #[serde(rename = "verification_uri")]
    _verification_uri: String,
    expires_in: u64,
    interval: u64,
}

/// The controller's answer to a poll, tagged by `status`.
#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum PollStatus {
    AuthorizationPending,
    Approved(Approval),
    AccessDenied,
    ExpiredToken,
    #[serde(other)]
    Unknown,
}

/// Fields the controller returns with `"status": "approved"`.
#[derive(Debug, Deserialize)]
struct Approval {
    host_id: String,
    control_plane_url: String,
    /// PEM client certificate signed from our CSR, leaf first.
    client_certificate: String,
    /// PEM CA bundle for the controller's WSS endpoint.
    server_ca_certificate: String,
}

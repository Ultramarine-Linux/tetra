use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tetra::{
    agent::{config, local_socket, peer, shell},
    auth::{self, access::DEFAULT_DASHBOARD_UPSTREAM, pam as tetra_pam},
    enrollment::{self, store::DEFAULT_ENROLLMENT_DIR},
};

/// Tetra CLI entry point.
///
/// The binary has two broad modes, exposed as subcommands:
///
/// - **Recipe rendering** (`render`) — pure local tooling that turns a YAML
///   recipe + Tera templates into container unit and companion files. No agent
///   backend, no transport.
/// - **Agent** (`agent-serve`, `agent-dispatch`, `agent-connect`,
///   `agent-ws-serve`) — the same dispatcher exposed through different
///   surfaces: the local Unix socket daemon, a one-shot CLI, an outbound WSS
///   control-plane connection, and (with the `dev-listener` feature) the
///   daemon serving its session protocol on loopback TCP instead of the
///   socket.
#[derive(Debug, Parser)]
#[command(
    author,
    version,
    about = "Tetra agent and recipe tooling for managing hosts"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Render a Tetra app recipe into container unit files with Tera templates.
    Render(RenderCli),

    /// Run the host agent daemon, serving local clients over a Unix socket.
    AgentServe(AgentServeCli),

    /// Dispatch one agent command envelope from stdin locally, as root and without authorization.
    AgentDispatch(AgentDispatchCli),

    /// Connect the local agent backend to an outbound WSS control plane.
    AgentConnect(AgentConnectCli),

    /// Run the host agent daemon, serving the local session protocol on a
    /// loopback TCP port instead of the Unix socket (development only).
    #[cfg(feature = "dev-listener")]
    AgentWsServe(AgentWsServeCli),

    /// Enroll this host for outbound remote control (requires remote.enabled).
    Enroll(enrollment::Options),

    /// Remove this host's remote-control certificate and controller record.
    Unenroll(UnenrollCli),

    /// Console recovery for dashboard logins (root only).
    #[command(subcommand)]
    Auth(AuthCommand),

    /// First-boot setup: show the setup code, or finish setup (root only).
    #[command(subcommand)]
    Setup(SetupCommand),
}

#[derive(Debug, Subcommand)]
pub(crate) enum SetupCommand {
    /// Publish the setup code to the console and print it.
    Code(SetupCodeCli),
    /// Finish setup without the OOBE, on a host that already has an eligible
    /// administrator (upgrades, development machines).
    Complete(SetupCompleteCli),
    /// Stop the OOBE after setup completed (run by the transient timer that
    /// `setup.complete` starts).
    #[command(hide = true)]
    FinishHandoff(SetupCompleteCli),
}

#[derive(Debug, Parser)]
pub(crate) struct SetupCompleteCli {
    #[command(flatten)]
    pub paths: ConsolePaths,
}

/// Where a console setup command finds Tetra's state and Caddy's sites; the
/// same options as `agent-serve`.
#[derive(Debug, clap::Args)]
pub(crate) struct ConsolePaths {
    /// Tetra state directory.
    #[arg(long, env = "TETRA_STATE_DIR", default_value = auth::service::DEFAULT_STATE_DIR)]
    pub state_dir: PathBuf,

    /// Caddy site directory for the OOBE's and the dashboard's sites.
    #[arg(long, env = "TETRA_CADDY_SITES_DIR", default_value = auth::service::CADDY_SITES_DIR)]
    pub caddy_sites_dir: PathBuf,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AuthCommand {
    /// Remove a user's TOTP and recovery codes and log out all their sessions.
    #[command(name = "reset-2fa")]
    ResetSecondFactor(ResetSecondFactorCli),
}

#[derive(Debug, Parser)]
pub(crate) struct ResetSecondFactorCli {
    /// Account name.
    pub user: String,

    /// Also remove the user's passkeys.
    #[arg(long)]
    pub passkeys: bool,

    /// Tetra state directory.
    #[arg(long, env = "TETRA_STATE_DIR", default_value = auth::service::DEFAULT_STATE_DIR)]
    pub state_dir: PathBuf,
}

#[derive(Debug, Parser)]
pub(crate) struct SetupCodeCli {
    /// Do not print the code. It is always written to /run/tetra/setup-code
    /// and the getty banner (run at boot by tetra-setup-code.service).
    #[arg(long)]
    pub publish: bool,

    /// Print `{"code": ..., "ca_fingerprint": ...}` instead of plain lines.
    #[arg(long, conflicts_with = "publish")]
    pub json: bool,

    #[command(flatten)]
    pub paths: ConsolePaths,
}

#[derive(Debug, Parser)]
pub(crate) struct RenderCli {
    /// Tetra recipe YAML.
    pub recipe: PathBuf,

    /// User values YAML for recipe parameters.
    #[arg(short, long)]
    pub values: Option<PathBuf>,

    /// Directory containing Tera templates referenced by the recipe.
    #[arg(short, long, value_name = "DIR")]
    pub templates_dir: PathBuf,

    /// Directory where rendered files should be written.
    #[arg(short, long, value_name = "DIR")]
    pub output_dir: Option<PathBuf>,

    /// Print rendered resources instead of writing them.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Parser)]
pub(crate) struct AgentDispatchCli {
    /// JSON command envelope to dispatch. Reads stdin when omitted.
    pub command: Option<PathBuf>,
}

#[derive(Debug, Parser)]
pub(crate) struct AgentServeCli {
    #[command(flatten)]
    pub daemon: DaemonArgs,

    /// Unix socket to bind when not started by systemd socket activation.
    #[arg(long, env = "TETRA_SOCKET", default_value = local_socket::DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,

    /// Account whose UID identifies the dashboard on the local socket.
    #[arg(long, env = "TETRA_DASHBOARD_USER", default_value = peer::DEFAULT_DASHBOARD_USER)]
    pub dashboard_user: String,

    /// Account whose UID identifies the server OOBE on the local socket.
    #[arg(long, env = "TETRA_OOBE_USER", default_value = peer::DEFAULT_OOBE_USER)]
    pub oobe_user: String,
}

/// Options of the daemon shared by `agent-serve` and `agent-ws-serve`.
#[derive(Debug, clap::Args)]
pub(crate) struct DaemonArgs {
    /// Runtime config (`remote.enabled`, ...). Re-read on SIGHUP.
    #[arg(long, env = "TETRA_CONFIG", default_value = config::DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Mutable identity directory. Defaults to /var/lib/tetra/identity.
    #[arg(long, default_value = "/var/lib/tetra/identity")]
    pub identity_dir: PathBuf,

    /// Root-only state directory for credentials, grants and sessions.
    #[arg(long, env = "TETRA_STATE_DIR", default_value = auth::service::DEFAULT_STATE_DIR)]
    pub state_dir: PathBuf,

    /// PAM service used to verify dashboard passwords.
    #[arg(long, default_value = tetra_pam::DEFAULT_SERVICE)]
    pub pam_service: String,

    /// PAM service the web shell's sessions run (account and session
    /// stacks), as the transient unit's `PAMName=`.
    #[arg(long, env = "TETRA_SHELL_PAM_SERVICE", default_value = shell::pty::DEFAULT_PAM_SERVICE)]
    pub shell_pam_service: String,

    /// Caddy site directory where `access.set` writes the dashboard site
    /// (terra-caddy's Caddyfile imports `Caddyfile.d/*.caddyfile`).
    #[arg(long, env = "TETRA_CADDY_SITES_DIR", default_value = auth::service::CADDY_SITES_DIR)]
    pub caddy_sites_dir: PathBuf,

    /// Where the dashboard container listens, used for the dashboard's Caddy
    /// site when `access.set` does not name one. Must match the dashboard
    /// Quadlet's published port.
    #[arg(long, env = "TETRA_DASHBOARD_UPSTREAM", default_value = DEFAULT_DASHBOARD_UPSTREAM)]
    pub dashboard_upstream: String,

    /// Directory of the launcher's public page, which the dashboard's Caddy
    /// site serves under `/public/`. Must be readable by Caddy.
    #[arg(long, default_value = auth::launcher::DEFAULT_PUBLIC_DIR)]
    pub public_dir: PathBuf,

    /// Remote-control enrollment written by `tetra enroll`.
    #[arg(long, env = "TETRA_ENROLLMENT_DIR", default_value = DEFAULT_ENROLLMENT_DIR)]
    pub enrollment_dir: PathBuf,
}

/// `agent-ws-serve`: the daemon on loopback TCP. TCP has no peer
/// credentials, so every connection is taken to be `--client`.
#[cfg(feature = "dev-listener")]
#[derive(Debug, Parser)]
pub(crate) struct AgentWsServeCli {
    #[command(flatten)]
    pub daemon: DaemonArgs,

    /// Loopback address to listen on. Non-loopback addresses are refused.
    #[arg(long, default_value = tetra::agent::dev_listener::DEFAULT_LISTEN)]
    pub listen: std::net::SocketAddr,

    /// The client every connection is treated as. Development only: any
    /// local process that can reach the port gets this client's access.
    #[arg(long, value_enum, default_value_t = DevClient::Dashboard)]
    pub client: DevClient,
}

#[cfg(feature = "dev-listener")]
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub(crate) enum DevClient {
    Dashboard,
    Oobe,
}

#[derive(Debug, Parser)]
pub(crate) struct UnenrollCli {
    /// Directory written by `tetra enroll`.
    #[arg(long, env = "TETRA_ENROLLMENT_DIR", default_value = DEFAULT_ENROLLMENT_DIR)]
    pub enrollment_dir: PathBuf,

    /// Do not reload tetra.service after removing the enrollment.
    #[arg(long)]
    pub skip_service: bool,
}

#[derive(Debug, Parser)]
pub(crate) struct AgentConnectCli {
    /// JSON transport config containing `control_plane_url` and optional TLS
    /// paths. Defaults to the enrollment.
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Stable control-plane host id for this agent. Defaults to the enrollment.
    #[arg(long, env = "TETRA_HOST_ID")]
    pub host_id: Option<String>,

    /// Remote-control enrollment written by `tetra enroll`.
    #[arg(long, env = "TETRA_ENROLLMENT_DIR", default_value = DEFAULT_ENROLLMENT_DIR)]
    pub enrollment_dir: PathBuf,

    /// Reconnect with exponential backoff when the control-plane session closes.
    #[arg(long, default_value_t = true)]
    pub reconnect: bool,

    /// Runtime config whose `remote.enabled` gates this connection. Re-read on SIGHUP.
    #[arg(long, env = "TETRA_CONFIG", default_value = config::DEFAULT_CONFIG_PATH)]
    pub runtime_config: PathBuf,
}

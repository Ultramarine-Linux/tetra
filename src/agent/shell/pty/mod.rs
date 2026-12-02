/* shells go through systemd-run --pty so they get their own unit, a clean
 * env, run as the user (never root), and go through the tetra-shell PAM
 * stack: nologin, expiry, the SELinux context, loginuid, limits, and a logind
 * session with XDG_RUNTIME_DIR so systemctl --user and rootless podman work
 */

#[cfg(any(test, feature = "testing"))]
mod fake;
mod spawn;
#[cfg(test)]
mod tests;
mod units;

#[cfg(test)]
pub(super) use fake::FakeSystemctl;
#[cfg(any(test, feature = "testing"))]
pub use fake::{FakeShell, FakeSpawner};
pub use units::stop_leftover_units;

use std::{os::fd::OwnedFd, path::PathBuf, sync::Arc, time::Duration};

use anyhow::Result;
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite, unix::AsyncFd};

use super::frames::WindowSize;
use crate::auth::shell::ShellGrant;

pub const DEFAULT_PAM_SERVICE: &str = "tetra-shell";
// what xterm.js emulates
pub const TERM: &str = "xterm-256color";
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(15);
const HANGUP_GRACE: Duration = Duration::from_secs(5);
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
const UNIT_PREFIX: &str = "tetra-shell-";
const UNIT_GLOB: &str = "tetra-shell-*.service";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShellUnit(String);

#[derive(Debug, Clone, Copy)]
pub struct ShellRequest<'a> {
    pub grant: &'a ShellGrant,
    pub unit: &'a ShellUnit,
    pub size: WindowSize,
}

pub trait PtyIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> PtyIo for T {}

pub trait Resize: Send + Sync {
    fn resize(&self, size: WindowSize) -> Result<()>;
}

pub trait ShellProcess: Send {
    // cancel-safe so it can sit in a select! loop
    fn wait(&mut self) -> BoxFuture<'_, Result<Option<i32>>>;

    fn terminate(&mut self) -> BoxFuture<'_, ()>;
}

pub struct SpawnedShell {
    pub io: Box<dyn PtyIo>,
    pub resizer: Box<dyn Resize>,
    pub process: Box<dyn ShellProcess>,
}

pub trait PtySpawner: Send + Sync {
    fn spawn(&self, request: &ShellRequest<'_>) -> Result<SpawnedShell>;
}

#[derive(Debug, Clone)]
pub struct SystemdRun {
    pub pam_service: String,
    pub systemd_run: PathBuf,
    pub systemctl: PathBuf,
}

struct MasterResizer(Arc<OwnedFd>);

// reading ends (Ok(0)) once nothing holds the terminal open anymore (EIO)
struct PtyMaster(AsyncFd<Arc<OwnedFd>>);

struct SystemdRunProcess {
    child: tokio::process::Child,
    unit: ShellUnit,
    systemctl: PathBuf,
}

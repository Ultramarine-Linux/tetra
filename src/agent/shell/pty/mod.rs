//! Starting a shell on a pseudo-terminal, behind [`PtySpawner`] so the
//! stream can be tested without root or systemd.
//!
//! [`SystemdRun`] is the real one. Tetra opens a PTY pair itself
//! (`posix_openpt` + `TIOCGPTPEER`, both close-on-exec, the master
//! non-blocking) and starts
//!
//! ```text
//! systemd-run --quiet --pty --collect --service-type=exec --send-sighup
//!     --expand-environment=no --unit=tetra-shell-<uid>-<random>
//!     --uid=<uid> -p PAMName=tetra-shell -p WorkingDirectory=-~
//!     --setenv=TERM=xterm-256color -- <login shell> -l
//! ```
//!
//! with the PTY's other end as its controlling terminal and stdio, in a new
//! session, with an empty environment apart from `PATH`, `TERM` and `LANG`.
//! systemd-run puts its own terminal in raw mode and relays it to a second
//! PTY that the transient service gets as its terminal, so the shell runs in
//! its own unit with a clean environment, as the user (never root), through
//! the `tetra-shell` PAM stack: account checks (`pam_nologin`, expiry), the
//! user's SELinux context, `loginuid`, limits, and a logind session with
//! `XDG_RUNTIME_DIR` (so `systemctl --user` and rootless Podman work).
//! Resizing the outer PTY (`TIOCSWINSZ`) sends systemd-run `SIGWINCH`, and it
//! resizes the inner one.
//!
//! [`ShellProcess::terminate`] stops the unit (`SIGTERM` then `SIGHUP` to
//! everything in it, `SIGKILL` after `TimeoutStopSec`), whether or not
//! systemd-run is still running, hangs up systemd-run and reaps it.
//! [`stop_leftover_units`] stops the units a previous run of Tetra left.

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

/// PAM service of web shells (`pam/tetra-shell`, installed in `/etc/pam.d`).
pub const DEFAULT_PAM_SERVICE: &str = "tetra-shell";
/// `TERM` of web shells: what xterm.js emulates.
pub const TERM: &str = "xterm-256color";
/// How long `systemctl stop` may take before Tetra stops waiting for it.
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(15);
/// How long systemd-run gets to exit after the hangup before it is killed.
const HANGUP_GRACE: Duration = Duration::from_secs(5);
/// `systemctl`.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// Start of every web shell's unit name.
const UNIT_PREFIX: &str = "tetra-shell-";
/// Every web shell's unit.
const UNIT_GLOB: &str = "tetra-shell-*.service";

/// A web shell's transient unit, `tetra-shell-<uid>-<random>`. Displays
/// without `.service`, as `systemd-run --unit` takes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShellUnit(String);

/// What to start.
#[derive(Debug, Clone, Copy)]
pub struct ShellRequest<'a> {
    pub grant: &'a ShellGrant,
    pub unit: &'a ShellUnit,
    pub size: WindowSize,
}

/// The terminal side Tetra reads and writes.
pub trait PtyIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> PtyIo for T {}

/// Changes the terminal's size.
pub trait Resize: Send + Sync {
    /// # Errors
    /// Fails when the terminal is gone.
    fn resize(&self, size: WindowSize) -> Result<()>;
}

/// The process behind a shell.
pub trait ShellProcess: Send {
    /// Wait for it to exit: its exit status, or `None` when a signal ended
    /// it. Cancel-safe, so it can be polled in a `select!` loop.
    fn wait(&mut self) -> BoxFuture<'_, Result<Option<i32>>>;

    /// End the shell, whether or not it has exited, and reap it. Called
    /// once, at the end.
    fn terminate(&mut self) -> BoxFuture<'_, ()>;
}

/// A started shell.
pub struct SpawnedShell {
    pub io: Box<dyn PtyIo>,
    pub resizer: Box<dyn Resize>,
    pub process: Box<dyn ShellProcess>,
}

/// Starts shells.
pub trait PtySpawner: Send + Sync {
    /// Start the login shell of `request.grant` as that user.
    ///
    /// # Errors
    /// Fails when the PTY or the process cannot be created.
    fn spawn(&self, request: &ShellRequest<'_>) -> Result<SpawnedShell>;
}

/// [`PtySpawner`] that runs `systemd-run --pty`. See the module docs.
#[derive(Debug, Clone)]
pub struct SystemdRun {
    pub pam_service: String,
    pub systemd_run: PathBuf,
    pub systemctl: PathBuf,
}

struct MasterResizer(Arc<OwnedFd>);

/// The non-blocking PTY master as an async stream. Reading ends (`Ok(0)`)
/// once nothing holds the terminal open any more (`EIO`).
struct PtyMaster(AsyncFd<Arc<OwnedFd>>);

struct SystemdRunProcess {
    child: tokio::process::Child,
    unit: ShellUnit,
    systemctl: PathBuf,
}

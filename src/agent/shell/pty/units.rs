//! Tracking and stopping the transient units shells run in.

use std::fmt;
use std::path::Path;
use std::process::Stdio;

use anyhow::Result;
use futures_util::future::BoxFuture;

use super::{
    HANGUP_GRACE, SYSTEMCTL_TIMEOUT, ShellProcess, ShellUnit, SystemdRunProcess, UNIT_GLOB,
    UNIT_PREFIX,
};
use crate::auth::sessions::hex;

impl ShellUnit {
    /// A fresh unit for a shell of `uid`.
    #[must_use]
    pub fn random(uid: u32) -> Self {
        let mut random = [0_u8; 6];
        rand::fill(&mut random);
        Self(format!("{UNIT_PREFIX}{uid}-{}", hex(&random)))
    }

    /// The shell unit `name` (`tetra-shell-<uid>-<random>.service`) names,
    /// or `None` for anything else, so nothing else is passed to
    /// `systemctl stop`.
    #[must_use]
    pub fn from_service(name: &str) -> Option<Self> {
        let unit = name.strip_suffix(".service")?;
        let middle = unit.strip_prefix(UNIT_PREFIX)?;
        let valid = !middle.is_empty()
            && middle
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-');
        valid.then(|| Self(unit.to_owned()))
    }

    /// The unit's full name, `<unit>.service`.
    #[must_use]
    pub fn service(&self) -> String {
        format!("{}.service", self.0)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ShellUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl ShellProcess for SystemdRunProcess {
    fn wait(&mut self) -> BoxFuture<'_, Result<Option<i32>>> {
        Box::pin(async move { Ok(self.child.wait().await?.code()) })
    }

    fn terminate(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Always, even when systemd-run has exited: it also exits while
            // its unit runs on, when the user detaches it (`^]` three times)
            // or when it is hung up, and a shell that ignores `SIGHUP` would
            // then outlive whatever ended it (logout, revocation, a lock,
            // the idle timeout or the maximum lifetime).
            stop_units(&self.systemctl, std::slice::from_ref(&self.unit)).await;
            if matches!(self.child.try_wait(), Ok(None))
                && let Some(pid) = self.child.id().and_then(|pid| i32::try_from(pid).ok())
            {
                // Its own session and process group (setsid).
                nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGHUP,
                )
                .ok();
            }
            if tokio::time::timeout(HANGUP_GRACE, self.child.wait())
                .await
                .is_err()
            {
                self.child.start_kill().ok();
            }
            // Reap it, so no zombie is left behind.
            self.child.wait().await.ok();
        })
    }
}

/// `systemctl stop --no-block <units>`: `SIGTERM` and `SIGHUP` to every
/// process of the units, `SIGKILL` after `TimeoutStopSec`. Failures are
/// logged.
async fn stop_units(systemctl: &Path, units: &[ShellUnit]) {
    let services: Vec<String> = units.iter().map(ShellUnit::service).collect();
    let mut command = systemctl_command(systemctl);
    command
        .args(["stop", "--no-block", "--no-ask-password", "--"])
        .args(&services)
        .stdout(Stdio::null());
    let units = services.join(" ");
    match tokio::time::timeout(SYSTEMCTL_TIMEOUT, command.status()).await {
        Ok(Ok(status)) if status.success() => {}
        // 5: a unit is already gone.
        Ok(Ok(status)) if status.code() == Some(5) => {}
        Ok(Ok(status)) => eprintln!("`systemctl stop {units}` failed: {status}"),
        Ok(Err(error)) => eprintln!("failed to run `systemctl stop {units}`: {error}"),
        Err(_) => eprintln!("`systemctl stop {units}` timed out"),
    }
}

/// `systemctl` with a minimal environment and no stdin or stderr, killed if
/// Tetra stops waiting for it.
fn systemctl_command(systemctl: &Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(systemctl);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    command
}

/// Stop the web shell units (`tetra-shell-*.service`) still loaded, apart
/// from those `live` claims.
///
/// At startup, those are the shells of a previous run of Tetra that crashed
/// or was restarted. Stopping Tetra kills its
/// systemd-run processes, which hangs up their shells, but a shell that
/// ignores `SIGHUP` keeps running in its unit. Best-effort: failures are
/// logged.
pub async fn stop_leftover_units<F: Fn(&ShellUnit) -> bool>(systemctl: &Path, live: F) {
    let mut command = systemctl_command(systemctl);
    command
        .args([
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
            "--full",
            "--type=service",
            "--",
            UNIT_GLOB,
        ])
        .stdout(Stdio::piped());
    let listed = match tokio::time::timeout(SYSTEMCTL_TIMEOUT, command.output()).await {
        Ok(Ok(output)) if output.status.success() => output.stdout,
        Ok(Ok(output)) => {
            eprintln!(
                "`systemctl list-units {UNIT_GLOB}` failed: {}",
                output.status
            );
            return;
        }
        Ok(Err(error)) => {
            eprintln!("failed to run `systemctl list-units {UNIT_GLOB}`: {error}");
            return;
        }
        Err(_) => {
            eprintln!("`systemctl list-units {UNIT_GLOB}` timed out");
            return;
        }
    };
    let leftovers: Vec<ShellUnit> = shell_units(&String::from_utf8_lossy(&listed))
        .into_iter()
        .filter(|unit| !live(unit))
        .collect();
    if leftovers.is_empty() {
        return;
    }
    let names: Vec<String> = leftovers.iter().map(ShellUnit::service).collect();
    eprintln!(
        "stopping {} leftover web shell unit(s): {}",
        leftovers.len(),
        names.join(" ")
    );
    stop_units(systemctl, &leftovers).await;
}

/// The web shell units in `systemctl list-units --plain --no-legend`
/// output: one unit per line, its name in the first column (after a `●`,
/// or `*` without UTF-8, when it failed or was not found).
pub(super) fn shell_units(listing: &str) -> Vec<ShellUnit> {
    listing
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let first = columns.next()?;
            let name = if matches!(first, "●" | "*" | "×") {
                columns.next()?
            } else {
                first
            };
            ShellUnit::from_service(name)
        })
        .collect()
}

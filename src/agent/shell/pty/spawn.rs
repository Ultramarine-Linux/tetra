//! Spawning a login shell on a fresh pty through `systemd-run`.

use std::{
    io,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::Path,
    pin::Pin,
    process::Stdio,
    sync::Arc,
    task::{Context, Poll, ready},
};

use anyhow::{Context as _, Result, ensure};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, unix::AsyncFd};

use crate::agent::shell::frames::WindowSize;

use super::{
    MasterResizer, PtyMaster, PtySpawner, Resize, SYSTEMCTL, ShellRequest, SpawnedShell,
    SystemdRun, SystemdRunProcess, TERM,
};

impl SystemdRun {
    #[must_use]
    pub fn new(pam_service: String) -> Self {
        Self {
            pam_service,
            systemd_run: "/usr/bin/systemd-run".into(),
            systemctl: SYSTEMCTL.into(),
        }
    }

    /// systemd-run's arguments for `request`.
    ///
    /// # Errors
    /// Refuses root and shells that are not absolute paths.
    pub fn arguments(&self, request: &ShellRequest<'_>) -> Result<Vec<String>> {
        let grant = request.grant;
        ensure!(grant.uid != 0, "refusing to start a web shell as root");
        ensure!(
            grant.shell.starts_with('/'),
            "the login shell of `{}` is not an absolute path",
            grant.username
        );
        ensure!(
            !self.pam_service.is_empty()
                && self
                    .pam_service
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)),
            "invalid PAM service name"
        );
        Ok(vec![
            "--quiet".into(),
            "--pty".into(),
            "--collect".into(),
            "--service-type=exec".into(),
            "--send-sighup".into(),
            "--expand-environment=no".into(),
            format!("--unit={}", request.unit),
            format!("--description=Tetra web shell of {}", grant.username),
            // Numeric, so the account cannot be swapped by name in between.
            // Groups (primary and supplementary) come from the account.
            format!("--uid={}", grant.uid),
            "--property".into(),
            format!("PAMName={}", self.pam_service),
            // `~` is the user's home; `-` starts in `/` if it is missing.
            "--property".into(),
            "WorkingDirectory=-~".into(),
            "--property".into(),
            "TimeoutStopSec=10s".into(),
            format!("--setenv=TERM={TERM}"),
            "--".into(),
            grant.shell.clone(),
            "-l".into(),
        ])
    }
}

impl PtySpawner for SystemdRun {
    fn spawn(&self, request: &ShellRequest<'_>) -> Result<SpawnedShell> {
        let arguments = self.arguments(request)?;
        let (io, resizer, child) = start(&self.systemd_run, &arguments, request.size)?;
        Ok(SpawnedShell {
            io: Box::new(io),
            resizer: Box::new(resizer),
            process: Box::new(SystemdRunProcess {
                child,
                unit: format!("{}.service", request.unit),
                systemctl: self.systemctl.clone(),
            }),
        })
    }
}

/// Run `program` on a new PTY of `size`, as the leader of a new session
/// with the PTY as its controlling terminal and stdio, and an empty
/// environment apart from `PATH`, `TERM` and `LANG`.
pub(super) fn start(
    program: &Path,
    arguments: &[String],
    size: WindowSize,
) -> Result<(PtyMaster, MasterResizer, tokio::process::Child)> {
    let (master, terminal) = open_pty(size)?;
    let mut command = tokio::process::Command::new(program);
    command
        .args(arguments)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/usr/sbin")
        .env("TERM", TERM)
        .env("LANG", "C.UTF-8")
        .current_dir("/")
        .stdin(Stdio::from(terminal.try_clone()?))
        .stdout(Stdio::from(terminal.try_clone()?))
        .stderr(Stdio::from(terminal))
        .kill_on_drop(true);
    // SAFETY: the closure runs in the forked child before exec and only
    // makes async-signal-safe system calls (setsid, ioctl) on its own
    // stdin, which std has already pointed at the terminal.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    };
    let child = command
        .spawn()
        .with_context(|| format!("failed to start `{}`", program.display()))?;
    // The command holds Tetra's copies of the terminal: drop them, so the
    // master sees a hangup once the child and its children are gone.
    drop(command);
    let master = Arc::new(master);
    Ok((
        PtyMaster::new(Arc::clone(&master))?,
        MasterResizer(master),
        child,
    ))
}

/// A new PTY pair of `size`: the master (non-blocking) and the terminal.
/// Both are close-on-exec, so no other child inherits them.
pub(super) fn open_pty(size: WindowSize) -> Result<(OwnedFd, OwnedFd)> {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: posix_openpt only opens /dev/ptmx; the result is checked.
    let master = unsafe { libc::posix_openpt(flags | libc::O_NONBLOCK) };
    let master = owned(master).context("failed to open a PTY")?;
    // SAFETY: `master` is an open PTY master owned by this function.
    if unsafe { libc::unlockpt(master.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error()).context("failed to unlock the PTY");
    }
    // TIOCGPTPEER opens the matching terminal without a path lookup.
    // SAFETY: `master` is an open PTY master; the ioctl takes open flags
    // and returns a new descriptor, which is checked.
    let terminal = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTPEER, flags) };
    let terminal = owned(terminal).context("failed to open the PTY's terminal")?;
    set_size(master.as_fd().as_raw_fd(), size)?;
    Ok((master, terminal))
}

/// Take ownership of a descriptor a system call returned.
fn owned(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a non-negative return value is a new descriptor nothing else
    // owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn set_size(fd: RawFd, size: WindowSize) -> Result<()> {
    let winsize = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `fd` is an open PTY descriptor and `winsize` outlives the call.
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &raw const winsize) } < 0 {
        return Err(io::Error::last_os_error()).context("failed to resize the PTY");
    }
    Ok(())
}

impl Resize for MasterResizer {
    fn resize(&self, size: WindowSize) -> Result<()> {
        set_size(self.0.as_raw_fd(), size)
    }
}

impl PtyMaster {
    pub(super) fn new(master: Arc<OwnedFd>) -> io::Result<Self> {
        // SAFETY: the `Arc` keeps the descriptor open, and refers to the same
        // descriptor, for as long as the `AsyncFd` holds it.
        unsafe { AsyncFd::register(master) }
            .map(Self)
            .map_err(|error| error.into_parts().1)
    }
}

impl AsyncRead for PtyMaster {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = ready!(self.0.poll_read_ready(cx))?;
            let unfilled = buf.initialize_unfilled();
            match guard.try_io(|fd| {
                nix::unistd::read(fd.get_ref().as_fd(), unfilled).map_err(io::Error::from)
            }) {
                Ok(Ok(read)) => {
                    buf.advance(read);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(error)) if error.raw_os_error() == Some(libc::EIO) => {
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_would_block) => {}
            }
        }
    }
}

impl AsyncWrite for PtyMaster {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.0.poll_write_ready(cx))?;
            match guard
                .try_io(|fd| nix::unistd::write(fd.get_ref().as_fd(), buf).map_err(io::Error::from))
            {
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => {}
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

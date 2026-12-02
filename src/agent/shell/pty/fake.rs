//! A [`PtySpawner`] whose shells the test drives.
#![allow(clippy::missing_panics_doc, clippy::unwrap_in_result)]

use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

use tokio::{
    io::DuplexStream,
    sync::{mpsc, watch},
};

use super::{
    Arc, BoxFuture, PtySpawner, Resize, Result, ShellGrant, ShellProcess, ShellRequest, ShellUnit,
    SpawnedShell, WindowSize,
};

/// Bytes buffered in each direction of a fake terminal.
const BUFFER: usize = 64 * 1024;

/// Hands every shell it "starts" to the test.
#[derive(Debug)]
pub struct FakeSpawner {
    shells: mpsc::UnboundedSender<FakeShell>,
    fail: AtomicBool,
}

impl FakeSpawner {
    /// The spawner and where its shells arrive.
    #[must_use]
    pub fn new() -> (Self, mpsc::UnboundedReceiver<FakeShell>) {
        let (shells, receiver) = mpsc::unbounded_channel();
        (
            Self {
                shells,
                fail: AtomicBool::new(false),
            },
            receiver,
        )
    }

    /// Make every spawn fail from now on.
    pub fn fail(&self) {
        self.fail.store(true, Ordering::SeqCst);
    }
}

/// One fake shell: the terminal's far end, and what Tetra did to it.
#[derive(Debug)]
pub struct FakeShell {
    pub grant: ShellGrant,
    pub unit: ShellUnit,
    pub size: WindowSize,
    /// Bytes Tetra writes arrive here; bytes written here reach Tetra.
    /// Dropping it hangs up the terminal.
    pub terminal: DuplexStream,
    pub resizes: Arc<Mutex<Vec<WindowSize>>>,
    pub terminated: Arc<AtomicBool>,
    exit: watch::Sender<Status>,
}

impl FakeShell {
    /// Make the process exit with `status`.
    pub fn exit(&self, status: Option<i32>) {
        self.exit.send_replace(Status::Exited(status));
    }

    #[must_use]
    pub fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }
}

struct FakeResizer(Arc<Mutex<Vec<WindowSize>>>);

impl Resize for FakeResizer {
    fn resize(&self, size: WindowSize) -> Result<()> {
        self.0.lock().unwrap().push(size);
        Ok(())
    }
}

/// A fake process's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Running,
    /// With its exit status, or `None` when a signal ended it.
    Exited(Option<i32>),
}

/// Kill a running fake process; whether it was running.
fn hang_up(status: &mut Status) -> bool {
    let running = *status == Status::Running;
    if running {
        *status = Status::Exited(None);
    }
    running
}

struct FakeProcess {
    exit: watch::Receiver<Status>,
    sender: watch::Sender<Status>,
    terminated: Arc<AtomicBool>,
}

impl ShellProcess for FakeProcess {
    fn wait(&mut self) -> BoxFuture<'_, Result<Option<i32>>> {
        Box::pin(async move {
            let status = *self
                .exit
                .wait_for(|status| *status != Status::Running)
                .await?;
            Ok(match status {
                Status::Running | Status::Exited(None) => None,
                Status::Exited(code) => code,
            })
        })
    }

    fn terminate(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.terminated.store(true, Ordering::SeqCst);
            self.sender.send_if_modified(hang_up);
        })
    }
}

impl PtySpawner for FakeSpawner {
    fn spawn(&self, request: &ShellRequest<'_>) -> Result<SpawnedShell> {
        anyhow::ensure!(!self.fail.load(Ordering::SeqCst), "spawning failed");
        let (tetra, terminal) = tokio::io::duplex(BUFFER);
        let resizes = Arc::new(Mutex::new(Vec::new()));
        let terminated = Arc::new(AtomicBool::new(false));
        let (exit, receiver) = watch::channel(Status::Running);
        let process = FakeProcess {
            exit: receiver,
            sender: exit.clone(),
            terminated: Arc::clone(&terminated),
        };
        self.shells
            .send(FakeShell {
                grant: request.grant.clone(),
                unit: request.unit.clone(),
                size: request.size,
                terminal,
                resizes: Arc::clone(&resizes),
                terminated,
                exit,
            })
            .ok();
        Ok(SpawnedShell {
            io: Box::new(tetra),
            resizer: Box::new(FakeResizer(resizes)),
            process: Box::new(process),
        })
    }
}

#[cfg(test)]
/// A `systemctl` that logs its arguments and lists `listing`.
pub(crate) struct FakeSystemctl {
    dir: tempfile::TempDir,
}

#[cfg(test)]
impl FakeSystemctl {
    pub(crate) fn new(listing: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let list = dir.path().join("listing");
        std::fs::write(&list, listing).unwrap();
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = list-units ]; then cat '{}'; fi\n",
            log.display(),
            list.display()
        );
        let path = dir.path().join("systemctl");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake = Self { dir };
        // Another test's fork may briefly hold the script open for
        // writing (ETXTBSY); once it runs, nothing can any more.
        for _ in 0..100 {
            match std::process::Command::new(&path).arg("probe").status() {
                Ok(_) => {
                    std::fs::remove_file(&log).ok();
                    return fake;
                }
                Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("{error}"),
            }
        }
        panic!("the fake systemctl stayed busy");
    }

    pub(crate) fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("systemctl")
    }

    pub(crate) fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

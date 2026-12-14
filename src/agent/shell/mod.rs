// the dashboard runs in a container and never starts host processes, so it
// gets a ticket, opens a second connection and sends shell.open as its first
// request. tetra starts the shell and that connection only carries it after

pub mod frames;
pub mod pty;
mod server;
#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::Duration,
};

use tokio::task::JoinHandle;

use crate::auth::api::Request;

use self::{
    frames::{ExitReason, WindowSize},
    pty::{PtySpawner, ShellUnit, SpawnedShell},
};
use crate::auth::shell::ShellGrant;

pub const MAX_INPUT_BYTES: usize = 1 << 20;
const OUTPUT_CHUNK: usize = 16 * 1024;
// when the dashboard reads slower than the shell writes, the shell blocks on
// its terminal instead of tetra buffering
const OUTBOX: usize = 16;
const EXIT_GRACE: Duration = Duration::from_secs(2);
const CLOSE_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellLimits {
    pub per_user: usize,
    pub total: usize,
    // output doesn't count, a forgotten tail -f or watch can't keep a shell alive
    pub idle_timeout: Duration,
    // so no shell outlives a working day
    pub max_lifetime: Duration,
    pub check_interval: Duration,
}

#[derive(Clone)]
pub struct ShellServer {
    inner: Arc<Inner>,
}

struct Inner {
    spawner: Arc<dyn PtySpawner>,
    limits: ShellLimits,
    open: Mutex<Open>,
}

#[derive(Default)]
struct Open {
    per_user: HashMap<u32, usize>,
    // so the startup sweep leaves them alone
    units: HashSet<ShellUnit>,
}

struct Slot {
    inner: Arc<Inner>,
    uid: u32,
    unit: ShellUnit,
}

struct Opened {
    grant: ShellGrant,
    slot: Slot,
    shell: SpawnedShell,
    size: WindowSize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct End {
    reason: ExitReason,
    status: Option<i32>,
}

enum InputEnd {
    Closed,
    TooLarge,
    TerminalClosed,
}

enum OutputEnd {
    HungUp,
    ClientGone,
}

struct Pumps {
    input: JoinHandle<InputEnd>,
    output: JoinHandle<OutputEnd>,
    input_done: bool,
    output_done: bool,
    typed: Arc<AtomicBool>,
}

impl Default for ShellLimits {
    fn default() -> Self {
        Self {
            per_user: 4,
            total: 16,
            idle_timeout: Duration::from_mins(30),
            max_lifetime: Duration::from_hours(4),
            check_interval: Duration::from_secs(5),
        }
    }
}

#[must_use]
pub fn is_shell_open(request: &Request) -> bool {
    request.op == "shell.open"
}

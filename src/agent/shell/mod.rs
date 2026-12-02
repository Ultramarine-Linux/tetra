//! The web shell: a local connection that became a terminal.
//!
//! The dashboard runs in a container and never starts host processes. To
//! open a shell for a signed-in user it asks for a ticket (`shell.ticket`,
//! [`crate::auth::shell`]) on its normal connection, opens a second
//! connection to the same socket and sends `shell.open {ticket, cols, rows}`
//! as that connection's first request. Tetra (root) redeems the ticket,
//! starts the user's login shell on a PTY it owns ([`pty`]), answers with a
//! normal response, and from then on the connection carries only the shell
//! ([`frames`]): binary messages are terminal bytes both ways, text messages
//! are small JSON control frames (`resize` from the dashboard, `exit` from
//! Tetra). The dashboard only pipes bytes between the browser and the
//! socket. There is no other listener.
//!
//! A shell ends when the shell exits, the dashboard closes the connection,
//! its session ends (checked every [`ShellLimits::check_interval`]: logout,
//! revocation, expiry, a locked or renamed account, a removed permission),
//! no input came from the dashboard for [`ShellLimits::idle_timeout`], or it
//! has been open for [`ShellLimits::max_lifetime`]. Input is any terminal
//! bytes or valid `resize` from the dashboard: keystrokes, but also what
//! the browser's terminal sends by itself (mouse and focus reports, answers
//! to queries) and whatever the dashboard sends. Output does not count.
//! Input also counts as using the session, so a session stays alive while
//! its shell is used, up to the session's absolute lifetime.
//!
//! Whenever a shell ends, its transient unit is stopped (see [`pty`]), so
//! what runs in it ends too, unless it left the unit (`systemd-run --user`,
//! lingering user services). If Tetra itself dies, the next start stops
//! the units it left ([`ShellServer::stop_leftover_units`]).
//! Each user may have [`ShellLimits::per_user`] shells, the host
//! [`ShellLimits::total`]. Opening and closing are recorded in the action
//! log (module `shell`, actions `open` and `close`).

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

/// Largest input message: one paste. Larger ones end the shell.
pub const MAX_INPUT_BYTES: usize = 1 << 20;
/// Bytes read from the PTY per output message.
const OUTPUT_CHUNK: usize = 16 * 1024;
/// Output messages queued for the dashboard. When it reads slower than the
/// shell writes, the shell blocks on its terminal instead of Tetra buffering.
const OUTBOX: usize = 16;
/// How long the shell may take to exit after its terminal closed, and the
/// output to drain after it exited.
const EXIT_GRACE: Duration = Duration::from_secs(2);
/// How long the last frames may take to reach the dashboard.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// How many shells may run, and when they end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellLimits {
    /// Shells one user may have open at once.
    pub per_user: usize,
    /// Shells the host runs at once.
    pub total: usize,
    /// A shell without input (terminal bytes or a resize from the
    /// dashboard) for this long ends. Output does not count: a forgotten
    /// `tail -f` or `watch` must not keep a shell alive.
    pub idle_timeout: Duration,
    /// A shell ends after this long however it is used, so no shell outlives
    /// a working day.
    pub max_lifetime: Duration,
    /// How often a shell's session is checked.
    pub check_interval: Duration,
}

/// Opens and runs shells. Cheap to clone.
#[derive(Clone)]
pub struct ShellServer {
    inner: Arc<Inner>,
}

struct Inner {
    spawner: Arc<dyn PtySpawner>,
    limits: ShellLimits,
    open: Mutex<Open>,
}

/// The shells open right now.
#[derive(Default)]
struct Open {
    /// Per UID.
    per_user: HashMap<u32, usize>,
    /// Their units, so the startup sweep leaves them alone.
    units: HashSet<ShellUnit>,
}

/// A shell's place under [`ShellLimits`], given back when dropped.
struct Slot {
    inner: Arc<Inner>,
    uid: u32,
    unit: ShellUnit,
}

/// A started shell holding its slot, from [`ShellServer::open`].
struct Opened {
    grant: ShellGrant,
    slot: Slot,
    shell: SpawnedShell,
    size: WindowSize,
}

/// How a shell ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct End {
    reason: ExitReason,
    status: Option<i32>,
}

/// How the input side stopped.
enum InputEnd {
    /// The dashboard closed the connection (or it broke).
    Closed,
    /// An input message over [`MAX_INPUT_BYTES`].
    TooLarge,
    /// The terminal is gone; the shell is exiting.
    TerminalClosed,
}

/// How the output side stopped.
enum OutputEnd {
    /// Nothing holds the terminal open any more: the shell is exiting.
    HungUp,
    /// The connection to the dashboard is gone.
    ClientGone,
}

/// The two tasks moving bytes, and what the input side saw.
struct Pumps {
    input: JoinHandle<InputEnd>,
    output: JoinHandle<OutputEnd>,
    input_done: bool,
    output_done: bool,
    /// Set by the input side on every input message or resize.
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

/// Whether `request` asks to turn its connection into a shell.
#[must_use]
pub fn is_shell_open(request: &Request) -> bool {
    request.op == "shell.open"
}

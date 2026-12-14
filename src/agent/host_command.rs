use crate::prelude::*;
use std::process::Command;

use serde_json::json;

use super::module_support::ModuleInfo;

pub const RUNUSER_SUPPORT: bool = cfg!(target_os = "linux");

// the queue runs one command at a time, so a hung child (systemctl, virsh,
// podman) would stall every transport. generous enough for an image pull
// during systemctl start
pub const COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandResult {
    pub command: String,
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub dry_run: bool,
}

#[must_use]
pub struct HostCommand<'a> {
    program: &'a str,
    args: Vec<String>,
    user: Option<&'a str>,
    dry_run: bool,
    stdin: Option<Stdin<'a>>,
}

struct Stdin<'a> {
    input: &'a [u8],
    display: String,
}

type Runner<'a> = dyn FnMut(&str, &[&str]) -> Result<CommandResult> + 'a;

pub struct Commands<'a> {
    dry_run: bool,
    runner: Box<Runner<'a>>,
    pub done: Vec<Value>,
}

pub fn option_arg(args: &mut Vec<String>, flag: &str, value: Option<String>) {
    if let Some(value) = value {
        args.extend([flag.to_owned(), value]);
    }
}

impl CommandResult {
    #[must_use]
    pub fn into_json(self) -> Value {
        json!(self)
    }

    #[must_use]
    pub fn into_json_with<T, F>(self, key: &str, parse: F) -> Value
    where
        T: Serialize,
        F: FnOnce(&str) -> T,
    {
        let parsed = json!(parse(&self.stdout));
        let mut json = self.into_json();
        json[key] = parsed;
        json
    }

    pub fn into_json_stdout(self) -> Result<Value> {
        let data: Value =
            serde_json::from_str(&self.stdout).context("failed to parse command stdout as JSON")?;
        Ok(self.into_json_with("data", |_| data))
    }

    const fn planned(command: String) -> Self {
        Self {
            command,
            status: None,
            stdout: String::new(),
            stderr: String::new(),
            dry_run: true,
        }
    }

    fn finish(command: String, output: &std::process::Output) -> Result<Self> {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let status = output.status.code();
        ensure!(
            output.status.success(),
            "`{command}` failed with status {status:?}: {}",
            stderr.trim()
        );
        Ok(Self {
            command,
            status,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr,
            dry_run: false,
        })
    }
}

// also returns whether all of input got written. a command that exits
// without reading it closes the pipe, and its status says more than the
// failed write
pub(crate) fn output_with_timeout(
    command: &mut Command,
    input: Option<&[u8]>,
) -> io::Result<(std::process::Output, io::Result<()>)> {
    output_with_deadline(command, input, COMMAND_TIMEOUT)
}

fn kill_command_group(pid: u32) {
    if let Ok(pid) = i32::try_from(pid) {
        let group = nix::unistd::Pid::from_raw(pid);
        nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL).ok();
    }
}

fn output_with_deadline(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: std::time::Duration,
) -> io::Result<(std::process::Output, io::Result<()>)> {
    use std::{
        io::Write as _,
        os::unix::process::CommandExt as _,
        process::Stdio,
        sync::mpsc::{self, Receiver},
        thread,
        time::Instant,
    };
    fn background<T: Send + 'static>(
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> Receiver<io::Result<T>> {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            sender.send(work()).ok();
        });
        receiver
    }
    fn drain(mut pipe: impl io::Read + Send + 'static) -> Receiver<io::Result<Vec<u8>>> {
        background(move || {
            let mut buffer = Vec::new();
            pipe.read_to_end(&mut buffer).map(|_| buffer)
        })
    }
    fn receive<T>(receiver: &Receiver<io::Result<T>>, deadline: Instant) -> io::Result<T> {
        receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut.into(),
                mpsc::RecvTimeoutError::Disconnected => io::Error::other("command worker panicked"),
            })?
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::other("command timeout overflow"))?;

    let mut child = command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // own process group so the kill also reaches the program under runuser
        .process_group(0)
        .spawn()?;
    let stdout = drain(
        child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("no stdout"))?,
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("no stderr"))?,
    );
    // write from its own thread so a child that writes before it reads can't
    // deadlock against us
    let writer = match (input, child.stdin.take()) {
        (Some(input), Some(mut stdin)) => {
            let input = input.to_vec();
            Some(background(move || stdin.write_all(&input)))
        }
        _ => None,
    };
    let pid = child.id();
    let waiter = background(move || child.wait());
    let result = (|| {
        let status = receive(&waiter, deadline)?;
        // the deadline covers the pipes too since descendants can hold them open
        // after the direct child exits
        let stdout = receive(&stdout, deadline)?;
        let stderr = receive(&stderr, deadline)?;
        let written = writer
            .as_ref()
            .map_or(Ok(()), |writer| receive(writer, deadline));
        if written
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::TimedOut)
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok((
            std::process::Output {
                status,
                stdout,
                stderr,
            },
            written,
        ))
    })();
    if result.is_err() {
        kill_command_group(pid);
        // reaps the child, or returns at once if the waiter already did
        waiter.recv().ok();
        // don't join the pipe workers. a descendant that escaped the group still
        // can't keep the dispatch worker from returning
    }
    result.map_err(|error: io::Error| {
        if error.kind() == io::ErrorKind::TimedOut {
            io::Error::new(error.kind(), format!("timed out after {timeout:?}"))
        } else {
            error
        }
    })
}

impl<'a> HostCommand<'a> {
    pub const fn new(program: &'a str) -> Self {
        Self {
            program,
            args: Vec::new(),
            user: None,
            dry_run: false,
            stdin: None,
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_owned()));
        self
    }

    pub const fn as_user(mut self, user: Option<&'a str>) -> Self {
        self.user = user;
        self
    }

    pub fn for_action(self, info: &ModuleInfo, action: &str, user: Option<&'a str>) -> Self {
        self.as_user(info.effective_user(action, user))
    }

    pub const fn dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    // for secrets that can't go on the command line (any local user can read
    // it). display stands in for the command in results and errors, so keep the
    // secret out of that too
    pub fn stdin<S: Into<String>>(mut self, input: &'a [u8], display: S) -> Self {
        self.stdin = Some(Stdin {
            input,
            display: display.into(),
        });
        self
    }

    pub fn run(self) -> Result<CommandResult> {
        let mut command = self.command();
        let (input, display) = match self.stdin {
            Some(Stdin { input, display }) => (Some(input), display),
            None => (None, command_display(self.program, &self.args)),
        };
        if self.dry_run {
            return Ok(CommandResult::planned(display));
        }
        let (output, written) = output_with_timeout(command.args(&self.args), input)
            .with_context(|| format!("failed to run `{display}`"))?;
        let result = CommandResult::finish(display, &output)?;
        written.with_context(|| format!("failed to write to `{}`", result.command))?;
        Ok(result)
    }

    fn command(&self) -> Command {
        match self.user {
            Some(user) if RUNUSER_SUPPORT && nix::unistd::geteuid().is_root() => {
                let mut command = Command::new("runuser");
                command.args(["-u", user, "--", self.program]);
                // runuser keeps tetra's environment, which has no runtime dir, so point
                // rootless podman and systemctl --user at the user's manager
                if let Some(runtime_dir) = user_runtime_dir(user) {
                    command.env("XDG_RUNTIME_DIR", runtime_dir);
                }
                command
            }
            _ => Command::new(self.program),
        }
    }
}

fn user_runtime_dir(user: &str) -> Option<PathBuf> {
    let uid = nix::unistd::User::from_name(user).ok().flatten()?.uid;
    Some(super::apps_account::runtime_dir(uid.as_raw())).filter(|dir| dir.is_dir())
}

#[must_use]
pub fn unit_enabled(unit: &str) -> bool {
    HostCommand::new("systemctl")
        .args(["is-enabled", unit])
        .run()
        .is_ok_and(|result| result.stdout.trim() == "enabled")
}

#[must_use]
pub fn drop_in(systemd_dir: &Path, unit: &str) -> PathBuf {
    systemd_dir.join(format!("{unit}.d")).join("50-tetra.conf")
}

pub fn install_drop_in(path: &Path, contents: &str, dry_run: bool) -> Result<bool> {
    if dry_run {
        return Ok(fs::read(path).ok().as_deref() != Some(contents.as_bytes()));
    }
    crate::auth::store::replace_if_changed(path, contents.as_bytes(), 0o644)
}

#[must_use]
pub fn command_display<I: IntoIterator<Item = S>, S: std::fmt::Display, P: std::fmt::Display>(
    program: P,
    args: I,
) -> String {
    use std::fmt::Write as _;
    let mut display = program.to_string();
    for arg in args {
        write!(display, " {arg}").expect("writing to a String cannot fail");
    }
    display
}

impl<'a> Commands<'a> {
    #[must_use]
    pub fn new(dry_run: bool) -> Self {
        Self::with_runner(dry_run, move |program, args| {
            HostCommand::new(program).args(args).dry_run(dry_run).run()
        })
    }

    pub fn with_runner<F>(dry_run: bool, runner: F) -> Self
    where
        F: FnMut(&str, &[&str]) -> Result<CommandResult> + 'a,
    {
        Self {
            dry_run,
            runner: Box::new(runner),
            done: Vec::new(),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn fake(dry_run: bool, failing: &'a str) -> Self {
        Self::with_runner(dry_run, move |program, args| {
            let command = command_display(program, args);
            ensure!(command != failing, "`{command}` failed");
            Ok(CommandResult {
                command,
                status: (!dry_run).then_some(0),
                stdout: String::new(),
                stderr: String::new(),
                dry_run,
            })
        })
    }

    #[must_use]
    pub const fn dry_run(&self) -> bool {
        self.dry_run
    }

    pub fn run(&mut self, program: &str, args: &[&str]) -> Result<()> {
        let result = (self.runner)(program, args);
        self.done.push(match &result {
            Ok(result) => serde_json::to_value(result)?,
            Err(error) => json!({
                "command": command_display(program, args),
                "error": error.to_string(),
            }),
        });
        result.map(drop)
    }

    pub fn run_ignoring_failure(&mut self, program: &str, args: &[&str]) -> bool {
        self.run(program, args).is_ok()
    }

    pub fn install_drop_in(&mut self, path: &Path, contents: &str) -> Result<bool> {
        let changed = install_drop_in(path, contents, self.dry_run)?;
        if changed {
            self.run("systemctl", &["daemon-reload"])?;
        }
        Ok(changed)
    }

    pub fn remove_drop_in(&mut self, path: &Path) -> Result<bool> {
        let removed = if self.dry_run {
            path.exists()
        } else {
            crate::auth::store::remove_if_exists(path)?
        };
        if removed {
            self.run("systemctl", &["daemon-reload"])?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn deadline_covers_pipes_held_by_descendants() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let error = output_with_deadline(
            Command::new("sh").args(["-c", "sleep 30 & echo hi"]),
            None,
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn deadline_covers_a_running_child() {
        let error = output_with_deadline(
            Command::new("sleep").arg("30"),
            None,
            std::time::Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn drop_ins_are_installed_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = drop_in(dir.path(), "example.service");
        assert_eq!(path, dir.path().join("example.service.d/50-tetra.conf"));
        assert!(install_drop_in(&path, "[Service]\n", true).unwrap());
        assert!(!path.exists());
        assert!(install_drop_in(&path, "[Service]\n", false).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "[Service]\n");
        assert!(!install_drop_in(&path, "[Service]\n", true).unwrap());
        assert!(!install_drop_in(&path, "[Service]\n", false).unwrap());
        assert!(install_drop_in(&path, "[Unit]\n", false).unwrap());
    }

    #[test]
    fn formats_command_display() {
        assert_eq!(
            command_display("systemctl", ["status", "nginx.service"]),
            "systemctl status nginx.service"
        );
    }

    #[test]
    fn commands_record_failures_too() {
        let mut commands = Commands::fake(false, "systemctl stop b");
        commands.run("systemctl", &["stop", "a"]).unwrap();
        let error = commands.run("systemctl", &["stop", "b"]).unwrap_err();
        assert!(error.to_string().contains("systemctl stop b"));
        assert!(!commands.run_ignoring_failure("systemctl", &["stop", "b"]));
        assert!(commands.run_ignoring_failure("systemctl", &["stop", "c"]));
        assert_eq!(commands.done[0]["command"], "systemctl stop a");
        assert_eq!(commands.done[0]["status"], 0);
        for failed in &commands.done[1..3] {
            assert_eq!(failed["command"], "systemctl stop b");
            assert_eq!(failed["error"], "`systemctl stop b` failed");
        }
        assert_eq!(commands.done[3]["command"], "systemctl stop c");

        let mut plan = Commands::new(true);
        assert!(plan.dry_run());
        plan.run("definitely-not-a-real-command", &["x"]).unwrap();
        assert_eq!(plan.done[0]["dry_run"], true);
    }

    #[test]
    fn input_goes_to_stdin_and_stays_out_of_the_result() {
        let result = HostCommand::new("cat")
            .stdin(b"hunter2", "cat <secret>")
            .run()
            .unwrap();
        assert_eq!(result.stdout, "hunter2");
        assert_eq!(result.command, "cat <secret>");
        assert_eq!(result.status, Some(0));

        let error = HostCommand::new("sh")
            .args(["-c", "cat >/dev/null; echo nope >&2; exit 3"])
            .stdin(b"hunter2", "sh <secret>")
            .run()
            .unwrap_err()
            .to_string();
        assert!(error.contains("`sh <secret>` failed"), "{error}");
        assert!(error.contains("nope"), "{error}");
        assert!(
            !error.contains("hunter2") && !error.contains("cat"),
            "{error}"
        );

        let result = HostCommand::new("definitely-not-a-real-command")
            .stdin(b"x", "cat <secret>")
            .dry_run(true)
            .run()
            .unwrap();
        assert!(result.dry_run);
        assert_eq!(result.command, "cat <secret>");
    }

    #[test]
    fn dry_run_command_does_not_execute() {
        let result = HostCommand::new("definitely-not-a-real-command")
            .args(["arg"])
            .dry_run(true)
            .run()
            .unwrap();
        assert_eq!(result.command, "definitely-not-a-real-command arg");
        assert!(result.dry_run);
        assert_eq!(result.status, None);
        assert_eq!(
            result.clone().into_json(),
            json!({
                "command": "definitely-not-a-real-command arg",
                "status": null,
                "stdout": "",
                "stderr": "",
                "dry_run": true,
            })
        );
        let error = result.into_json_stdout().unwrap_err().to_string();
        assert_eq!(error, "failed to parse command stdout as JSON");
    }

    #[test]
    fn command_result_json_stdout_adds_data() {
        let result = CommandResult {
            command: "tool --json".into(),
            status: Some(0),
            stdout: r#"{"a":1}"#.into(),
            stderr: String::new(),
            dry_run: false,
        };
        assert_eq!(
            result.into_json_stdout().unwrap(),
            json!({
                "command": "tool --json",
                "status": 0,
                "stdout": r#"{"a":1}"#,
                "stderr": "",
                "dry_run": false,
                "data": { "a": 1 },
            })
        );
    }
}

use std::os::fd::AsRawFd;
use std::path::Path;

use super::spawn::{open_pty, start};
use super::units::shell_units;
use super::*;
use crate::auth::sessions::ClientKind;

fn unit(service: &str) -> ShellUnit {
    ShellUnit::from_service(service).unwrap()
}

fn grant(uid: u32, shell: &str) -> ShellGrant {
    ShellGrant {
        client: ClientKind::Dashboard,
        session_id: "s".into(),
        uid,
        username: "alice".into(),
        shell: shell.into(),
    }
}

#[test]
fn systemd_run_runs_the_login_shell_as_the_user() {
    let spawner = SystemdRun::new(DEFAULT_PAM_SERVICE.into());
    let grant = grant(1000, "/bin/bash");
    let unit = unit("tetra-shell-1000-abc.service");
    let request = ShellRequest {
        grant: &grant,
        unit: &unit,
        size: WindowSize { cols: 80, rows: 24 },
    };
    let arguments = spawner.arguments(&request).unwrap();
    for expected in [
        "--pty",
        "--uid=1000",
        "PAMName=tetra-shell",
        "WorkingDirectory=-~",
        "--unit=tetra-shell-1000-abc",
        "--expand-environment=no",
        "--send-sighup",
        "--setenv=TERM=xterm-256color",
    ] {
        assert!(arguments.iter().any(|a| a == expected), "{expected}");
    }
    assert_eq!(arguments[arguments.len() - 3..], ["--", "/bin/bash", "-l"]);
}

#[test]
fn systemd_run_refuses_root_and_odd_shells() {
    let spawner = SystemdRun::new(DEFAULT_PAM_SERVICE.into());
    let unit = unit("tetra-shell-1000-abc.service");
    for grant in [grant(0, "/bin/bash"), grant(1000, "bash")] {
        let request = ShellRequest {
            grant: &grant,
            unit: &unit,
            size: WindowSize { cols: 80, rows: 24 },
        };
        spawner.arguments(&request).unwrap_err();
    }
    let bad = SystemdRun::new("login\nauth".into());
    let grant = grant(1000, "/bin/bash");
    let request = ShellRequest {
        grant: &grant,
        unit: &unit,
        size: WindowSize { cols: 80, rows: 24 },
    };
    bad.arguments(&request).unwrap_err();
}

#[test]
fn ptys_are_close_on_exec_and_sized() {
    let (master, terminal) = open_pty(WindowSize {
        cols: 132,
        rows: 43,
    })
    .unwrap();
    for fd in [&master, &terminal] {
        let flags = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }
    let mut winsize = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `terminal` is open and `winsize` outlives the call.
    let result = unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCGWINSZ, &raw mut winsize) };
    assert_eq!(result, 0);
    assert_eq!((winsize.ws_col, winsize.ws_row), (132, 43));
}

#[tokio::test]
async fn the_master_reads_what_the_terminal_writes_and_ends_on_hangup() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (master, terminal) = open_pty(WindowSize { cols: 80, rows: 24 }).unwrap();
    let mut master = PtyMaster::new(Arc::new(master)).unwrap();
    // Raw mode, so bytes pass unchanged.
    let mut termios = nix::sys::termios::tcgetattr(&terminal).unwrap();
    nix::sys::termios::cfmakeraw(&mut termios);
    nix::sys::termios::tcsetattr(&terminal, nix::sys::termios::SetArg::TCSANOW, &termios).unwrap();
    nix::unistd::write(&terminal, b"hello").unwrap();
    let mut buf = [0_u8; 5];
    master.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    master.write_all(b"typed").await.unwrap();
    let mut typed = [0_u8; 5];
    nix::unistd::read(&terminal, &mut typed).unwrap();
    assert_eq!(&typed, b"typed");
    drop(terminal);
    assert_eq!(master.read(&mut buf).await.unwrap(), 0);
}

#[tokio::test]
async fn programs_start_on_their_own_controlling_terminal() {
    use tokio::io::AsyncReadExt;
    // Field 6 of /proc/<pid>/stat is the session.
    let script = "stty size; set -- $(cat /proc/$$/stat); \
                      test -t 0 && test \"$6\" = $$ && echo leader; \
                      echo env=$(env | grep -c .); exit 7";
    let (mut io, resizer, mut child) = start(
        Path::new("/bin/sh"),
        &["-c".into(), script.into()],
        WindowSize { cols: 90, rows: 33 },
    )
    .unwrap();
    resizer.resize(WindowSize { cols: 91, rows: 34 }).ok();
    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), io.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    let output = String::from_utf8_lossy(&output);
    assert!(output.contains("leader"), "{output}");
    assert!(
        output.contains("33 90") || output.contains("34 91"),
        "{output}"
    );
    // PATH, TERM, LANG, and what sh adds itself (PWD, SHLVL, _).
    let count: usize = output
        .split("env=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|count| count.parse().ok())
        .unwrap();
    assert!(count <= 6, "{output}");
    assert_eq!(child.wait().await.unwrap().code(), Some(7));
}

fn process(child: tokio::process::Child, systemctl: &FakeSystemctl) -> SystemdRunProcess {
    SystemdRunProcess {
        child,
        unit: unit("tetra-shell-1000-abc.service"),
        systemctl: systemctl.path(),
    }
}

#[tokio::test]
async fn terminate_stops_the_unit_after_systemd_run_exited() {
    // systemd-run exits 0 when the user detaches it, while the unit runs on.
    let systemctl = FakeSystemctl::new("");
    let child = tokio::process::Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn()
        .unwrap();
    let mut process = process(child, &systemctl);
    assert_eq!(process.wait().await.unwrap(), Some(0));
    process.terminate().await;
    assert_eq!(
        systemctl.calls(),
        ["stop --no-block --no-ask-password -- tetra-shell-1000-abc.service"]
    );
}

#[tokio::test]
async fn terminate_stops_the_unit_and_hangs_up_a_running_systemd_run() {
    let systemctl = FakeSystemctl::new("");
    let (_io, _resizer, child) = start(
        Path::new("/bin/sh"),
        &["-c".into(), "sleep 60".into()],
        WindowSize { cols: 80, rows: 24 },
    )
    .unwrap();
    let mut process = process(child, &systemctl);
    tokio::time::timeout(HANGUP_GRACE, process.terminate())
        .await
        .expect("the hangup did not end it");
    assert!(matches!(process.child.try_wait(), Ok(Some(status)) if status.code().is_none()));
    assert_eq!(
        systemctl.calls(),
        ["stop --no-block --no-ask-password -- tetra-shell-1000-abc.service"]
    );
}

#[test]
fn shell_units_are_read_from_the_listing() {
    let listing = "tetra-shell-1000-1a2b3c.service loaded active running Tetra web shell of alice\n\
                       ● tetra-shell-1001-ffff.service loaded failed failed Tetra web shell of bob\n\
                       * tetra-shell-test-42.service not-found inactive dead tetra-shell-test-42.service\n\
                       tetra.service loaded active running Tetra\n\
                       tetra-shell-x;rm.service loaded active running odd\n\
                       tetra-shell-.service loaded active running odd\n\
                       \n";
    let services: Vec<String> = shell_units(listing)
        .iter()
        .map(ShellUnit::service)
        .collect();
    assert_eq!(
        services,
        [
            "tetra-shell-1000-1a2b3c.service",
            "tetra-shell-1001-ffff.service",
            "tetra-shell-test-42.service",
        ]
    );
    assert_eq!(
        unit("tetra-shell-1000-abc.service").to_string(),
        "tetra-shell-1000-abc"
    );
    assert_eq!(ShellUnit::from_service("tetra-shell-1000-abc.socket"), None);
    assert_eq!(
        ShellUnit::from_service("-tetra-shell-1000-abc.service"),
        None
    );
}

#[tokio::test]
async fn leftover_units_are_listed_and_stopped_but_live_ones_kept() {
    let systemctl = FakeSystemctl::new(
        "tetra-shell-1000-aa.service loaded active running a\n\
             ● tetra-shell-1000-bb.service loaded failed failed b\n\
             tetra-shell-1001-cc.service loaded active running c\n",
    );
    stop_leftover_units(&systemctl.path(), |unit| {
        unit.service() == "tetra-shell-1001-cc.service"
    })
    .await;
    assert_eq!(
        systemctl.calls(),
        [
            "list-units --all --plain --no-legend --no-pager --full --type=service -- \
                 tetra-shell-*.service",
            "stop --no-block --no-ask-password -- tetra-shell-1000-aa.service \
                 tetra-shell-1000-bb.service",
        ]
    );

    // Nothing left: nothing stopped.
    let systemctl = FakeSystemctl::new("tetra.service loaded active running Tetra\n");
    stop_leftover_units(&systemctl.path(), |_| false).await;
    assert_eq!(systemctl.calls().len(), 1);
    // A failing systemctl is only logged.
    stop_leftover_units(Path::new("/nonexistent/systemctl"), |_| false).await;
}

/// Starts a real shell through systemd. Needs root and a user to run it
/// as: `sudo TETRA_TEST_SHELL_USER=alice cargo test -- --ignored real`.
#[tokio::test]
#[ignore = "needs root, systemd and the tetra-shell PAM service"]
async fn real_systemd_shell_runs_as_the_user() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let name = std::env::var("TETRA_TEST_SHELL_USER").unwrap();
    let user = nix::unistd::User::from_name(&name).unwrap().unwrap();
    let grant = ShellGrant {
        client: ClientKind::Dashboard,
        session_id: "test".into(),
        uid: user.uid.as_raw(),
        username: name,
        shell: user.shell.to_string_lossy().into_owned(),
    };
    let pam = std::env::var("TETRA_TEST_SHELL_PAM").unwrap_or_else(|_| "login".into());
    let spawner = SystemdRun::new(pam);
    let unit = unit(&format!("tetra-shell-test-{}.service", std::process::id()));
    let mut shell = spawner
        .spawn(&ShellRequest {
            grant: &grant,
            unit: &unit,
            size: WindowSize { cols: 80, rows: 24 },
        })
        .unwrap();
    shell
        .io
        .write_all(b"echo uid=$(id -u) term=$TERM; exit 3\n")
        .await
        .unwrap();
    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), shell.io.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    let output = String::from_utf8_lossy(&output);
    assert!(
        output.contains(&format!("uid={} term={TERM}", grant.uid)),
        "{output}"
    );
    assert_eq!(shell.process.wait().await.unwrap(), Some(3));
    shell.process.terminate().await;
}

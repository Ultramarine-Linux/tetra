use super::{
    pty::{FakeShell, FakeSpawner},
    *,
};
use crate::agent::local_protocol::ServerFrame;
use crate::auth::api::{ErrorCode, Response};
use crate::auth::sessions::ClientKind;
use crate::{
    agent::{
        local_protocol::{ClientFrame, LocalServer},
        local_socket,
        peer::{PeerMatch, PeerPolicy},
    },
    auth::{audit::Origin, testing::TestHost},
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::{Bytes, Message};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::frames::{ServerControl, WindowSize};
use tokio::{net::UnixStream, sync::mpsc::UnboundedReceiver};
use tokio_tungstenite::client_async;

type Socket = WebSocketStream<UnixStream>;

struct Harness {
    _dir: tempfile::TempDir,
    path: PathBuf,
    host: TestHost,
    shells: UnboundedReceiver<FakeShell>,
    server: ShellServer,
    spawner: Arc<FakeSpawner>,
}

fn fast() -> ShellLimits {
    ShellLimits {
        check_interval: Duration::from_millis(20),
        ..ShellLimits::default()
    }
}

fn harness(limits: ShellLimits) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let host = TestHost::new(&dir.path().join("host")).unwrap();
    host.accounts.add("alice", 1000, &[]);
    host.accounts.add("bob", 1002, &[]);
    host.passwords.set("alice", "hunter2");
    host.passwords.set("bob", "hunter2");
    let (spawner, shells) = FakeSpawner::new();
    let spawner = Arc::new(spawner);
    let server = ShellServer::new(Arc::clone(&spawner) as _, limits);
    let path = dir.path().join("tetra.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let local = LocalServer {
        auth: host.service.clone(),
        host_fingerprint: "fingerprint".into(),
        shells: server.clone(),
    };
    let peers = PeerPolicy {
        dashboard: PeerMatch::Uid(nix::unistd::getuid().as_raw()),
        oobe: PeerMatch::Uid(u32::MAX),
    };
    tokio::spawn(local_socket::serve(listener, local, peers));
    Harness {
        _dir: dir,
        path,
        host,
        shells,
        server,
        spawner,
    }
}

async fn request(host: &TestHost, token: Option<&str>, op: &str, params: Value) -> Value {
    let response = host
        .service
        .handle(
            ClientKind::Dashboard,
            Request {
                id: op.into(),
                token: token.map(str::to_owned),
                op: op.into(),
                params,
            },
        )
        .await;
    assert!(response.ok, "{op}: {:?}", response.error);
    response.result.unwrap()
}

async fn login(host: &TestHost, username: &str) -> String {
    let result = request(
        host,
        None,
        "auth.password",
        json!({"username": username, "password": "hunter2"}),
    )
    .await;
    result["token"].as_str().unwrap().to_owned()
}

async fn ticket(host: &TestHost, token: &str) -> String {
    let result = request(host, Some(token), "shell.ticket", Value::Null).await;
    result["ticket"].as_str().unwrap().to_owned()
}

async fn connect(path: &Path) -> Socket {
    let stream = UnixStream::connect(path).await.unwrap();
    let (mut socket, _) = client_async("ws://localhost/", stream).await.unwrap();
    // hello
    socket.next().await.unwrap().unwrap();
    socket
}

async fn send_request(socket: &mut Socket, op: &str, params: Value) {
    let frame = ClientFrame::Request(Request {
        id: "open-1".into(),
        token: None,
        op: op.into(),
        params,
    });
    socket
        .send(Message::Text(serde_json::to_string(&frame).unwrap().into()))
        .await
        .unwrap();
}

async fn response(socket: &mut Socket) -> Response {
    let message = socket.next().await.unwrap().unwrap();
    match serde_json::from_str(message.to_text().unwrap()).unwrap() {
        ServerFrame::Response(response) => response,
        other => panic!("expected a response, got {other:?}"),
    }
}

async fn open(socket: &mut Socket, ticket: &str) -> Response {
    send_request(
        socket,
        "shell.open",
        json!({"ticket": ticket, "cols": 100, "rows": 30}),
    )
    .await;
    response(socket).await
}

/// The exit frame, skipping output still in flight.
async fn exit_frame(socket: &mut Socket) -> ServerControl {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .expect("no exit frame")
            .unwrap()
            .unwrap();
        if let Message::Text(text) = message {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

async fn until(mut condition: impl FnMut() -> bool) {
    for _ in 0..250 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition not reached");
}

#[tokio::test]
async fn a_shell_pipes_bytes_resizes_and_reports_its_exit() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    let opened = open(&mut socket, &ticket).await;
    assert!(opened.ok, "{:?}", opened.error);
    let result = opened.result.unwrap();
    assert_eq!(result["uid"], 1000);
    assert_eq!(result["username"], "alice");
    assert_eq!(result["cols"], 100);

    let mut shell = h.shells.recv().await.unwrap();
    assert_eq!(shell.grant.uid, 1000);
    assert_eq!(shell.grant.shell, "/bin/bash");
    assert_eq!(
        shell.size,
        WindowSize {
            cols: 100,
            rows: 30
        }
    );
    assert!(shell.unit.as_str().starts_with("tetra-shell-1000-"));
    assert_eq!(h.server.open_shells(), 1);

    socket
        .send(Message::Binary(Bytes::from_static(b"ls\n")))
        .await
        .unwrap();
    let mut typed = [0_u8; 3];
    shell.terminal.read_exact(&mut typed).await.unwrap();
    assert_eq!(&typed, b"ls\n");

    shell.terminal.write_all(b"file\r\n").await.unwrap();
    let Message::Binary(output) = socket.next().await.unwrap().unwrap() else {
        panic!("expected output");
    };
    assert_eq!(&output[..], b"file\r\n");

    socket
        .send(Message::Text(
            r#"{"type":"resize","cols":120,"rows":40}"#.into(),
        ))
        .await
        .unwrap();
    // Unknown and invalid control frames are ignored.
    socket
        .send(Message::Text(r#"{"type":"future"}"#.into()))
        .await
        .unwrap();
    socket
        .send(Message::Text(
            r#"{"type":"resize","cols":0,"rows":40}"#.into(),
        ))
        .await
        .unwrap();
    let resizes = Arc::clone(&shell.resizes);
    until(|| !resizes.lock().unwrap().is_empty()).await;
    assert_eq!(
        *resizes.lock().unwrap(),
        [WindowSize {
            cols: 120,
            rows: 40
        }]
    );

    shell.exit(Some(3));
    drop(shell.terminal);
    assert_eq!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            status: Some(3),
            reason: ExitReason::Exited
        }
    );
    let server = h.server.clone();
    until(|| server.open_shells() == 0).await;

    let log = h
        .host
        .service
        .audit()
        .recent(10, Some(Origin::Local))
        .unwrap();
    let shell_entries: Vec<_> = log.iter().filter(|e| e.module == "shell").collect();
    assert_eq!(shell_entries.len(), 2, "{log:?}");
    assert_eq!(shell_entries[0].action, "close");
    assert_eq!(shell_entries[1].action, "open");
    for entry in shell_entries {
        assert!(entry.ok);
        assert_eq!(entry.username.as_deref(), Some("alice"));
        assert_eq!(entry.command_id, "open-1");
        assert!(
            entry
                .detail
                .as_deref()
                .unwrap()
                .contains("tetra-shell-1000-")
        );
    }
}

#[tokio::test]
async fn tickets_work_once_and_only_on_a_fresh_connection() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;

    // Not the first request on its connection.
    let mut socket = connect(&h.path).await;
    send_request(&mut socket, "session.info", Value::Null).await;
    response(&mut socket).await;
    let refused = open(&mut socket, &ticket).await;
    assert_eq!(refused.error.unwrap().code, ErrorCode::BadRequest);

    // The ticket was not used up by that, so it still opens a shell.
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let _shell = h.shells.recv().await.unwrap();

    let mut replay = connect(&h.path).await;
    let replayed = open(&mut replay, &ticket).await;
    assert_eq!(replayed.error.unwrap().code, ErrorCode::InvalidCredentials);
    // A refused shell.open closes the connection.
    assert!(matches!(
        replay.next().await,
        None | Some(Ok(Message::Close(_)) | Err(_))
    ));

    let mut bad = connect(&h.path).await;
    send_request(&mut bad, "shell.open", json!({"ticket": "x", "cols": 0})).await;
    assert_eq!(
        response(&mut bad).await.error.unwrap().code,
        ErrorCode::BadRequest
    );
}

#[tokio::test]
async fn ending_the_session_ends_its_shell() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();

    request(&h.host, Some(&token), "session.logout", Value::Null).await;
    assert_eq!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            status: None,
            reason: ExitReason::SessionEnded
        }
    );
    assert!(shell.is_terminated());
    let server = h.server.clone();
    until(|| server.open_shells() == 0).await;
}

#[tokio::test]
async fn locking_the_account_ends_its_shell() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();
    h.host.accounts.update("alice", |account| {
        account.shadow = crate::auth::accounts::ShadowState::Locked;
    });
    assert!(matches!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            reason: ExitReason::SessionEnded,
            ..
        }
    ));
    assert!(shell.is_terminated());
}

#[tokio::test]
async fn revoking_the_session_ends_its_shell() {
    let mut h = harness(fast());
    h.host.accounts.add("root-admin", 1001, &["wheel"]);
    h.host.passwords.set("root-admin", "hunter2");
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();

    let admin = login(&h.host, "root-admin").await;
    request(
        &h.host,
        Some(&admin),
        "admin.sessions_revoke",
        json!({"uid": 1000}),
    )
    .await;
    assert_eq!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            status: None,
            reason: ExitReason::SessionEnded
        }
    );
    assert!(shell.is_terminated());
}

#[tokio::test]
async fn an_expired_session_ends_its_shell() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();

    // Past the absolute lifetime: typing cannot keep it alive.
    let policy = crate::auth::sessions::SessionPolicy::default();
    h.host.clock.advance(policy.lifetime.saturating_add(1));
    assert_eq!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            status: None,
            reason: ExitReason::SessionEnded
        }
    );
    assert!(shell.is_terminated());
}

#[tokio::test]
async fn shells_end_at_their_maximum_lifetime_even_when_used() {
    let mut h = harness(ShellLimits {
        max_lifetime: Duration::from_millis(150),
        ..fast()
    });
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();
    // Keep typing; the lifetime still ends it.
    for _ in 0..20 {
        let sent = socket.send(Message::Binary(b"x".to_vec().into())).await;
        if sent.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            status: None,
            reason: ExitReason::MaxLifetime
        }
    );
    assert!(shell.is_terminated());
}

#[tokio::test]
async fn closing_the_connection_stops_the_shell() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();
    socket.close(None).await.unwrap();
    drop(socket);
    let terminated = Arc::clone(&shell.terminated);
    until(|| terminated.load(Ordering::SeqCst)).await;
    let server = h.server.clone();
    until(|| server.open_shells() == 0).await;
    let host = &h.host;
    until(|| {
        host.service
            .audit()
            .recent(1, None)
            .unwrap()
            .first()
            .is_some_and(|entry| entry.action == "close")
    })
    .await;
}

#[tokio::test]
async fn idle_shells_end() {
    let mut h = harness(ShellLimits {
        idle_timeout: Duration::from_millis(100),
        ..fast()
    });
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();
    assert_eq!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            status: None,
            reason: ExitReason::IdleTimeout
        }
    );
    assert!(shell.is_terminated());
}

#[tokio::test]
async fn oversized_input_ends_the_shell() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let _shell = h.shells.recv().await.unwrap();
    socket
        .send(Message::Binary(vec![b'x'; MAX_INPUT_BYTES + 1].into()))
        .await
        .unwrap();
    assert!(matches!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            reason: ExitReason::ProtocolError,
            ..
        }
    ));
}

#[tokio::test]
async fn shells_are_limited_per_user_and_in_total() {
    let mut h = harness(ShellLimits {
        per_user: 1,
        total: 2,
        ..fast()
    });
    let alice = login(&h.host, "alice").await;
    let bob = login(&h.host, "bob").await;
    let mut first = connect(&h.path).await;
    assert!(open(&mut first, &ticket(&h.host, &alice).await).await.ok);
    let mut second = connect(&h.path).await;
    let refused = open(&mut second, &ticket(&h.host, &alice).await).await;
    assert_eq!(refused.error.unwrap().code, ErrorCode::LimitReached);
    let mut third = connect(&h.path).await;
    assert!(open(&mut third, &ticket(&h.host, &bob).await).await.ok);
    h.host.accounts.add("carol", 1003, &[]);
    h.host.passwords.set("carol", "hunter2");
    let carol = login(&h.host, "carol").await;
    let mut fourth = connect(&h.path).await;
    let refused = open(&mut fourth, &ticket(&h.host, &carol).await).await;
    assert_eq!(refused.error.unwrap().code, ErrorCode::LimitReached);

    // Closing one makes room again.
    let shell = h.shells.recv().await.unwrap();
    shell.exit(Some(0));
    drop(shell);
    exit_frame(&mut first).await;
    let server = h.server.clone();
    until(|| server.open_shells() == 1).await;
    let mut fifth = connect(&h.path).await;
    assert!(open(&mut fifth, &ticket(&h.host, &carol).await).await.ok);
}

#[tokio::test]
async fn a_detached_systemd_run_ends_the_shell_and_stops_its_unit() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();
    // `^]` three times: systemd-run exits 0 and hangs up its terminal,
    // while the unit may run on.
    shell.exit(Some(0));
    let FakeShell {
        terminal,
        terminated,
        ..
    } = shell;
    drop(terminal);
    assert_eq!(
        exit_frame(&mut socket).await,
        ServerControl::Exit {
            status: Some(0),
            reason: ExitReason::Exited
        }
    );
    assert!(terminated.load(Ordering::SeqCst));
    let server = h.server.clone();
    until(|| server.open_shells() == 0).await;
}

#[tokio::test]
async fn a_dashboard_that_stops_reading_does_not_keep_a_slot() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();
    let terminated = Arc::clone(&shell.terminated);
    // The shell writes until everything between it and the dashboard,
    // which reads nothing more, is full.
    let mut terminal = shell.terminal;
    let flood = tokio::spawn(async move {
        let chunk = vec![b'x'; 64 * 1024];
        while terminal.write_all(&chunk).await.is_ok() {}
    });
    let mut stalled = 0;
    while stalled < 3 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        stalled = if flood.is_finished() { 0 } else { stalled + 1 };
    }
    request(&h.host, Some(&token), "session.logout", Value::Null).await;
    let server = h.server.clone();
    tokio::time::timeout(Duration::from_secs(20), async {
        while server.open_shells() != 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the shell kept its slot");
    assert!(terminated.load(Ordering::SeqCst));
    flood.abort();
    drop(socket);
}

#[tokio::test]
async fn the_startup_sweep_stops_leftover_units_but_not_open_shells() {
    let mut h = harness(fast());
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    assert!(open(&mut socket, &ticket).await.ok);
    let shell = h.shells.recv().await.unwrap();
    let systemctl = pty::FakeSystemctl::new(&format!(
        "{}.service loaded active running Tetra web shell of alice\n\
         tetra-shell-1000-0123456789ab.service loaded active running Tetra web shell of alice\n",
        shell.unit
    ));
    h.server.stop_leftover_units_with(&systemctl.path()).await;
    assert_eq!(
        systemctl.calls()[1..],
        ["stop --no-block --no-ask-password -- tetra-shell-1000-0123456789ab.service"]
    );

    // Once the shell is closed its unit is a leftover too.
    shell.exit(Some(0));
    drop(shell);
    exit_frame(&mut socket).await;
    let server = h.server.clone();
    until(|| server.open_shells() == 0).await;
    assert!(h.server.inner.lock().units.is_empty());
}

#[tokio::test]
async fn a_failed_start_is_an_internal_error_and_logged() {
    let h = harness(fast());
    h.spawner.fail();
    let token = login(&h.host, "alice").await;
    let ticket = ticket(&h.host, &token).await;
    let mut socket = connect(&h.path).await;
    let refused = open(&mut socket, &ticket).await;
    assert_eq!(refused.error.unwrap().code, ErrorCode::Internal);
    let entry = h.host.service.audit().recent(1, None).unwrap().remove(0);
    assert_eq!(
        (entry.module.as_str(), entry.action.as_str()),
        ("shell", "open")
    );
    assert!(!entry.ok);
    assert_eq!(h.server.open_shells(), 0);
}

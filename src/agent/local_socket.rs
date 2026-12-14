use std::{
    env,
    fs::{self, Permissions},
    io::{self, ErrorKind},
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, PermissionsExt},
    },
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use socket2::{Domain, Socket, Type};
use std::sync::Arc;

use tokio::net::UnixListener;

use super::{local_protocol::LocalServer, peer::PeerPolicy};

// has to match ListenStream= in systemd/tetra.socket
pub const DEFAULT_SOCKET_PATH: &str = "/run/tetra/tetra.sock";
const LISTEN_FDS_START: i32 = 3;
const SOCKET_MODE: u32 = 0o660;
pub(crate) const MAX_CONNECTIONS: usize = 64;

pub(crate) trait Listener: Sync {
    type Connection;

    fn accept(&self) -> impl Future<Output = io::Result<Self::Connection>> + Send;
}

pub fn listener(path: &Path) -> Result<UnixListener> {
    let count = activated_fd_count(
        env::var("LISTEN_PID").ok().as_deref(),
        env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    )?;
    if count == 0 {
        return bind(path);
    }
    // SAFETY: activated_fd_count checked that systemd passed us exactly one fd
    // (LISTEN_PID matches), and sd_listen_fds(3) puts it at fd 3. this only runs
    // once at startup, so we take ownership exactly once
    let fd = unsafe { OwnedFd::from_raw_fd(LISTEN_FDS_START) };
    let socket = Socket::from(fd);
    ensure!(
        socket.domain()? == Domain::UNIX
            && socket.r#type()? == Type::STREAM
            && socket.is_listener()?,
        "socket-activated descriptor is not a listening Unix stream socket"
    );
    socket.set_nonblocking(true)?;
    // sd_listen_fds(3) would set this. without it every child (systemctl, podman
    // under runuser, ...) inherits the listener and could accept() dashboard
    // connections
    socket.set_cloexec(true)?;
    let listener = UnixListener::from_std(std::os::unix::net::UnixListener::from(OwnedFd::from(
        socket,
    )))?;
    eprintln!("using socket-activated listener for local clients");
    Ok(listener)
}

fn activated_fd_count(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    pid: u32,
) -> Result<usize> {
    let (Some(listen_pid), Some(listen_fds)) = (listen_pid, listen_fds) else {
        return Ok(0);
    };
    // children inherit these, only the named pid owns the fds
    if listen_pid.trim().parse::<u32>().ok() != Some(pid) {
        return Ok(0);
    }
    let count = listen_fds
        .trim()
        .parse::<usize>()
        .context("invalid LISTEN_FDS")?;
    if count > 1 {
        bail!("expected one socket-activated listener, got {count}");
    }
    Ok(count)
}

fn bind(path: &Path) -> Result<UnixListener> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(path)
            .with_context(|| format!("failed to remove stale socket `{}`", path.display()))?,
        Ok(_) => bail!("`{}` exists and is not a socket", path.display()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect `{}`", path.display()));
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create `{}`", parent.display()))?;
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("failed to bind local socket `{}`", path.display()))?;
    fs::set_permissions(path, Permissions::from_mode(SOCKET_MODE))
        .with_context(|| format!("failed to set permissions on `{}`", path.display()))?;
    eprintln!("bound local socket {}", path.display());
    Ok(listener)
}

// running out of fds or memory, or a client bailing mid-handshake, can't
// take the whole daemon (and the remote session) down
pub(crate) fn transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ECONNABORTED
                | libc::EINTR
                | libc::EPROTO
        )
    )
}

impl Listener for UnixListener {
    type Connection = (tokio::net::UnixStream, tokio::net::unix::SocketAddr);

    fn accept(&self) -> impl Future<Output = io::Result<Self::Connection>> + Send {
        Self::accept(self)
    }
}

pub(crate) async fn accept_loop<L, H, F>(label: &str, listener: &L, mut handle: H) -> Result<()>
where
    L: Listener,
    H: FnMut(L::Connection) -> F,
    F: Future<Output = ()> + Send + 'static,
{
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let connection = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) if transient_accept_error(&error) => {
                eprintln!("failed to accept {label}: {error}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
            Err(error) => return Err(error).with_context(|| format!("failed to accept {label}")),
        };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            eprintln!("refusing {label}: {MAX_CONNECTIONS} connections are open");
            continue;
        };
        let session = handle(connection);
        tokio::spawn(async move {
            session.await;
            drop(permit);
        });
    }
}

pub async fn serve(listener: UnixListener, server: LocalServer, peers: PeerPolicy) -> Result<()> {
    accept_loop("a local client", &listener, |(stream, _)| {
        let cred = stream.peer_cred().ok();
        let peer = cred.map_or_else(
            || "unix:unknown".to_owned(),
            |cred| {
                cred.pid().map_or_else(
                    || format!("unix:uid={}", cred.uid()),
                    |pid| format!("unix:uid={},pid={pid}", cred.uid()),
                )
            },
        );
        let server = server.clone();
        let peers = peers.clone();
        async move {
            // getpwnam can block on NSS, so it goes to the blocking pool
            let client = match cred {
                Some(cred) => tokio::task::spawn_blocking(move || peers.classify(cred.uid()))
                    .await
                    .ok()
                    .flatten(),
                None => None,
            };
            server.handle(stream, client, peer).await;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent::{
            local_protocol::{ClientFrame, ServerFrame},
            peer::{PeerMatch, PeerPolicy},
        },
        auth::{api::Request, sessions::ClientKind, testing::TestHost},
    };
    use futures_util::{SinkExt, StreamExt};
    use serde_json::json;
    use std::path::PathBuf;
    use tokio::net::UnixStream;
    use tokio_tungstenite::{WebSocketStream, client_async, tungstenite::Message};

    async fn receive(socket: &mut WebSocketStream<UnixStream>) -> ServerFrame {
        let message = socket.next().await.unwrap().unwrap();
        serde_json::from_str(message.to_text().unwrap()).unwrap()
    }

    fn serve_as(dir: &Path, dashboard: u32) -> (PathBuf, TestHost) {
        let host = TestHost::new(&dir.join("host")).unwrap();
        let path = dir.join("tetra.sock");
        let server = LocalServer {
            auth: host.service.clone(),
            host_fingerprint: "fingerprint".into(),
            shells: crate::agent::shell::ShellServer::new(
                Arc::new(crate::agent::shell::pty::FakeSpawner::new().0),
                crate::agent::shell::ShellLimits::default(),
            ),
        };
        let peers = PeerPolicy {
            dashboard: PeerMatch::Uid(dashboard),
            oobe: PeerMatch::Uid(u32::MAX),
        };
        tokio::spawn(serve(bind(&path).unwrap(), server, peers));
        (path, host)
    }

    fn own_uid() -> u32 {
        nix::unistd::getuid().as_raw()
    }

    #[tokio::test]
    async fn the_dashboard_peer_gets_hello_and_answers() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _host) = serve_as(dir.path(), own_uid());
        let (mut socket, _) =
            client_async("ws://localhost/", UnixStream::connect(&path).await.unwrap())
                .await
                .unwrap();
        let ServerFrame::Hello {
            client,
            setup_required,
            protocol_version,
            ..
        } = receive(&mut socket).await
        else {
            panic!("expected hello")
        };
        assert_eq!(client, ClientKind::Dashboard);
        assert!(setup_required);
        assert_eq!(protocol_version, crate::auth::api::PROTOCOL_VERSION);

        let request = ClientFrame::Request(Request {
            id: "1".into(),
            token: None,
            op: "module.dispatch".into(),
            params: json!({"module": "settings", "action": "get_system"}),
        });
        socket
            .send(Message::Text(
                serde_json::to_string(&request).unwrap().into(),
            ))
            .await
            .unwrap();
        let ServerFrame::Response(response) = receive(&mut socket).await else {
            panic!("expected response")
        };
        assert_eq!(response.id, "1");
        assert!(!response.ok, "module commands need a token");
        socket.close(None).await.unwrap();
    }

    #[tokio::test]
    async fn other_peers_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _host) = serve_as(dir.path(), own_uid().wrapping_add(1));
        let (mut socket, _) =
            client_async("ws://localhost/", UnixStream::connect(&path).await.unwrap())
                .await
                .unwrap();
        assert!(matches!(
            receive(&mut socket).await,
            ServerFrame::Error { .. }
        ));
    }

    #[test]
    fn not_activated_without_environment() {
        assert_eq!(activated_fd_count(None, None, 42).unwrap(), 0);
        assert_eq!(activated_fd_count(Some("42"), None, 42).unwrap(), 0);
    }

    #[test]
    fn ignores_activation_meant_for_another_process() {
        assert_eq!(activated_fd_count(Some("7"), Some("1"), 42).unwrap(), 0);
    }

    #[test]
    fn accepts_one_activated_listener() {
        assert_eq!(activated_fd_count(Some("42"), Some("1"), 42).unwrap(), 1);
        activated_fd_count(Some("42"), Some("2"), 42).unwrap_err();
        activated_fd_count(Some("42"), Some("x"), 42).unwrap_err();
    }

    #[tokio::test]
    async fn bind_replaces_stale_socket_and_restricts_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/tetra.sock");
        drop(bind(&path).unwrap());
        let _listener = bind(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, SOCKET_MODE);
    }

    #[tokio::test]
    async fn bind_refuses_to_replace_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tetra.sock");
        fs::write(&path, "not a socket").unwrap();
        bind(&path).unwrap_err();
    }
}

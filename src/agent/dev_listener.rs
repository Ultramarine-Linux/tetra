/* dev only (the dev-listener feature) so release builds can't listen on the
 * network at all. tcp has no peer credentials, so every connection gets the
 * one client kind from --client and any local process can reach it. that's
 * why it only binds loopback and why it can't ship.
 *
 * browsers let any page open a websocket to loopback and only tag it with an
 * Origin header, so handshakes with an Origin get refused. the dashboard and
 * OOBE backends never send one.
 *
 * no TLS either. plain TLS wouldn't identify the local process and mTLS would
 * need its own client credential setup, so prod uses the unix socket
 */

use std::{io, net::SocketAddr};

use anyhow::{Context, Result, ensure};
use tokio::net::TcpListener;

use super::{
    local_protocol::LocalServer,
    local_socket::{Listener, accept_loop},
};
use crate::auth::sessions::ClientKind;

pub const DEFAULT_LISTEN: &str = "127.0.0.1:7780";

pub async fn bind(listen: SocketAddr) -> Result<TcpListener> {
    ensure_loopback(listen)?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("failed to bind the development listener on {listen}"))?;
    Ok(listener)
}

fn ensure_loopback(listen: SocketAddr) -> Result<()> {
    // to_canonical so ::ffff:127.0.0.1 counts as loopback too
    ensure!(
        listen.ip().to_canonical().is_loopback(),
        "the development listener only binds loopback addresses (127.0.0.0/8 or ::1), not {}",
        listen.ip()
    );
    Ok(())
}

impl Listener for TcpListener {
    type Connection = (tokio::net::TcpStream, SocketAddr);

    fn accept(&self) -> impl Future<Output = io::Result<Self::Connection>> + Send {
        Self::accept(self)
    }
}

pub async fn serve(listener: TcpListener, server: LocalServer, client: ClientKind) -> Result<()> {
    eprintln!(
        "development listener: serving the session protocol on ws://{} as the {client:?} \
         to any local process",
        listener.local_addr()?
    );
    accept_loop("a development client", &listener, |(stream, address)| {
        let server = server.clone();
        async move {
            server
                .handle_refusing_browsers(stream, Some(client), format!("tcp:{address}"))
                .await;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent::local_protocol::{ClientFrame, ServerFrame},
        auth::{
            api::{Request, Response},
            testing::TestHost,
        },
    };
    use futures_util::{SinkExt, StreamExt};
    use serde_json::{Value, json};
    use tokio::net::TcpStream;
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

    type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

    #[tokio::test]
    async fn refuses_non_loopback_addresses() {
        for address in [
            "0.0.0.0:7780",
            "192.0.2.1:7780",
            "[::]:7780",
            "[2001:db8::1]:7780",
        ] {
            ensure_loopback(address.parse().unwrap()).unwrap_err();
        }
        for address in [
            "127.0.0.1:7780",
            "127.1.2.3:7780",
            "[::1]:7780",
            "[::ffff:127.0.0.1]:7780",
        ] {
            ensure_loopback(address.parse().unwrap()).unwrap();
        }
        bind("0.0.0.0:0".parse().unwrap()).await.unwrap_err();
    }

    async fn receive(socket: &mut Socket) -> ServerFrame {
        let message = socket.next().await.unwrap().unwrap();
        serde_json::from_str(message.to_text().unwrap()).unwrap()
    }

    async fn request(
        socket: &mut Socket,
        id: &str,
        token: Option<&str>,
        op: &str,
        params: Value,
    ) -> Response {
        let frame = ClientFrame::Request(Request {
            id: id.into(),
            token: token.map(str::to_owned),
            op: op.into(),
            params,
        });
        let text = serde_json::to_string(&frame).unwrap();
        socket.send(Message::Text(text.into())).await.unwrap();
        let ServerFrame::Response(response) = receive(socket).await else {
            panic!("expected a response to {op}")
        };
        assert_eq!(response.id, id);
        response
    }

    #[tokio::test]
    async fn a_tcp_client_says_hello_and_logs_in() {
        let dir = tempfile::tempdir().unwrap();
        let host = TestHost::new(dir.path()).unwrap();
        host.accounts.add("alice", 1000, &[]);
        host.passwords.set("alice", "hunter2");
        let server = LocalServer {
            auth: host.service.clone(),
            host_fingerprint: "fingerprint".into(),
            shells: crate::agent::shell::ShellServer::system("tetra-shell".into()),
        };
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, server, ClientKind::Oobe));

        let (mut socket, _) = connect_async(format!("ws://{address}/")).await.unwrap();
        let ServerFrame::Hello {
            client,
            host_fingerprint,
            ..
        } = receive(&mut socket).await
        else {
            panic!("expected hello")
        };
        assert_eq!(client, ClientKind::Oobe, "the --client kind applies");
        assert_eq!(host_fingerprint, "fingerprint");

        let wrong = request(
            &mut socket,
            "1",
            None,
            "auth.password",
            json!({"username": "alice", "password": "wrong"}),
        )
        .await;
        assert!(!wrong.ok);

        let login = request(
            &mut socket,
            "2",
            None,
            "auth.password",
            json!({"username": "alice", "password": "hunter2"}),
        )
        .await;
        assert!(login.ok, "{:?}", login.error);
        let result = login.result.unwrap();
        assert_eq!(result["status"], "authenticated", "{result}");
        let token = result["token"].as_str().unwrap();

        let info = request(&mut socket, "3", Some(token), "session.info", json!({})).await;
        assert!(info.ok, "{:?}", info.error);
        assert_eq!(info.result.unwrap()["user"]["username"], "alice");
        socket.close(None).await.unwrap();
    }

    #[tokio::test]
    async fn refuses_handshakes_from_web_pages() {
        use tokio_tungstenite::tungstenite::{Error, client::IntoClientRequest, http::HeaderValue};

        let dir = tempfile::tempdir().unwrap();
        let host = TestHost::new(dir.path()).unwrap();
        let server = LocalServer {
            auth: host.service.clone(),
            host_fingerprint: "fingerprint".into(),
            shells: crate::agent::shell::ShellServer::system("tetra-shell".into()),
        };
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, server, ClientKind::Dashboard));

        let mut browser = format!("ws://{address}/").into_client_request().unwrap();
        browser
            .headers_mut()
            .insert("origin", HeaderValue::from_static("https://example.com"));
        match connect_async(browser).await {
            Err(Error::Http(response)) => assert_eq!(response.status(), 403),
            other => panic!("expected a 403, got {other:?}"),
        }

        let (mut socket, _) = connect_async(format!("ws://{address}/")).await.unwrap();
        let ServerFrame::Hello { .. } = receive(&mut socket).await else {
            panic!("expected hello")
        };
    }
}

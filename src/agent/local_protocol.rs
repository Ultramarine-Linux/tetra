use std::sync::Arc;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Semaphore, mpsc},
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        Message,
        handshake::server::{
            ErrorResponse, Request as HandshakeRequest, Response as HandshakeResponse,
        },
        http::StatusCode,
        protocol::WebSocketConfig,
    },
};

use crate::auth::{
    AuthService,
    api::{ApiError, ErrorCode, PROTOCOL_VERSION, Request, Response},
    sessions::ClientKind,
};

use super::shell::{ShellServer, is_shell_open};

const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

// tungstenite's default is 64 MiB per in-flight request, way too much
pub(crate) fn websocket_config() -> WebSocketConfig {
    let max = usize::try_from(super::tree::MAX_READ).unwrap_or(usize::MAX);
    WebSocketConfig::default()
        .max_message_size(Some(max))
        .max_frame_size(Some(max))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origins {
    Any,
    RefuseBrowsers,
}

impl Origins {
    #[allow(clippy::result_large_err)]
    fn checker(
        self,
    ) -> impl FnOnce(&HandshakeRequest, HandshakeResponse) -> Result<HandshakeResponse, ErrorResponse>
    {
        move |request, response| {
            if self == Self::RefuseBrowsers && request.headers().contains_key("origin") {
                let mut refused = ErrorResponse::new(Some(
                    "browser connections are refused by the development listener".to_owned(),
                ));
                *refused.status_mut() = StatusCode::FORBIDDEN;
                return Err(refused);
            }
            Ok(response)
        }
    }
}

// requests run concurrently so one slow PAM check doesn't hold up everyone
// else on a shared connection
const MAX_IN_FLIGHT: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Hello {
        protocol_version: String,
        client: ClientKind,
        host_fingerprint: String,
        setup_required: bool,
        passkeys_available: bool,
    },
    Response(Response),
    Error {
        error: ApiError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    Request(Request),
}

#[derive(Clone)]
pub struct LocalServer {
    pub auth: AuthService,
    pub host_fingerprint: String,
    pub shells: ShellServer,
}

impl LocalServer {
    pub async fn handle<S>(self, stream: S, client: Option<ClientKind>, peer: String)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.handle_with(stream, client, peer, Origins::Any).await;
    }

    // browsers let any web page open a websocket to anything, so a handshake
    // with an Origin header is a web page and gets refused. the dashboard and
    // OOBE backends don't send one
    pub async fn handle_refusing_browsers<S>(
        self,
        stream: S,
        client: Option<ClientKind>,
        peer: String,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.handle_with(stream, client, peer, Origins::RefuseBrowsers)
            .await;
    }

    async fn handle_with<S>(
        self,
        stream: S,
        client: Option<ClientKind>,
        peer: String,
        origins: Origins,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if let Err(error) = self.run(stream, client, origins).await {
            eprintln!("local peer {peer} closed with error: {error:#}");
        }
    }

    async fn run<S>(self, stream: S, client: Option<ClientKind>, origins: Origins) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let socket = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            accept_hdr_async_with_config(stream, origins.checker(), Some(websocket_config())),
        )
        .await
        .context("WebSocket handshake timed out")?
        .context("WebSocket handshake failed")?;
        let (mut sink, mut source) = socket.split();
        let Some(client) = client else {
            let refused = ServerFrame::Error {
                error: ApiError::new(
                    ErrorCode::Forbidden,
                    "this socket only serves the dashboard and the OOBE",
                ),
            };
            sink.send(text(&refused)?).await?;
            sink.close().await.ok();
            anyhow::bail!("refused a peer that is neither the dashboard nor the OOBE");
        };

        let hello = self.auth.hello().await?;
        sink.send(text(&ServerFrame::Hello {
            protocol_version: PROTOCOL_VERSION.to_owned(),
            client,
            host_fingerprint: self.host_fingerprint.clone(),
            setup_required: hello.setup_required,
            passkeys_available: hello.passkeys_available,
        })?)
        .await?;

        let mut first = None;
        while let Some(message) = source.next().await {
            match message? {
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                Message::Close(_) => break,
                message => {
                    first = Some(message);
                    break;
                }
            }
        }
        let Some(first) = first else {
            sink.close().await.ok();
            return Ok(());
        };
        if let Ok(ClientFrame::Request(request)) = parse(&first)
            && is_shell_open(&request)
        {
            return self
                .shells
                .serve(&self.auth, client, request, sink, source)
                .await;
        }

        let (sender, mut outbox) = mpsc::channel::<ServerFrame>(MAX_IN_FLIGHT);
        let writer = tokio::spawn(async move {
            while let Some(frame) = outbox.recv().await {
                sink.send(text(&frame)?).await?;
            }
            sink.close().await.ok();
            anyhow::Ok(())
        });

        let in_flight = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        let mut next = Some(first);
        loop {
            let message = match next.take() {
                Some(message) => message,
                None => match source.next().await {
                    Some(message) => message?,
                    None => break,
                },
            };
            let frame = match message {
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                message => parse(&message),
            };
            let ClientFrame::Request(request) = match frame {
                Ok(frame) => frame,
                Err(error) => {
                    let error = ApiError::bad_request(format!("invalid frame: {error}"));
                    sender.send(ServerFrame::Error { error }).await.ok();
                    continue;
                }
            };
            let permit = Arc::clone(&in_flight).acquire_owned().await?;
            let auth = self.auth.clone();
            let sender = sender.clone();
            tokio::spawn(async move {
                let response = auth.handle(client, request).await;
                sender.send(ServerFrame::Response(response)).await.ok();
                drop(permit);
            });
        }
        drop(sender);
        writer.await.context("writer task failed")?
    }
}

fn parse(message: &Message) -> serde_json::Result<ClientFrame> {
    match message {
        Message::Text(text) => serde_json::from_str(text),
        Message::Binary(bytes) => serde_json::from_slice(bytes),
        message => serde_json::from_slice(&message.clone().into_data()),
    }
}

pub(crate) fn text(frame: &ServerFrame) -> Result<Message> {
    Ok(Message::Text(serde_json::to_string(frame)?.into()))
}

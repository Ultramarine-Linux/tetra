//! Encoding and decoding the frames the dashboard and agent exchange.

use super::connection::dispatch_with_keepalive;
use super::{Remote, TransportFrame};
use crate::agent::queue::{DispatchQueue, QueueError};
use crate::auth::authz::Principal;
use anyhow::{Context as _, Result, bail};
use futures_util::SinkExt;
use tokio_tungstenite::tungstenite::Message;

impl TransportFrame {
    /// Serialize and send one frame as a text message. We always send text (not
    /// binary) so the frames are easy to inspect in a proxy or log.
    pub(super) async fn send<S>(&self, socket: &mut S) -> Result<()>
    where
        S: SinkExt<Message> + Unpin,
        <S as futures_util::Sink<Message>>::Error: std::error::Error + Send + Sync + 'static,
    {
        let text = serde_json::to_string(&self).context("failed to serialize websocket frame")?;
        socket
            .send(Message::Text(text.into()))
            .await
            .context("failed to send websocket frame")
    }

    /// Dispatch one received frame. `Command` frames are authorized as the
    /// remote controller, go to the backend actor, are recorded in the action
    /// log as remote actions, and the response is sent back as a `Response`
    /// frame; `Ping` is echoed as a `Pong`; anything else (including `Hello`,
    /// `Response`, `Pong`, `Error`) is rejected with an `Error` frame — the
    /// control plane should never send those to an agent.
    pub(super) async fn handle<S>(
        self,
        socket: &mut S,
        queue: &DispatchQueue,
        remote: &Remote,
    ) -> Result<()>
    where
        S: SinkExt<Message> + Unpin,
        <S as futures_util::Sink<Message>>::Error: std::error::Error + Send + Sync + 'static,
    {
        match self {
            Self::Command { command }
                if !Principal::RemoteController.allows(&command.module, &command.action) =>
            {
                Self::Error {
                    error: format!("{}.{} is not allowed", command.module, command.action),
                }
                .send(socket)
                .await?;
            }
            Self::Command { mut command } => {
                // `user` is for transports that authenticated a host user;
                // the controller cannot pick one (or put it in the log).
                command.user = None;
                // The action log only needs the envelope; don't deep-copy a
                // (possibly multi-megabyte) payload for it.
                let payload = std::mem::take(&mut command.payload);
                let logged = command.clone();
                command.payload = payload;
                match dispatch_with_keepalive(socket, queue, command).await? {
                    Ok(response) => {
                        remote.record(&logged, &response);
                        Self::Response { response }.send(socket).await?;
                    }
                    Err(QueueError::Full) => {
                        Self::Error {
                            error: "Tetra command queue is full; retry after backoff".into(),
                        }
                        .send(socket)
                        .await?;
                    }
                    Err(QueueError::Closed) => {
                        Self::Error {
                            error: "Tetra command queue is unavailable".into(),
                        }
                        .send(socket)
                        .await?;
                        bail!("dispatch queue closed")
                    }
                }
            }
            Self::Ping { id, sent_at } => {
                Self::Pong { id, sent_at }.send(socket).await?;
            }
            Self::Hello { .. }
            | Self::Response { .. }
            | Self::Pong { .. }
            | Self::Error { .. }
            | Self::Renew { .. }
            | Self::Renewed { .. }
            | Self::RenewFailed { .. } => {
                Self::Error {
                    error: "unsupported frame from control plane".into(),
                }
                .send(socket)
                .await?;
            }
        }

        Ok(())
    }
}

use super::connection::dispatch_with_keepalive;
use super::{LoggedCommand, Remote, TransportFrame};
use crate::agent::queue::{DispatchQueue, QueueError};
use crate::auth::authz::Principal;
use anyhow::{Context as _, Result, bail};
use futures_util::SinkExt;
use tokio_tungstenite::tungstenite::Message;

impl TransportFrame {
    // always text, not binary, so frames are easy to read in a proxy or log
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

    async fn send_error<S>(socket: &mut S, error: impl Into<String>) -> Result<()>
    where
        S: SinkExt<Message> + Unpin,
        <S as futures_util::Sink<Message>>::Error: std::error::Error + Send + Sync + 'static,
    {
        Self::Error {
            error: error.into(),
        }
        .send(socket)
        .await
    }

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
                let error = format!("{}.{} is not allowed", command.module, command.action);
                Self::send_error(socket, error).await?;
            }
            Self::Command { mut command } => {
                // user is for transports that authenticated a host user. the controller
                // can't pick one (or put it in the log)
                command.user = None;
                let logged = LoggedCommand::of(&command);
                match dispatch_with_keepalive(socket, queue, command).await? {
                    Ok(response) => {
                        remote.record(logged, &response).await;
                        Self::Response { response }.send(socket).await?;
                    }
                    Err(QueueError::Full) => {
                        Self::send_error(
                            socket,
                            "Tetra command queue is full; retry after backoff",
                        )
                        .await?;
                    }
                    Err(QueueError::Closed) => {
                        Self::send_error(socket, "Tetra command queue is unavailable").await?;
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
                Self::send_error(socket, "unsupported frame from control plane").await?;
            }
        }

        Ok(())
    }
}

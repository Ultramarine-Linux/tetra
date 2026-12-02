// one worker runs commands one at a time. conservative for host mutations,
// and we don't assume a read is harmless on every platform

use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};

use super::Dispatcher;
use crate::agent::{AgentCommand, AgentResponse};
use crate::prelude::*;

pub const DEFAULT_QUEUE_CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    Full,
    Closed,
}
impl<T> From<mpsc::error::TrySendError<T>> for QueueError {
    fn from(value: mpsc::error::TrySendError<T>) -> Self {
        match value {
            mpsc::error::TrySendError::Full(_) => Self::Full,
            mpsc::error::TrySendError::Closed(_) => Self::Closed,
        }
    }
}

struct QueuedCommand {
    command: AgentCommand,
    reply: oneshot::Sender<AgentResponse>,
}

#[derive(Clone)]
pub struct DispatchQueue {
    sender: mpsc::Sender<QueuedCommand>,
}

impl DispatchQueue {
    #[must_use]
    pub fn spawn(dispatcher: Dispatcher, capacity: usize) -> Self {
        assert!(capacity > 0, "dispatch queue capacity must be positive");
        let (sender, mut receiver) = mpsc::channel::<QueuedCommand>(capacity);
        let dispatcher = Arc::new(dispatcher);
        tokio::spawn(async move {
            while let Some(QueuedCommand { command, reply }) = receiver.recv().await {
                let id = command.id.clone();
                let dispatcher = Arc::clone(&dispatcher);
                let response = tokio::task::spawn_blocking(move || dispatcher.dispatch(command))
                    .await
                    .unwrap_or_else(|error| {
                        AgentResponse::error(id, format!("dispatch failed: {error}"))
                    });
                // the receiver may have timed out and left. the command already ran, so
                // dropping the response is fine (callers reconcile with command ids)
                _ = reply.send(response);
            }
        });
        Self { sender }
    }

    // never waits for capacity on purpose. network transports need deterministic
    // backpressure, not unbounded waiting futures for a controller that outpaces
    // the host
    pub async fn dispatch(&self, command: AgentCommand) -> Result<AgentResponse, QueueError> {
        let (reply, receiver) = oneshot::channel();
        self.sender.try_send(QueuedCommand { command, reply })?;
        receiver.await.map_err(|_| QueueError::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(id: &str) -> AgentCommand {
        AgentCommand {
            id: id.into(),
            module: "settings".into(),
            action: "get_system".into(),
            payload: Value::Null,
            signature: None,
            user: None,
        }
    }

    #[tokio::test]
    async fn queue_rejects_when_admission_capacity_is_exhausted() {
        let queue = DispatchQueue::spawn(Dispatcher::full(), 1);
        let (reply, _receiver) = oneshot::channel();
        queue
            .sender
            .try_send(QueuedCommand {
                command: command("queued"),
                reply,
            })
            .unwrap();
        let result = queue.dispatch(command("queue-full")).await;
        assert_eq!(result, Err(QueueError::Full));
    }

    #[tokio::test]
    async fn queue_dispatches() {
        let queue = DispatchQueue::spawn(Dispatcher::full(), 1);
        let response = queue.dispatch(command("queue-settings")).await.unwrap();
        assert!(response.ok);
        assert_eq!(response.id, "queue-settings");
    }
}

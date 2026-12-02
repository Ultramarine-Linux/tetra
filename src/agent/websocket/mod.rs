use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

mod connection;
mod frame;
mod renewal;
#[cfg(test)]
mod tests;

pub use connection::run_with_queue;

use renewal::Renewer;

use super::{AgentCommand, AgentResponse, queue::DispatchQueue, transport::TransportConfig};
use crate::auth::audit::AuditLog;

const PROTOCOL_VERSION: &str = "2026-10-18";
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
// without a cap a long partition could push the delay into hours
const MAX_RECONNECT_DELAY: Duration = Duration::from_mins(1);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

// dialing out instead of listening keeps the agent working behind NAT and
// firewalls without port forwarding
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketAgentConfig {
    pub transport: TransportConfig,
    pub host_id: String,
    pub reconnect: bool,
}

// the agent only sends Hello, Response, Pong, Error and Renew. the rest are
// here so frames the control plane echoes back still parse and handle_frame
// can reject them
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum TransportFrame {
    Hello {
        host_id: String,
        agent_version: String,
        protocol_version: String,
        hostname: Option<String>,
        os: String,
        arch: String,
    },
    Command {
        command: AgentCommand,
    },
    Response {
        response: AgentResponse,
    },
    Ping {
        id: Option<String>,
        sent_at: Option<String>,
    },
    Pong {
        id: Option<String>,
        sent_at: Option<String>,
    },
    Error {
        error: String,
    },
    Renew {
        csr: String,
    },
    Renewed {
        client_certificate: String,
    },
    RenewFailed {
        error: String,
    },
}

struct Remote {
    host_id: String,
    audit: AuditLog,
}

// no payload, so a multi-megabyte one doesn't get copied just to be dropped
struct LoggedCommand {
    id: String,
    module: String,
    action: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    Closed,
    // a pending network change probably cut this connection, so redial now
    // instead of after the idle timeout and the controller can confirm before it
    // rolls back
    NetworkChanged,
    Renewed,
}

struct Session {
    renewer: Option<Renewer>,
    queue: DispatchQueue,
    remote: Remote,
}

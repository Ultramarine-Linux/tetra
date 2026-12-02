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

/// Protocol version advertised in the `Hello` frame. Bumped when the wire
/// format changes in a way the control plane must notice; the control plane
/// can refuse or warn on mismatched versions.
const PROTOCOL_VERSION: &str = "2026-10-18";
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
/// Upper bound for reconnect backoff. Without this a long partition could
/// push the delay into hours; capping at 60s keeps the agent responsive to a
/// control-plane restart.
const MAX_RECONNECT_DELAY: Duration = Duration::from_mins(1);
/// How often to ping the control plane, and how long it may stay silent
/// before the session is dropped and redialed.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Upper bound for the TCP, TLS and WebSocket handshakes.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration for the outbound WSS control-plane connection (`agent-connect`).
///
/// This is the production transport: the agent dials out to the control plane,
/// authenticates with mTLS, and exchanges [`TransportFrame`]s. Dialing out
/// (rather than listening) keeps the agent behind NAT/firewalls without port
/// forwarding — the same reason a Tailscale tailnet works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketAgentConfig {
    pub transport: TransportConfig,
    pub host_id: String,
    pub reconnect: bool,
}

/// The wire frame for the WSS control-plane protocol. Tagged with `type` so a
/// single `serde_json` parse dispatches on the frame kind.
///
/// The agent side only ever sends `Hello`, `Response`, `Pong`, `Error` and
/// `Renew`; it receives `Command`, `Ping`, `Renewed` and `RenewFailed`. The
/// other variants appear in this enum
/// so the deserialization round-trips frames the control plane might echo
/// back (and so `handle_frame` can explicitly reject them with an `Error`).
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
    /// Ask the controller to sign a CSR for a fresh key (client certificate
    /// renewal).
    Renew {
        csr: String,
    },
    /// The controller's answer to `Renew`: the signed certificate, leaf first.
    Renewed {
        client_certificate: String,
    },
    /// The controller refused or could not process `Renew`.
    RenewFailed {
        error: String,
    },
}

/// Who is sending commands on an outbound session, for authorization and the
/// action log.
struct Remote {
    host_id: String,
    audit: AuditLog,
}

/// The parts of a remote command the action log keeps. The payload is left
/// out so a (possibly multi-megabyte) one isn't copied just to be dropped.
struct LoggedCommand {
    id: String,
    module: String,
    action: String,
}

/// Why a session ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    /// The control plane closed the connection.
    Closed,
    /// A network change awaits confirmation and has likely cut this
    /// connection; redial now rather than after the idle timeout, so the
    /// controller can confirm (`network.pending`, `network.confirm`) before
    /// the change rolls back.
    NetworkChanged,
    /// A renewed certificate was staged; reconnect with it.
    Renewed,
}

/// One established session.
struct Session {
    renewer: Option<Renewer>,
    queue: DispatchQueue,
    /// Records the controller's actions in the action log.
    remote: Remote,
}

//! Dialing the dashboard, keeping the session alive, and reconnecting.

use super::renewal::{RenewalState, Renewer, open};
use super::{
    CONNECT_TIMEOUT, IDLE_TIMEOUT, KEEPALIVE_INTERVAL, MAX_RECONNECT_DELAY, PROTOCOL_VERSION,
    Remote, Session, SessionEnd, Socket, TransportFrame, WebSocketAgentConfig,
};
use crate::agent::{
    AgentCommand, AgentResponse,
    host::{NETWORK_CHANGED, hostname},
    queue::{DispatchQueue, QueueError},
    transport::{TransportConfig, root_store},
};
use crate::{
    auth::{
        audit::{self, AuditLog, Origin},
        clock::unix_timestamp,
    },
    enrollment::renewal::ClientFiles,
};
use anyhow::{Context as _, Result, ensure};
use futures_util::{SinkExt, StreamExt};
use rand::RngExt;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use std::{
    env,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::time::sleep;
use tokio_tungstenite::{Connector, connect_async_tls_with_config, tungstenite::Message};

impl Remote {
    pub(super) fn record(&self, command: &AgentCommand, response: &AgentResponse) {
        self.audit.record(&audit::Entry {
            at: unix_timestamp(),
            origin: Origin::Remote,
            client: None,
            uid: None,
            username: command.user.clone(),
            host_id: Some(self.host_id.clone()),
            command_id: command.id.clone(),
            module: command.module.clone(),
            action: command.action.clone(),
            ok: response.ok,
            error: response.error.clone(),
            detail: None,
        });
    }
}

/// Connect to the control plane and run sessions until one closes for good.
///
/// Reconnects with backoff when `reconnect` is set. Uses an existing dispatch queue,
/// so the outbound session shares one dispatcher with the local transports,
/// and records remote actions in `audit`.
///
/// The outer loop is the reconnect loop; the inner [`connect_once`] is a single
/// session.
pub async fn run_with_queue(
    config: WebSocketAgentConfig,
    queue: DispatchQueue,
    audit: AuditLog,
) -> Result<()> {
    let url = config.transport.wss_url()?.to_owned();

    let mut attempt = 0_u32;
    let mut renewal = RenewalState::default();

    loop {
        match connect_once(&url, &config, queue.clone(), &audit, &mut renewal).await {
            // Reconnect straight away with the renewed certificate, whether
            // or not `reconnect` is set: the session only ended to swap it.
            Ok(SessionEnd::Renewed) => {
                attempt = 0;
                eprintln!("reconnecting with the renewed client certificate");
                continue;
            }
            Ok(SessionEnd::NetworkChanged) => {
                attempt = 0;
                eprintln!("network change awaits confirmation; reconnecting");
                continue;
            }
            Ok(SessionEnd::Closed) => {
                if !config.reconnect {
                    return Ok(());
                }
                // Reset the backoff counter after a clean session so a brief
                // blip doesn't leave the agent on a long delay forever.
                attempt = 0;
                eprintln!("websocket session closed; reconnecting");
            }
            Err(error) => {
                if !config.reconnect {
                    return Err(error);
                }
                attempt = attempt.saturating_add(1);
                eprintln!("websocket session failed: {error:?}");
            }
        }

        sleep(reconnect_delay(attempt)).await;
    }
}

/// Open one WSS session: send `Hello`, then pump frames until the socket
/// closes or errors, renewing the client certificate when it is due. Returns
/// `Ok` on a clean close so the caller's reconnect loop can re-enter with a
/// fresh backoff.
async fn connect_once(
    url: &str,
    config: &WebSocketAgentConfig,
    queue: DispatchQueue,
    audit: &AuditLog,
    renewal: &mut RenewalState,
) -> Result<SessionEnd> {
    let files = ClientFiles::from_transport(&config.transport);
    let mut socket = open(url, &config.transport, files.as_ref(), renewal).await?;

    TransportFrame::Hello {
        host_id: config.host_id.clone(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION.to_owned(),
        hostname: hostname(),
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
    }
    .send(&mut socket)
    .await?;

    let mut session = Session {
        renewer: files.and_then(|files| Renewer::new(files, &config.host_id)),
        queue,
        remote: Remote {
            host_id: config.host_id.clone(),
            audit: audit.clone(),
        },
    };
    // Without traffic a NAT drop or a silently dead controller would leave
    // `socket.next()` waiting forever; ping, and reconnect after silence.
    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_seen = tokio::time::Instant::now();
    loop {
        let wake = session
            .renewer
            .as_ref()
            .map(|renewer| renewer.wake_at(renewal));
        let event = tokio::select! {
            message = socket.next() => message,
            () = sleep_until(wake) => {
                if let Some(renewer) = &mut session.renewer {
                    renewer.on_timer(&mut socket, renewal).await?;
                }
                continue;
            }
            () = NETWORK_CHANGED.notified() => return Ok(SessionEnd::NetworkChanged),
            _ = keepalive.tick() => {
                ensure!(
                    last_seen.elapsed() < IDLE_TIMEOUT,
                    "control plane silent for {IDLE_TIMEOUT:?}"
                );
                socket.send(Message::Ping(Vec::new().into())).await?;
                continue;
            }
        };
        let Some(message) = event else {
            return Ok(SessionEnd::Closed);
        };
        let end = session.on_message(&mut socket, message).await?;
        // After handling too: commands are dispatched inline.
        last_seen = tokio::time::Instant::now();
        if let Some(end) = end {
            return Ok(end);
        }
    }
}

pub(super) async fn dial(url: &str, transport: &TransportConfig) -> Result<Socket> {
    let connector = tls_connector(transport)?;
    let (socket, response) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        connect_async_tls_with_config(url, None, false, Some(connector)),
    )
    .await
    .with_context(|| format!("timed out connecting to control plane {url}"))?
    .with_context(|| format!("failed to connect to control plane {url}"))?;
    eprintln!(
        "connected to control plane `{url}` with HTTP {}",
        response.status()
    );
    Ok(socket)
}

/// Dispatch `command`, pinging the controller while it runs: a command can
/// take minutes (an image pull on start), and idle timeouts on the controller
/// or a proxy must not drop the session before the response.
pub(super) async fn dispatch_with_keepalive<S>(
    socket: &mut S,
    queue: &DispatchQueue,
    command: AgentCommand,
) -> Result<Result<AgentResponse, QueueError>>
where
    S: SinkExt<Message> + Unpin,
    <S as futures_util::Sink<Message>>::Error: std::error::Error + Send + Sync + 'static,
{
    let mut dispatch = std::pin::pin!(queue.dispatch(command));
    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
    // The first tick would fire at once.
    keepalive.reset();
    loop {
        tokio::select! {
            result = &mut dispatch => return Ok(result),
            _ = keepalive.tick() => socket.send(Message::Ping(Vec::new().into())).await?,
        }
    }
}

/// Sleep until `wake`, or forever when it is `None`.
async fn sleep_until(wake: Option<SystemTime>) {
    match wake {
        Some(wake) => sleep(wake.duration_since(SystemTime::now()).unwrap_or_default()).await,
        None => std::future::pending().await,
    }
}

impl Session {
    /// Handle one message. Returns `Some` when the session should end.
    async fn on_message(
        &mut self,
        socket: &mut Socket,
        message: Result<Message, tokio_tungstenite::tungstenite::Error>,
    ) -> Result<Option<SessionEnd>> {
        let frame: TransportFrame = match message.context("failed to read websocket message")? {
            Message::Text(text) => {
                serde_json::from_str(&text).context("invalid websocket frame JSON")?
            }
            Message::Binary(bytes) => {
                serde_json::from_slice(&bytes).context("invalid websocket frame JSON")?
            }
            // tungstenite answers pings itself.
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => return Ok(None),
            Message::Close(frame) => {
                eprintln!("control plane closed websocket: {frame:?}");
                return Ok(Some(SessionEnd::Closed));
            }
        };
        match (frame, &mut self.renewer) {
            (TransportFrame::Renewed { client_certificate }, Some(renewer)) => {
                if !renewer.on_renewed(&client_certificate) {
                    return Ok(None);
                }
                if let Err(error) = socket.close(None).await {
                    eprintln!("failed to close the session cleanly: {error}");
                }
                Ok(Some(SessionEnd::Renewed))
            }
            (TransportFrame::RenewFailed { error }, Some(renewer)) => {
                renewer.on_failed(&error);
                Ok(None)
            }
            (frame, _) => {
                frame.handle(socket, &self.queue, &self.remote).await?;
                Ok(None)
            }
        }
    }
}

fn tls_connector(config: &TransportConfig) -> Result<Connector> {
    let ca_path = config
        .server_ca_path
        .as_deref()
        .context("missing server CA path for outbound WSS")?;
    let cert_path = config
        .client_cert_path
        .as_deref()
        .context("missing client certificate path for outbound WSS")?;
    let key_path = config
        .client_key_path
        .as_deref()
        .context("missing client key path for outbound WSS")?;

    let ca =
        std::fs::read(ca_path).with_context(|| format!("failed to open server CA `{ca_path}`"))?;
    let roots = root_store(&ca, &format!("server CA `{ca_path}`"))?;

    let certificates = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("failed to open client certificate `{cert_path}`"))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse client certificate")?;
    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("failed to read client key `{key_path}`"))?;
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, key)
        .context("invalid client certificate/private-key pair")?;
    Ok(Connector::Rustls(Arc::new(client)))
}

/// Exponential reconnect backoff with jitter: `2^attempt` seconds, capped at
/// [`MAX_RECONNECT_DELAY`], plus up to 1 second of random jitter to spread out
/// a thundering herd of agents reconnecting after a control-plane restart.
pub(super) fn reconnect_delay(attempt: u32) -> Duration {
    let exponent = attempt.min(6);
    let base = Duration::from_secs(2_u64.saturating_pow(exponent));
    let capped = base.min(MAX_RECONNECT_DELAY);
    let jitter_ms = rand::rng().random_range(0..=1000);
    capped.saturating_add(Duration::from_millis(jitter_ms))
}

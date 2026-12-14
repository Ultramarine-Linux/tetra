use super::renewal::{RenewalState, Renewer, open};
use super::{
    CONNECT_TIMEOUT, IDLE_TIMEOUT, KEEPALIVE_INTERVAL, LoggedCommand, MAX_RECONNECT_DELAY,
    PROTOCOL_VERSION, Remote, Session, SessionEnd, Socket, TransportFrame, WebSocketAgentConfig,
};
use crate::agent::{
    AgentCommand, AgentResponse,
    host::{NETWORK_CHANGED, hostname},
    queue::{DispatchQueue, QueueError},
    transport::{MtlsEndpoint, root_store},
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

impl LoggedCommand {
    pub(super) fn of(command: &AgentCommand) -> Self {
        Self {
            id: command.id.clone(),
            module: command.module.clone(),
            action: command.action.clone(),
        }
    }
}

impl Remote {
    // wait for the log write so entries stay in command order and land before
    // the response goes out
    pub(super) async fn record(&self, command: LoggedCommand, response: &AgentResponse) {
        let entry = audit::Entry {
            at: unix_timestamp(),
            origin: Origin::Remote,
            client: None,
            uid: None,
            username: None,
            host_id: Some(self.host_id.clone()),
            command_id: command.id,
            module: command.module,
            action: command.action,
            ok: response.ok,
            error: response.error.clone(),
            detail: None,
        };
        let audit = self.audit.clone();
        if let Err(error) = tokio::task::spawn_blocking(move || audit.record(&entry)).await {
            eprintln!("failed to write the action log: {error}");
        }
    }
}

pub async fn run_with_queue(
    config: WebSocketAgentConfig,
    queue: DispatchQueue,
    audit: AuditLog,
) -> Result<()> {
    let endpoint = config.transport.endpoint()?;

    let mut attempt = 0_u32;
    let mut renewal = RenewalState::default();

    loop {
        match connect_once(&endpoint, &config, queue.clone(), &audit, &mut renewal).await {
            // reconnect right away with the renewed cert whether or not reconnect is
            // set, the session only ended to swap it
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
                // reset the backoff after a clean session so a brief blip doesn't leave us
                // on a long delay forever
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

async fn connect_once(
    endpoint: &MtlsEndpoint,
    config: &WebSocketAgentConfig,
    queue: DispatchQueue,
    audit: &AuditLog,
    renewal: &mut RenewalState,
) -> Result<SessionEnd> {
    let files = ClientFiles::from_endpoint(endpoint);
    let mut socket = open(endpoint, &files, renewal).await?;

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
        renewer: Renewer::new(files, &config.host_id),
        queue,
        remote: Remote {
            host_id: config.host_id.clone(),
            audit: audit.clone(),
        },
    };
    // without traffic a NAT drop or a dead controller leaves socket.next()
    // waiting forever, so ping and reconnect after silence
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
        // after handling too, since commands get dispatched inline
        last_seen = tokio::time::Instant::now();
        if let Some(end) = end {
            return Ok(end);
        }
    }
}

pub(super) async fn dial(endpoint: &MtlsEndpoint) -> Result<Socket> {
    let url = endpoint.url.as_str();
    let connector = tls_connector(endpoint)?;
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

// ping while it runs. a command can take minutes (an image pull on start)
// and idle timeouts on the controller or a proxy can't drop the session first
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
    // the first tick would fire immediately
    keepalive.reset();
    loop {
        tokio::select! {
            result = &mut dispatch => return Ok(result),
            _ = keepalive.tick() => socket.send(Message::Ping(Vec::new().into())).await?,
        }
    }
}

async fn sleep_until(wake: Option<SystemTime>) {
    match wake {
        Some(wake) => sleep(wake.duration_since(SystemTime::now()).unwrap_or_default()).await,
        None => std::future::pending().await,
    }
}

impl Session {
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
            // tungstenite answers pings itself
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

fn tls_connector(endpoint: &MtlsEndpoint) -> Result<Connector> {
    let ca_path = endpoint.ca.display();
    let ca = std::fs::read(&endpoint.ca)
        .with_context(|| format!("failed to open server CA `{ca_path}`"))?;
    let roots = root_store(&ca, &format!("server CA `{ca_path}`"))?;

    let certificates = CertificateDer::pem_file_iter(&endpoint.cert)
        .with_context(|| {
            format!(
                "failed to open client certificate `{}`",
                endpoint.cert.display()
            )
        })?
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse client certificate")?;
    let key = PrivateKeyDer::from_pem_file(&endpoint.key)
        .with_context(|| format!("failed to read client key `{}`", endpoint.key.display()))?;
    let client = crate::tls::client_config_builder()?
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, key)
        .context("invalid client certificate/private-key pair")?;
    Ok(Connector::Rustls(Arc::new(client)))
}

// the jitter spreads out a herd of agents reconnecting after a control plane
// restart
pub(super) fn reconnect_delay(attempt: u32) -> Duration {
    let exponent = attempt.min(6);
    let base = Duration::from_secs(2_u64.saturating_pow(exponent));
    let capped = base.min(MAX_RECONNECT_DELAY);
    let jitter_ms = rand::rng().random_range(0..=1000);
    capped.saturating_add(Duration::from_millis(jitter_ms))
}

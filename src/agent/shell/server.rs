//! Serving shell sessions: opening, resizing, pumping, and closing them.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::{Bytes, Message};

use crate::agent::local_protocol::{ServerFrame, text};
use crate::auth::AuthService;
use crate::auth::api::{ApiError, ErrorCode, Request, Response, params};
use crate::auth::sessions::{ClientKind, hex};
use crate::auth::shell::ShellGrant;

use super::frames::{ClientControl, ExitReason, OpenParams, ServerControl, WindowSize};
use super::pty::{PtySpawner, Resize, ShellProcess, ShellRequest, SpawnedShell, SystemdRun};
use super::{
    CLOSE_GRACE, EXIT_GRACE, End, Inner, InputEnd, MAX_INPUT_BYTES, OUTBOX, OUTPUT_CHUNK, Open,
    OutputEnd, Pumps, ShellLimits, ShellServer, Slot, pty,
};

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.inner.lock();
        open.units.remove(&self.unit);
        if let Some(count) = open.per_user.get_mut(&self.uid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.per_user.remove(&self.uid);
            }
        }
    }
}

impl Inner {
    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl End {
    const fn because(reason: ExitReason) -> Self {
        Self {
            reason,
            status: None,
        }
    }
}

impl ShellServer {
    #[must_use]
    pub fn new(spawner: Arc<dyn PtySpawner>, limits: ShellLimits) -> Self {
        Self {
            inner: Arc::new(Inner {
                spawner,
                limits,
                open: Mutex::new(Open::default()),
            }),
        }
    }

    /// Shells through `systemd-run --pty` with the PAM service
    /// `pam_service`, under the default limits.
    #[must_use]
    pub fn system(pam_service: String) -> Self {
        Self::new(
            Arc::new(SystemdRun::new(pam_service)),
            ShellLimits::default(),
        )
    }

    /// Shells open right now.
    #[must_use]
    pub fn open_shells(&self) -> usize {
        self.inner.lock().per_user.values().sum()
    }

    /// Stop the web shell units a previous run of Tetra left behind (it
    /// crashed or was restarted), leaving this run's own shells alone.
    /// Best-effort and logged; see [`pty::stop_leftover_units`]. For
    /// startup.
    pub async fn stop_leftover_units(&self) {
        self.stop_leftover_units_with(pty::SYSTEMCTL.as_ref()).await;
    }

    pub(super) async fn stop_leftover_units_with(&self, systemctl: &std::path::Path) {
        pty::stop_leftover_units(systemctl, |unit| self.inner.lock().units.contains(unit)).await;
    }

    /// Take a slot for a shell of `uid` in `unit` (without `.service`).
    fn acquire(&self, uid: u32, unit: &str) -> Result<Slot, ApiError> {
        let limits = self.inner.limits;
        let mut open = self.inner.lock();
        let total: usize = open.per_user.values().sum();
        let mine = open.per_user.get(&uid).copied().unwrap_or_default();
        if mine >= limits.per_user {
            return Err(ApiError::new(
                ErrorCode::LimitReached,
                format!(
                    "you already have {} shells open; close one first",
                    limits.per_user
                ),
            ));
        }
        if total >= limits.total {
            return Err(ApiError::new(
                ErrorCode::LimitReached,
                "too many shells are open on this server; try again later",
            ));
        }
        open.per_user.insert(uid, mine.saturating_add(1));
        // Before the unit exists, so the startup sweep never sees it as a
        // leftover.
        let unit = format!("{unit}.service");
        open.units.insert(unit.clone());
        drop(open);
        Ok(Slot {
            inner: Arc::clone(&self.inner),
            uid,
            unit,
        })
    }

    /// Serve `request` (a `shell.open`, the connection's first request)
    /// from `client`: answer it, then run the shell on this connection until
    /// it ends.
    ///
    /// # Errors
    /// Fails only when the connection breaks before the answer is sent.
    pub(crate) async fn serve<S>(
        &self,
        auth: &AuthService,
        client: ClientKind,
        request: Request,
        mut sink: SplitSink<WebSocketStream<S>, Message>,
        source: SplitStream<WebSocketStream<S>>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Redeeming reads the session and user stores, and starting the shell
        // runs systemd-run: both block, so keep them off the async workers.
        let opened = {
            let (this, auth, request) = (self.clone(), auth.clone(), request.clone());
            tokio::task::spawn_blocking(move || this.open(&auth, client, &request))
                .await
                .unwrap_or_else(|error| Err(anyhow::anyhow!(error).into()))
        };
        let (grant, slot, shell, unit, size) = match opened {
            Ok(opened) => opened,
            Err(error) => {
                let response = Response::new(request.id, Err(error));
                sink.send(text(&ServerFrame::Response(response))?).await?;
                sink.close().await.ok();
                return Ok(());
            }
        };
        let result = json!({
            "uid": grant.uid,
            "username": grant.username,
            "unit": format!("{unit}.service"),
            "cols": size.cols,
            "rows": size.rows,
            "idle_timeout": self.inner.limits.idle_timeout.as_secs(),
            "max_lifetime": self.inner.limits.max_lifetime.as_secs(),
        });
        let answered = sink
            .send(text(&ServerFrame::Response(Response::new(
                request.id.clone(),
                Ok(result),
            )))?)
            .await;
        let end = if answered.is_ok() {
            self.run(auth, &grant, shell, sink, source).await
        } else {
            let mut process = shell.process;
            process.terminate().await;
            End::because(ExitReason::ClientClosed)
        };
        let status = end
            .status
            .map_or_default(|status| format!("; status {status}"));
        let detail = format!("unit {unit}.service; {:?}{status}", end.reason);
        let auth = auth.clone();
        tokio::task::spawn_blocking(move || {
            auth.record_shell(&grant, &request.id, "close", Ok(()), Some(detail));
        })
        .await
        .ok();
        // Only now does the shell stop counting: once a caller sees it gone,
        // its close is in the action log.
        drop(slot);
        Ok(())
    }

    /// Redeem the ticket, take a slot and start the shell.
    fn open(
        &self,
        auth: &AuthService,
        client: ClientKind,
        request: &Request,
    ) -> Result<(ShellGrant, Slot, SpawnedShell, String, WindowSize), ApiError> {
        let params: OpenParams = params(&request.params)?;
        let size = WindowSize::new(params.cols, params.rows).map_err(ApiError::bad_request)?;
        let grant = auth.redeem_shell_ticket(client, &params.ticket)?;
        let unit = unit_name(grant.uid);
        let slot = self.acquire(grant.uid, &unit)?;
        let spawned = self.inner.spawner.spawn(&ShellRequest {
            grant: &grant,
            unit: &unit,
            size,
        });
        let detail = Some(format!("unit {unit}.service"));
        match spawned {
            Ok(shell) => {
                eprintln!("opened web shell {unit} for `{}`", grant.username);
                auth.record_shell(&grant, &request.id, "open", Ok(()), detail);
                Ok((grant, slot, shell, unit, size))
            }
            Err(error) => {
                eprintln!(
                    "failed to start a web shell for `{}`: {error:#}",
                    grant.username
                );
                auth.record_shell(
                    &grant,
                    &request.id,
                    "open",
                    Err("the shell could not be started"),
                    detail,
                );
                Err(ApiError::new(
                    ErrorCode::Internal,
                    "the shell could not be started; see the Tetra journal",
                ))
            }
        }
    }

    /// Pump bytes between the connection and the shell until it ends, then
    /// stop the shell and tell the dashboard why.
    async fn run<S>(
        &self,
        auth: &AuthService,
        grant: &ShellGrant,
        shell: SpawnedShell,
        mut sink: SplitSink<WebSocketStream<S>, Message>,
        source: SplitStream<WebSocketStream<S>>,
    ) -> End
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let SpawnedShell {
            io,
            resizer,
            mut process,
        } = shell;
        let (pty_read, pty_write) = tokio::io::split(io);
        let (outbox, mut outgoing) = mpsc::channel::<Message>(OUTBOX);
        let mut writer = tokio::spawn(async move {
            while let Some(message) = outgoing.recv().await {
                if sink.send(message).await.is_err() {
                    break;
                }
            }
            sink.close().await.ok();
        });
        let typed = Arc::new(AtomicBool::new(false));
        let mut pumps = Pumps {
            input: tokio::spawn(pump_input(source, pty_write, resizer, Arc::clone(&typed))),
            output: tokio::spawn(pump_output(pty_read, outbox.clone())),
            input_done: false,
            output_done: false,
            typed,
        };
        let end = self
            .supervise(auth, grant, &mut pumps, process.as_mut())
            .await;
        stop(&mut pumps.input, pumps.input_done).await;
        process.terminate().await;
        if !pumps.output_done
            && tokio::time::timeout(EXIT_GRACE, &mut pumps.output)
                .await
                .is_err()
        {
            stop(&mut pumps.output, false).await;
        }
        // The exit frame waits behind queued output, and both behind a
        // dashboard that may have stopped reading: bound the whole, so the
        // shell's slot is always given back.
        let exit = if end.reason == ExitReason::ClientClosed {
            None
        } else {
            serde_json::to_string(&ServerControl::Exit {
                status: end.status,
                reason: end.reason,
            })
            .ok()
        };
        let close = async {
            if let Some(frame) = exit {
                outbox.send(Message::Text(frame.into())).await.ok();
            }
            drop(outbox);
            (&mut writer).await.ok();
        };
        if tokio::time::timeout(CLOSE_GRACE, close).await.is_err() {
            // The dashboard stopped reading; drop the connection.
            stop(&mut writer, false).await;
        }
        eprintln!(
            "closed the web shell of `{}` ({:?})",
            grant.username, end.reason
        );
        end
    }

    /// Wait until the shell exits, the connection closes, the session ends or
    /// the shell has been idle too long.
    async fn supervise(
        &self,
        auth: &AuthService,
        grant: &ShellGrant,
        pumps: &mut Pumps,
        process: &mut dyn ShellProcess,
    ) -> End {
        let limits = self.inner.limits;
        let mut ticker = tokio::time::interval(limits.check_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is immediate.
        ticker.tick().await;
        let started = Instant::now();
        let mut last_input = started;
        loop {
            tokio::select! {
                ended = &mut pumps.input, if !pumps.input_done => {
                    pumps.input_done = true;
                    match ended {
                        // The shell is exiting; the other branches see it.
                        Ok(InputEnd::TerminalClosed) => {}
                        Ok(InputEnd::TooLarge) => return End::because(ExitReason::ProtocolError),
                        Ok(InputEnd::Closed) | Err(_) => return End::because(ExitReason::ClientClosed),
                    }
                }
                ended = &mut pumps.output, if !pumps.output_done => {
                    pumps.output_done = true;
                    if !matches!(ended, Ok(OutputEnd::HungUp)) {
                        return End::because(ExitReason::ClientClosed);
                    }
                    // The terminal hung up: the shell is exiting.
                    let status = tokio::time::timeout(EXIT_GRACE, process.wait()).await;
                    return End {
                        reason: ExitReason::Exited,
                        status: status.ok().and_then(Result::ok).flatten(),
                    };
                }
                status = process.wait() => {
                    // Let what it wrote last reach the dashboard.
                    if !pumps.output_done
                        && tokio::time::timeout(EXIT_GRACE, &mut pumps.output).await.is_ok()
                    {
                        pumps.output_done = true;
                    }
                    return End { reason: ExitReason::Exited, status: status.ok().flatten() };
                }
                _ = ticker.tick() => {
                    let touch = pumps.typed.swap(false, Ordering::Relaxed);
                    if touch {
                        last_input = Instant::now();
                    }
                    let checked = {
                        let (auth, grant) = (auth.clone(), grant.clone());
                        tokio::task::spawn_blocking(move || auth.check_shell_session(&grant, touch))
                            .await
                            .unwrap_or_else(|error| Err(anyhow::anyhow!(error).into()))
                    };
                    if let Err(error) = checked {
                        eprintln!(
                            "ending the web shell of `{}`: {}",
                            grant.username, error.message
                        );
                        return End::because(ExitReason::SessionEnded);
                    }
                    if last_input.elapsed() >= limits.idle_timeout {
                        return End::because(ExitReason::IdleTimeout);
                    }
                    if started.elapsed() >= limits.max_lifetime {
                        return End::because(ExitReason::MaxLifetime);
                    }
                }
            }
        }
    }
}

/// Abort `task` (unless it already finished) and wait until it is gone, so
/// the PTY descriptors it holds are closed.
async fn stop<T>(task: &mut JoinHandle<T>, finished: bool) {
    if !finished {
        task.abort();
        task.await.ok();
    }
}

/// Dashboard to shell: input bytes and resizes.
async fn pump_input<S, W>(
    mut source: SplitStream<WebSocketStream<S>>,
    mut terminal: W,
    resizer: Box<dyn Resize>,
    typed: Arc<AtomicBool>,
) -> InputEnd
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some(message) = source.next().await {
        match message {
            Ok(Message::Binary(bytes)) => {
                if bytes.len() > MAX_INPUT_BYTES {
                    return InputEnd::TooLarge;
                }
                typed.store(true, Ordering::Relaxed);
                if terminal.write_all(&bytes).await.is_err() {
                    return InputEnd::TerminalClosed;
                }
            }
            Ok(Message::Text(frame)) => {
                if let Some(ClientControl::Resize { cols, rows }) = ClientControl::parse(&frame) {
                    typed.store(true, Ordering::Relaxed);
                    resizer.resize(WindowSize { cols, rows }).ok();
                }
            }
            Ok(Message::Close(_)) | Err(_) => return InputEnd::Closed,
            Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
        }
    }
    InputEnd::Closed
}

/// Shell to dashboard: output bytes, until the terminal hangs up.
async fn pump_output<R: AsyncRead + Unpin>(
    mut terminal: R,
    outbox: mpsc::Sender<Message>,
) -> OutputEnd {
    let mut buffer = vec![0_u8; OUTPUT_CHUNK];
    loop {
        let read = match terminal.read(&mut buffer).await {
            Ok(0) | Err(_) => return OutputEnd::HungUp,
            Ok(read) => read,
        };
        let chunk = Bytes::copy_from_slice(buffer.get(..read).unwrap_or_default());
        if outbox.send(Message::Binary(chunk)).await.is_err() {
            return OutputEnd::ClientGone;
        }
    }
}

/// A fresh transient unit name for a shell of `uid`.
fn unit_name(uid: u32) -> String {
    let mut random = [0_u8; 6];
    rand::fill(&mut random);
    format!("{}{uid}-{}", pty::UNIT_PREFIX, hex(&random))
}

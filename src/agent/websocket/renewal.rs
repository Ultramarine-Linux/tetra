use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};

use super::connection::dial;
use super::{Socket, TransportFrame};
use crate::{
    agent::transport::MtlsEndpoint,
    enrollment::renewal::{self, ClientFiles, Lifetime},
};

const RENEWAL_RESPONSE_TIMEOUT: Duration = Duration::from_mins(5);

#[derive(Debug, Default)]
pub(super) struct RenewalState {
    // set when an attempt starts so a failed one doesn't retry on every
    // reconnect, cleared once a renewed cert is in use
    retry_at: Option<SystemTime>,
}

// the staged pair only replaces the current one once the controller accepts
// it. if it's refused but the current one still works the staged pair gets
// dropped. if neither connects we keep it, the controller might just be
// unreachable
pub(super) async fn open(
    endpoint: &MtlsEndpoint,
    files: &ClientFiles,
    renewal: &mut RenewalState,
) -> Result<Socket> {
    files.recover()?;
    if !files.is_staged() {
        return dial(endpoint).await;
    }
    match dial(&files.staged_endpoint(endpoint)).await {
        Ok(socket) => {
            files.promote()?;
            renewal.retry_at = None;
            eprintln!("renewed client certificate accepted; replaced the old certificate");
            Ok(socket)
        }
        Err(error) => {
            eprintln!(
                "renewed client certificate did not work: {error:?}; trying the current certificate"
            );
            let socket = dial(endpoint).await?;
            files.discard()?;
            eprintln!("discarded the renewed client certificate; keeping the current one");
            Ok(socket)
        }
    }
}

pub(super) struct Renewer {
    files: ClientFiles,
    lifetime: Lifetime,
    common_name: String,
    pending: Option<(renewal::Request, SystemTime)>,
}

impl Renewer {
    pub(super) fn new(files: ClientFiles, common_name: &str) -> Option<Self> {
        let lifetime = Lifetime::read(&files.certificate)
            .inspect_err(|error| {
                eprintln!("{error:#}; client certificate renewal disabled for this session");
            })
            .ok()?;
        Some(Self {
            files,
            lifetime,
            common_name: common_name.to_owned(),
            pending: None,
        })
    }

    pub(super) fn wake_at(&self, state: &RenewalState) -> SystemTime {
        if let Some((_, deadline)) = &self.pending {
            return *deadline;
        }
        let due = self.lifetime.renew_at();
        state.retry_at.map_or(due, |retry_at| due.max(retry_at))
    }

    pub(super) async fn on_timer(
        &mut self,
        socket: &mut Socket,
        state: &mut RenewalState,
    ) -> Result<()> {
        if self.pending.take().is_some() {
            eprintln!("the control plane did not answer the certificate renewal request");
            return Ok(());
        }
        let now = SystemTime::now();
        state.retry_at = now.checked_add(self.lifetime.retry_delay(now));
        let request = match renewal::Request::new(&self.common_name) {
            Ok(request) => request,
            Err(error) => {
                eprintln!("failed to start client certificate renewal: {error:#}");
                return Ok(());
            }
        };
        eprintln!("client certificate renewal is due; sending a new CSR to the control plane");
        TransportFrame::Renew {
            csr: request.csr.clone(),
        }
        .send(socket)
        .await?;
        let deadline = now
            .checked_add(RENEWAL_RESPONSE_TIMEOUT)
            .context("renewal deadline is outside the supported time range")?;
        self.pending = Some((request, deadline));
        Ok(())
    }

    pub(super) fn on_renewed(&mut self, certificate: &str) -> bool {
        let Some((request, _)) = self.pending.take() else {
            eprintln!("ignoring a renewed certificate that was not requested");
            return false;
        };
        match request.stage(&self.files, certificate) {
            Ok(()) => true,
            Err(error) => {
                eprintln!("client certificate renewal failed: {error:#}; keeping the current one");
                false
            }
        }
    }

    pub(super) fn on_failed(&mut self, error: &str) {
        if self.pending.take().is_some() {
            eprintln!(
                "the control plane refused to renew the client certificate: {error}; keeping the current one"
            );
        } else {
            eprintln!("ignoring an unexpected renew_failed frame: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_waits_for_a_failed_attempt_to_cool_down() {
        let root = tempfile::tempdir().unwrap();
        let certificate = root.path().join("client.crt");
        let key = rcgen::KeyPair::generate().unwrap();
        std::fs::write(
            &certificate,
            rcgen::CertificateParams::default()
                .self_signed(&key)
                .unwrap()
                .pem(),
        )
        .unwrap();
        let renewer = Renewer::new(
            ClientFiles {
                certificate,
                key: root.path().join("client.key"),
            },
            "host-01",
        )
        .unwrap();
        let due = renewer.lifetime.renew_at();

        let mut state = RenewalState::default();
        assert_eq!(renewer.wake_at(&state), due);
        let later = due.checked_add(Duration::from_secs(60)).unwrap();
        state.retry_at = Some(later);
        assert_eq!(renewer.wake_at(&state), later);
        state.retry_at = due.checked_sub(Duration::from_secs(60));
        assert_eq!(renewer.wake_at(&state), due);
    }
}

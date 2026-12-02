use std::path::PathBuf;

use anyhow::{Context as _, Result, ensure};
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use serde::{Deserialize, Serialize};

/// Connection parameters the `agent-connect` subcommand loads from a JSON
/// config file.
///
/// `control_plane_url` must be `wss://`; the TLS paths configure mTLS to the
/// control plane. Turn it into an [`MtlsEndpoint`] with
/// [`TransportConfig::endpoint`] before dialing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TransportConfig {
    /// The control-plane URL, which selects the transport kind and endpoint.
    pub control_plane_url: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_path: Option<PathBuf>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_path: Option<PathBuf>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ca_path: Option<PathBuf>,
}

/// A validated outbound control-plane endpoint: a `wss://` URL and the mTLS
/// material to present and verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtlsEndpoint {
    pub url: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
}

impl TransportConfig {
    /// The validated endpoint this config describes.
    ///
    /// # Errors
    /// Fails for any scheme but `wss://` (`ws://` is development-only and not
    /// accepted here) or when a TLS path is missing.
    pub fn endpoint(&self) -> Result<MtlsEndpoint> {
        let url = self.control_plane_url.as_str();
        ensure!(
            url.starts_with("wss://"),
            "outbound control-plane transport requires a wss:// URL, got `{url}`"
        );
        let (Some(cert), Some(key), Some(ca)) = (
            &self.client_cert_path,
            &self.client_key_path,
            &self.server_ca_path,
        ) else {
            anyhow::bail!(
                "wss control-plane transport requires client_cert_path, client_key_path, and server_ca_path"
            );
        };
        Ok(MtlsEndpoint {
            url: url.to_owned(),
            cert: cert.clone(),
            key: key.clone(),
            ca: ca.clone(),
        })
    }
}

/// A root store of the CA certificates in `pem`, which `what` names in
/// errors.
///
/// # Errors
/// Fails when `pem` does not parse or holds no certificates.
pub(crate) fn root_store(pem: &[u8], what: &str) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        roots
            .add(certificate.with_context(|| format!("failed to parse {what}"))?)
            .with_context(|| format!("failed to add {what}"))?;
    }
    ensure!(!roots.is_empty(), "{what} contains no certificates");
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(url: &str) -> TransportConfig {
        TransportConfig {
            control_plane_url: url.into(),
            client_cert_path: Some("client.crt".into()),
            client_key_path: Some("client.key".into()),
            server_ca_path: Some("ca.crt".into()),
        }
    }

    #[test]
    fn accepts_only_complete_wss_configurations() {
        let url = "wss://dashboard.example.com/tetra/agent";
        assert_eq!(
            config(url).endpoint().unwrap(),
            MtlsEndpoint {
                url: url.into(),
                cert: "client.crt".into(),
                key: "client.key".into(),
                ca: "ca.crt".into(),
            }
        );
        for url in ["ws://127.0.0.1:7780", "tcp://host:2048", "https://x"] {
            config(url).endpoint().unwrap_err();
        }
        let incomplete = TransportConfig {
            control_plane_url: url.into(),
            ..Default::default()
        };
        incomplete.endpoint().unwrap_err();
    }
}

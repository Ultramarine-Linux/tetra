use std::sync::Arc;

use anyhow::{Context as _, Result};
use rustls::{
    ClientConfig, ConfigBuilder, WantsVerifier,
    crypto::{CryptoProvider, aws_lc_rs},
    version::TLS13,
};

/* only hybrid ML-KEM groups, so a controller that can't do post-quantum key
 * exchange fails the handshake instead of quietly falling back to plain X25519
 *
 * these are TLS 1.3 only, which is why the client configs pin TLS 1.3 too
 */
#[must_use]
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::SECP256R1MLKEM768,
        ],
        ..aws_lc_rs::default_provider()
    }
}

// reqwest is built without its own crypto provider and uses the process default
pub fn install_default_provider() {
    provider().install_default().ok();
}

pub fn client_config_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13])
        .context("failed to configure TLS")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };

    fn handshake(
        server_kx: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> Result<NamedGroup> {
        let key = rcgen::KeyPair::generate()?;
        let cert =
            rcgen::CertificateParams::new(vec!["kermo.test".to_owned()])?.self_signed(&key)?;
        let server_provider = CryptoProvider {
            kx_groups: server_kx,
            ..aws_lc_rs::default_provider()
        };
        let server = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )?;
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone())?;
        let client = client_config_builder()?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut client =
            ClientConnection::new(Arc::new(client), ServerName::try_from("kermo.test")?)?;
        let mut server = ServerConnection::new(Arc::new(server))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut buffer = Vec::new();
            client.write_tls(&mut buffer)?;
            server.read_tls(&mut buffer.as_slice())?;
            server.process_new_packets()?;
            buffer.clear();
            server.write_tls(&mut buffer)?;
            client.read_tls(&mut buffer.as_slice())?;
            client.process_new_packets()?;
        }
        client
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name)
            .context("no key exchange group negotiated")
    }

    #[test]
    fn negotiates_hybrid_ml_kem() {
        let group = handshake(aws_lc_rs::default_provider().kx_groups).unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn refuses_classical_only_servers() {
        handshake(vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
        ])
        .unwrap_err();
    }
}

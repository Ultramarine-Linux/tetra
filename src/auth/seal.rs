use std::process::Command;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    Key, KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

use sha2::{Digest, Sha256};

use crate::prelude::*;

use super::store;

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
// the sealed blob only decrypts under this same name
const CREDENTIAL_NAME: &str = "tetra-auth-store";

pub trait Sealer: Send + Sync {
    fn seal(&self, name: &str, plaintext: &[u8]) -> Result<Vec<u8>>;
    fn unseal(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemdCreds;

impl SystemdCreds {
    fn run(args: &[String], input: &[u8]) -> Result<Vec<u8>> {
        // the write error is checked after the status on purpose. EPIPE from an early
        // exit is less useful than stderr
        let (output, written) = crate::agent::host_command::output_with_timeout(
            Command::new("systemd-creds").args(args),
            Some(input),
        )
        .context("failed to run systemd-creds")?;
        ensure!(
            output.status.success(),
            "systemd-creds {} failed: {}",
            args.first().map_or("", String::as_str),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        written.context("failed to write to systemd-creds")?;
        Ok(output.stdout)
    }
}

impl Sealer for SystemdCreds {
    fn seal(&self, name: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        Self::run(
            &[
                "encrypt".into(),
                format!("--name={name}"),
                "--with-key=auto".into(),
                // no PCR binding so firmware or Secure Boot updates can't brick logins
                "--tpm2-pcrs=".into(),
                "-".into(),
                "-".into(),
            ],
            plaintext,
        )
    }

    fn unseal(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        Self::run(
            &[
                "decrypt".into(),
                format!("--name={name}"),
                "-".into(),
                "-".into(),
            ],
            sealed,
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub nonce: String,
    pub ciphertext: String,
    #[serde(flatten)]
    pub extra: store::Extra,
}

pub struct StoreKey {
    cipher: XChaCha20Poly1305,
    // derived from the store key and never used for encryption
    hash_key: [u8; 32],
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

impl StoreKey {
    // a key that fails to unseal is an error and never gets replaced
    // automatically. `tetra auth reset-2fa` is the way out
    pub fn load_or_create(path: &Path, sealer: &dyn Sealer) -> Result<Self> {
        let key = if let Some(blob) = store::read_optional(path)? {
            let key = sealer
                .unseal(CREDENTIAL_NAME, &blob)
                .with_context(|| format!("failed to unseal `{}`", path.display()))?;
            ensure!(key.len() == KEY_BYTES, "store key has the wrong length");
            key
        } else {
            let mut key = vec![0_u8; KEY_BYTES];
            rand::fill(&mut key[..]);
            let blob = sealer.seal(CREDENTIAL_NAME, &key)?;
            store::write_bytes(path, &blob, 0o600)?;
            key
        };
        let hash_key = Sha256::new()
            .chain_update(b"tetra store key: keyed hash\0")
            .chain_update(&key)
            .finalize()
            .into();
        Ok(Self {
            cipher: XChaCha20Poly1305::new(&Key::try_from(key.as_slice())?),
            hash_key,
        })
    }

    #[must_use]
    pub fn keyed_hash(&self, purpose: &str, input: &[u8]) -> Vec<u8> {
        Sha256::new()
            .chain_update(self.hash_key)
            .chain_update(purpose.as_bytes())
            .chain_update([0])
            .chain_update(input)
            .finalize()
            .to_vec()
    }

    // `purpose` goes in the AD so a ciphertext copied into another record won't
    // decrypt
    pub fn encrypt(&self, purpose: &str, plaintext: &[u8]) -> Result<Sealed> {
        let mut nonce = [0_u8; NONCE_BYTES];
        rand::fill(&mut nonce);
        let ciphertext = self
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: purpose.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("failed to encrypt {purpose}"))?;
        Ok(Sealed {
            nonce: STANDARD.encode(nonce),
            ciphertext: STANDARD.encode(ciphertext),
            extra: store::Extra::new(),
        })
    }

    pub fn decrypt(&self, purpose: &str, sealed: &Sealed) -> Result<Vec<u8>> {
        let nonce = STANDARD.decode(&sealed.nonce).context("invalid nonce")?;
        let nonce = XNonce::try_from(nonce.as_slice()).context("invalid nonce length")?;
        let ciphertext = STANDARD
            .decode(&sealed.ciphertext)
            .context("invalid ciphertext")?;
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: purpose.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("failed to decrypt {purpose}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::testing::FakeSealer;

    #[test]
    fn creates_then_reloads_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store-key.cred");
        let first = StoreKey::load_or_create(&path, &FakeSealer).unwrap();
        let sealed = first.encrypt("totp:1000", b"secret").unwrap();
        let second = StoreKey::load_or_create(&path, &FakeSealer).unwrap();
        assert_eq!(second.decrypt("totp:1000", &sealed).unwrap(), b"secret");
    }

    #[test]
    fn purpose_is_bound_to_the_ciphertext() {
        let dir = tempfile::tempdir().unwrap();
        let key = StoreKey::load_or_create(&dir.path().join("key"), &FakeSealer).unwrap();
        let sealed = key.encrypt("totp:1000", b"secret").unwrap();
        key.decrypt("totp:1001", &sealed).unwrap_err();
    }

    #[test]
    fn a_key_that_fails_to_unseal_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"not sealed by this host").unwrap();
        StoreKey::load_or_create(&path, &FakeSealer).unwrap_err();
        assert_eq!(fs::read(&path).unwrap(), b"not sealed by this host");
    }
}

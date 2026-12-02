use crate::prelude::*;

use super::{seal::Sealer, store};

pub const DNS_CREDENTIALS: &str = "tetra-dns-credentials";
pub const CLOUDFLARED_TOKEN: &str = "tetra-cloudflared-token";

#[derive(Debug, Clone)]
pub struct SecretStore {
    dir: PathBuf,
}

impl SecretStore {
    #[must_use]
    pub const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn path(&self, name: &str) -> Result<PathBuf> {
        ensure!(
            !name.is_empty()
                && name.len() <= 64
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "invalid credential name `{name}`"
        );
        Ok(self.dir.join(format!("{name}.cred")))
    }

    // these are plain encrypted systemd credentials, so a unit can load one with
    // `LoadCredentialEncrypted=<name>:<path>` and the value never hits disk in
    // the clear
    pub fn put(&self, sealer: &dyn Sealer, name: &str, value: &[u8]) -> Result<PathBuf> {
        let path = self.path(name)?;
        let blob = sealer
            .seal(name, value)
            .with_context(|| format!("failed to seal {name}"))?;
        store::write_bytes(&path, &blob, 0o600)?;
        Ok(path)
    }

    pub fn get(&self, sealer: &dyn Sealer, name: &str) -> Result<Option<Vec<u8>>> {
        let path = self.path(name)?;
        let Some(blob) = store::read_optional(&path)? else {
            return Ok(None);
        };
        sealer
            .unseal(name, &blob)
            .with_context(|| format!("failed to unseal `{}`", path.display()))
            .map(Some)
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        store::remove(&self.path(name)?)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::auth::testing::FakeSealer;

    #[test]
    fn values_are_sealed_private_and_removable() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = SecretStore::new(dir.path().join("secrets"));
        let path = secrets
            .put(&FakeSealer, CLOUDFLARED_TOKEN, b"token-value")
            .unwrap();
        assert_eq!(
            path,
            dir.path().join("secrets/tetra-cloudflared-token.cred")
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            secrets
                .get(&FakeSealer, CLOUDFLARED_TOKEN)
                .unwrap()
                .unwrap(),
            b"token-value"
        );
        fs::copy(&path, secrets.path(DNS_CREDENTIALS).unwrap()).unwrap();
        secrets.get(&FakeSealer, DNS_CREDENTIALS).unwrap_err();

        secrets.remove(CLOUDFLARED_TOKEN).unwrap();
        secrets.remove(CLOUDFLARED_TOKEN).unwrap();
        assert_eq!(secrets.get(&FakeSealer, CLOUDFLARED_TOKEN).unwrap(), None);
    }

    #[test]
    fn names_cannot_escape_the_directory() {
        let secrets = SecretStore::new("/var/lib/tetra/secrets".into());
        for name in ["", "../x", "a/b", "UPPER", "x.cred"] {
            secrets.path(name).unwrap_err();
        }
    }
}

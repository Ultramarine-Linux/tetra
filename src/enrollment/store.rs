use crate::agent::transport::TransportConfig;
use crate::prelude::*;

pub const DEFAULT_ENROLLMENT_DIR: &str = "/var/lib/tetra/remote";

const RECORD_FILE: &str = "controller.json";
const CLIENT_KEY_FILE: &str = "client.key";
const CLIENT_CERT_FILE: &str = "client.crt";
const SERVER_CA_FILE: &str = "server-ca.crt";

// record first, so a half-removed enrollment never looks enrolled
const FILES: [&str; 4] = [
    RECORD_FILE,
    CLIENT_CERT_FILE,
    CLIENT_KEY_FILE,
    SERVER_CA_FILE,
];
// key first, same as discarding a renewal
const STAGED_FILES: [&str; 2] = ["client.key.next", "client.crt.next"];

// unknown fields get ignored (not rejected) so a bootc rollback can still read a
// record written by a newer release
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerRecord {
    pub host_id: String,
    pub control_plane_url: String,
    pub dashboard_url: String,
}

#[derive(Debug, Clone, Copy)]
pub struct Credentials<'a> {
    pub client_key: &'a str,
    pub client_certificate: &'a str,
    pub server_ca: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    pub directory: PathBuf,
    pub controller: ControllerRecord,
}

impl Enrollment {
    pub fn load(directory: &Path) -> Result<Option<Self>> {
        let path = directory.join(RECORD_FILE);
        let Some(bytes) = crate::auth::store::read_optional(&path)? else {
            return Ok(None);
        };
        let controller = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse enrollment `{}`", path.display()))?;
        Ok(Some(Self {
            directory: directory.to_owned(),
            controller,
        }))
    }

    #[must_use]
    pub fn exists(directory: &Path) -> bool {
        FILES
            .iter()
            .chain(&STAGED_FILES)
            .any(|file| directory.join(file).exists())
    }

    // the record goes last so a partial write never looks like a complete enrollment
    pub fn save(
        directory: &Path,
        controller: ControllerRecord,
        credentials: Credentials<'_>,
    ) -> Result<Self> {
        crate::auth::store::private_dir(directory)?;

        write_private(&directory.join(CLIENT_KEY_FILE), credentials.client_key)?;
        write_private(
            &directory.join(CLIENT_CERT_FILE),
            credentials.client_certificate,
        )?;
        write_private(&directory.join(SERVER_CA_FILE), credentials.server_ca)?;
        write_private(
            &directory.join(RECORD_FILE),
            &serde_json::to_string_pretty(&controller)?,
        )?;
        Ok(Self {
            directory: directory.to_owned(),
            controller,
        })
    }

    pub fn remove(directory: &Path) -> Result<bool> {
        let mut removed = false;
        for file in FILES.into_iter().chain(STAGED_FILES) {
            removed |= crate::auth::store::remove_if_exists(&directory.join(file))?;
        }
        Ok(removed)
    }

    #[must_use]
    pub fn client_certificate_path(&self) -> PathBuf {
        self.directory.join(CLIENT_CERT_FILE)
    }

    #[must_use]
    pub fn client_key_path(&self) -> PathBuf {
        self.directory.join(CLIENT_KEY_FILE)
    }

    #[must_use]
    pub fn transport(&self) -> TransportConfig {
        let path = |file: &str| Some(self.directory.join(file));
        TransportConfig {
            control_plane_url: self.controller.control_plane_url.clone(),
            client_cert_path: path(CLIENT_CERT_FILE),
            client_key_path: path(CLIENT_KEY_FILE),
            server_ca_path: path(SERVER_CA_FILE),
        }
    }
}

pub(crate) fn write_private(path: &Path, contents: &str) -> Result<()> {
    crate::auth::store::replace(path, contents.as_bytes(), 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn record() -> ControllerRecord {
        ControllerRecord {
            host_id: "host-01".into(),
            control_plane_url: "wss://control.example.test/tetra/agent".into(),
            dashboard_url: "https://control.example.test".into(),
        }
    }

    const CREDENTIALS: Credentials<'static> = Credentials {
        client_key: "key",
        client_certificate: "cert",
        server_ca: "ca",
    };

    #[test]
    fn save_is_root_only_and_round_trips() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("remote");
        let saved = Enrollment::save(&directory, record(), CREDENTIALS).unwrap();

        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&directory), 0o700);
        for file in FILES {
            assert_eq!(mode(&directory.join(file)), 0o600, "{file}");
        }
        assert_eq!(Enrollment::load(&directory).unwrap(), Some(saved.clone()));

        let transport = saved.transport();
        assert_eq!(
            transport.control_plane_url,
            "wss://control.example.test/tetra/agent"
        );
        assert_eq!(
            transport.client_key_path,
            Some(directory.join("client.key"))
        );
        transport.endpoint().unwrap();
    }

    #[test]
    fn remove_deletes_everything_and_is_idempotent() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("remote");
        Enrollment::save(&directory, record(), CREDENTIALS).unwrap();

        assert!(Enrollment::remove(&directory).unwrap());
        assert!(!Enrollment::exists(&directory));
        assert_eq!(Enrollment::load(&directory).unwrap(), None);
        assert!(!Enrollment::remove(&directory).unwrap());
    }

    #[test]
    fn remove_deletes_a_staged_renewal() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("remote");
        let saved = Enrollment::save(&directory, record(), CREDENTIALS).unwrap();
        let files = crate::enrollment::renewal::ClientFiles::from_endpoint(
            &saved.transport().endpoint().unwrap(),
        );
        files.stage("new key", "new cert").unwrap();
        for file in STAGED_FILES {
            assert!(directory.join(file).exists(), "{file}");
        }

        assert!(Enrollment::remove(&directory).unwrap());
        assert!(!Enrollment::exists(&directory));
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    }

    #[test]
    fn partial_enrollment_exists_but_does_not_load() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(CLIENT_KEY_FILE), "key").unwrap();
        assert!(Enrollment::exists(root.path()));
        assert_eq!(Enrollment::load(root.path()).unwrap(), None);
    }
}

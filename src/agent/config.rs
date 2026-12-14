use std::{fs, io::ErrorKind, path::Path};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::{transport::TransportConfig, websocket::WebSocketAgentConfig};
use crate::enrollment::store::Enrollment;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/tetra/tetra.json";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    pub remote: RemoteConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemoteConfig {
    pub enabled: bool,
    pub host_id: Option<String>,
    pub transport: Option<TransportConfig>,
    pub reconnect: bool,
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host_id: None,
            transport: None,
            reconnect: true,
        }
    }
}

impl RuntimeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to read config `{}`", path.display()));
            }
        };
        serde_json::from_str(&text)
            .with_context(|| format!("failed to parse config `{}`", path.display()))
    }

    // fails closed: an unreadable or invalid file turns remote off instead of
    // keeping a stale setting
    #[must_use]
    pub fn load_or_disabled(path: &Path) -> Self {
        Self::load(path).unwrap_or_else(|error| {
            eprintln!("{error:#}; remote control disabled until the config is fixed");
            Self::default()
        })
    }
}

impl RemoteConfig {
    pub fn connection(
        &self,
        enrollment: Option<&Enrollment>,
    ) -> Result<Option<WebSocketAgentConfig>> {
        if !self.enabled {
            return Ok(None);
        }
        let host_id = self
            .host_id
            .clone()
            .or_else(|| enrollment.map(|enrollment| enrollment.controller.host_id.clone()))
            .context("remote.enabled is true but this host is not enrolled; run `tetra enroll` or set remote.host_id")?;
        let transport = self
            .transport
            .clone()
            .or_else(|| enrollment.map(Enrollment::transport))
            .context("remote.enabled is true but this host is not enrolled; run `tetra enroll` or set remote.transport")?;
        Ok(Some(WebSocketAgentConfig {
            transport,
            host_id,
            reconnect: self.reconnect,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_disables_remote() {
        let dir = tempfile::tempdir().unwrap();
        let config = RuntimeConfig::load(&dir.path().join("tetra.json")).unwrap();
        assert!(!config.remote.enabled);
        assert_eq!(config.remote.connection(None).unwrap(), None);
    }

    #[test]
    fn invalid_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tetra.json");
        fs::write(&path, r#"{ "remote": { "enabled": true, "typo": 1 } }"#).unwrap();
        RuntimeConfig::load(&path).unwrap_err();
        assert!(!RuntimeConfig::load_or_disabled(&path).remote.enabled);
    }

    #[test]
    fn enabled_remote_requires_host_id_and_transport() {
        let remote = RemoteConfig {
            enabled: true,
            ..Default::default()
        };
        remote.connection(None).unwrap_err();
    }

    #[test]
    fn enabled_remote_yields_connection() {
        let config: RuntimeConfig = serde_json::from_str(
            r#"{ "remote": {
                "enabled": true,
                "host_id": "host-01",
                "transport": { "control_plane_url": "wss://control.example.test/tetra" }
            } }"#,
        )
        .unwrap();
        let connection = config.remote.connection(None).unwrap().unwrap();
        assert_eq!(connection.host_id, "host-01");
        assert!(connection.reconnect);
    }

    fn enrollment() -> Enrollment {
        Enrollment {
            directory: "/var/lib/tetra/remote".into(),
            controller: crate::enrollment::store::ControllerRecord {
                host_id: "enrolled-host".into(),
                control_plane_url: "wss://control.example.test/tetra/agent".into(),
                dashboard_url: "https://control.example.test".into(),
            },
        }
    }

    #[test]
    fn enabled_remote_uses_the_enrollment() {
        let config: RuntimeConfig =
            serde_json::from_str(r#"{ "remote": { "enabled": true } }"#).unwrap();
        let enrollment = enrollment();
        let connection = config
            .remote
            .connection(Some(&enrollment))
            .unwrap()
            .unwrap();
        assert_eq!(connection.host_id, "enrolled-host");
        assert_eq!(connection.transport, enrollment.transport());
    }

    #[test]
    fn disabled_remote_keeps_the_enrollment_but_does_not_connect() {
        let config: RuntimeConfig =
            serde_json::from_str(r#"{ "remote": { "enabled": false } }"#).unwrap();
        assert_eq!(config.remote.connection(Some(&enrollment())).unwrap(), None);
    }

    #[test]
    fn explicit_settings_override_the_enrollment() {
        let config: RuntimeConfig = serde_json::from_str(
            r#"{ "remote": { "enabled": true, "host_id": "configured-host" } }"#,
        )
        .unwrap();
        let enrollment = enrollment();
        let connection = config
            .remote
            .connection(Some(&enrollment))
            .unwrap()
            .unwrap();
        assert_eq!(connection.host_id, "configured-host");
        assert_eq!(connection.transport, enrollment.transport());
    }
}

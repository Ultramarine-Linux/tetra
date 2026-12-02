//! Driving systemd through the services module.

use serde_json::json;

use crate::agent::modules::Mod;
use crate::prelude::*;
use crate::types::AppScope;

use super::{ServicesModule, Systemd};

impl<'a> Systemd<'a> {
    /// `systemctl` of the scope's manager: the apps account's user manager
    /// (`--user -M ultramarine-apps@`) or the system manager.
    pub(super) fn new(scope: AppScope, dry_run: bool, user: Option<&'a str>) -> Self {
        Self {
            scope: scope.into(),
            dry_run,
            user,
        }
    }

    /// `systemctl daemon-reload` so Quadlet picks up the new unit set.
    pub(super) fn daemon_reload(self) -> Result<Value> {
        ServicesModule.handle(
            "daemon_reload",
            json!({ "scope": self.scope, "dry_run": self.dry_run }),
            self.user,
        )
    }

    /// One single-service `systemctl` action (`start`/`stop`/`restart`/
    /// `enable`/`disable`).
    fn service_action(self, action: &str, service: &str) -> Result<Value> {
        ServicesModule.handle(
            action,
            json!({
                "service": service,
                "scope": self.scope,
                "dry_run": self.dry_run,
            }),
            self.user,
        )
    }

    /// The create/update phase: reload, then start (or restart, on update)
    /// each app service. No `enable`: systemd refuses it for generated
    /// units ("Unit ... is transient or generated"); the generator applies
    /// the unit's `[Install]` section on every reload instead.
    pub(super) fn converge(self, services: &[String], service_action: &str) -> Result<Vec<Value>> {
        let mut ops = vec![self.daemon_reload()?];
        for service in services {
            ops.push(self.service_action(service_action, service)?);
        }
        Ok(ops)
    }

    /// The remove phase: stop each service before its unit is deleted
    /// (deleting the unit and reloading drops its `[Install]` links).
    /// Failures are reported inline but tolerated: the unit may already be
    /// gone, and removal should still clean up the bundle.
    pub(super) fn teardown(self, services: &[String]) -> Vec<Value> {
        services
            .iter()
            .map(|service| {
                self.service_action("stop", service).unwrap_or_else(|error| {
                    json!({ "action": "stop", "service": service, "error": error.to_string() })
                })
            })
            .collect()
    }
}

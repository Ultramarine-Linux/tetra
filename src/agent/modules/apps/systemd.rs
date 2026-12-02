//! Driving systemd through the services module.

use serde_json::json;

use crate::agent::modules::services::{UnitVerb, daemon_reload, systemctl};
use crate::prelude::*;
use crate::types::AppScope;

use super::Systemd;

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
        Ok(daemon_reload(self.scope, self.dry_run, self.user)?.into_json())
    }

    /// One `systemctl <verb>` over all of `services`.
    fn units_action(self, verb: UnitVerb, services: &[&str]) -> Result<Value> {
        Ok(systemctl(self.scope, verb, services, self.dry_run, self.user)?.into_json())
    }

    /// The create/update phase: reload, then start (or restart, on update)
    /// the app's services in one `systemctl` call. No `enable`: systemd
    /// refuses it for generated units ("Unit ... is transient or
    /// generated"); the generator applies the unit's `[Install]` section on
    /// every reload instead.
    pub(super) fn converge(self, services: &[String], verb: UnitVerb) -> Result<Vec<Value>> {
        let mut ops = vec![self.daemon_reload()?];
        if !services.is_empty() {
            let services: Vec<&str> = services.iter().map(String::as_str).collect();
            ops.push(self.units_action(verb, &services)?);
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
                self.units_action(UnitVerb::Stop, &[service.as_str()])
                    .unwrap_or_else(|error| {
                        json!({ "action": "stop", "service": service, "error": error.to_string() })
                    })
            })
            .collect()
    }
}

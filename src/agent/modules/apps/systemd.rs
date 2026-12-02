use serde_json::json;

use crate::agent::modules::services::{UnitVerb, daemon_reload, systemctl};
use crate::prelude::*;
use crate::types::AppScope;

use super::Systemd;

impl<'a> Systemd<'a> {
    pub(super) fn new(scope: AppScope, dry_run: bool, user: Option<&'a str>) -> Self {
        Self {
            scope: scope.into(),
            dry_run,
            user,
        }
    }

    pub(super) fn daemon_reload(self) -> Result<Value> {
        Ok(daemon_reload(self.scope, self.dry_run, self.user)?.into_json())
    }

    fn units_action(self, verb: UnitVerb, services: &[&str]) -> Result<Value> {
        Ok(systemctl(self.scope, verb, services, self.dry_run, self.user)?.into_json())
    }

    // no `enable`: systemd refuses it for generated units and the
    // quadlet generator applies `[Install]` on every reload anyway
    pub(super) fn converge(self, services: &[String], verb: UnitVerb) -> Result<Vec<Value>> {
        let mut ops = vec![self.daemon_reload()?];
        if !services.is_empty() {
            let services: Vec<&str> = services.iter().map(String::as_str).collect();
            ops.push(self.units_action(verb, &services)?);
        }
        Ok(ops)
    }

    // stop failures are tolerated bc the unit might
    // already be gone and remove should still clean up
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

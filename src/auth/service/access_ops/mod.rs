//! How the dashboard is reached: `access.*`, with its Caddy site, DNS-01
//! credentials and the dashboard's `ORIGIN`.

use crate::{auth::access::AccessConfig, prelude::*};

use super::AuthService;

#[cfg(feature = "reverse-proxy")]
mod caddy;
mod handlers;
#[cfg(not(feature = "reverse-proxy"))]
#[expect(
    clippy::unnecessary_wraps,
    clippy::unused_self,
    reason = "mirrors the reverse-proxy CaddyPlan so set_access has no cfg branches"
)]
mod caddy {
    use serde_json::Value;

    use crate::auth::{access::AccessConfig, api::ApiError, dns::StoredDnsCredentials};

    use super::AuthService;

    pub(super) struct CaddyPlan;

    pub(super) struct CaddyReload;

    impl CaddyPlan {
        pub(super) fn render(
            _: &AuthService,
            _: &AccessConfig,
            _: Option<StoredDnsCredentials>,
        ) -> Result<Self, ApiError> {
            Ok(Self)
        }

        pub(super) const fn write(self, _: &AuthService) -> Result<CaddyReload, ApiError> {
            Ok(CaddyReload)
        }
    }

    impl CaddyReload {
        pub(super) const fn reload(self, _: &AuthService) -> (Value, Value) {
            (Value::Null, Value::Null)
        }
    }
}

/// What `access.set` did, for its result.
struct AppliedAccess {
    config: AccessConfig,
    /// The dashboard's URL.
    origin: String,
    dashboard_site: Value,
    caddy: Value,
    dashboard_env: Value,
}

/// The dashboard's environment file as `access.set` will write it.
struct DashboardEnv {
    contents: String,
    origin: String,
    /// The current file's metadata, whose mode and owner are kept.
    existing: Option<fs::Metadata>,
}

use super::caddy::CaddyPlan;
use super::{AppliedAccess, DashboardEnv};
#[cfg(feature = "remote-access")]
use crate::auth::api::ErrorCode;
use crate::auth::service::{AuthService, Caller, DASHBOARD_UNIT, error_text};
use crate::{
    auth::{
        access::{AccessConfig, AccessRequest, AcmeChallenge},
        api::{ApiError, ApiResult},
        dns::{DnsCredentials, StoredDnsCredentials},
        secrets::{DNS_CREDENTIALS, SecretStore},
        store,
    },
    prelude::*,
};
use serde_json::json;
use std::sync::{Arc, PoisonError};

impl AuthService {
    pub(in crate::auth::service) fn access_get(&self) -> ApiResult {
        let access = self.access_config()?;
        Ok(json!({ "access": access.as_deref(), "passkeys_available": self.webauthn().is_ok() }))
    }

    pub(in crate::auth::service) fn access_set(
        &self,
        caller: &Caller,
        request: AccessRequest,
    ) -> ApiResult {
        caller.require_setup_or_admin()?;
        let config = AccessConfig::from_request(&request, &self.inner.config.dashboard_upstream)
            .map_err(ApiError::bad_request)?;
        let applied = self.set_access(config, request.dns_credentials)?;
        Ok(json!({
            "access": applied.config,
            "passkeys_available": self.webauthn().is_ok(),
            "dashboard_url": applied.origin,
            "dashboard_site": applied.dashboard_site,
            "caddy": applied.caddy,
            "dashboard_env": applied.dashboard_env,
        }))
    }

    /* everything gets read and rendered before anything changes, so a rejected
     * request changes nothing. the site goes first, then the DNS-01 creds, then
     * `access.json` and the relying party
     *
     * reloading Caddy and updating the dashboard's `ORIGIN` come last and only
     * report failures in the result, since the new config is already stored
     */
    fn set_access(
        &self,
        mut config: AccessConfig,
        given: Option<DnsCredentials>,
    ) -> Result<AppliedAccess, ApiError> {
        let _serialized = self
            .inner
            .access_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let webauthn = config.webauthn().map_err(ApiError::bad_request)?;
        let origin = config.origin_string().map_err(ApiError::bad_request)?;
        #[cfg(feature = "remote-access")]
        self.ensure_tailscale_port_unchanged(&config)?;
        let dns = self.dns_credentials(&config, given)?;
        let caddy = CaddyPlan::render(self, &config, dns)?;
        let dashboard_env = self.render_dashboard_env(&origin)?;

        let caddy = caddy.write(self)?;
        let saved = config.save(&self.inner.config.access_path());
        self.inner.access.invalidate(&());
        saved?;
        *self
            .inner
            .webauthn
            .write()
            .unwrap_or_else(PoisonError::into_inner) = webauthn.map(Arc::new);
        // ceremonies in flight were made for the previous relying party
        self.inner.registrations.remove_where(|_| true);
        self.inner.authentications.remove_where(|_| true);

        let (dashboard_site, caddy) = caddy.reload(self);
        let dashboard_env = self.write_dashboard_env(&dashboard_env);
        // catalog entries' URLs depend on the access config
        if let Err(error) = self.inner.launcher.refresh_public_page(Some(&config)) {
            eprintln!("failed to write the launcher's public page: {error:#}");
        }
        Ok(AppliedAccess {
            config,
            origin,
            dashboard_site,
            caddy,
            dashboard_env,
        })
    }

    // `remote_access.tailscale_up` forwards the port it read, so changing it
    // would leave Tailscale forwarding to nothing
    #[cfg(feature = "remote-access")]
    fn ensure_tailscale_port_unchanged(&self, config: &AccessConfig) -> Result<(), ApiError> {
        use crate::auth::access::HTTPS_PORT;
        let paths = &self.inner.config;
        if !crate::agent::modules::remote_access::tailscale_set_up(&paths.systemd_dir) {
            return Ok(());
        }
        let current = self
            .access_config()?
            .and_then(|current| current.port)
            .unwrap_or(HTTPS_PORT);
        let port = config.port.unwrap_or(HTTPS_PORT);
        if port == current {
            return Ok(());
        }
        Err(ApiError::new(
            ErrorCode::Conflict,
            format!(
                "Tailscale forwards port {current} to the dashboard; run \
                 remote_access.tailscale_disable before changing the port to {port}, \
                 then remote_access.tailscale_up again"
            ),
        ))
    }

    fn dns_credentials(
        &self,
        config: &AccessConfig,
        given: Option<DnsCredentials>,
    ) -> Result<Option<StoredDnsCredentials>, ApiError> {
        let (AcmeChallenge::Dns01, Some(provider)) = (config.challenge, config.dns_provider) else {
            return Ok(None);
        };
        if let Some(credentials) = given {
            return Ok(Some(StoredDnsCredentials {
                provider,
                credentials,
            }));
        }
        let secrets = SecretStore::new(self.inner.config.secrets_dir());
        let stored = secrets
            .get(self.inner.sealer.as_ref(), DNS_CREDENTIALS)?
            .map(|bytes| serde_json::from_slice::<StoredDnsCredentials>(&bytes))
            .transpose()
            .context("stored DNS credentials are unreadable")?
            .filter(|stored| stored.provider == provider);
        stored.map(Some).ok_or_else(|| {
            ApiError::bad_request(format!(
                "dns_credentials are required for {}",
                provider.name()
            ))
        })
    }

    fn render_dashboard_env(&self, origin: &str) -> Result<DashboardEnv, ApiError> {
        let path = &self.inner.config.dashboard_env_file;
        let read = || -> io::Result<Option<(String, fs::Metadata)>> {
            let mut file = match fs::File::open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            let mut text = String::new();
            io::Read::read_to_string(&mut file, &mut text)?;
            Ok(Some((text, file.metadata()?)))
        };
        let (existing, metadata) = read()
            .with_context(|| format!("failed to read `{}`", path.display()))?
            .unzip();
        let mut contents = String::new();
        for line in existing
            .iter()
            .flat_map(|existing| existing.lines())
            .filter(|line| !line.trim_start().starts_with("ORIGIN="))
        {
            contents.push_str(line);
            contents.push('\n');
        }
        contents.push_str("ORIGIN=");
        contents.push_str(origin);
        contents.push('\n');
        Ok(DashboardEnv {
            contents,
            origin: origin.to_owned(),
            existing: metadata,
        })
    }

    fn write_dashboard_env(&self, env: &DashboardEnv) -> Value {
        let path = &self.inner.config.dashboard_env_file;
        let (changed, error) =
            match replace_keeping_owner(path, &env.contents, env.existing.as_ref()) {
                Ok(changed) => (changed, None),
                Err(error) => {
                    let error = format!("{error:#}");
                    eprintln!("access.set: failed to write the dashboard's ORIGIN: {error}");
                    (false, Some(error))
                }
            };
        let restart_error = if changed {
            error_text(
                self.inner
                    .host
                    // `--no-block` bc the dashboard may be the caller
                    .systemctl(&["--no-block", "try-restart", DASHBOARD_UNIT]),
            )
        } else {
            None
        };
        json!({ "path": path, "origin": env.origin, "changed": changed, "error": error, "restart_error": restart_error })
    }
}

// keeps the current file's mode and owner bc it may hold secrets for its
// service
fn replace_keeping_owner(
    path: &Path,
    contents: &str,
    existing: Option<&fs::Metadata>,
) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let mode = existing.map_or(0o600, |metadata| metadata.mode() & 0o777);
    let changed = store::replace_if_changed(path, contents.as_bytes(), mode)?;
    if changed
        && nix::unistd::geteuid().is_root()
        && let Some(metadata) = existing
    {
        nix::unistd::chown(
            path,
            Some(nix::unistd::Uid::from_raw(metadata.uid())),
            Some(nix::unistd::Gid::from_raw(metadata.gid())),
        )
        .with_context(|| format!("failed to chown `{}`", path.display()))?;
    }
    Ok(changed)
}

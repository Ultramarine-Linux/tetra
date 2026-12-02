use serde_json::json;

use crate::{
    auth::{
        access::AccessConfig,
        api::ApiError,
        dns::StoredDnsCredentials,
        secrets::{DNS_CREDENTIALS, SecretStore},
        service::{CADDY_UNIT, error_text},
        store,
    },
    prelude::*,
};

use super::AuthService;

const CADDY_DROP_IN: &str = "caddy.service.d/50-tetra.conf";

pub(super) struct CaddyPlan {
    site: String,
    // `None` (no DNS-01) removes the stored credentials
    dns: Option<DnsFiles>,
}

struct DnsFiles {
    sealed: Vec<u8>,
    env: String,
    drop_in: String,
}

pub(super) struct CaddyReload {
    dashboard_site: Value,
    changes: CaddyChanges,
}

#[derive(Debug, Clone, Copy)]
struct CaddyChanges {
    env: bool,
    drop_in: bool,
}

impl CaddyPlan {
    pub(super) fn render(
        service: &AuthService,
        config: &AccessConfig,
        dns: Option<StoredDnsCredentials>,
    ) -> Result<Self, ApiError> {
        let paths = &service.inner.config;
        let site = config
            .dashboard_site(
                Some(&paths.public_dir),
                dns.as_ref().map(|stored| &stored.credentials),
            )
            .and_then(|site| site.render())
            .map_err(ApiError::bad_request)?;
        let dns = dns
            .map(|stored| -> Result<DnsFiles> {
                Ok(DnsFiles {
                    sealed: serde_json::to_vec(&stored)
                        .context("failed to encode DNS credentials")?,
                    env: crate::auth::dns::env_file(stored.provider, &stored.credentials),
                    drop_in: format!(
                        "# Managed by Tetra (access.set): DNS-01 credentials for the dashboard's\n\
                         # certificate, referenced by the site as {{env.TETRA_DNS_*}}.\n\
                         [Service]\n\
                         EnvironmentFile=-{}\n",
                        paths.caddy_env_file.display()
                    ),
                })
            })
            .transpose()?;
        Ok(Self { site, dns })
    }

    pub(super) fn write(self, service: &AuthService) -> Result<CaddyReload, ApiError> {
        let paths = &service.inner.config;
        let secrets = SecretStore::new(paths.secrets_dir());
        let drop_in = paths.systemd_dir.join(CADDY_DROP_IN);
        let dashboard_site = crate::agent::modules::reverse_proxy::write_dashboard_site(
            &paths.caddy_sites_dir,
            &self.site,
        )?;
        let changes = if let Some(dns) = &self.dns {
            secrets.put(service.inner.sealer.as_ref(), DNS_CREDENTIALS, &dns.sealed)?;
            // written with its final mode, otherwise an unchanged file looks
            // drifted (and Caddy restarts) on every `access.set`
            let caddy = caddy_group()?;
            let mode = if caddy.is_some() || !nix::unistd::geteuid().is_root() {
                0o640
            } else {
                0o600
            };
            let env = store::replace_if_changed(&paths.caddy_env_file, dns.env.as_bytes(), mode)?;
            share_with_caddy(&paths.caddy_env_file, caddy)?;
            CaddyChanges {
                env,
                drop_in: store::replace_if_changed(&drop_in, dns.drop_in.as_bytes(), 0o644)?,
            }
        } else {
            let changes = CaddyChanges {
                env: store::remove_if_exists(&paths.caddy_env_file)?,
                drop_in: store::remove_if_exists(&drop_in)?,
            };
            secrets.remove(DNS_CREDENTIALS)?;
            changes
        };
        Ok(CaddyReload {
            dashboard_site,
            changes,
        })
    }
}

impl CaddyReload {
    pub(super) fn reload(self, service: &AuthService) -> (Value, Value) {
        let Self {
            dashboard_site,
            changes,
        } = self;
        let host = &service.inner.host;
        let mut errors = Vec::new();
        if changes.drop_in {
            errors.extend(error_text(host.systemctl(&["daemon-reload"])));
        }
        let restart = changes.env || changes.drop_in;
        errors.extend(error_text(if restart {
            // no waiting bc this request may be passing through Caddy
            host.systemctl(&["--no-block", "try-restart", CADDY_UNIT])
        } else {
            host.systemctl(&["try-reload-or-restart", CADDY_UNIT])
        }));
        let error = if errors.is_empty() {
            None
        } else {
            let error = errors.join("; ");
            eprintln!("access.set: Caddy did not take the new configuration: {error}");
            Some(error)
        };
        let caddy = json!({ "restarted": restart, "reloaded": !restart, "error": error });
        (dashboard_site, caddy)
    }
}

fn caddy_group() -> Result<Option<nix::unistd::Gid>> {
    if !nix::unistd::geteuid().is_root() {
        return Ok(None);
    }
    Ok(nix::unistd::Group::from_name("caddy")?.map(|group| group.gid))
}

// systemd reads `EnvironmentFile=` as root either way, the group is so Caddy
// itself can read it too
fn share_with_caddy(path: &Path, caddy: Option<nix::unistd::Gid>) -> Result<()> {
    let Some(gid) = caddy else {
        return Ok(());
    };
    nix::unistd::chown(path, Some(nix::unistd::Uid::from_raw(0)), Some(gid))
        .with_context(|| format!("failed to chown `{}`", path.display()))
}

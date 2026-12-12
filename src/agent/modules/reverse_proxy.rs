use serde_json::json;

use crate::prelude::*;
use crate::{actions, module_impl};

use crate::agent::host_command::HostCommand;
use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::agent::tree::safe_join;
pub use crate::auth::dns::DnsValue;

pub use crate::auth::access::{SETUP_PORT, SETUP_UPSTREAM_PORT};

#[derive(Clone, Copy, Debug)]
pub struct ReverseProxyModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "reverse_proxy",
    feature: "reverse-proxy",
    description: "Manage Caddy reverse proxy site snippets for hosted services.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "list",
        "render",
        "write",
        "delete",
        "reload",
    ],
    privileged_actions: &["write", "delete", "reload"],
};

pub const DEFAULT_CONFIG_DIR: &str = crate::auth::service::CADDY_SITES_DIR;
const SITE_EXTENSION: &str = "caddyfile";
const MANAGED_HEADER: &str = "# Managed by Kermo reverse_proxy";

#[derive(Debug, Serialize, Deserialize)]
struct SiteMetadata {
    domain: String,
    upstream: String,
    tls: bool,
}

#[derive(Debug, Serialize)]
struct ListedSite {
    filename: String,
    path: PathBuf,
    #[serde(flatten)]
    site: SiteMetadata,
}

#[derive(Debug, Deserialize)]
struct SiteRequest {
    #[serde(default = "default_config_dir")]
    config_dir: PathBuf,
    domain: String,
    upstream: String,
    #[serde(default = "default_tls")]
    tls: bool,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    reload: bool,
}

// still "tetra" on purpose, it's where old tetra releases wrote sites
pub const LEGACY_CONFIG_DIR: &str = "/etc/caddy/tetra-sites";

pub const DASHBOARD_SITE_FILE: &str = "00-ultramarine-dashboard.caddyfile";
const DASHBOARD_HEADER: &str = "# Managed by Kermo access.set: Ultramarine Server dashboard";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DashboardTls {
    Automatic,
    Internal,
    Dns {
        provider: &'static str,
        fields: Vec<(&'static str, DnsValue)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardSite {
    pub address: String,
    pub tls: DashboardTls,
    pub upstream: String,
    pub public_root: Option<PathBuf>,
}

const SITE_MODE: u32 = 0o644;

pub const SETUP_SITE_FILE: &str = "00-ultramarine-setup.caddyfile";
const SETUP_HEADER: &str = "# Managed by Kermo setup: Ultramarine Server setup (OOBE)";

actions!(Action [payload user action] => {
    List {
        #[serde(default = "default_config_dir")]
        config_dir: PathBuf,
    } => Ok(json!({ "config_dir": payload.config_dir, "sites": list_sites(&payload.config_dir)? })),
    Render: SiteRequest => {
        let site = payload.site()?;
        Ok(json!({
            "config_dir": payload.config_dir,
            "filename": site_filename(&site.domain)?,
            "contents": site.render()?,
            "site": site,
            "dry_run": payload.dry_run,
            "reload": payload.reload,
        }))
    },
    Write: SiteRequest => {
        let config_dir = &payload.config_dir;
        let site = payload.site()?;
        let filename = site_filename(&site.domain)?;
        let path = safe_join(config_dir, &filename)?;
        ensure_managed(&path)?;
        let contents = site.render()?;

        if !payload.dry_run {
            fs::create_dir_all(config_dir)
                .with_context(|| format!("failed to create `{}`", config_dir.display()))?;
            crate::auth::store::replace(&path, contents.as_bytes(), SITE_MODE)?;
        }
        let (reload, reload_error) = optional_reload(payload.reload, action, payload.dry_run, user);

        Ok(json!({
            "config_dir": config_dir, "filename": filename, "path": path, "contents": contents, "site": site,
            "written": !payload.dry_run,
            "dry_run": payload.dry_run, "reload": reload, "reload_error": reload_error,
        }))
    },
    Delete {
        #[serde(default = "default_config_dir")]
        config_dir: PathBuf,
        domain: String,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        reload: bool,
    } => {
        let config_dir = &payload.config_dir;
        let domain = validate_domain(&payload.domain)?;
        let filename = site_filename(&domain)?;
        let path = safe_join(config_dir, &filename)?;
        ensure_managed(&path)?;

        if !payload.dry_run {
            crate::auth::store::remove(&path)?;
        }
        let (reload, reload_error) = optional_reload(payload.reload, action, payload.dry_run, user);

        Ok(json!({
            "config_dir": config_dir, "filename": filename, "path": path,
            "deleted": !payload.dry_run,
            "dry_run": payload.dry_run, "reload": reload, "reload_error": reload_error,
        }))
    },
    Reload {
        #[serde(default)]
        dry_run: bool,
    } => reload_caddy(action, payload.dry_run, user)
});

fn default_config_dir() -> PathBuf {
    PathBuf::from(DEFAULT_CONFIG_DIR)
}

impl SiteMetadata {
    fn new(domain: &str, upstream: &str, tls: bool) -> Result<Self> {
        Ok(Self {
            domain: validate_domain(domain)?,
            upstream: validate_upstream(upstream)?,
            tls,
        })
    }

    fn render(&self) -> Result<String> {
        let metadata = serde_json::to_string(self)?;
        let scheme = if self.tls { "" } else { "http://" };
        Ok(format!(
            "{MANAGED_HEADER}\n# kermo: {metadata}\n{scheme}{} {{\n\treverse_proxy {}\n}}\n",
            self.domain, self.upstream
        ))
    }
}

module_impl!(ReverseProxyModule, INFO, Action);

impl SiteRequest {
    fn site(&self) -> Result<SiteMetadata> {
        SiteMetadata::new(&self.domain, &self.upstream, self.tls)
    }
}

fn optional_reload(
    reload: bool,
    action: &str,
    dry_run: bool,
    user: Option<&str>,
) -> (Option<Value>, Option<String>) {
    if !reload {
        return (None, None);
    }
    match reload_caddy(action, dry_run, user) {
        Ok(result) => (Some(result), None),
        Err(error) => (None, Some(error.to_string())),
    }
}

const fn default_tls() -> bool {
    true
}

fn validate_domain(domain: &str) -> Result<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        bail!("domain is required");
    }
    if !crate::auth::access::is_dns_name(&domain) {
        bail!("invalid domain `{domain}`");
    }

    Ok(domain)
}

fn validate_upstream(upstream: &str) -> Result<String> {
    let upstream = upstream.trim();
    if upstream.is_empty() {
        bail!("upstream is required");
    }
    // whitespace would sneak in more upstreams, and braces or newlines more directives
    if !upstream
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']' | '/'))
    {
        bail!("invalid upstream `{upstream}`");
    }
    // `reverse_proxy.write` is grantable, so the port can't be one that exposes
    // Caddy's admin API or the OOBE to whoever reaches the new site
    let authority = upstream
        .split_once("://")
        .map_or(upstream, |(_, rest)| rest);
    let authority = authority.split('/').next().unwrap_or_default();
    let port = authority
        .rsplit_once(':')
        .and_then(|(host, port)| (!host.is_empty()).then_some(port))
        .and_then(|port| port.parse::<u16>().ok())
        .context("upstream must include a host and port, such as 127.0.0.1:8080")?;
    ensure!(
        ![crate::auth::access::CADDY_ADMIN_PORT, SETUP_UPSTREAM_PORT].contains(&port),
        "upstream port {port} is reserved for Caddy's admin API or the setup"
    );

    Ok(upstream.to_owned())
}

fn site_filename(domain: &str) -> Result<String> {
    let filename = format!(
        "{}.{SITE_EXTENSION}",
        domain.replace('*', "wildcard").replace('.', "_")
    );
    ensure!(
        filename != DASHBOARD_SITE_FILE && filename != SETUP_SITE_FILE,
        "`{domain}` is reserved for Kermo's own sites"
    );
    Ok(filename)
}

fn ensure_managed(path: &Path) -> Result<()> {
    match fs::read_to_string(path) {
        Ok(contents) if !contents.starts_with(MANAGED_HEADER) => bail!(
            "`{}` is not managed by Kermo reverse_proxy; refusing to change it",
            path.display()
        ),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to read `{}`", path.display())),
    }
}

fn list_sites(config_dir: &Path) -> Result<Vec<ListedSite>> {
    let mut sites = Vec::new();
    if !config_dir.exists() {
        return Ok(sites);
    }

    for entry in fs::read_dir(config_dir)
        .with_context(|| format!("failed to read `{}`", config_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some(SITE_EXTENSION) {
            continue;
        }

        let contents = fs::read_to_string(&path)
            .with_context(|| format!("failed to read `{}`", path.display()))?;
        if !contents.starts_with(MANAGED_HEADER) {
            continue;
        }

        let metadata = contents
            .lines()
            .find_map(|line| line.strip_prefix("# kermo: "))
            .and_then(|raw| serde_json::from_str::<SiteMetadata>(raw).ok());
        if let Some(site) = metadata {
            sites.push(ListedSite {
                filename: path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default()
                    .to_owned(),
                path,
                site,
            });
        }
    }

    sites.sort_by(|left, right| left.site.domain.cmp(&right.site.domain));
    Ok(sites)
}

pub fn migrate_legacy_sites(legacy_dir: &Path, config_dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(legacy_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read `{}`", legacy_dir.display()));
        }
    };
    let mut moved = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let Some(stem) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|_| path.extension().is_some_and(|ext| ext == "caddy"))
        else {
            continue;
        };
        let filename = format!("{stem}.{SITE_EXTENSION}");
        let target = config_dir.join(&filename);
        let managed = entry.file_type()?.is_file()
            && fs::read_to_string(&path).is_ok_and(|contents| contents.starts_with(MANAGED_HEADER));
        if !managed
            || filename == DASHBOARD_SITE_FILE
            || filename == SETUP_SITE_FILE
            || fs::symlink_metadata(&target).is_ok()
        {
            continue;
        }
        fs::create_dir_all(config_dir)
            .with_context(|| format!("failed to create `{}`", config_dir.display()))?;
        fs::rename(&path, &target)
            .with_context(|| format!("failed to move `{}`", path.display()))?;
        moved.push(target);
    }
    Ok(moved)
}

fn reload_caddy(action: &str, dry_run: bool, user: Option<&str>) -> Result<Value> {
    Ok(HostCommand::new("systemctl")
        .args(["reload", crate::auth::service::CADDY_UNIT])
        .for_action(&INFO, action, user)
        .dry_run(dry_run)
        .run()?
        .into_json())
}

fn render_dns_field(key: &str, value: &DnsValue) -> Result<String> {
    ensure!(
        !key.is_empty() && key.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
        "invalid DNS provider key `{key}`"
    );
    let value = match value {
        DnsValue::Env(name) => {
            ensure!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'),
                "invalid environment variable for DNS provider key `{key}`"
            );
            format!("{{env.{name}}}")
        }
        DnsValue::Literal(text) => {
            ensure!(
                !text.is_empty()
                    && !text.chars().any(|c| {
                        matches!(c, '"' | '\\' | '{' | '}') || c.is_control() || c.is_whitespace()
                    }),
                "invalid value for DNS provider key `{key}`"
            );
            format!("\"{text}\"")
        }
    };
    Ok(format!("\t\t\t{key} {value}\n"))
}

impl DashboardSite {
    pub fn render(&self) -> Result<String> {
        ensure!(
            !self.address.is_empty()
                && self.address.chars().all(|ch| {
                    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':' | '/' | '[' | ']')
                }),
            "invalid dashboard site address `{}`",
            self.address
        );
        let upstream = validate_upstream(&self.upstream)?;
        let tls = match &self.tls {
            DashboardTls::Automatic => String::new(),
            DashboardTls::Internal => "\ttls internal\n".to_owned(),
            DashboardTls::Dns { provider, fields } => {
                ensure!(
                    !provider.is_empty() && provider.chars().all(|c| c.is_ascii_alphanumeric()),
                    "invalid DNS provider `{provider}`"
                );
                let mut block = format!("\ttls {{\n\t\tdns {provider} {{\n");
                for (key, value) in fields {
                    block.push_str(&render_dns_field(key, value)?);
                }
                block.push_str("\t\t}\n\t}\n");
                block
            }
        };
        let public = match &self.public_root {
            Some(root) => {
                let root = root.to_str().unwrap_or_default();
                ensure!(
                    root.starts_with('/')
                        && root.chars().all(|ch| {
                            ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.')
                        }),
                    "invalid public page directory `{root}`"
                );
                format!(
                    "\tredir /public /public/\n\thandle_path /public/* {{\n\t\troot * {root}\n\t\tfile_server\n\t}}\n"
                )
            }
            None => String::new(),
        };
        Ok(format!(
            "{DASHBOARD_HEADER}\n{} {{\n{tls}{public}\treverse_proxy {upstream}\n}}\n",
            self.address
        ))
    }
}

pub fn write_dashboard_site(config_dir: &Path, contents: &str) -> Result<Value> {
    let path = safe_join(config_dir, DASHBOARD_SITE_FILE)?;
    let changed = crate::auth::store::replace_if_changed(&path, contents.as_bytes(), SITE_MODE)?;
    Ok(json!({ "path": path, "contents": contents, "changed": changed }))
}

#[must_use]
/* on_demand with no `ask` endpoint, since the site has no host and the server's
 * addresses aren't known at boot (DHCP, Wi-Fi joined during setup). `ask` can only
 * live in terra-caddy's global options anyway, not a drop-in.
 *
 * so anyone reaching the port can make Caddy mint an internal cert for any SNI.
 * that's disk and CPU, not impersonation: only the internal CA signs, the certs
 * never leave Caddy, and the site's gone once setup completes
 */
pub fn render_setup_site() -> String {
    format!(
        "{SETUP_HEADER}\n\
         https://:{SETUP_PORT} {{\n\
         \ttls internal {{\n\
         \t\ton_demand\n\
         \t}}\n\
         \treverse_proxy 127.0.0.1:{SETUP_UPSTREAM_PORT}\n\
         }}\n"
    )
}

pub fn write_setup_site(config_dir: &Path) -> Result<bool> {
    let path = safe_join(config_dir, SETUP_SITE_FILE)?;
    crate::auth::store::replace_if_changed(&path, render_setup_site().as_bytes(), SITE_MODE)
}

pub fn remove_setup_site(config_dir: &Path) -> Result<bool> {
    crate::auth::store::remove_if_exists(&safe_join(config_dir, SETUP_SITE_FILE)?)
}

#[cfg(test)]
mod tests {
    use crate::agent::modules::Act;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::agent::modules::Mod;

    #[test]
    fn upstreams_need_one_host_and_an_unreserved_port() {
        for ok in [
            "127.0.0.1:8080",
            "[::1]:8080",
            "localhost:3000",
            "http://app.lan:80/",
        ] {
            validate_upstream(ok).unwrap();
        }
        for bad in [
            "127.0.0.1:2019",
            "[::1]:2019",
            "localhost:2019",
            "http://127.0.0.1:2019/",
            "127.0.0.1:6624",
            "127.0.0.1",
            ":8080",
            "127.0.0.1:x",
            "127.0.0.1:1 unix//run/x.sock",
        ] {
            assert!(validate_upstream(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn renders_caddy_site() {
        let response = Render(SiteRequest {
            config_dir: default_config_dir(),
            domain: "app.example.com".into(),
            upstream: "127.0.0.1:8080".into(),
            tls: true,
            dry_run: false,
            reload: false,
        })
        .handle(None)
        .unwrap();

        assert!(
            response["contents"]
                .as_str()
                .unwrap()
                .contains("app.example.com")
        );
        assert!(
            response["contents"]
                .as_str()
                .unwrap()
                .contains("reverse_proxy 127.0.0.1:8080")
        );
    }

    #[test]
    fn renders_plain_http_site_without_auto_https() {
        let site = SiteMetadata::new("app.example.com", "127.0.0.1:8080", false).unwrap();
        let contents = site.render().unwrap();
        let site_block = contents
            .lines()
            .find(|line| !line.starts_with('#'))
            .unwrap();

        assert!(site_block.starts_with("http://app.example.com "));
        assert!(!contents.contains("auto_https"));
    }

    #[test]
    fn renders_tls_site_with_bare_domain() {
        let site = SiteMetadata::new("app.example.com", "127.0.0.1:8080", true).unwrap();
        let contents = site.render().unwrap();

        assert!(contents.contains("\napp.example.com {\n"));
        assert!(!contents.contains("http://"));
    }

    #[test]
    fn renders_dashboard_sites_for_domain_and_ip_mode() {
        let domain = DashboardSite {
            address: "server.example.com".into(),
            tls: DashboardTls::Automatic,
            upstream: "127.0.0.1:3972".into(),
            public_root: None,
        };
        assert_eq!(
            domain.render().unwrap(),
            format!(
                "{DASHBOARD_HEADER}\nserver.example.com {{\n\treverse_proxy 127.0.0.1:3972\n}}\n"
            )
        );
        let ip = DashboardSite {
            address: "https://[2001:db8::1]".into(),
            tls: DashboardTls::Internal,
            upstream: "127.0.0.1:3972".into(),
            public_root: None,
        };
        assert!(
            ip.render()
                .unwrap()
                .contains("https://[2001:db8::1] {\n\ttls internal\n")
        );
        let injected = DashboardSite {
            address: "evil.example.com {\n".into(),
            ..domain.clone()
        };
        injected.render().unwrap_err();
        let public = DashboardSite {
            public_root: Some("/var/lib/kermo-public".into()),
            ..domain.clone()
        };
        assert!(public.render().unwrap().contains(
            "\thandle_path /public/* {\n\t\troot * /var/lib/kermo-public\n\t\tfile_server\n\t}\n\treverse_proxy"
        ));
        let injected = DashboardSite {
            public_root: Some("/srv {\n".into()),
            ..domain
        };
        injected.render().unwrap_err();
    }

    #[test]
    fn renders_dns_01_dashboard_sites_with_placeholders_only() {
        let site = DashboardSite {
            address: "server.example.com".into(),
            tls: DashboardTls::Dns {
                provider: "powerdns",
                fields: vec![
                    (
                        "server_url",
                        DnsValue::Literal("https://ns.example.com".into()),
                    ),
                    ("api_token", DnsValue::Env("KERMO_DNS_API_TOKEN".into())),
                ],
            },
            upstream: "127.0.0.1:3972".into(),
            public_root: None,
        };
        assert_eq!(
            site.render().unwrap(),
            format!(
                "{DASHBOARD_HEADER}\nserver.example.com {{\n\ttls {{\n\t\tdns powerdns {{\n\
                 \t\t\tserver_url \"https://ns.example.com\"\n\
                 \t\t\tapi_token {{env.KERMO_DNS_API_TOKEN}}\n\
                 \t\t}}\n\t}}\n\treverse_proxy 127.0.0.1:3972\n}}\n"
            )
        );
        for (key, value) in [
            ("api_token", DnsValue::Env("HOME}".into())),
            ("api_token", DnsValue::Env(String::new())),
            ("api_token", DnsValue::Literal("a\" }\n".into())),
            ("api_token", DnsValue::Literal("with space".into())),
            ("api_token", DnsValue::Literal("{env.HOME}".into())),
            ("api_token", DnsValue::Literal(String::new())),
            ("Key", DnsValue::Literal("x".into())),
        ] {
            let site = DashboardSite {
                tls: DashboardTls::Dns {
                    provider: "cloudflare",
                    fields: vec![(key, value)],
                },
                ..site.clone()
            };
            site.render().unwrap_err();
        }
    }

    #[test]
    fn setup_site_serves_the_oobe_with_the_internal_ca() {
        assert_eq!(
            render_setup_site(),
            format!(
                "{SETUP_HEADER}\nhttps://:6623 {{\n\ttls internal {{\n\t\ton_demand\n\t}}\n\
                 \treverse_proxy 127.0.0.1:6624\n}}\n"
            )
        );
        let dir = tempfile::tempdir().unwrap();
        assert!(write_setup_site(dir.path()).unwrap());
        assert!(!write_setup_site(dir.path()).unwrap());
        assert!(dir.path().join(SETUP_SITE_FILE).exists());
        assert_eq!(list_sites(dir.path()).unwrap().len(), 0);
        assert!(remove_setup_site(dir.path()).unwrap());
        assert!(!remove_setup_site(dir.path()).unwrap());
    }

    #[test]
    fn sites_use_terra_caddys_drop_in_directory() {
        assert_eq!(DEFAULT_CONFIG_DIR, "/etc/caddy/Caddyfile.d");
        assert_eq!(
            site_filename("app.example.com").unwrap(),
            "app_example_com.caddyfile"
        );
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("old_example_com.caddy"),
            format!("{MANAGED_HEADER}\n# kermo: {{\"domain\":\"old.example.com\",\"upstream\":\"127.0.0.1:1\",\"tls\":true}}\n"),
        )
        .unwrap();
        assert_eq!(list_sites(dir.path()).unwrap().len(), 0);
    }

    #[test]
    fn sites_of_released_versions_are_moved_to_the_drop_in_directory() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("tetra-sites");
        let sites = dir.path().join("Caddyfile.d");
        let site = |domain: &str| {
            SiteMetadata::new(domain, "127.0.0.1:8080", true)
                .unwrap()
                .render()
                .unwrap()
        };
        assert_eq!(
            migrate_legacy_sites(&legacy, &sites).unwrap(),
            Vec::<PathBuf>::new()
        );
        fs::create_dir_all(&legacy).unwrap();
        fs::write(
            legacy.join("app_example_com.caddy"),
            site("app.example.com"),
        )
        .unwrap();
        fs::write(legacy.join("mine.caddy"), "mine.example.com {\n}\n").unwrap();
        fs::write(
            legacy.join("taken_example_com.caddy"),
            site("taken.example.com"),
        )
        .unwrap();
        fs::create_dir_all(&sites).unwrap();
        fs::write(sites.join("taken_example_com.caddyfile"), "operator's\n").unwrap();

        let moved = migrate_legacy_sites(&legacy, &sites).unwrap();
        assert_eq!(moved, [sites.join("app_example_com.caddyfile")]);
        assert!(!legacy.join("app_example_com.caddy").exists());
        assert!(legacy.join("mine.caddy").exists());
        assert!(legacy.join("taken_example_com.caddy").exists());
        assert_eq!(
            fs::read_to_string(sites.join("taken_example_com.caddyfile")).unwrap(),
            "operator's\n"
        );
        let listed = ReverseProxyModule
            .handle("list", json!({ "config_dir": sites }), None)
            .unwrap();
        assert_eq!(listed["sites"].as_array().unwrap().len(), 1);
        assert_eq!(listed["sites"][0]["domain"], "app.example.com");
        let default: List = serde_json::from_value(json!({})).unwrap();
        assert_eq!(default.config_dir, Path::new(DEFAULT_CONFIG_DIR));
        assert_eq!(
            migrate_legacy_sites(&legacy, &sites).unwrap(),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn dashboard_site_is_not_listed_as_an_app_site() {
        let dir = tempfile::tempdir().unwrap();
        let site = DashboardSite {
            address: "server.example.com".into(),
            tls: DashboardTls::Automatic,
            upstream: "127.0.0.1:3972".into(),
            public_root: None,
        };
        let written = write_dashboard_site(dir.path(), &site.render().unwrap()).unwrap();
        assert_eq!(written["changed"], true);
        let path = dir.path().join(DASHBOARD_SITE_FILE);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            SITE_MODE
        );
        let again = write_dashboard_site(dir.path(), &site.render().unwrap()).unwrap();
        assert_eq!(again["changed"], false);
        assert_eq!(list_sites(dir.path()).unwrap().len(), 0);
    }

    #[test]
    fn write_and_delete_leave_unmanaged_files_alone() {
        let dir = tempfile::tempdir().unwrap();
        let write = |domain: &str| {
            Write(SiteRequest {
                config_dir: dir.path().to_path_buf(),
                domain: domain.into(),
                upstream: "127.0.0.1:9999".into(),
                tls: true,
                dry_run: false,
                reload: false,
            })
        };
        let delete = |domain: &str| Delete {
            config_dir: dir.path().to_path_buf(),
            domain: domain.into(),
            dry_run: false,
            reload: false,
        };

        for reserved in ["00-ultramarine-dashboard", "00-ultramarine-setup"] {
            write(reserved).handle(None).unwrap_err();
            delete(reserved).handle(None).unwrap_err();
        }

        let operator = dir.path().join("mine_example_com.caddyfile");
        fs::write(&operator, "mine.example.com {\n}\n").unwrap();
        write("mine.example.com").handle(None).unwrap_err();
        delete("mine.example.com").handle(None).unwrap_err();
        assert_eq!(
            fs::read_to_string(&operator).unwrap(),
            "mine.example.com {\n}\n"
        );

        write("app.example.com").handle(None).unwrap();
        write("app.example.com").handle(None).unwrap();
        delete("app.example.com").handle(None).unwrap();
        assert!(!dir.path().join("app_example_com.caddyfile").exists());
    }

    #[test]
    fn dry_run_write_does_not_create_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("demo_example_com.caddyfile");
        let response = Write(SiteRequest {
            config_dir: dir.path().to_path_buf(),
            domain: "demo.example.com".into(),
            upstream: "127.0.0.1:3972".into(),
            tls: true,
            dry_run: true,
            reload: false,
        })
        .handle(None)
        .unwrap();

        assert_eq!(response["written"], false);
        assert!(!path.exists());
    }
}

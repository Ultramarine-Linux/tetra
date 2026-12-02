use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};

use serde_json::json;

use crate::agent::modules::Mod;
use crate::prelude::*;

use crate::agent::host_command::{Commands, HostCommand, drop_in, install_drop_in, unit_enabled};
use crate::agent::module_support::{ModuleInfo, ModuleStatus, NoPayload, parse_action};
use crate::auth::{
    access::{AccessConfig, HTTPS_PORT},
    seal::{Sealer, SystemdCreds},
    secrets::{CLOUDFLARED_TOKEN, SecretStore},
    service::{AuthConfig, DEFAULT_STATE_DIR},
    store,
};

#[derive(Clone, Copy, Debug)]
pub struct RemoteAccessModule;

#[derive(Clone, Debug)]
pub struct RemoteAccessWithPaths(Paths);

const INFO: ModuleInfo = ModuleInfo {
    name: "remote_access",
    feature: "remote-access",
    description: "Reach the dashboard through Tailscale or a Cloudflare Tunnel.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "status",
        "tailscale_up",
        "tailscale_disable",
        "cloudflared_set_token",
        "cloudflared_disable",
    ],
    privileged_actions: &[
        "status",
        "tailscale_up",
        "tailscale_disable",
        "cloudflared_set_token",
        "cloudflared_disable",
    ],
};

pub const TAILSCALED: &str = "tailscaled.service";
pub const CLOUDFLARED: &str = "cloudflared.service";
const TAILSCALE_KEY_FILE: &str = "tailscale-auth-key";
const TAILSCALE_TIMEOUT: &str = "60s";
const FUNNEL_PORTS: [u16; 3] = [443, 8443, 10_000];
const TAILSCALED_DROP_IN: &str = "# Managed by Tetra (remote_access.tailscale_up).\n\
     [Service]\n\
     Environment=TS_PERMIT_CERT_UID=caddy\n";
const MAX_CREDENTIAL_LEN: usize = 4096;

#[derive(Debug, Clone)]
pub struct Paths {
    pub secrets: PathBuf,
    pub run_dir: PathBuf,
    pub systemd_dir: PathBuf,
    pub access: PathBuf,
}

#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Credential(String);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Status(NoPayload),
    TailscaleUp(TailscaleUp),
    TailscaleDisable(Disable),
    CloudflaredSetToken(CloudflaredSetToken),
    CloudflaredDisable(Disable),
}

#[derive(Debug, Deserialize)]
struct TailscaleUp {
    auth_key: Credential,
    #[serde(default = "crate::types::default_true")]
    serve: bool,
    #[serde(default)]
    funnel: bool,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Deserialize)]
struct CloudflaredSetToken {
    token: Credential,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Deserialize)]
struct Disable {
    #[serde(default)]
    dry_run: bool,
}

impl RemoteAccessModule {
    #[must_use]
    pub const fn with_paths(paths: Paths) -> RemoteAccessWithPaths {
        RemoteAccessWithPaths(paths)
    }
}

impl Default for Paths {
    fn default() -> Self {
        Self::for_config(&AuthConfig::system(DEFAULT_STATE_DIR.into()))
    }
}

impl Paths {
    #[must_use]
    pub fn for_config(config: &AuthConfig) -> Self {
        Self {
            secrets: config.secrets_dir(),
            run_dir: config.run_dir.clone(),
            systemd_dir: config.systemd_dir.clone(),
            access: config.access_path(),
        }
    }

    fn secret_store(&self) -> SecretStore {
        SecretStore::new(self.secrets.clone())
    }

    fn drop_in(&self, unit: &str) -> PathBuf {
        drop_in(&self.systemd_dir, unit)
    }
}

#[must_use]
pub fn tailscale_set_up(systemd_dir: &Path) -> bool {
    drop_in(systemd_dir, TAILSCALED).exists()
}

impl Mod for RemoteAccessModule {
    fn info(&self) -> ModuleInfo {
        INFO
    }

    fn handle(&self, action: &str, payload: Value, _user: Option<&str>) -> Result<Value> {
        handle(&Paths::default(), action, payload)
    }

    #[cfg(test)]
    fn action_names(&self) -> Option<&'static [&'static str]> {
        Some(crate::agent::module_support::variant_names::<Action>())
    }
}

impl Mod for RemoteAccessWithPaths {
    fn info(&self) -> ModuleInfo {
        INFO
    }

    fn handle(&self, action: &str, payload: Value, _user: Option<&str>) -> Result<Value> {
        handle(&self.0, action, payload)
    }

    #[cfg(test)]
    fn action_names(&self) -> Option<&'static [&'static str]> {
        Some(crate::agent::module_support::variant_names::<Action>())
    }
}

fn handle(paths: &Paths, action: &str, payload: Value) -> Result<Value> {
    let action: Action = parse_action(action, payload)?;
    match action {
        Action::Status(NoPayload {}) => Ok(status()),
        Action::TailscaleUp(p) => tailscale_up(paths, &p.auth_key, p.serve, p.funnel, p.dry_run),
        Action::TailscaleDisable(p) => tailscale_disable(paths, p.dry_run),
        Action::CloudflaredSetToken(p) => {
            cloudflared_set_token(paths, &SystemdCreds, &p.token, p.dry_run)
        }
        Action::CloudflaredDisable(p) => cloudflared_disable(paths, p.dry_run),
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential(..)")
    }
}

fn validate_credential(what: &str, value: &Credential) -> Result<()> {
    let value = &value.0;
    ensure!(
        (1..=MAX_CREDENTIAL_LEN).contains(&value.len())
            && value.chars().all(|c| c.is_ascii_graphic()),
        "the {what} must be 1 to {MAX_CREDENTIAL_LEN} printable ASCII characters without spaces"
    );
    Ok(())
}

fn caddy_port(access: &Path) -> Result<u16> {
    Ok(AccessConfig::load(access)
        .context("failed to read the dashboard's port")?
        .and_then(|access| access.port)
        .unwrap_or(HTTPS_PORT))
}

fn tailscale_up(
    paths: &Paths,
    auth_key: &Credential,
    serve: bool,
    funnel: bool,
    dry_run: bool,
) -> Result<Value> {
    validate_credential("auth key", auth_key)?;
    let port = caddy_port(&paths.access)?;
    ensure!(
        !funnel || FUNNEL_PORTS.contains(&port),
        "Tailscale Funnel only publishes ports 443, 8443 and 10000, and the dashboard is on {port}"
    );
    // remember what was already there so a failure only undoes what this call did
    let was_running = !dry_run && (unit_enabled(TAILSCALED) || unit_active(TAILSCALED));
    let had_drop_in = paths.drop_in(TAILSCALED).exists();
    let mut commands = Commands::new(dry_run);
    let new_drop_in = commands.install_drop_in(&paths.drop_in(TAILSCALED), TAILSCALED_DROP_IN)?;
    let result = bring_up_tailscale(
        paths,
        &mut commands,
        auth_key,
        new_drop_in,
        serve,
        funnel,
        port,
    );
    if let Err(error) = result {
        if dry_run {
            return Err(error);
        }
        let mut undo = Commands::new(false);
        return Err(
            match undo_tailscale_up(paths, was_running, had_drop_in, &mut undo) {
                Ok(()) => error,
                Err(undo) => {
                    anyhow::anyhow!("{error:#}; undoing the Tailscale setup also failed: {undo:#}")
                }
            },
        );
    }
    let hostname = if dry_run {
        None
    } else {
        current_tailnet_hostname()
    };
    Ok(json!({
        "enabled": true,
        "serve": serve || funnel,
        "funnel": funnel,
        "target": forward_target(port),
        "hostname": hostname,
        "dry_run": dry_run,
        "commands": commands.done,
    }))
}

fn forward_target(port: u16) -> String {
    format!("tcp://127.0.0.1:{port}")
}

fn bring_up_tailscale(
    paths: &Paths,
    commands: &mut Commands<'_>,
    auth_key: &Credential,
    new_drop_in: bool,
    serve: bool,
    funnel: bool,
    port: u16,
) -> Result<()> {
    if new_drop_in {
        // a running tailscaled only picks up the new environment on restart
        commands.run("systemctl", &["enable", TAILSCALED])?;
        commands.run("systemctl", &["restart", TAILSCALED])?;
    } else {
        commands.run("systemctl", &["enable", "--now", TAILSCALED])?;
    }

    // unique per call so concurrent calls can't read or delete each other's key
    let key_file = paths.run_dir.join(format!(
        "{TAILSCALE_KEY_FILE}-{}-{:08x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let key_arg = format!("--auth-key=file:{}", key_file.display());
    if !commands.dry_run() {
        fs::create_dir_all(&paths.run_dir)
            .with_context(|| format!("failed to create `{}`", paths.run_dir.display()))?;
        write_key_file(&key_file, auth_key)?;
    }
    let timeout_arg = format!("--timeout={TAILSCALE_TIMEOUT}");
    let up = commands.run("tailscale", &["up", &timeout_arg, &key_arg]);
    if !commands.dry_run() {
        store::remove(&key_file)?;
    }
    up?;

    // reset first or turning serve/funnel off wouldn't stick
    commands.run("tailscale", &["serve", "reset"])?;
    // raw TCP so Caddy terminates TLS and routes by name like on the LAN.
    // no PROXY protocol though, so every client shows up to Caddy as 127.0.0.1
    let tcp = format!("--tcp={port}");
    let target = forward_target(port);
    // serve and funnel have no timeout option, and they wait forever if the
    // tailnet policy doesn't allow them
    if funnel || serve {
        let forward = if funnel { "funnel" } else { "serve" };
        commands.run(
            "timeout",
            &[
                TAILSCALE_TIMEOUT,
                "tailscale",
                forward,
                "--bg",
                &tcp,
                &target,
            ],
        )?;
    }
    Ok(())
}

fn write_key_file(path: &Path, key: &Credential) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to create `{}`", path.display()))?;
    if let Err(error) = file.write_all(key.0.as_bytes()) {
        drop(file);
        store::remove(path)?;
        return Err(error).with_context(|| format!("failed to write `{}`", path.display()));
    }
    Ok(())
}

fn undo_tailscale_up(
    paths: &Paths,
    was_running: bool,
    had_drop_in: bool,
    commands: &mut Commands<'_>,
) -> Result<()> {
    let disabled = if was_running {
        Ok(())
    } else {
        commands.run("systemctl", &["disable", "--now", TAILSCALED])
    };
    let removed = if had_drop_in {
        Ok(())
    } else {
        commands
            .remove_drop_in(&paths.drop_in(TAILSCALED))
            .map(drop)
    };
    disabled.and(removed)
}

fn tailscale_disable(paths: &Paths, dry_run: bool) -> Result<Value> {
    let mut commands = Commands::new(dry_run);
    // fails when tailscaled isn't running, and then there's nothing to reset anyway
    commands.run_ignoring_failure("tailscale", &["serve", "reset"]);
    disable_service(paths, commands, TAILSCALED, || Ok(()))
}

fn disable_service(
    paths: &Paths,
    mut commands: Commands<'_>,
    unit: &str,
    forget: impl FnOnce() -> Result<()>,
) -> Result<Value> {
    let dry_run = commands.dry_run();
    let disabled = commands.run_ignoring_failure("systemctl", &["disable", "--now", unit]);
    if !dry_run {
        forget()?;
    }
    commands.remove_drop_in(&paths.drop_in(unit))?;
    let enabled = !disabled && unit_enabled(unit);
    Ok(json!({ "enabled": enabled, "dry_run": dry_run, "commands": commands.done }))
}

fn cloudflared_drop_in(credential: &Path) -> String {
    format!(
        "# Managed by Tetra (remote_access.cloudflared_set_token).\n\
         [Service]\n\
         LoadCredentialEncrypted={CLOUDFLARED_TOKEN}:{}\n\
         Environment=TUNNEL_TOKEN_FILE=%d/{CLOUDFLARED_TOKEN}\n\
         ExecStart=\n\
         ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run\n",
        credential.display()
    )
}

fn install_cloudflared_token(
    paths: &Paths,
    sealer: &dyn Sealer,
    token: &Credential,
) -> Result<PathBuf> {
    let credential = paths
        .secret_store()
        .put(sealer, CLOUDFLARED_TOKEN, token.0.as_bytes())?;
    let drop_in = paths.drop_in(CLOUDFLARED);
    install_drop_in(&drop_in, &cloudflared_drop_in(&credential), false)?;
    Ok(drop_in)
}

fn cloudflared_set_token(
    paths: &Paths,
    sealer: &dyn Sealer,
    token: &Credential,
    dry_run: bool,
) -> Result<Value> {
    validate_credential("tunnel token", token)?;
    let drop_in = if dry_run {
        paths.drop_in(CLOUDFLARED)
    } else {
        install_cloudflared_token(paths, sealer, token)?
    };
    let mut commands = Commands::new(dry_run);
    commands.run("systemctl", &["daemon-reload"])?;
    commands.run("systemctl", &["enable", CLOUDFLARED])?;
    // restart, not start, so a new token replaces a running tunnel
    commands.run("systemctl", &["restart", CLOUDFLARED])?;
    Ok(json!({
        "enabled": true,
        "drop_in": drop_in,
        "dry_run": dry_run,
        "commands": commands.done,
    }))
}

fn cloudflared_disable(paths: &Paths, dry_run: bool) -> Result<Value> {
    disable_service(paths, Commands::new(dry_run), CLOUDFLARED, || {
        paths.secret_store().remove(CLOUDFLARED_TOKEN)
    })
}

fn unit_active(unit: &str) -> bool {
    HostCommand::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .run()
        .is_ok()
}

fn status() -> Value {
    let mut tailscale =
        json!({ "enabled": unit_enabled(TAILSCALED), "serve": false, "funnel": false });
    if unit_active(TAILSCALED) {
        if let Some(serve) = HostCommand::new("tailscale")
            .args(["serve", "status", "--json"])
            .run()
            .ok()
            .and_then(|result| serde_json::from_str(&result.stdout).ok())
        {
            let (serve, funnel) = serve_state(&serve);
            tailscale["serve"] = serve.into();
            tailscale["funnel"] = funnel.into();
        }
        if let Some(hostname) = current_tailnet_hostname() {
            tailscale["hostname"] = hostname.into();
        }
    }
    json!({
        "tailscale": tailscale,
        "cloudflared": { "enabled": unit_enabled(CLOUDFLARED) },
    })
}

fn serve_state(status: &Value) -> (bool, bool) {
    let non_empty = |key: &str| {
        status
            .get(key)
            .and_then(Value::as_object)
            .is_some_and(|map| !map.is_empty())
    };
    let funnel = status
        .get("AllowFunnel")
        .and_then(Value::as_object)
        .is_some_and(|map| map.values().any(|allowed| allowed == &Value::Bool(true)));
    (non_empty("TCP") || non_empty("Web") || funnel, funnel)
}

fn current_tailnet_hostname() -> Option<String> {
    HostCommand::new("tailscale")
        .args(["status", "--json", "--self"])
        .run()
        .ok()
        .and_then(|result| serde_json::from_str(&result.stdout).ok())
        .and_then(|status: Value| tailnet_hostname(&status))
}

fn tailnet_hostname(status: &Value) -> Option<String> {
    status["Self"]["DNSName"]
        .as_str()
        .map(|name| name.trim_end_matches('.').to_owned())
        .filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use serde_json::json;

    use super::*;
    use crate::auth::testing::FakeSealer;

    const KEY: &str = "tskey-auth-kSECRET-0123456789abcdef";
    const TOKEN: &str = "eyJhIjoiU0VDUkVUIn0";

    fn paths(root: &Path) -> Paths {
        Paths {
            secrets: root.join("var/lib/tetra/secrets"),
            run_dir: root.join("run/tetra"),
            systemd_dir: root.join("etc/systemd/system"),
            access: root.join("var/lib/tetra/access.json"),
        }
    }

    fn commands(response: &Value) -> Vec<String> {
        response["commands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|command| command["command"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn tailscale_up_serves_by_default_and_never_puts_the_key_on_a_command_line() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let key = Credential(KEY.into());
        let response = tailscale_up(&paths, &key, true, false, true).unwrap();
        let mut commands = commands(&response);
        let up = commands.remove(3);
        let key_file = up
            .strip_prefix("tailscale up --timeout=60s --auth-key=file:")
            .unwrap()
            .strip_prefix(&format!("{}/", paths.run_dir.display()))
            .unwrap();
        assert!(
            key_file.starts_with(&format!("tailscale-auth-key-{}-", std::process::id())),
            "{key_file}"
        );
        assert_eq!(
            commands,
            [
                "systemctl daemon-reload",
                "systemctl enable tailscaled.service",
                "systemctl restart tailscaled.service",
                "tailscale serve reset",
                "timeout 60s tailscale serve --bg --tcp=443 tcp://127.0.0.1:443",
            ]
        );
        assert_eq!(response["serve"], true);
        assert_eq!(response["funnel"], false);
        assert!(!response.to_string().contains(KEY));
        assert!(!paths.secrets.exists());
        assert!(!paths.run_dir.exists());
        assert!(!paths.drop_in(TAILSCALED).exists());
    }

    #[test]
    fn the_auth_key_file_is_new_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        write_key_file(&path, &Credential(KEY.into())).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), KEY);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_key_file(&path, &Credential(KEY.into())).unwrap_err();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("target"), &link).unwrap();
        write_key_file(&link, &Credential(KEY.into())).unwrap_err();
        assert!(!dir.path().join("target").exists());
    }

    #[test]
    fn an_unreadable_access_file_is_an_error_not_port_443() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        assert_eq!(caddy_port(&paths.access).unwrap(), 443);
        fs::create_dir_all(paths.access.parent().unwrap()).unwrap();
        fs::write(&paths.access, "not json").unwrap();
        caddy_port(&paths.access).unwrap_err();
        let key = Credential(KEY.into());
        for dry_run in [false, true] {
            let error = tailscale_up(&paths, &key, true, false, dry_run).unwrap_err();
            assert!(
                format!("{error:#}").contains("dashboard's port"),
                "{error:#}"
            );
        }
    }

    #[test]
    fn caddy_may_fetch_the_tailnet_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        assert!(install_drop_in(&paths.drop_in(TAILSCALED), TAILSCALED_DROP_IN, false).unwrap());
        let drop_in = paths.systemd_dir.join("tailscaled.service.d/50-tetra.conf");
        assert_eq!(
            fs::read_to_string(&drop_in).unwrap(),
            "# Managed by Tetra (remote_access.tailscale_up).\n[Service]\n\
             Environment=TS_PERMIT_CERT_UID=caddy\n"
        );
        let key = Credential(KEY.into());
        let response = tailscale_up(&paths, &key, true, false, true).unwrap();
        assert_eq!(
            commands(&response)[0],
            "systemctl enable --now tailscaled.service"
        );

        let response = tailscale_disable(&paths, true).unwrap();
        assert_eq!(
            commands(&response),
            [
                "tailscale serve reset",
                "systemctl disable --now tailscaled.service",
                "systemctl daemon-reload",
            ]
        );
    }

    #[test]
    fn the_serve_default_and_funnel_are_explicit() {
        let payload: TailscaleUp = serde_json::from_value(json!({"auth_key": KEY})).unwrap();
        assert!(payload.serve);
        assert!(!payload.funnel);
        assert!(!format!("{payload:?}").contains(KEY));

        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let key = Credential(KEY.into());
        let funnel = tailscale_up(&paths, &key, true, true, true).unwrap();
        assert_eq!(
            commands(&funnel).last().unwrap(),
            "timeout 60s tailscale funnel --bg --tcp=443 tcp://127.0.0.1:443"
        );
        let neither = tailscale_up(&paths, &key, false, false, true).unwrap();
        assert_eq!(commands(&neither).last().unwrap(), "tailscale serve reset");
        assert_eq!(neither["serve"], false);
    }

    #[test]
    fn tailscale_forwards_the_port_caddy_serves_the_dashboard_on() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let key = Credential(KEY.into());
        for (port, funnel_allowed) in [(8443, true), (9443, false)] {
            let request: crate::auth::access::AccessRequest = serde_json::from_value(json!({
                "mode": "domain", "hostname": "server.tail1234.ts.net", "port": port
            }))
            .unwrap();
            let mut access = AccessConfig::from_request(
                &request,
                crate::auth::access::DEFAULT_DASHBOARD_UPSTREAM,
            )
            .unwrap();
            access.save(&paths.access).unwrap();

            let served = tailscale_up(&paths, &key, true, false, true).unwrap();
            assert_eq!(
                commands(&served).last().unwrap(),
                &format!("timeout 60s tailscale serve --bg --tcp={port} tcp://127.0.0.1:{port}")
            );
            let funneled = tailscale_up(&paths, &key, true, true, true);
            assert_eq!(funneled.is_ok(), funnel_allowed, "{port}");
        }
    }

    #[test]
    fn credentials_are_validated() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        for bad in ["", "tskey with space", "tskey\n--advertise-exit-node"] {
            tailscale_up(&paths, &Credential(bad.into()), true, false, true).unwrap_err();
            cloudflared_set_token(&paths, &FakeSealer, &Credential(bad.into()), true).unwrap_err();
        }
    }

    #[test]
    fn cloudflared_token_is_sealed_and_loaded_as_a_systemd_credential() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let drop_in =
            install_cloudflared_token(&paths, &FakeSealer, &Credential(TOKEN.into())).unwrap();
        assert_eq!(
            drop_in,
            paths
                .systemd_dir
                .join("cloudflared.service.d/50-tetra.conf")
        );
        let unit = fs::read_to_string(&drop_in).unwrap();
        let credential = paths.secrets.join("tetra-cloudflared-token.cred");
        assert!(unit.contains(&format!(
            "LoadCredentialEncrypted=tetra-cloudflared-token:{}\n",
            credential.display()
        )));
        assert!(unit.contains("Environment=TUNNEL_TOKEN_FILE=%d/tetra-cloudflared-token\n"));
        assert!(
            unit.contains(
                "ExecStart=\nExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run\n"
            )
        );
        assert!(!unit.contains(TOKEN));
        assert_eq!(
            FakeSealer
                .unseal(CLOUDFLARED_TOKEN, &fs::read(&credential).unwrap())
                .unwrap(),
            TOKEN.as_bytes()
        );
        assert_eq!(
            fs::metadata(&credential).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn cloudflared_set_token_restarts_the_tunnel_and_disable_forgets_it() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let response =
            cloudflared_set_token(&paths, &FakeSealer, &Credential(TOKEN.into()), true).unwrap();
        assert_eq!(
            commands(&response),
            [
                "systemctl daemon-reload",
                "systemctl enable cloudflared.service",
                "systemctl restart cloudflared.service",
            ]
        );
        assert!(!response.to_string().contains(TOKEN));

        install_cloudflared_token(&paths, &FakeSealer, &Credential(TOKEN.into())).unwrap();
        let response = cloudflared_disable(&paths, true).unwrap();
        assert_eq!(
            commands(&response),
            [
                "systemctl disable --now cloudflared.service",
                "systemctl daemon-reload",
            ]
        );
        assert_eq!(response["enabled"], false);
        assert!(paths.drop_in(CLOUDFLARED).exists());
    }

    #[test]
    fn tailscale_disable_resets_serve_and_stops_tailscaled() {
        let dir = tempfile::tempdir().unwrap();
        let response = tailscale_disable(&paths(dir.path()), true).unwrap();
        assert_eq!(
            commands(&response),
            [
                "tailscale serve reset",
                "systemctl disable --now tailscaled.service",
            ]
        );
        assert_eq!(response["enabled"], false);
    }

    #[test]
    fn reads_serve_and_funnel_state() {
        assert_eq!(serve_state(&json!({})), (false, false));
        let served = json!({
            "TCP": {"443": {"HTTPS": true}},
            "Web": {"server.tail1234.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3972"}}}}
        });
        assert_eq!(serve_state(&served), (true, false));
        let mut funneled = served;
        funneled["AllowFunnel"] = json!({"server.tail1234.ts.net:443": true});
        assert_eq!(serve_state(&funneled), (true, true));
        assert_eq!(
            tailnet_hostname(&json!({"Self": {"DNSName": "server.tail1234.ts.net."}})),
            Some("server.tail1234.ts.net".into())
        );
        assert_eq!(tailnet_hostname(&json!({})), None);
    }

    #[test]
    fn status_takes_null_or_an_empty_object() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        for payload in [Value::Null, json!({})] {
            let response = handle(&paths, "status", payload).unwrap();
            assert!(response["tailscale"]["enabled"].is_boolean(), "{response}");
        }
    }

    #[test]
    fn a_failed_tailscale_up_undoes_only_what_it_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let drop_in = paths.drop_in(TAILSCALED);
        let undo = |was_running, had_drop_in| {
            let mut commands = Commands::fake(false, "");
            undo_tailscale_up(&paths, was_running, had_drop_in, &mut commands).unwrap();
            commands
                .done
                .iter()
                .map(|command| command["command"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };

        assert!(install_drop_in(&drop_in, TAILSCALED_DROP_IN, false).unwrap());
        assert_eq!(
            undo(false, false),
            [
                "systemctl disable --now tailscaled.service",
                "systemctl daemon-reload"
            ]
        );
        assert!(!drop_in.exists());

        assert!(install_drop_in(&drop_in, TAILSCALED_DROP_IN, false).unwrap());
        assert_eq!(undo(true, true), Vec::<String>::new());
        assert!(drop_in.exists());
    }

    #[test]
    fn disabling_takes_no_payload() {
        // parse only, handling it would disable the host's actual services
        for action in ["tailscale_disable", "cloudflared_disable"] {
            let action: Action = parse_action(action, Value::Null).unwrap();
            assert!(matches!(
                action,
                Action::TailscaleDisable(Disable { dry_run: false })
                    | Action::CloudflaredDisable(Disable { dry_run: false })
            ));
        }
    }

    #[test]
    fn every_action_but_capabilities_is_privileged() {
        for action in INFO.actions {
            if !matches!(*action, "capabilities" | "plan") {
                assert!(INFO.is_privileged(action), "{action}");
            }
        }
    }
}

use std::{
    fs,
    future::Future,
    io::{self, Read},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use clap::Parser as _;
use tokio::sync::watch;

mod cli;

use cli::{
    AgentConnectCli, AgentDispatchCli, AgentServeCli, AuthCommand, Cli, Commands, ConsolePaths,
    DaemonArgs, RenderCli, ResetSecondFactorCli, SetupCodeCli, SetupCommand, SetupCompleteCli,
};
#[cfg(feature = "dev-listener")]
use cli::{AgentWsServeCli, DevClient};
use tetra::{
    agent::{
        AgentCommand, Dispatcher, apps_account,
        config::RuntimeConfig,
        identity::{HostIdentity, public_key_fingerprint},
        local_protocol::LocalServer,
        local_socket,
        peer::{self, PeerPolicy},
        queue::{DEFAULT_QUEUE_CAPACITY, DispatchQueue},
        remote,
        shell::ShellServer,
        transport::TransportConfig,
        websocket::WebSocketAgentConfig,
    },
    auth::{
        self, AuthConfig, AuthService, Backends,
        accounts::{DEFAULT_EXCLUDED, LoginPolicy, SystemAccounts},
        audit::{self as action_log, AuditLog},
        clock::SystemClock,
        host::SystemHost,
        pam::{self as tetra_pam, LibPam},
        seal::SystemdCreds,
    },
    catalog::FileRender,
    enrollment::{self, store::Enrollment},
};

/// How often in-memory session activity is written to disk.
const SESSION_FLUSH_INTERVAL: Duration = Duration::from_mins(1);

/// Where the daemon serves local clients.
enum Listener {
    /// The Unix socket, identifying clients by their peer credentials.
    Socket { path: PathBuf, peers: PeerPolicy },
    /// Loopback TCP, every connection taken to be one client.
    #[cfg(feature = "dev-listener")]
    Tcp {
        listener: tokio::net::TcpListener,
        client: auth::sessions::ClientKind,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // reqwest is built without its own provider and uses this one.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a rustls crypto provider was already installed"))?;

    match cli.command {
        Commands::Render(cli) => render(cli),
        Commands::AgentServe(cli) => Box::pin(agent_serve(cli)).await,
        Commands::AgentDispatch(cli) => agent_dispatch(cli).await,
        Commands::AgentConnect(cli) => agent_connect(cli).await,
        #[cfg(feature = "dev-listener")]
        Commands::AgentWsServe(cli) => Box::pin(agent_ws_serve(cli)).await,
        Commands::Enroll(options) => enrollment::run(options).await,
        Commands::Unenroll(cli) => enrollment::unenroll(&enrollment::UnenrollOptions {
            enrollment_dir: cli.enrollment_dir,
            skip_service: cli.skip_service,
        }),
        Commands::Auth(AuthCommand::ResetSecondFactor(cli)) => reset_second_factor(&cli),
        Commands::Setup(SetupCommand::Code(cli)) => setup_code(cli),
        Commands::Setup(SetupCommand::Complete(cli)) => setup_complete(cli),
        Commands::Setup(SetupCommand::FinishHandoff(cli)) => setup_finish_handoff(cli),
    }
}

fn require_root(what: &str) -> Result<()> {
    anyhow::ensure!(
        nix::unistd::geteuid().is_root(),
        "{what} must be run as root"
    );
    Ok(())
}

fn login_policy() -> Result<LoginPolicy> {
    LoginPolicy::load(
        "/etc/login.defs".as_ref(),
        "/etc/shells".as_ref(),
        DEFAULT_EXCLUDED
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
    )
}

fn system_auth(
    config: AuthConfig,
    pam_service: String,
    queue: DispatchQueue,
) -> Result<AuthService> {
    AuthService::new(
        config,
        Backends {
            accounts: Arc::new(SystemAccounts::default()),
            passwords: Arc::new(LibPam {
                service: pam_service,
            }),
            sealer: Arc::new(SystemdCreds),
            clock: Arc::new(SystemClock),
            policy: login_policy()?,
            host: Arc::new(SystemHost),
        },
        queue,
    )
}

fn reset_second_factor(cli: &ResetSecondFactorCli) -> Result<()> {
    require_root("tetra auth reset-2fa")?;
    let result = auth::service::reset_second_factor(
        &cli.state_dir,
        &SystemAccounts::default(),
        &cli.user,
        cli.passkeys,
    )?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

/// The auth service for a one-shot console command.
fn console_auth(paths: ConsolePaths) -> Result<AuthService> {
    let config = AuthConfig {
        caddy_sites_dir: paths.caddy_sites_dir,
        ..AuthConfig::system(paths.state_dir)
    };
    let queue = DispatchQueue::spawn(config.dispatcher(), 1);
    system_auth(config, tetra_pam::DEFAULT_SERVICE.into(), queue)
}

fn setup_complete(cli: SetupCompleteCli) -> Result<()> {
    require_root("tetra setup complete")?;
    let handoff = console_auth(cli.paths)?.complete_setup_from_console()?;
    println!("setup completed; the setup code is disabled");
    if let Some(error) = handoff.dashboard_error {
        eprintln!("the dashboard did not start: {error}");
    }
    if let Some(error) = handoff.oobe_error {
        eprintln!("the OOBE was not stopped: {error}");
    }
    Ok(())
}

fn setup_finish_handoff(cli: SetupCompleteCli) -> Result<()> {
    require_root("tetra setup finish-handoff")?;
    console_auth(cli.paths)?.finish_handoff()?;
    eprintln!("the OOBE is stopped; the dashboard has taken over");
    Ok(())
}

fn setup_code(cli: SetupCodeCli) -> Result<()> {
    require_root("tetra setup code")?;
    // Printing must not create a code that the console does not show, so
    // every form publishes; `--publish` (the boot unit) only skips printing.
    let auth = console_auth(cli.paths)?;
    let code = auth.publish_setup_code()?;
    // Caddy creates its internal CA the first time it serves the OOBE's
    // site, so right after the first boot there may be none yet.
    let ca_fingerprint = auth.internal_ca_fingerprint();
    match code {
        Some(_) if cli.publish => eprintln!("published the setup code to the console"),
        code if cli.json => println!(
            "{}",
            serde_json::json!({ "code": code, "ca_fingerprint": ca_fingerprint })
        ),
        Some(code) => {
            println!("{code}");
            match ca_fingerprint {
                Some(fingerprint) => println!("CA SHA-256 {fingerprint}"),
                None => eprintln!("Caddy has not created its internal CA yet"),
            }
        }
        None => eprintln!("setup is complete; there is no setup code"),
    }
    Ok(())
}

fn render(cli: RenderCli) -> Result<()> {
    if let Some(output_dir) = &cli.output_dir
        && !cli.dry_run
    {
        fs::create_dir_all(output_dir).with_context(|| {
            format!(
                "failed to create output directory `{}`",
                output_dir.display()
            )
        })?;
    }
    let (resources, _) = FileRender {
        recipe_path: cli.recipe,
        templates_dir: cli.templates_dir,
        source: None,
        allow_unpinned_images: false,
        values_path: cli.values,
        output_dir: cli.output_dir,
        dry_run: cli.dry_run,
    }
    .render()?;

    // In dry-run mode the renderer already skipped writes; print each resource
    // to stdout with a `--- filename` separator so the caller can preview what
    // would land on disk.
    if cli.dry_run {
        for resource in resources {
            println!("--- {}", resource.filename);
            print!("{}", resource.contents);
            if !resource.contents.ends_with('\n') {
                println!();
            }
        }
    }

    Ok(())
}

async fn agent_dispatch(cli: AgentDispatchCli) -> Result<()> {
    // Read the command envelope from either a path arg or stdin. Stdin lets
    // the agent be driven from a shell pipeline without a temp file.
    let text = if let Some(path) = cli.command {
        fs::read_to_string(&path)
            .with_context(|| format!("failed to read command `{}`", path.display()))?
    } else {
        let mut text = String::new();
        io::stdin()
            .read_to_string(&mut text)
            .context("failed to read command from stdin")?;
        text
    };

    let command: AgentCommand =
        serde_json::from_str(&text).context("failed to parse agent command JSON")?;
    let response = tokio::task::spawn_blocking(move || Dispatcher::full().dispatch(command))
        .await
        .context("dispatch failed")?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

/// Move the app sites released versions kept in
/// [`LEGACY_CONFIG_DIR`](tetra::agent::modules::reverse_proxy::LEGACY_CONFIG_DIR)
/// to the module's own
/// [`DEFAULT_CONFIG_DIR`](tetra::agent::modules::reverse_proxy::DEFAULT_CONFIG_DIR),
/// where `reverse_proxy.list`, `write`, and `delete` look for them (not
/// `--caddy-sites-dir`, which only holds Tetra's own sites), and have Caddy
/// pick them up. Failures are logged.
#[cfg(feature = "reverse-proxy")]
fn migrate_legacy_proxy_sites() {
    use std::path::Path;
    use tetra::agent::{host_command::HostCommand, modules::reverse_proxy};
    use tetra::auth::service::CADDY_UNIT;

    let legacy = Path::new(reverse_proxy::LEGACY_CONFIG_DIR);
    let sites_dir = Path::new(reverse_proxy::DEFAULT_CONFIG_DIR);
    match reverse_proxy::migrate_legacy_sites(legacy, sites_dir) {
        Ok(moved) if moved.is_empty() => {}
        Ok(moved) => {
            for path in &moved {
                eprintln!("moved a reverse_proxy site to `{}`", path.display());
            }
            let reload = ["--no-block", "try-reload-or-restart", CADDY_UNIT];
            if let Err(error) = HostCommand::new("systemctl").args(reload).run() {
                eprintln!("failed to reload Caddy: {error:#}");
            }
        }
        Err(error) => eprintln!(
            "failed to move the reverse_proxy sites of `{}`: {error:#}",
            legacy.display()
        ),
    }
}

async fn agent_serve(cli: AgentServeCli) -> Result<()> {
    let hangup = hangup_signal()?;
    let listener = Listener::Socket {
        path: cli.socket,
        peers: PeerPolicy::from_users(&cli.dashboard_user, &cli.oobe_user),
    };
    Box::pin(run_daemon(cli.daemon, listener, hangup)).await
}

#[cfg(feature = "dev-listener")]
async fn agent_ws_serve(cli: AgentWsServeCli) -> Result<()> {
    let hangup = hangup_signal()?;
    let client = match cli.client {
        DevClient::Dashboard => auth::sessions::ClientKind::Dashboard,
        DevClient::Oobe => auth::sessions::ClientKind::Oobe,
    };
    let listener = tetra::agent::dev_listener::bind(cli.listen).await?;
    let listener = Listener::Tcp { listener, client };
    Box::pin(run_daemon(cli.daemon, listener, hangup)).await
}

fn hangup_signal() -> Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("failed to install the SIGHUP handler")
}

async fn run_daemon(
    cli: DaemonArgs,
    listener: Listener,
    hangup: tokio::signal::unix::Signal,
) -> Result<()> {
    let identity = HostIdentity::load_or_generate(&cli.identity_dir)?;
    let host_fingerprint = public_key_fingerprint(&identity.verifying_key());
    eprintln!("host identity: {}", identity.path().display());
    eprintln!("host fingerprint: {host_fingerprint}");

    let config = AuthConfig {
        caddy_sites_dir: cli.caddy_sites_dir,
        dashboard_upstream: cli.dashboard_upstream,
        public_dir: cli.public_dir,
        ..AuthConfig::system(cli.state_dir)
    };
    // awaited, so the sites are in place before the dispatcher serves `reverse_proxy`
    #[cfg(feature = "reverse-proxy")]
    if let Err(error) = tokio::task::spawn_blocking(migrate_legacy_proxy_sites).await {
        eprintln!("failed to move the reverse_proxy sites: {error}");
    }
    let queue = DispatchQueue::spawn(config.dispatcher(), DEFAULT_QUEUE_CAPACITY);
    let auth = system_auth(config, cli.pam_service, queue.clone())?;
    // Off the serving path: it waits for systemctl.
    let resume = auth.clone();
    tokio::task::spawn_blocking(move || resume.resume_handoff());
    // A network change a previous run left awaiting confirmation: re-arm its
    // rollback (or do it now, if overdue) even if no network action follows.
    #[cfg(feature = "network")]
    tokio::task::spawn_blocking(tetra::agent::modules::network::recover_pending);
    let audit = auth.audit();
    let shells = ShellServer::system(cli.shell_pam_service);
    // Web shells a previous run left behind (a crash or restart hangs up
    // their terminals, which a shell may ignore). Asynchronous, and it
    // leaves alone the shells this run opens meanwhile. Only the real
    // daemon: a development listener run on the same host would otherwise
    // stop `tetra.service`'s live shells.
    if matches!(listener, Listener::Socket { .. }) {
        let sweep = shells.clone();
        tokio::spawn(async move { sweep.stop_leftover_units().await });
    }
    let server = LocalServer {
        auth: auth.clone(),
        host_fingerprint,
        shells,
    };
    apps_account::check_apps_account();
    let serve = match listener {
        Listener::Socket { path, peers } => {
            let listener = local_socket::listener(&path)?;
            peer::check_socket_group();
            Box::pin(local_socket::serve(listener, server, peers))
                as std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>>
        }
        #[cfg(feature = "dev-listener")]
        Listener::Tcp { listener, client } => {
            Box::pin(tetra::agent::dev_listener::serve(listener, server, client))
        }
    };

    let enrollment_dir = cli.enrollment_dir;
    let select = move |config: &RuntimeConfig| remote::connection_from(config, &enrollment_dir);
    let (sender, settings) = watch::channel(select(&RuntimeConfig::load_or_disabled(&cli.config)));
    // systemd stops the service with SIGTERM; both signals flush sessions.
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("failed to install the SIGTERM handler")?;
    let result = tokio::select! {
        result = serve => result,
        () = remote::supervise(settings, queue, audit) => Ok(()),
        result = remote::reload_on_hangup(hangup, cli.config, sender, select) => result,
        () = auth.flush_sessions_every(SESSION_FLUSH_INTERVAL) => Ok(()),
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
        _ = terminate.recv() => Ok(()),
    };
    auth.flush_sessions()?;
    result
}

async fn agent_connect(cli: AgentConnectCli) -> Result<()> {
    let hangup = hangup_signal()?;
    anyhow::ensure!(
        RuntimeConfig::load(&cli.runtime_config)?.remote.enabled,
        "remote control is disabled; set remote.enabled to true in `{}`",
        cli.runtime_config.display()
    );

    let transport = cli
        .config
        .map(|path| -> Result<TransportConfig> {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("failed to read config `{}`", path.display()))?;
            serde_json::from_str(&text).context("failed to parse transport config JSON")
        })
        .transpose()?;
    // Re-resolved on every reload, so `tetra unenroll` drops the session.
    let resolve = move || -> Result<WebSocketAgentConfig> {
        let enrollment = Enrollment::load(&cli.enrollment_dir)?;
        let host_id = cli
            .host_id
            .clone()
            .or_else(|| {
                enrollment
                    .as_ref()
                    .map(|enrollment| enrollment.controller.host_id.clone())
            })
            .context("this host is not enrolled; run `tetra enroll` or pass --host-id")?;
        let transport = transport
            .clone()
            .or_else(|| enrollment.as_ref().map(Enrollment::transport))
            .context("this host is not enrolled; run `tetra enroll` or pass --config")?;
        Ok(WebSocketAgentConfig {
            transport,
            host_id,
            reconnect: cli.reconnect,
        })
    };

    let (sender, settings) = watch::channel(Some(resolve()?));
    let queue = DispatchQueue::spawn(Dispatcher::full(), DEFAULT_QUEUE_CAPACITY);
    let audit = AuditLog::new(action_log::DEFAULT_DIR.into());
    let select = move |config: &RuntimeConfig| {
        config
            .remote
            .enabled
            .then(&resolve)?
            .inspect_err(|error| {
                eprintln!("{error:#}; remote control disabled");
            })
            .ok()
    };
    tokio::select! {
        () = remote::supervise(settings, queue, audit) => Ok(()),
        result = remote::reload_on_hangup(hangup, cli.runtime_config, sender, select) => result,
    }
}

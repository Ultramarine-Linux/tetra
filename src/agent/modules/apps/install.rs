//! The install pipeline shared by `create` and `update`.

use serde_json::json;

use crate::agent::apps_account::{AppsAccount, HostPaths, Owner};
use crate::agent::host_command::Commands;
use crate::agent::module_support::unix_now;
use crate::agent::modules::app_scope::owner_name;
use crate::agent::modules::services::UnitVerb;
use crate::agent::selinux::apply_selinux;
use crate::catalog::RenderedResource;
use crate::prelude::*;
use crate::types::{AppManifest, AppScope};

use super::ports::check_published_ports;
use super::{AppBundle, InstallMode, InstallOptions, Systemd};

/// The tail of `create` and `update` once the recipe is rendered: check the
/// images and published ports, install the render (on update, replacing the
/// units and companions `manifest` still lists), write the manifest, label
/// the bundle, and converge systemd.
pub(super) fn finish_install(
    bundle: &AppBundle,
    mut manifest: AppManifest,
    resources: &[RenderedResource],
    mode: InstallMode,
    options: &InstallOptions<'_>,
) -> Result<Value> {
    let InstallOptions {
        converge,
        dry_run,
        selinux,
        user,
    } = *options;
    let scope = manifest.scope;
    crate::catalog::verification::verify_images(
        resources,
        manifest.allow_unpinned_images,
        Some(bundle.dir()),
    )?;
    check_published_ports(resources, scope)?;

    let previous = (mode == InstallMode::Update).then_some(&manifest);
    let outcome = bundle.install(resources, previous, dry_run)?;
    outcome.units().clone_into(&mut manifest.units);
    outcome.files().clone_into(&mut manifest.files);
    if mode == InstallMode::Update {
        manifest.updated_at = unix_now();
    }
    let manifest_path = bundle.write_manifest(&manifest, dry_run)?;
    let selinux = apply_selinux(selinux, Some(bundle.dir()), dry_run)?;
    let services = manifest.services();
    let (account, systemd) = if converge {
        let verb = match mode {
            InstallMode::Create => UnitVerb::Start,
            InstallMode::Update => UnitVerb::Restart,
        };
        let account = prepare_account(scope, dry_run)?;
        let systemd = Systemd::new(scope, dry_run, user).converge(&services, verb)?;
        (account, systemd)
    } else {
        (Vec::new(), Vec::new())
    };
    let mut response = json!({
        "app": manifest,
        "base_dir": bundle.base_dir(),
        "bundle_dir": bundle.dir(),
        "owner": owner_name(scope),
        "manifest_path": manifest_path,
        "units": outcome.units(), "files": outcome.files(),
        "services": services, "account": account, "systemd": systemd, "selinux": selinux,
        "written": !dry_run,
        "dry_run": dry_run,
    });
    if mode == InstallMode::Update {
        response["removed_units"] = json!(outcome.removed_units());
        response["removed_files"] = json!(outcome.removed_files());
    }
    Ok(response)
}

/// Prepare the apps account to run apps (apps scope only), returning the
/// commands run (or planned, on a dry run). See [`AppsAccount::provision`].
fn prepare_account(scope: AppScope, dry_run: bool) -> Result<Vec<Value>> {
    if scope != AppScope::Apps {
        return Ok(Vec::new());
    }
    let account = if dry_run {
        AppsAccount::resolve()
    } else {
        AppsAccount::require()?
    };
    let mut commands = Commands::new(dry_run);
    account.provision(
        &HostPaths::system(),
        Owner::for_apps(dry_run)?,
        &mut commands,
    )?;
    Ok(commands.done)
}

pub(super) fn validate_app_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "app name cannot be empty");
    ensure!(
        !name.starts_with('.')
            && !name.starts_with('-')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
        "app name `{name}` must start with an alphanumeric and contain only alphanumerics, `.`, `_`, `-`"
    );
    Ok(())
}

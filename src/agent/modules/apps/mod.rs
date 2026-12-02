use serde_json::json;

use crate::agent::module_support::{ModuleInfo, ModuleStatus, REDACTED, unix_now};
use crate::agent::tree::Tree;
use crate::catalog::load_values;
use crate::prelude::*;
use crate::types::{
    AppCreateRequest, AppGetRequest, AppListRequest, AppManifest, AppRequest, AppScope,
    AppUpdateRequest, QuadletLocation, SelinuxOptions, ServiceScope,
};
use crate::{actions, module_impl};

use install::{finish_install, validate_app_name};
use secrets::{redact_secrets, secrets};

mod bundle;
mod install;
mod ports;
mod secrets;
mod systemd;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug)]
pub struct AppsModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "apps",
    feature: "apps",
    description: "Cook recipes into installed Quadlet-backed apps and manage their lifecycle.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "list",
        "get",
        "create",
        "update",
        "remove",
    ],
    privileged_actions: &["create", "update", "remove"],
};

// not manifest.json so it sorts first in the bundle
const APP_MANIFEST: &str = "app.json";

const MANIFEST_VERSION: u32 = 1;

const PRIVATE_MODE: u32 = 0o600;

#[derive(Debug, Default)]
struct InstallOutcome {
    units: Vec<String>,
    files: Vec<String>,
    removed_units: Vec<String>,
    removed_files: Vec<String>,
}

#[derive(Debug)]
struct AppDirs {
    scope: AppScope,
    base_dir: PathBuf,
    files_root: PathBuf,
    units: Tree,
    files: Tree,
}

#[derive(Debug)]
struct AppBundle {
    scope: AppScope,
    base_dir: PathBuf,
    dir: PathBuf,
    units: Tree,
    files: Tree,
}

#[derive(Debug, Default, Serialize)]
struct AppList {
    apps: Vec<AppSummary>,
    invalid: Vec<String>,
    roots: Vec<AppRoot>,
    // kept for clients from before `roots` existed
    #[serde(skip_serializing_if = "Option::is_none")]
    files_base_dir: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct AppSummary {
    name: String,
    recipe_id: String,
    recipe_version: String,
    scope: AppScope,
    units: Vec<String>,
    services: Vec<String>,
    created_at: u64,
    updated_at: u64,
    bundle_dir: PathBuf,
}

#[derive(Debug, Serialize)]
struct AppRoot {
    scope: AppScope,
    files_base_dir: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstallMode {
    Create,
    Update,
}

struct InstallOptions<'a> {
    converge: bool,
    dry_run: bool,
    selinux: Option<&'a SelinuxOptions>,
    user: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
struct Systemd<'a> {
    scope: ServiceScope,
    dry_run: bool,
    user: Option<&'a str>,
}

actions!(Action [payload user] => {
    List: AppListRequest => {
        let mut list = AppList::default();
        for &scope in payload.scope.scopes() {
            let dirs = AppDirs::resolve(&QuadletLocation {
                scope,
                base_dir: payload.base_dir.clone(),
                files_base_dir: payload.files_base_dir.clone(),
            })?;
            dirs.list(&mut list.apps, &mut list.invalid)?;
            list.roots.push(AppRoot { scope, files_base_dir: dirs.files_root().to_owned() });
        }
        list.apps.sort_by(|left, right| left.name.cmp(&right.name));
        list.invalid.sort();
        if let [root] = list.roots.as_slice() {
            list.files_base_dir = Some(root.files_base_dir.clone());
        }
        Ok(serde_json::to_value(list)?)
    },
    Get: AppGetRequest => {
        let dirs = AppDirs::resolve(&payload.location)?;
        let (bundle, mut manifest) = dirs.load(&payload.name)?;
        let units = dirs.unit_states(&manifest.units)?;
        let files = bundle.companion_files()?;
        let services = manifest.services();
        // `get` is open to the Apps page, secrets stay with admins
        redact_secrets(&mut manifest);
        Ok(json!({
            "app": manifest,
            "base_dir": dirs.base_dir(),
            "bundle_dir": bundle.dir(),
            "units": units, "files": files, "services": services,
        }))
    },
    Create: AppCreateRequest => {
        validate_app_name(&payload.name)?;
        let dirs = AppDirs::resolve(&payload.location)?
            .owned(payload.location.scope, payload.dry_run)?;
        let bundle = dirs.bundle(&payload.name)?;
        ensure!(
            !bundle.exists()?,
            "app `{}` already exists; use `update` to modify it",
            payload.name
        );

        let source = payload.recipe_source()?.snapshot()?;
        let provenance = source.verify(payload.source.as_ref(), payload.allow_unpinned_images)?;
        // inline values win over the values file so the dashboard
        // can send recipe defaults plus overrides in one call
        let mut values = load_values(payload.values_path.as_ref())?;
        values.extend(payload.values);
        bundle.inject_dir(&mut values);
        let (recipe, resources) = source.render(&mut values)?;
        let now = unix_now();
        let secret_keys = recipe.secret_keys().map(str::to_owned).collect();
        let manifest = AppManifest {
            source: Some(provenance),
            allow_unpinned_images: payload.allow_unpinned_images,
            version: MANIFEST_VERSION,
            name: payload.name,
            scope: payload.location.scope,
            recipe_id: recipe.recipe_id,
            recipe_version: recipe.version,
            recipe: source,
            values,
            secret_keys,
            units: Vec::new(),
            files: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        finish_install(&bundle, manifest, &resources, InstallMode::Create, &InstallOptions {
            converge: payload.converge,
            dry_run: payload.dry_run,
            selinux: payload.selinux.as_ref(),
            user,
        })
    },
    Update: AppUpdateRequest => {
        let dirs = AppDirs::resolve(&payload.location)?
            .owned(payload.location.scope, payload.dry_run)?;
        let (bundle, mut manifest) = dirs.load(&payload.name)?;

        // values merge per key so secrets collected earlier don't have to be resent
        if let Some(source) = payload.recipe_source()? {
            manifest.recipe = source;
            // a replacement bundle with no provenance is custom. never
            // carry an old official/community claim onto new bytes
            manifest.source.clone_from(&payload.source);
            manifest.allow_unpinned_images = payload.allow_unpinned_images.unwrap_or(false);
        } else {
            if let Some(source) = &payload.source {
                manifest.source = Some(source.clone());
            }
            if let Some(allow) = payload.allow_unpinned_images {
                manifest.allow_unpinned_images = allow;
            }
        }
        manifest.recipe = manifest.recipe.snapshot()?;
        manifest.source = Some(manifest.recipe.verify(manifest.source.as_ref(), manifest.allow_unpinned_images)?);
        // `get` shows secrets as `REDACTED`, so if that comes back unchanged keep the stored value
        let is_secret = secrets(&manifest);
        let incoming: Vec<_> = payload
            .values
            .into_iter()
            .filter(|(key, value)| !(value.as_str() == Some(REDACTED) && is_secret(key)))
            .collect();
        manifest.values.extend(incoming);
        bundle.inject_dir(&mut manifest.values);
        let (recipe, resources) = manifest.recipe.render(&mut manifest.values)?;
        manifest.secret_keys.extend(recipe.secret_keys().map(str::to_owned));
        manifest.recipe_id = recipe.recipe_id;
        manifest.recipe_version = recipe.version;
        finish_install(&bundle, manifest, &resources, InstallMode::Update, &InstallOptions {
            converge: payload.converge,
            dry_run: payload.dry_run,
            selinux: payload.selinux.as_ref(),
            user,
        })
    },
    Remove: AppRequest => {
        let dirs = AppDirs::resolve(&payload.location)?;
        let (bundle, manifest) = dirs.load(&payload.name)?;
        let services = manifest.services();

        // stop before deleting anything so systemd can still resolve the units
        let phase = Systemd::new(payload.location.scope, payload.dry_run, user);
        let mut systemd = if payload.converge {
            phase.teardown(&services)
        } else {
            Vec::new()
        };
        let deleted_units = bundle.delete_units(&manifest.units, payload.dry_run)?;
        if payload.converge {
            systemd.push(phase.daemon_reload()?);
        }
        bundle.remove_bundle(payload.dry_run)?;
        Ok(json!({
            "name": payload.name,
            "bundle_dir": bundle.dir(),
            "deleted_units": deleted_units, "services": services, "systemd": systemd,
            "bundle_removed": !payload.dry_run,
            "dry_run": payload.dry_run,
        }))
    },
});

module_impl!(AppsModule, INFO, Action);

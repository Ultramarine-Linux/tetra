//! App lifecycle: cook recipes into installed, Quadlet-backed apps.
//!
//! Where the `quadlets` module manages individual files and the `recipes`
//! module renders recipe bodies, this module ties a cooked recipe to its
//! installed units and companion files as one lifecycle: `create` an app,
//! `get`/`list` what is installed, `update` it, and `remove` it.
//!
//! ## App bundle layout
//!
//! An installed app is two trees plus a manifest:
//!
//! - **Quadlet unit files** go to the directory Podman scans
//!   (`~ultramarine-apps/.config/containers/systemd` in apps scope, the
//!   default; `/etc/containers/systemd` in system scope), so a
//!   `daemon-reload` turns them into generated services.
//! - **Companion files** (reverse-proxy snippets, app config, content) go to
//!   a per-app bundle directory under the mutable data root:
//!   `~ultramarine-apps/.local/share/tetra/quadlets/<name>/` in apps scope,
//!   `/var/lib/tetra/quadlets/<name>/` in system scope. Keeping them out of
//!   the image-managed scan dir is what makes the layout bootc-friendly.
//!
//! Apps scope runs every user app rootless under the one `ultramarine-apps`
//! account (see [`crate::agent::apps_account`]): Tetra writes the files as
//! root and hands them to the account, prepares the account (subordinate
//! IDs, lingering, storage labels) when it converges, and talks to the
//! account's user manager. System scope is rootful, for real system
//! services; apps installed there by earlier releases keep working in it.
//! - **`<bundle>/app.json`** is the [`AppManifest`]: the recipe source and
//!   merged values the app was cooked from, plus the list of installed units
//!   and companions. It is what lets `update` re-render and `remove` tear
//!   down without guessing.
//!
//! ## The `create` / `update` pipeline
//!
//! 1. Render the recipe (inline bundle or on-disk paths) with the merged
//!    parameter values.
//! 2. Write companion files into the bundle directory and Quadlet units into
//!    the scan directory (`update` first deletes units/companions that the
//!    new render no longer produces).
//! 3. Write `<bundle>/app.json`.
//! 4. Optionally apply the shared `selinux` payload to the bundle directory.
//! 5. Unless `converge: false`, prepare the apps account (apps scope) and
//!    converge systemd: `daemon-reload`, then
//!    `start` (create) or `restart` (update) each service derived from the
//!    app's `.container`/`.kube`/`.pod` units. Quadlet services are
//!    generated, so `systemctl enable` refuses them; their `[Install]`
//!    section enables them at boot instead. `.network`/`.volume`
//!    units are not managed directly — Podman pulls them in as dependencies
//!    of the containers.
//!
//! All systemd interaction is delegated to the `services` module and all path
//! handling reuses the `quadlets` module's scope/traversal-safe helpers, so
//! every step stays representable as plain module actions. `remove` stops
//! the app's services, deletes its units, reloads systemd, and
//! removes the bundle directory; stop failures are tolerated (and
//! reported) so removal still cleans up after partial drift. Note that
//! Podman volumes created by `.volume` units are *not* deleted — app data
//! survives removal by design.
//!
//! Every mutating action honors `dry_run`, and the shared `plan` meta-action
//! echoes the request, so the dashboard can preview the exact pipeline —
//! rendered resources, target paths, and `systemctl` commands — before
//! committing.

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

/// Agent module backing the `apps` feature. Stateless; the lifecycle state
/// lives on the host in the bundle layout described in the module docs.
#[derive(Clone, Copy, Debug)]
pub struct AppsModule;

/// Static module descriptor advertised via `capabilities`/`plan`. `create`,
/// `update`, and `remove` are privileged: they write system directories and
/// drive `systemctl`.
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

/// Manifest filename inside every bundle directory. Chosen over `manifest.json`
/// so it sorts first and reads as the bundle's entry point.
const APP_MANIFEST: &str = "app.json";

/// Current manifest schema version written by `create`/`update`.
const MANIFEST_VERSION: u32 = 1;

/// Mode of `app.json`, which holds the app's values (secrets included).
const PRIVATE_MODE: u32 = 0o600;

/// Result of the file-install phase shared by `create` and `update`. Kept
/// separate from the systemd phase so hosts (and tests) can run a files-only
/// pass with `converge: false`.
#[derive(Debug, Default)]
struct InstallOutcome {
    /// Filenames of Quadlet units installed into the scan directory.
    units: Vec<String>,
    /// Companion file paths installed into the bundle, relative to it.
    files: Vec<String>,
    /// Units deleted because the new render no longer produces them.
    removed_units: Vec<String>,
    /// Companion files deleted for the same reason.
    removed_files: Vec<String>,
}

/// The two directory trees an app spans: the Quadlet scan directory its units
/// install into, and the companion-file data root its bundle lives under,
/// each with the [`Tree`] that resolves paths in it (handing what it writes
/// to the scope's owner). Apps default to apps scope; the request-level
/// overrides keep the protocol testable without touching real system paths.
#[derive(Debug)]
struct AppDirs {
    scope: AppScope,
    base_dir: PathBuf,
    files_root: PathBuf,
    units: Tree,
    files: Tree,
}

/// The on-disk footprint of one installed app: rendered Quadlet units in the
/// scan directory plus a bundle directory holding companion files and the
/// `app.json` manifest. All bundle-level filesystem behavior hangs off this
/// type so the action handlers stay declarative.
#[derive(Debug)]
struct AppBundle {
    /// The scope the bundle was addressed in, which decides how far its
    /// manifest is trusted (see [`manifest`](Self::manifest)).
    scope: AppScope,
    /// Scan directory the app's Quadlet units are installed into.
    base_dir: PathBuf,
    /// Per-app bundle directory under the companion-file data root.
    dir: PathBuf,
    /// Where the units are written.
    units: Tree,
    /// Where the bundle is written.
    files: Tree,
}

/// The `list` response.
#[derive(Debug, Default, Serialize)]
struct AppList {
    apps: Vec<AppSummary>,
    /// Directories under a data root whose `app.json` cannot be read,
    /// reported by name rather than failing the whole listing: corrupted
    /// bundles or stray unmanaged directories, which the dashboard surfaces.
    invalid: Vec<String>,
    roots: Vec<AppRoot>,
    /// The single root, when one scope was listed, as before `roots`.
    #[serde(skip_serializing_if = "Option::is_none")]
    files_base_dir: Option<PathBuf>,
}

/// One installed app in the `list` response.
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

/// A data root the `list` response read.
#[derive(Debug, Serialize)]
struct AppRoot {
    scope: AppScope,
    files_base_dir: PathBuf,
}

/// Whether [`finish_install`] installs a new app or replaces an installed
/// one's render.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstallMode {
    Create,
    Update,
}

/// The request options [`finish_install`] needs past the render.
struct InstallOptions<'a> {
    converge: bool,
    dry_run: bool,
    selinux: Option<&'a SelinuxOptions>,
    user: Option<&'a str>,
}

/// Adapter that drives the systemd phase of the app lifecycle through the
/// services module, so the command shape, scope handling, and dry-run
/// behavior stay consistent with the rest of the agent. The per-action
/// results are returned so the dashboard can show exactly what ran.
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
        // `get` is open to the Apps page; secrets stay with administrators.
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
        // Inline values win over the optional values file, so a dashboard can
        // ship recipe defaults plus per-instance overrides in one call.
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

        // A new recipe source replaces the stored one (recipe upgrade);
        // values merge per-key so secrets collected earlier are not resent.
        if let Some(source) = payload.recipe_source()? {
            manifest.recipe = source;
            // A replacement bundle without provenance is custom; never carry
            // an old official/community claim onto new bytes.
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
        // `get` shows secrets as `REDACTED`; sent back unchanged, they keep
        // the stored value instead of replacing it.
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

        // Stop before deleting anything so systemd can still resolve
        // the units.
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

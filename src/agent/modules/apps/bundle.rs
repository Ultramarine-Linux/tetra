//! The on-disk side of an app: the directories it spans, its bundle, and
//! installing or removing a render.

use std::collections::{BTreeMap, HashSet};

use serde_json::Value as JsonValue;
use serde_json::json;

use crate::agent::modules::app_scope::{
    ManagedFile, list_companion_files, quadlet_base_dir, quadlet_files_base_dir, scope_owner,
    scope_tree, validate_quadlet,
};
use crate::agent::tree::{Kind, Tree, safe_join};
use crate::catalog::{BUNDLE_DIR, RenderedResource, ResourceKind};
use crate::prelude::*;
use crate::types::{AppManifest, AppScope};

use super::{
    APP_MANIFEST, AppBundle, AppDirs, InstallOutcome, MANIFEST_VERSION, PRIVATE_MODE,
    validate_app_name,
};

impl InstallOutcome {
    pub(super) fn units(&self) -> &[String] {
        &self.units
    }

    pub(super) fn files(&self) -> &[String] {
        &self.files
    }

    pub(super) fn removed_units(&self) -> &[String] {
        &self.removed_units
    }

    pub(super) fn removed_files(&self) -> &[String] {
        &self.removed_files
    }
}

impl AppDirs {
    #[cfg(test)]
    pub(super) const fn with_trees(
        scope: AppScope,
        base_dir: PathBuf,
        files_root: PathBuf,
        units: Tree,
        files: Tree,
    ) -> Self {
        Self {
            scope,
            base_dir,
            files_root,
            units,
            files,
        }
    }

    /// The Quadlet scan directory the app units install into.
    pub(super) fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// The companion-file data root the bundles live under.
    pub(super) fn files_root(&self) -> &Path {
        &self.files_root
    }

    /// Add the apps installed here to `apps`, and the names of bundles that
    /// cannot be read to `invalid`.
    pub(super) fn list(&self, apps: &mut Vec<Value>, invalid: &mut Vec<String>) -> Result<()> {
        for (name, kind) in self.files.read_dir(&self.files_root)?.unwrap_or_default() {
            let name = name.to_string_lossy().into_owned();
            if kind == Kind::Symlink {
                invalid.push(name);
                continue;
            }
            if kind != Kind::Dir {
                continue;
            }
            let Ok(bundle) = self.bundle(&name) else {
                invalid.push(name);
                continue;
            };
            match bundle.manifest() {
                Ok(manifest) if manifest.name == name && manifest.scope == self.scope => {
                    apps.push(bundle.summary(&manifest));
                }
                Ok(_) | Err(_) => invalid.push(name),
            }
        }
        Ok(())
    }

    /// Whether each of `units` is still in the scan directory, so drift (a
    /// unit deleted behind the agent's back) is visible to the dashboard.
    pub(super) fn unit_states(&self, units: &[String]) -> Result<Vec<Value>> {
        units
            .iter()
            .map(|filename| {
                let path = self.base_dir.join(filename);
                let exists = self.units.exists(&path)?;
                Ok(json!({ "filename": filename, "path": path, "exists": exists }))
            })
            .collect()
    }

    /// Resolve both roots for a request, honoring its directory overrides,
    /// for reading.
    pub(super) fn resolve(
        base_dir: Option<PathBuf>,
        files_base_dir: Option<PathBuf>,
        scope: AppScope,
    ) -> Result<Self> {
        let base_dir = quadlet_base_dir(base_dir, scope);
        let files_root = quadlet_files_base_dir(files_base_dir, scope, None)?;
        Ok(Self {
            scope,
            units: scope_tree(&base_dir, scope, None),
            files: scope_tree(&files_root, scope, None),
            base_dir,
            files_root,
        })
    }

    /// The same roots, for writes: files go to the scope's owner (see
    /// [`Owner::for_apps`](Owner::for_apps)).
    pub(super) fn owned(self, scope: AppScope, dry_run: bool) -> Result<Self> {
        let owner = scope_owner(scope, dry_run, &[&self.base_dir, &self.files_root])?;
        Ok(Self {
            units: scope_tree(&self.base_dir, scope, owner.clone()),
            files: scope_tree(&self.files_root, scope, owner),
            ..self
        })
    }

    /// Address an app's bundle directory inside the data root. `safe_join`
    /// keeps names with traversal components from escaping the root.
    pub(super) fn bundle(&self, name: &str) -> Result<AppBundle> {
        Ok(AppBundle {
            scope: self.scope,
            base_dir: self.base_dir.clone(),
            dir: safe_join(&self.files_root, name)?,
            units: self.units.clone(),
            files: self.files.clone(),
        })
    }

    /// Address an installed app's bundle and read its manifest, refusing a
    /// manifest that names a different app or scope than the request.
    pub(super) fn load(&self, name: &str) -> Result<(AppBundle, AppManifest)> {
        validate_app_name(name)?;
        let bundle = self.bundle(name)?;
        let manifest = bundle.manifest()?;
        ensure!(
            manifest.name == name && manifest.scope == self.scope,
            "app manifest does not match requested app `{name}` and scope"
        );
        Ok((bundle, manifest))
    }
}

/// App names become directory and file names, so keep them to a single safe
/// path component. This is stricter than `safe_join` (which only rejects
/// traversal) because the name also shows up in systemd unit names.
pub(super) fn validate_app_unit_filename(filename: &str) -> Result<()> {
    let path = Path::new(filename);
    ensure!(
        path.is_relative()
            && path.components().count() == 1
            && path.file_name().is_some_and(|name| name == filename),
        "Quadlet unit filename `{filename}` must be a single file name without directories"
    );
    Ok(())
}

pub(super) fn validate_companion_filename(filename: &str) -> Result<()> {
    ensure!(
        !filename.ends_with('/')
            && !filename.ends_with("/.")
            && safe_join(Path::new(""), filename).is_ok_and(|path| path.file_name().is_some()),
        "companion filename `{filename}` must identify a relative file path"
    );
    Ok(())
}

fn validate_manifest_paths(manifest: &AppManifest) -> Result<()> {
    let mut units = HashSet::new();
    for unit in &manifest.units {
        validate_app_unit_filename(unit)?;
        ensure!(
            units.insert(unit.as_str()),
            "duplicate unit `{unit}` in app manifest"
        );
    }

    let mut files = HashSet::new();
    for file in &manifest.files {
        ensure!(
            file != APP_MANIFEST,
            "app manifest cannot own reserved file `{APP_MANIFEST}`"
        );
        validate_companion_filename(file)?;
        ensure!(
            files.insert(file.as_str()),
            "duplicate file `{file}` in app manifest"
        );
    }
    Ok(())
}

impl AppBundle {
    /// Scan directory the app's Quadlet units are installed into.
    pub(super) fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// The per-app bundle directory.
    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    /// The bundle's companion files, without its manifest.
    pub(super) fn companion_files(&self) -> Result<Vec<ManagedFile>> {
        Ok(list_companion_files(&self.files, &self.dir)?
            .into_iter()
            .filter(|file| file.filename() != APP_MANIFEST)
            .collect())
    }

    pub(super) fn exists(&self) -> Result<bool> {
        self.files.exists(&self.dir)
    }

    /// Recipes that declare a `bundle_dir` parameter (typically for bind
    /// mounts) receive the real bundle directory unless the caller supplied
    /// one. Values for undeclared parameters are dropped by the renderer, so
    /// injecting unconditionally is safe for recipes without the parameter.
    pub(super) fn inject_dir(&self, values: &mut BTreeMap<String, JsonValue>) {
        values
            .entry(BUNDLE_DIR.to_owned())
            .or_insert_with(|| JsonValue::String(self.dir.display().to_string()));
    }

    /// Read and parse `<dir>/app.json`.
    ///
    /// In apps scope the manifest is in the apps account's home, so whoever
    /// runs as that account (any app's container, on a breakout) can write
    /// it: every field of it is untrusted. Unit and companion names are kept
    /// to plain names below their directories, and everything they name is
    /// reached through the scope's [`Tree`]. An on-disk recipe source is
    /// refused there outright: its paths would be read as root (a FIFO hangs
    /// the dispatch worker; `templates_dir: /etc` copies root's files into
    /// the account's units). No release writes one in apps scope —
    /// manifests store inline snapshots — so only system scope, whose
    /// manifests root owns, still accepts the `file` source of older
    /// releases.
    pub(super) fn manifest(&self) -> Result<AppManifest> {
        let path = self.dir.join(APP_MANIFEST);
        let text = self
            .files
            .read_to_string(&path)
            .with_context(|| format!("failed to read app manifest `{}`", path.display()))?;
        let manifest: AppManifest = serde_json::from_str(&text)
            .with_context(|| format!("failed to parse app manifest `{}`", path.display()))?;
        ensure!(
            manifest.version == MANIFEST_VERSION,
            "unsupported app manifest version {}; expected {}",
            manifest.version,
            MANIFEST_VERSION
        );
        validate_manifest_paths(&manifest)?;
        ensure!(
            self.scope == AppScope::System
                || matches!(
                    manifest.recipe,
                    crate::types::AppRecipeSource::Inline { .. }
                ),
            "app manifest `{}` names an on-disk recipe, which apps-scope manifests may not",
            path.display()
        );
        Ok(manifest)
    }

    /// Serialize the manifest into the bundle. Skipped on dry runs; returns
    /// the target path either way so previews show where it would land.
    pub(super) fn write_manifest(&self, manifest: &AppManifest, dry_run: bool) -> Result<PathBuf> {
        let path = self.dir.join(APP_MANIFEST);
        if !dry_run {
            let contents =
                serde_json::to_vec_pretty(manifest).context("failed to serialize app manifest")?;
            // Holds the app's values, secrets included.
            self.files.write(&path, &contents, PRIVATE_MODE)?;
        }
        Ok(path)
    }

    /// Install a render: Quadlet resources into the scan directory, `file`
    /// resources into the bundle directory. When `previous` is given
    /// (update), units and companions the new render no longer produces are
    /// deleted. Directories are created up front so permission/disk failures
    /// surface before any file is written; Quadlet validation likewise
    /// happens before the first write.
    pub(super) fn install(
        &self,
        resources: &[RenderedResource],
        previous: Option<&AppManifest>,
        dry_run: bool,
    ) -> Result<InstallOutcome> {
        let (units, companions): (Vec<&RenderedResource>, Vec<&RenderedResource>) = resources
            .iter()
            .partition(|resource| resource.kind != ResourceKind::File);
        let mut unit_names = HashSet::new();
        for unit in &units {
            ensure!(
                unit_names.insert(unit.filename.as_str()),
                "duplicate Quadlet unit filename `{}` in rendered app",
                unit.filename
            );
            validate_app_unit_filename(&unit.filename)?;
            validate_quadlet(&unit.filename, &unit.contents)?;
        }

        // App units live in a shared Quadlet scan directory. Never overwrite a
        // unit that is not recorded in this app's manifest; otherwise one app
        // could silently take ownership of another app's service.
        let mut companion_names = HashSet::new();
        for companion in &companions {
            ensure!(
                companion.filename != APP_MANIFEST,
                "companion filename `{APP_MANIFEST}` is reserved for the app manifest"
            );
            validate_companion_filename(&companion.filename)?;
            ensure!(
                companion_names.insert(companion.filename.as_str()),
                "duplicate companion filename `{}` in rendered app",
                companion.filename
            );
        }

        let previous_units: HashSet<&str> =
            previous.map_or_default(|manifest| manifest.units.iter().map(String::as_str).collect());
        for unit in &units {
            let path = safe_join(&self.base_dir, &unit.filename)?;
            if self.units.exists(&path)? && !previous_units.contains(unit.filename.as_str()) {
                bail!(
                    "Quadlet unit `{}` already exists and is not owned by this app",
                    unit.filename
                );
            }
        }

        if !dry_run {
            self.units.create_dir(&self.base_dir)?;
            self.files.create_dir(&self.dir)?;
        }

        let mut outcome = InstallOutcome::default();
        if let Some(previous) = previous {
            let desired_units: HashSet<&str> =
                units.iter().map(|unit| unit.filename.as_str()).collect();
            for unit in &previous.units {
                if desired_units.contains(unit.as_str()) {
                    continue;
                }
                remove_under(&self.units, &self.base_dir, unit, dry_run)?;
                outcome.removed_units.push(unit.clone());
            }
            let desired_files: HashSet<&str> = companions
                .iter()
                .map(|file| file.filename.as_str())
                .collect();
            for file in &previous.files {
                if desired_files.contains(file.as_str()) {
                    continue;
                }
                remove_under(&self.files, &self.dir, file, dry_run)?;
                outcome.removed_files.push(file.clone());
            }
        }

        for unit in units {
            // Units can carry secrets (`Environment=MYSQL_PASSWORD=...`).
            if !dry_run {
                let path = safe_join(&self.base_dir, &unit.filename)?;
                self.units
                    .write(&path, unit.contents.as_bytes(), unit.kind.mode())?;
            }
            outcome.units.push(unit.filename.clone());
        }
        for companion in companions {
            // Containers read companions through bind mounts.
            if !dry_run {
                let path = safe_join(&self.dir, &companion.filename)?;
                self.files
                    .write(&path, companion.contents.as_bytes(), companion.kind.mode())?;
            }
            outcome.files.push(companion.filename.clone());
        }
        Ok(outcome)
    }

    /// Delete the app's Quadlet units from the scan directory, returning the
    /// affected paths (deleted, or that would be on a dry run).
    pub(super) fn delete_units(&self, units: &[String], dry_run: bool) -> Result<Vec<PathBuf>> {
        units
            .iter()
            .map(|unit| remove_under(&self.units, &self.base_dir, unit, dry_run))
            .collect()
    }

    /// Remove the bundle directory and everything in it.
    pub(super) fn remove_bundle(&self, dry_run: bool) -> Result<()> {
        if !dry_run {
            self.files.remove_dir_all(&self.dir)?;
        }
        Ok(())
    }

    /// One-line summary of the installed app for the `list` action. Built
    /// from a borrow of the manifest; the manifest itself stays available
    /// for `get`.
    pub(super) fn summary(&self, manifest: &AppManifest) -> Value {
        let AppManifest {
            name,
            recipe_id,
            recipe_version,
            scope,
            units,
            created_at,
            updated_at,
            ..
        } = manifest;
        json!({
            "name": name, "recipe_id": recipe_id, "recipe_version": recipe_version, "scope": scope, "units": units,
            "services": manifest.services(),
            "created_at": created_at, "updated_at": updated_at,
            "bundle_dir": self.dir,
        })
    }
}

/// Remove `relative` under `base` in `tree` unless `dry_run`; a missing
/// file is not an error. Returns its path.
fn remove_under(tree: &Tree, base: &Path, relative: &str, dry_run: bool) -> Result<PathBuf> {
    let path = safe_join(base, relative)?;
    if !dry_run {
        tree.remove_file(&path)?;
    }
    Ok(path)
}

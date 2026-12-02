use std::collections::{BTreeMap, HashSet};

use serde_json::Value as JsonValue;
use serde_json::json;

use crate::agent::modules::app_scope::{
    ManagedFile, list_companion_files, scope_owner, scope_tree, validate_quadlet,
};
use crate::agent::tree::{Kind, Tree, safe_join};
use crate::catalog::{BUNDLE_DIR, RenderedResource, ResourceKind};
use crate::prelude::*;
use crate::types::{AppManifest, AppScope, QuadletLocation};

use super::{
    APP_MANIFEST, AppBundle, AppDirs, AppSummary, InstallOutcome, MANIFEST_VERSION, PRIVATE_MODE,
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

    pub(super) fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub(super) fn files_root(&self) -> &Path {
        &self.files_root
    }

    pub(super) fn list(&self, apps: &mut Vec<AppSummary>, invalid: &mut Vec<String>) -> Result<()> {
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
                    apps.push(bundle.summary(manifest));
                }
                Ok(_) | Err(_) => invalid.push(name),
            }
        }
        Ok(())
    }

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

    pub(super) fn resolve(location: &QuadletLocation) -> Result<Self> {
        let scope = location.scope;
        let base_dir = location.quadlet_dir();
        let files_root = location.files_dir(None)?;
        Ok(Self {
            scope,
            units: scope_tree(&base_dir, scope, None),
            files: scope_tree(&files_root, scope, None),
            base_dir,
            files_root,
        })
    }

    pub(super) fn owned(self, scope: AppScope, dry_run: bool) -> Result<Self> {
        let owner = scope_owner(scope, dry_run, &[&self.base_dir, &self.files_root])?;
        Ok(Self {
            units: scope_tree(&self.base_dir, scope, owner.clone()),
            files: scope_tree(&self.files_root, scope, owner),
            ..self
        })
    }

    pub(super) fn bundle(&self, name: &str) -> Result<AppBundle> {
        Ok(AppBundle {
            scope: self.scope,
            base_dir: self.base_dir.clone(),
            dir: safe_join(&self.files_root, name)?,
            units: self.units.clone(),
            files: self.files.clone(),
        })
    }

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

// stricter than safe_join (which only rejects traversal)
// bc the name also ends up in systemd unit names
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
    pub(super) fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(super) fn companion_files(&self) -> Result<Vec<ManagedFile>> {
        Ok(list_companion_files(&self.files, &self.dir)?
            .into_iter()
            .filter(|file| file.filename() != APP_MANIFEST)
            .collect())
    }

    pub(super) fn exists(&self) -> Result<bool> {
        self.files.exists(&self.dir)
    }

    // undeclared params get dropped by the renderer, so injecting this for every recipe is fine
    pub(super) fn inject_dir(&self, values: &mut BTreeMap<String, JsonValue>) {
        values
            .entry(BUNDLE_DIR.to_owned())
            .or_insert_with(|| JsonValue::String(self.dir.display().to_string()));
    }

    // in apps scope this file lives in the apps account's home, so anything running as that
    // account (any app's container after a breakout) can write it and every field is untrusted.
    //
    // an on-disk recipe source is refused there outright bc its paths would get
    // read as root (a FIFO hangs the dispatch worker, `templates_dir: /etc`
    // copies root's files into the account's units). no release writes one in
    // apps scope. only old system scope manifests, which root owns, still use it.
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

    pub(super) fn write_manifest(&self, manifest: &AppManifest, dry_run: bool) -> Result<PathBuf> {
        let path = self.dir.join(APP_MANIFEST);
        if !dry_run {
            let contents =
                serde_json::to_vec_pretty(manifest).context("failed to serialize app manifest")?;
            self.files.write(&path, &contents, PRIVATE_MODE)?;
        }
        Ok(path)
    }

    // dirs get created and units validated up front so permission
    // or disk failures show up before anything is written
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

        // the scan dir is shared, so never overwrite a unit this app's manifest doesn't
        // list. otherwise one app could quietly take over another app's service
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
            // units can carry secrets (`Environment=MYSQL_PASSWORD=...`), hence the mode
            if !dry_run {
                let path = safe_join(&self.base_dir, &unit.filename)?;
                self.units
                    .write(&path, unit.contents.as_bytes(), unit.kind.mode())?;
            }
            outcome.units.push(unit.filename.clone());
        }
        for companion in companions {
            // containers read companions through bind mounts
            if !dry_run {
                let path = safe_join(&self.dir, &companion.filename)?;
                self.files
                    .write(&path, companion.contents.as_bytes(), companion.kind.mode())?;
            }
            outcome.files.push(companion.filename.clone());
        }
        Ok(outcome)
    }

    pub(super) fn delete_units(&self, units: &[String], dry_run: bool) -> Result<Vec<PathBuf>> {
        units
            .iter()
            .map(|unit| remove_under(&self.units, &self.base_dir, unit, dry_run))
            .collect()
    }

    pub(super) fn remove_bundle(&self, dry_run: bool) -> Result<()> {
        if !dry_run {
            self.files.remove_dir_all(&self.dir)?;
        }
        Ok(())
    }

    pub(super) fn summary(&self, manifest: AppManifest) -> AppSummary {
        let services = manifest.services();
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
        AppSummary {
            name,
            recipe_id,
            recipe_version,
            scope,
            units,
            services,
            created_at,
            updated_at,
            bundle_dir: self.dir.clone(),
        }
    }
}

fn remove_under(tree: &Tree, base: &Path, relative: &str, dry_run: bool) -> Result<PathBuf> {
    let path = safe_join(base, relative)?;
    if !dry_run {
        tree.remove_file(&path)?;
    }
    Ok(path)
}

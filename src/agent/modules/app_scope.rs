use crate::agent::apps_account::{APPS_USER, AppsAccount, Owner};
use crate::agent::tree::{Tree, safe_join};
use crate::prelude::*;
use crate::types::{AppScope, QuadletLocation};

pub(super) const QUADLET_EXTENSIONS: &[&str] =
    &["container", "image", "kube", "network", "pod", "volume"];

#[derive(Debug, Serialize)]
pub(super) struct ManagedFile {
    filename: String,
    path: PathBuf,
    quadlet: bool,
}

impl ManagedFile {
    pub(super) const fn new(filename: String, path: PathBuf, quadlet: bool) -> Self {
        Self {
            filename,
            path,
            quadlet,
        }
    }

    pub(super) fn filename(&self) -> &str {
        &self.filename
    }

    pub(super) const fn is_quadlet(&self) -> bool {
        self.quadlet
    }
}

impl QuadletLocation {
    pub(super) fn quadlet_dir(&self) -> PathBuf {
        if let Some(base_dir) = &self.base_dir {
            return base_dir.clone();
        }
        match self.scope {
            AppScope::Apps => AppsAccount::resolve().quadlet_dir(),
            AppScope::System => PathBuf::from("/etc/containers/systemd"),
        }
    }

    pub(super) fn files_dir(&self, bundle_name: Option<&str>) -> Result<PathBuf> {
        let base = match (&self.files_base_dir, self.scope) {
            (Some(files_base_dir), _) => files_base_dir.clone(),
            (None, AppScope::Apps) => AppsAccount::resolve().data_dir(),
            (None, AppScope::System) => PathBuf::from("/var/lib/tetra/quadlets"),
        };
        if let Some(bundle_name) = bundle_name {
            safe_join(&base, bundle_name)
        } else {
            Ok(base)
        }
    }
}

pub(super) fn scope_tree(dir: &Path, scope: AppScope, owner: Option<Owner>) -> Tree {
    let home = (scope == AppScope::Apps).then(|| AppsAccount::resolve().home);
    Tree::new(dir, home.as_deref(), owner)
}

pub(super) fn scope_owner(scope: AppScope, dry_run: bool, dirs: &[&Path]) -> Result<Option<Owner>> {
    if scope != AppScope::Apps {
        return Ok(None);
    }
    let home = AppsAccount::resolve().home;
    if !dirs.iter().all(|dir| dir.starts_with(&home)) {
        return Ok(None);
    }
    Owner::for_apps(dry_run)
}

pub(super) const fn owner_name(scope: AppScope) -> &'static str {
    match scope {
        AppScope::Apps => APPS_USER,
        AppScope::System => "root",
    }
}

pub(super) fn list_companion_files(tree: &Tree, base_dir: &Path) -> Result<Vec<ManagedFile>> {
    let mut files: Vec<ManagedFile> = tree
        .files_below(base_dir)?
        .into_iter()
        .map(|relative| {
            let filename = relative.to_string_lossy().replace('\\', "/");
            // suffix check only, so a companion ending in `.container` gets flagged too.
            // fine bc the flag is display-only and never gates a write
            let quadlet = is_quadlet_filename(&filename);
            ManagedFile::new(filename, base_dir.join(relative), quadlet)
        })
        .collect();
    files.sort_by(|left, right| left.filename.cmp(&right.filename));
    Ok(files)
}

pub(super) fn validate_quadlet(filename: &str, contents: &str) -> Result<()> {
    if !is_quadlet_filename(filename) {
        bail!("`{filename}` is not a supported Quadlet filename");
    }
    if contents.trim().is_empty() {
        bail!("Quadlet contents cannot be empty");
    }
    if !contents.lines().any(|line| {
        matches!(
            line.trim(),
            "[Container]" | "[Image]" | "[Kube]" | "[Network]" | "[Pod]" | "[Volume]"
        )
    }) {
        bail!("Quadlet contents must include a Quadlet section");
    }
    Ok(())
}

pub(super) fn is_quadlet_filename(filename: &str) -> bool {
    QUADLET_EXTENSIONS
        .iter()
        .any(|extension| filename.ends_with(&format!(".{extension}")))
}

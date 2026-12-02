//! Scope and path helpers shared by the `quadlets` and `apps` modules:
//! where each scope's Quadlet scan directory and companion-file data root
//! live, who owns what gets written there, and the checks a Quadlet unit
//! has to pass before it is installed.

use crate::agent::apps_account::{APPS_USER, AppsAccount, Owner};
use crate::agent::tree::{Tree, safe_join};
use crate::prelude::*;
use crate::types::{AppScope, QuadletLocation};

/// File extensions Podman recognizes as Quadlet units. Used both to validate
/// incoming filenames and to classify listed files as Quadlet vs companion.
pub(super) const QUADLET_EXTENSIONS: &[&str] =
    &["container", "image", "kube", "network", "pod", "volume"];

/// Response entry for `list_files`, covering both Quadlet units and
/// companion files. `quadlet` flags which entries are Quadlet units so the
/// dashboard can route edits to the right surface without a second round-trip.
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

    /// Filename relative to the scanned root (e.g. `app/index.html` for a
    /// companion inside a bundle directory).
    pub(super) fn filename(&self) -> &str {
        &self.filename
    }

    pub(super) const fn is_quadlet(&self) -> bool {
        self.quadlet
    }
}

impl QuadletLocation {
    /// The Quadlet scan directory. An explicit `base_dir` always wins (tests
    /// and custom deployments rely on this), otherwise the scope picks the
    /// default Podman scan path.
    pub(super) fn quadlet_dir(&self) -> PathBuf {
        if let Some(base_dir) = &self.base_dir {
            return base_dir.clone();
        }
        match self.scope {
            AppScope::Apps => AppsAccount::resolve().quadlet_dir(),
            AppScope::System => PathBuf::from("/etc/containers/systemd"),
        }
    }

    /// The companion-files data root, optionally nested under a bundle
    /// name. Kept separate from [`quadlet_dir`](Self::quadlet_dir) because
    /// the two roots serve different mutability and labeling needs (see the
    /// module docs). The `bundle_name` is joined via `safe_join` so a
    /// derived bundle path can never escape the data root.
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

/// The [`Tree`] `dir` belongs to in `scope`: in apps scope, a directory
/// below the apps account's home is resolved from the home's descriptor,
/// since the account owns everything there. Writes hand what they create to
/// `owner`.
pub(super) fn scope_tree(dir: &Path, scope: AppScope, owner: Option<Owner>) -> Tree {
    let home = (scope == AppScope::Apps).then(|| AppsAccount::resolve().home);
    Tree::new(dir, home.as_deref(), owner)
}

/// Who files written in `scope` into `dirs` are handed to: the apps account
/// in apps scope (see [`Owner::for_apps`]) when every directory is inside its
/// home, nobody (root keeps them) otherwise. An administrator's
/// `base_dir`/`files_base_dir` override elsewhere neither gives files away
/// nor needs the account to exist.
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

/// The account files written in `scope` belong to, for responses.
pub(super) const fn owner_name(scope: AppScope) -> &'static str {
    match scope {
        AppScope::Apps => APPS_USER,
        AppScope::System => "root",
    }
}

/// Recursively list companion files under the data root. Recursive because,
/// unlike the Quadlet scan dir, the companion tree is ours to organize and
/// may hold nested paths like `app/nginx/default.conf`. Each entry's
/// `filename` is relative to `base_dir` (with forward slashes), while
/// `path` is absolute. Symlinks are skipped, never followed.
pub(super) fn list_companion_files(tree: &Tree, base_dir: &Path) -> Result<Vec<ManagedFile>> {
    let mut files: Vec<ManagedFile> = tree
        .files_below(base_dir)?
        .into_iter()
        .map(|relative| {
            let filename = relative.to_string_lossy().replace('\\', "/");
            // Classification is a suffix check only: a companion file that
            // happens to end in `.container` would be flagged `quadlet: true`.
            // This is fine because the flag is display-only and never gates a
            // write — real Quadlet files should not live under the companion root.
            let quadlet = is_quadlet_filename(&filename);
            ManagedFile::new(filename, base_dir.join(relative), quadlet)
        })
        .collect();
    files.sort_by(|left, right| left.filename.cmp(&right.filename));
    Ok(files)
}

/// Cheap structural validation: supported extension, non-empty contents, and
/// at least one Quadlet section header. This is *not* a full `quadlet
/// -dryrun` lint — it just rejects obvious junk before anything is written
/// to a system directory. The section-header check is what stops a stray
/// `.service` or generic INI file from being installed as a Quadlet.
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

/// True if `filename` ends with a supported Quadlet extension. Used both to
/// reject non-Quadlet writes and to tag listed files as Quadlet vs companion.
pub(super) fn is_quadlet_filename(filename: &str) -> bool {
    QUADLET_EXTENSIONS
        .iter()
        .any(|extension| filename.ends_with(&format!(".{extension}")))
}

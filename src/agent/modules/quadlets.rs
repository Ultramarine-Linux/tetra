use serde_json::json;

use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::agent::modules::app_scope::{
    ManagedFile, QUADLET_EXTENSIONS, is_quadlet_filename, list_companion_files, owner_name,
    scope_owner, scope_tree, validate_quadlet,
};
use crate::agent::selinux::apply_selinux;
use crate::agent::tree::safe_join;
use crate::agent::tree::{Kind, Tree};
use crate::prelude::*;
use crate::types::QuadletLocation;
use crate::types::SelinuxOptions;
use crate::{actions, module_impl};

#[derive(Clone, Copy, Debug)]
pub struct QuadletsModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "quadlets",
    feature: "quadlets",
    description: "Manage Quadlet files separately from systemd unit service control.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "list",
        "read",
        "write",
        "delete",
        "validate",
        "install",
        "list_files",
    ],
    privileged_actions: &["write", "delete", "install"],
};

#[derive(Debug, Deserialize)]
struct InstallResource {
    filename: String,
    contents: String,
    #[serde(default)]
    selinux: Option<SelinuxOptions>,
}

#[derive(Debug, Serialize)]
struct QuadletFile {
    filename: String,
    path: PathBuf,
}

const UNIT_MODE: u32 = 0o600;
const COMPANION_MODE: u32 = 0o644;

actions!(Action [payload user] => {
    List {
        #[serde(flatten)]
        location: QuadletLocation,
    } => {
        let scope = payload.location.scope;
        let base_dir = payload.location.quadlet_dir();
        let tree = scope_tree(&base_dir, scope, None);
        Ok(json!({ "base_dir": base_dir, "files": QuadletFile::list(&tree, &base_dir)? }))
    },
    ListFiles {
        #[serde(flatten)]
        location: QuadletLocation,
    } => {
        let scope = payload.location.scope;
        let base_dir = payload.location.quadlet_dir();
        let files_base_dir = payload.location.files_dir(None)?;
        let mut files = ManagedFile::list(&scope_tree(&base_dir, scope, None), &base_dir)?;
        files.extend(list_companion_files(
            &scope_tree(&files_base_dir, scope, None),
            &files_base_dir,
        )?);
        files.sort_by(|left, right| {
            left.is_quadlet()
                .cmp(&right.is_quadlet())
                .reverse()
                .then_with(|| left.filename().cmp(right.filename()))
        });
        Ok(json!({ "base_dir": base_dir, "files_base_dir": files_base_dir, "files": files }))
    },
    Read {
        #[serde(flatten)]
        location: QuadletLocation,
        filename: String,
        #[serde(default)]
        companion: bool,
    } => {
        let scope = payload.location.scope;
        let (base_dir, path) = target(&payload.location, &payload.filename, payload.companion)?;
        let contents = scope_tree(&base_dir, scope, None).read_to_string(&path)?;
        Ok(json!({ "base_dir": base_dir, "filename": payload.filename, "contents": contents }))
    },
    Write {
        #[serde(flatten)]
        location: QuadletLocation,
        filename: String,
        contents: String,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        selinux: Option<SelinuxOptions>,
    } => {
        let scope = payload.location.scope;
        validate_quadlet(&payload.filename, &payload.contents)?;
        let base_dir = payload.location.quadlet_dir();
        let owner = scope_owner(scope, payload.dry_run, &[&base_dir])?;
        let path = safe_join(&base_dir, &payload.filename)?;
        if !payload.dry_run {
            scope_tree(&base_dir, scope, owner).write(
                &path,
                payload.contents.as_bytes(),
                UNIT_MODE,
            )?;
        }
        let selinux =
            apply_selinux(payload.selinux.as_ref(), Some(&path), payload.dry_run)?;
        Ok(json!({
            "base_dir": base_dir, "filename": payload.filename, "path": path,
            "owner": owner_name(scope),
            "written": !payload.dry_run,
            "dry_run": payload.dry_run, "selinux": selinux,
        }))
    },
    Delete {
        #[serde(flatten)]
        location: QuadletLocation,
        filename: String,
        #[serde(default)]
        companion: bool,
        #[serde(default)]
        dry_run: bool,
    } => {
        let scope = payload.location.scope;
        let (base_dir, path) = target(&payload.location, &payload.filename, payload.companion)?;
        if !payload.dry_run && !scope_tree(&base_dir, scope, None).remove_file(&path)? {
            return Err(io::Error::from(io::ErrorKind::NotFound))
                .with_context(|| format!("failed to delete `{}`", path.display()));
        }
        Ok(json!({
            "base_dir": base_dir, "filename": payload.filename, "path": path,
            "deleted": !payload.dry_run,
            "dry_run": payload.dry_run,
        }))
    },
    Validate {
        filename: String,
        contents: String,
    } => {
        validate_quadlet(&payload.filename, &payload.contents)?;
        Ok(json!({ "filename": payload.filename, "valid": true }))
    },
    Install {
        #[serde(flatten)]
        location: QuadletLocation,
        resources: Vec<InstallResource>,
        #[serde(default)]
        files: Vec<InstallResource>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        selinux: Option<SelinuxOptions>,
    } => {
        let scope = payload.location.scope;
        let base_dir = payload.location.quadlet_dir();
        // callers put the primary unit first, so the bundle is named after its stem
        // (`site.container` -> `site`)
        let bundle_name = payload
            .resources
            .first()
            .map(|resource| quadlet_bundle_name(&resource.filename))
            .transpose()?;
        let files_base_dir = payload.location.files_dir(bundle_name.as_deref())?;
        let owner = scope_owner(scope, payload.dry_run, &[&base_dir, &files_base_dir])?;
        // make both roots first so a permission or disk error fails before we write half a bundle
        let units = scope_tree(&base_dir, scope, owner.clone());
        let companions = scope_tree(&files_base_dir, scope, owner);
        if !payload.dry_run {
            units.create_dir(&base_dir)?;
            companions.create_dir(&files_base_dir)?;
        }

        let mut installed = Vec::new();
        let mut selinux_ops = Vec::new();
        for resource in payload.resources {
            validate_quadlet(&resource.filename, &resource.contents)?;
            let path = safe_join(&base_dir, &resource.filename)?;
            if !payload.dry_run {
                units.write(&path, resource.contents.as_bytes(), UNIT_MODE)?;
            }
            selinux_ops.extend(apply_selinux(
                resource.selinux.as_ref(),
                Some(&path),
                payload.dry_run,
            )?);
            installed.push(QuadletFile {
                filename: resource.filename,
                path,
            });
        }
        let mut files = Vec::new();
        for resource in payload.files {
            let path = safe_join(&files_base_dir, &resource.filename)?;
            if !payload.dry_run {
                companions.write(&path, resource.contents.as_bytes(), COMPANION_MODE)?;
            }
            selinux_ops.extend(apply_selinux(
                resource.selinux.as_ref(),
                Some(&path),
                payload.dry_run,
            )?);
            files.push(ManagedFile::new(resource.filename, path, false));
        }
        // companion files aren't labeled here, callers label them per-resource
        selinux_ops.extend(apply_selinux(
            payload.selinux.as_ref(),
            Some(&base_dir),
            payload.dry_run,
        )?);

        Ok(json!({
            "base_dir": base_dir, "files_base_dir": files_base_dir, "installed": installed, "files": files,
            "owner": owner_name(scope),
            "written": !payload.dry_run,
            "dry_run": payload.dry_run, "selinux": selinux_ops,
        }))
    },
});

module_impl!(QuadletsModule, INFO, Action);

impl QuadletFile {
    fn list(tree: &Tree, base_dir: &Path) -> Result<Vec<Self>> {
        let mut files = Vec::new();
        for (name, kind) in tree.read_dir(base_dir)?.unwrap_or_default() {
            let Some(filename) = name.to_str() else {
                continue;
            };
            if kind == Kind::File && is_quadlet_filename(filename) {
                files.push(Self {
                    filename: filename.to_owned(),
                    path: base_dir.join(filename),
                });
            }
        }
        files.sort_by(|left, right| left.filename.cmp(&right.filename));
        Ok(files)
    }
}

impl ManagedFile {
    fn list(tree: &Tree, base_dir: &Path) -> Result<Vec<Self>> {
        Ok(QuadletFile::list(tree, base_dir)?
            .into_iter()
            .map(|QuadletFile { filename, path }| Self::new(filename, path, true))
            .collect())
    }
}

fn quadlet_bundle_name(pathstr: &str) -> Result<String> {
    let path = safe_join(Path::new(""), pathstr)?;
    let base_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("Quadlet filename must include a file name")?;
    let Some((stem, extension)) = base_name.rsplit_once('.') else {
        bail!("`{pathstr}` is not a supported Quadlet filename");
    };
    if !QUADLET_EXTENSIONS.contains(&extension) || stem.is_empty() {
        bail!("`{pathstr}` is not a supported Quadlet filename");
    }
    Ok(stem.to_owned())
}

fn target(
    location: &QuadletLocation,
    filename: &str,
    companion: bool,
) -> Result<(PathBuf, PathBuf)> {
    let base_dir = if companion {
        location.files_dir(None)?
    } else {
        quadlet_bundle_name(filename)?;
        location.quadlet_dir()
    };
    let path = safe_join(&base_dir, filename)?;
    Ok((base_dir, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::apps_account::AppsAccount;
    use crate::agent::modules::Act;
    use crate::types::AppScope;

    #[test]
    fn rejects_paths_outside_base_dir() {
        let base = Path::new("/tmp/quadlets");
        safe_join(base, "../unit.container").unwrap_err();
        safe_join(base, "/tmp/unit.container").unwrap_err();
        assert_eq!(
            safe_join(base, "unit.container").unwrap(),
            base.join("unit.container")
        );
    }

    #[test]
    fn validates_quadlet_sections_and_extensions() {
        validate_quadlet("app.container", "[Container]\nImage=example\n").unwrap();
        validate_quadlet("app.service", "[Container]\nImage=example\n").unwrap_err();
        validate_quadlet("app.container", "[Service]\nExecStart=true\n").unwrap_err();
    }

    fn location(scope: AppScope, base_dir: Option<&str>) -> QuadletLocation {
        QuadletLocation {
            scope,
            base_dir: base_dir.map(PathBuf::from),
            files_base_dir: None,
        }
    }

    #[test]
    fn system_scope_uses_system_quadlet_directory() {
        assert_eq!(
            location(AppScope::System, None).quadlet_dir(),
            PathBuf::from("/etc/containers/systemd")
        );
    }

    #[test]
    fn system_scope_uses_var_lib_for_companion_files() {
        assert_eq!(
            location(AppScope::System, None)
                .files_dir(Some("app"))
                .unwrap(),
            PathBuf::from("/var/lib/tetra/quadlets/app")
        );
    }

    #[test]
    fn apps_scope_is_the_default_and_lives_in_the_apps_home() {
        let list: List = serde_json::from_value(json!({})).unwrap();
        assert_eq!(list.location.scope, AppScope::Apps);
        let home = AppsAccount::resolve().home;
        assert_eq!(
            location(AppScope::Apps, None).quadlet_dir(),
            home.join(".config/containers/systemd")
        );
        assert_eq!(
            location(AppScope::Apps, None)
                .files_dir(Some("app"))
                .unwrap(),
            home.join(".local/share/tetra/quadlets/app")
        );
        assert_eq!(
            location(AppScope::Apps, Some("/srv/q")).quadlet_dir(),
            Path::new("/srv/q")
        );
        assert_eq!(owner_name(AppScope::Apps), "ultramarine-apps");
        assert_eq!(owner_name(AppScope::System), "root");
        let apps_home = home.join(".config/containers/systemd");
        assert!(
            scope_owner(AppScope::Apps, true, &[&apps_home])
                .unwrap()
                .is_none()
        );
        assert!(
            scope_owner(AppScope::System, false, &[&apps_home])
                .unwrap()
                .is_none()
        );
        assert!(
            scope_owner(AppScope::Apps, false, &[Path::new("/srv/q")])
                .unwrap()
                .is_none()
        );
        serde_json::from_value::<List>(json!({ "scope": "user" })).unwrap_err();
    }

    #[test]
    fn owned_writes_hand_units_and_companions_to_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("apps");
        let (owner, chowned) = crate::agent::apps_account::tests::recording_owner(&home);
        let base = home.join(".config/containers/systemd");
        let files = home.join(".local/share/tetra/quadlets/site");
        let tree = Tree::new(&base, Some(&home), Some(owner));
        tree.create_dir(&base).unwrap();
        tree.create_dir(&files).unwrap();
        tree.write(&base.join("site.container"), b"[Container]\n", UNIT_MODE)
            .unwrap();
        tree.write(
            &files.join("nginx/default.conf"),
            b"server {}\n",
            COMPANION_MODE,
        )
        .unwrap();
        let chowned = chowned.lock().unwrap().clone();
        for path in [
            ".config/containers/systemd",
            ".config/containers/systemd/site.container",
            ".local/share/tetra/quadlets/site",
            ".local/share/tetra/quadlets/site/nginx",
            ".local/share/tetra/quadlets/site/nginx/default.conf",
        ] {
            assert!(
                chowned.iter().any(|chowned| chowned == path),
                "{path}: {chowned:?}"
            );
        }
        let mode = |path: &Path| {
            use std::os::unix::fs::PermissionsExt as _;
            fs::metadata(path).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode(&base.join("site.container")), 0o600);
        assert_eq!(mode(&files.join("nginx/default.conf")), 0o644);

        assert!(
            scope_owner(AppScope::Apps, true, &[&base])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn dry_run_write_does_not_create_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.container");
        let response = Write {
            location: QuadletLocation {
                scope: AppScope::Apps,
                base_dir: Some(dir.path().to_path_buf()),
                files_base_dir: None,
            },
            filename: "app.container".into(),
            contents: "[Container]\nImage=example\n".into(),
            dry_run: true,
            selinux: None,
        }
        .handle(None)
        .unwrap();

        assert_eq!(response["dry_run"], true);
        assert_eq!(response["written"], false);
        assert!(!path.exists());
    }

    #[test]
    fn install_can_restore_quadlet_contexts() {
        let dir = tempfile::tempdir().unwrap();
        let response = Install {
            location: QuadletLocation {
                scope: AppScope::Apps,
                base_dir: Some(dir.path().to_path_buf()),
                files_base_dir: None,
            },
            resources: vec![InstallResource {
                filename: "app.container".into(),
                contents: "[Container]\nImage=example\n".into(),
                selinux: None,
            }],
            files: vec![],
            dry_run: true,
            selinux: Some(SelinuxOptions {
                context_type: Some("container_unit_file_t".into()),
                recursive: true,
                ..SelinuxOptions::default()
            }),
        }
        .handle(None)
        .unwrap();

        assert_eq!(response["selinux"].as_array().unwrap().len(), 2);
        assert!(
            response["selinux"][0]["command"]
                .as_str()
                .unwrap()
                .contains("semanage fcontext -a -t container_unit_file_t")
        );
        assert!(
            response["selinux"][1]["command"]
                .as_str()
                .unwrap()
                .contains("restorecon -R -v")
        );
    }

    #[test]
    fn install_writes_companion_files_under_mutable_files_base_dir() {
        let quadlet_dir = tempfile::tempdir().unwrap();
        let files_dir = tempfile::tempdir().unwrap();
        let response = Install {
            location: QuadletLocation {
                scope: AppScope::Apps,
                base_dir: Some(quadlet_dir.path().to_path_buf()),
                files_base_dir: Some(files_dir.path().to_path_buf()),
            },
            resources: vec![InstallResource {
                filename: "site.container".into(),
                contents: "[Container]\nImage=nginx\n".into(),
                selinux: None,
            }],
            files: vec![
                InstallResource {
                    filename: "index.html".into(),
                    contents: "<h1>Hello</h1>\n".into(),
                    selinux: None,
                },
                InstallResource {
                    filename: "nginx/default.conf".into(),
                    contents: "server {}\n".into(),
                    selinux: None,
                },
            ],
            dry_run: false,
            selinux: None,
        }
        .handle(None)
        .unwrap();

        assert_eq!(response["written"], true);
        assert_eq!(
            response["base_dir"],
            quadlet_dir.path().to_string_lossy().as_ref()
        );
        assert_eq!(
            response["files_base_dir"],
            files_dir.path().join("site").to_string_lossy().as_ref()
        );
        assert_eq!(response["files"].as_array().unwrap().len(), 2);
        assert_eq!(
            fs::read_to_string(files_dir.path().join("site/index.html")).unwrap(),
            "<h1>Hello</h1>\n"
        );
        assert_eq!(
            fs::read_to_string(files_dir.path().join("site/nginx/default.conf")).unwrap(),
            "server {}\n"
        );
        assert!(!quadlet_dir.path().join("site/index.html").exists());
    }

    #[test]
    fn list_files_includes_quadlets_and_companion_files() {
        let quadlet_dir = tempfile::tempdir().unwrap();
        let files_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(files_dir.path().join("site")).unwrap();
        fs::write(
            quadlet_dir.path().join("site.container"),
            "[Container]\nImage=nginx\n",
        )
        .unwrap();
        fs::write(files_dir.path().join("site/index.html"), "<h1>Hello</h1>\n").unwrap();

        let response = ListFiles {
            location: QuadletLocation {
                scope: AppScope::Apps,
                base_dir: Some(quadlet_dir.path().to_path_buf()),
                files_base_dir: Some(files_dir.path().to_path_buf()),
            },
        }
        .handle(None)
        .unwrap();
        let files = response["files"].as_array().unwrap();

        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["filename"], "site.container");
        assert_eq!(files[0]["quadlet"], true);
        assert_eq!(files[1]["filename"], "site/index.html");
        assert_eq!(files[1]["quadlet"], false);
    }

    #[test]
    fn read_can_load_companion_files_from_files_base_dir() {
        let files_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(files_dir.path().join("site")).unwrap();
        fs::write(files_dir.path().join("site/index.html"), "<h1>Hello</h1>\n").unwrap();

        let response = Read {
            location: QuadletLocation {
                scope: AppScope::Apps,
                base_dir: None,
                files_base_dir: Some(files_dir.path().to_path_buf()),
            },
            filename: "site/index.html".into(),
            companion: true,
        }
        .handle(None)
        .unwrap();

        assert_eq!(response["contents"], "<h1>Hello</h1>\n");
    }
}

use crate::agent::modules::Mod;
use std::collections::BTreeMap;

use serde_json::json;

use super::bundle::{validate_app_unit_filename, validate_companion_filename};
use super::ports::{check_published_ports, published_host_port, unprivileged_port_start};
use super::*;
use crate::agent::tree::Tree;
use crate::catalog::{RenderedResource, ResourceKind};

const DEMO_RECIPE: &str = r#"
recipe_id: demo-web
name: Demo Web
version: 0.1.0
parameters:
  - key: app_id
    label: App ID
    type: string
    default: demo-web
resources:
  - type: container
    filename: "{{ app_id }}.container"
    template: containers/demo.container.tera
  - type: file
    filename: site/index.html
    template: files/index.html.tera
"#;

fn demo_templates() -> Value {
    json!({
        "containers/demo.container.tera": "[Container]\nContainerName={{ app_id }}\nImage=example/demo:latest@sha256:1111111111111111111111111111111111111111111111111111111111111111\n",
        "files/index.html.tera": "<h1>{{ app_id }}</h1>\n",
    })
}

/// A create payload rooted at two tempdirs with convergence disabled, so
/// tests exercise the full file pipeline without touching systemctl.
fn create_payload(base_dir: &Path, files_base_dir: &Path) -> Value {
    json!({
        "name": "demo",
        "base_dir": base_dir,
        "files_base_dir": files_base_dir,
        "recipe": DEMO_RECIPE,
        "templates": demo_templates(),
        "values": { "app_id": "demo-web" },
        "converge": false,
    })
}

fn dispatch(action: &str, payload: Value) -> Result<Value> {
    AppsModule.handle(action, payload, None)
}

#[test]
fn rejects_nested_app_unit_filenames() {
    for filename in [
        "nested/demo.container",
        "../demo.container",
        "/demo.container",
    ] {
        assert!(
            validate_app_unit_filename(filename).is_err(),
            "accepted `{filename}`"
        );
    }
    validate_app_unit_filename("demo.container").unwrap();
}

#[test]
fn rejects_invalid_companion_filenames() {
    for filename in ["", ".", "site/.", "site/"] {
        assert!(
            validate_companion_filename(filename).is_err(),
            "accepted `{filename}`"
        );
    }
    validate_companion_filename("site/index.html").unwrap();
}

#[test]
fn lists_mismatched_manifests_as_invalid() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();
    let manifest_path = files.path().join("demo").join(APP_MANIFEST);
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["name"] = json!("other");
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

    let response = dispatch(
        "list",
        json!({ "base_dir": base.path(), "files_base_dir": files.path() }),
    )
    .unwrap();
    assert_eq!(response["apps"], json!([]));
    assert_eq!(response["invalid"], json!(["demo"]));
}

#[test]
fn rejects_unsupported_manifest_versions() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();
    let manifest_path = files.path().join("demo").join(APP_MANIFEST);
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["version"] = json!(999);
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

    let error = dispatch(
        "remove",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "converge": false,
        }),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unsupported app manifest version")
    );
}

#[test]
fn lists_symlinked_bundles_as_invalid() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let files = tempfile::tempdir().unwrap();
        symlink("/tmp", files.path().join("linked")).unwrap();
        let response = dispatch(
            "list",
            json!({ "base_dir": files.path(), "files_base_dir": files.path() }),
        )
        .unwrap();
        assert_eq!(response["apps"].as_array().unwrap().len(), 0);
        assert_eq!(response["invalid"], json!(["linked"]));
    }
}

#[test]
fn rejects_duplicate_rendered_resources() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let duplicate_recipe = DEMO_RECIPE.replace(
            "  - type: file\n    filename: site/index.html\n    template: files/index.html.tera\n",
            "  - type: file\n    filename: site/index.html\n    template: files/index.html.tera\n  - type: file\n    filename: site/index.html\n    template: files/index.html.tera\n",
        );
    let mut payload = create_payload(base.path(), files.path());
    payload["recipe"] = json!(duplicate_recipe);
    let error = dispatch("create", payload).unwrap_err();
    assert!(error.to_string().contains("duplicate companion filename"));
}

#[test]
#[cfg(unix)]
fn rejects_symlinked_companion_path() {
    use std::os::unix::fs::symlink;

    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();
    let bundle = files.path().join("demo");
    fs::remove_dir_all(bundle.join("site")).unwrap();
    symlink("/tmp", bundle.join("site")).unwrap();

    let error = dispatch(
        "update",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "converge": false,
        }),
    )
    .unwrap_err();
    assert!(error.to_string().contains("contains a symlink"));
}

#[test]
fn rejects_manifest_reserved_companion() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let reserved_recipe = DEMO_RECIPE.replace("site/index.html", "app.json");
    let mut payload = create_payload(base.path(), files.path());
    payload["recipe"] = json!(reserved_recipe);
    let error = dispatch("create", payload).unwrap_err();
    assert!(error.to_string().contains("reserved for the app manifest"));
}

#[test]
fn rejects_unit_collisions_between_apps() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();

    let mut second = create_payload(base.path(), files.path());
    second["name"] = json!("other");
    let error = dispatch("create", second).unwrap_err();
    assert!(error.to_string().contains("already exists"));
}

#[test]
fn rejects_update_overwriting_another_apps_unit() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();

    let mut other = create_payload(base.path(), files.path());
    other["name"] = json!("other");
    other["recipe"] = json!(DEMO_RECIPE.replace("{{ app_id }}.container", "other.container"));
    dispatch("create", other).unwrap();

    let error = dispatch(
        "update",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "recipe": DEMO_RECIPE.replace("{{ app_id }}.container", "other.container"),
            "templates": demo_templates(),
            "converge": false,
        }),
    )
    .unwrap_err();
    assert!(error.to_string().contains("already exists"));
}

#[test]
fn rejects_unsafe_app_names() {
    for name in [
        "",
        ".hidden",
        "-bad",
        "../escape",
        "a/b",
        "a b",
        "app.json/",
    ] {
        assert!(validate_app_name(name).is_err(), "accepted `{name}`");
    }
    for name in ["demo", "demo-web", "web_1", "my.app"] {
        assert!(validate_app_name(name).is_ok(), "rejected `{name}`");
    }
}

#[test]
fn create_dry_run_previews_pipeline_without_writing() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let mut payload = create_payload(base.path(), files.path());
    payload["converge"] = json!(true);
    payload["dry_run"] = json!(true);

    let response = dispatch("create", payload).unwrap();

    assert_eq!(response["dry_run"], true);
    assert_eq!(response["written"], false);
    assert_eq!(response["units"], json!(["demo-web.container"]));
    assert_eq!(response["files"], json!(["site/index.html"]));
    assert_eq!(response["services"], json!(["demo-web.service"]));
    let commands = response["systemd"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["command"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    // Apps scope (the default): the apps account's user manager.
    assert_eq!(
        commands,
        [
            "systemctl --user -M ultramarine-apps@ daemon-reload",
            "systemctl --user -M ultramarine-apps@ start demo-web.service",
        ]
    );
    assert_eq!(response["app"]["scope"], "apps");
    assert_eq!(response["owner"], "ultramarine-apps");
    // The account is prepared before its manager is used.
    let account = response["account"].as_array().unwrap();
    assert!(
        account.iter().any(|op| op["command"]
            .as_str()
            .unwrap()
            .starts_with("systemctl start user@")),
        "{account:?}"
    );
    assert!(account.iter().all(|op| op["dry_run"] == true));
    assert_eq!(response["app"]["recipe_id"], "demo-web");
    // Nothing touched the filesystem.
    assert!(!base.path().join("demo-web.container").exists());
    assert!(!files.path().join("demo").exists());
}

#[test]
fn system_scope_keeps_rootful_units_and_the_system_manager() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let mut payload = create_payload(base.path(), files.path());
    payload["scope"] = json!("system");
    payload["converge"] = json!(true);
    payload["dry_run"] = json!(true);
    let response = dispatch("create", payload).unwrap();
    let commands: Vec<_> = response["systemd"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["command"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        commands,
        [
            "systemctl daemon-reload",
            "systemctl start demo-web.service"
        ]
    );
    assert_eq!(response["account"], json!([]));
    assert_eq!(response["owner"], "root");
    assert_eq!(response["app"]["scope"], "system");

    // An app installed in system scope is found only there.
    let mut create = create_payload(base.path(), files.path());
    create["scope"] = json!("system");
    dispatch("create", create).unwrap();
    let listed = |scope: &str| {
        dispatch(
            "list",
            json!({ "scope": scope, "base_dir": base.path(), "files_base_dir": files.path() }),
        )
        .unwrap()
    };
    assert_eq!(listed("system")["apps"][0]["scope"], "system");
    assert_eq!(listed("apps")["apps"], json!([]));
    assert_eq!(listed("apps")["invalid"], json!(["demo"]));
    let get = |scope: &str| {
        dispatch(
            "get",
            json!({ "name": "demo", "scope": scope, "base_dir": base.path(), "files_base_dir": files.path() }),
        )
    };
    get("system").unwrap();
    get("apps").unwrap_err();
    // `user` scope is gone.
    get("user").unwrap_err();
}

#[test]
fn apps_scope_bundles_are_handed_to_the_account() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("apps");
    let (owner, chowned) = crate::agent::apps_account::tests::recording_owner(&home);
    let base_dir = home.join(".config/containers/systemd");
    let files_root = home.join(".local/share/tetra/quadlets");
    let dirs = AppDirs::with_trees(
        AppScope::Apps,
        base_dir.clone(),
        files_root.clone(),
        Tree::new(&base_dir, Some(&home), Some(owner.clone())),
        Tree::new(&files_root, Some(&home), Some(owner)),
    );
    let bundle = dirs.bundle("demo").unwrap();
    let source = crate::types::AppRecipeSource::Inline {
        recipe: DEMO_RECIPE.to_owned(),
        templates: serde_json::from_value(demo_templates()).unwrap(),
    };
    let mut values = BTreeMap::new();
    let (_, resources) = source.render(&mut values).unwrap();
    let outcome = bundle.install(&resources, None, false).unwrap();
    assert_eq!(outcome.units(), ["demo-web.container"]);
    let manifest = AppManifest {
        source: None,
        allow_unpinned_images: false,
        version: MANIFEST_VERSION,
        name: "demo".into(),
        scope: AppScope::Apps,
        recipe_id: "demo-web".into(),
        recipe_version: "0.1.0".into(),
        recipe: source,
        values,
        secret_keys: std::collections::BTreeSet::new(),
        units: outcome.units().to_vec(),
        files: outcome.files().to_vec(),
        created_at: 0,
        updated_at: 0,
    };
    bundle.write_manifest(&manifest, false).unwrap();

    let chowned = chowned.lock().unwrap().clone();
    for path in [
        "",
        ".config",
        ".config/containers/systemd",
        ".config/containers/systemd/demo-web.container",
        ".local/share/tetra/quadlets",
        ".local/share/tetra/quadlets/demo",
        ".local/share/tetra/quadlets/demo/site",
        ".local/share/tetra/quadlets/demo/site/index.html",
        ".local/share/tetra/quadlets/demo/app.json",
    ] {
        assert!(
            chowned.iter().any(|entry| entry == path),
            "{path}: {chowned:?}"
        );
    }
    let mode = |path: &Path| {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    };
    assert_eq!(mode(&dirs.base_dir().join("demo-web.container")), 0o600);
    assert_eq!(mode(&bundle.dir().join("app.json")), 0o600);
    assert_eq!(mode(&bundle.dir().join("site/index.html")), 0o644);
}

#[test]
fn create_writes_bundle_then_get_and_list_read_it_back() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();

    let response = dispatch("create", create_payload(base.path(), files.path())).unwrap();
    assert_eq!(response["written"], true);
    assert_eq!(response["systemd"], json!([]));
    assert_eq!(
        fs::read_to_string(base.path().join("demo-web.container")).unwrap(),
        "[Container]\nContainerName=demo-web\nImage=example/demo:latest@sha256:1111111111111111111111111111111111111111111111111111111111111111\n"
    );
    let bundle = files.path().join("demo");
    assert_eq!(
        fs::read_to_string(bundle.join("site/index.html")).unwrap(),
        "<h1>demo-web</h1>\n"
    );
    let manifest: AppManifest =
        serde_json::from_str(&fs::read_to_string(bundle.join("app.json")).unwrap()).unwrap();
    assert_eq!(manifest.name, "demo");
    assert_eq!(manifest.recipe_id, "demo-web");
    assert_eq!(manifest.units, ["demo-web.container"]);
    assert_eq!(manifest.files, ["site/index.html"]);
    assert_eq!(manifest.created_at, manifest.updated_at);

    let get = dispatch(
        "get",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
        }),
    )
    .unwrap();
    assert_eq!(get["app"]["name"], "demo");
    let templates = get["app"]["recipe"]["templates"].as_object().unwrap();
    assert!(!templates.is_empty());
    assert!(
        templates.values().all(|body| body == REDACTED),
        "template bodies are withheld: {templates:?}"
    );
    assert_eq!(get["units"][0]["exists"], true);
    assert_eq!(get["files"][0]["filename"], "site/index.html");

    let list = dispatch(
        "list",
        json!({
            "base_dir": base.path(),
            "files_base_dir": files.path(),
        }),
    )
    .unwrap();
    assert_eq!(list["apps"].as_array().unwrap().len(), 1);
    assert_eq!(list["apps"][0]["name"], "demo");
    assert_eq!(list["apps"][0]["services"], json!(["demo-web.service"]));
    assert_eq!(list["invalid"], json!([]));
}

/// Recipe that declares `bundle_dir`, so the agent can point templates at
/// the real (agent-managed) bundle directory even when the caller leaves
/// the value blank.
const SITE_RECIPE: &str = "
recipe_id: static-site
name: Static Site
version: 1.0.0
parameters:
  - key: http_port
    label: HTTP port
    type: integer
    default: 8080
  - key: bundle_dir
    label: Bundle directory
    type: string
    required: false
resources:
  - type: container
    filename: site.container
    template: site.container.tera
";

fn site_templates() -> Value {
    json!({
        "site.container.tera": "[Container]\nImage=docker.io/library/nginx:alpine@sha256:a3554c0d0b48177b1413c26e01f695334428020d9df01243fbae3e11cfd17417\nPublishPort={{ http_port }}:80\nVolume={{ bundle_dir }}/html:/usr/share/nginx/html:ro\n",
    })
}

fn site_payload(base_dir: &Path, files_base_dir: &Path, values: &Value) -> Value {
    json!({
        "name": "site",
        "base_dir": base_dir,
        "files_base_dir": files_base_dir,
        "recipe": SITE_RECIPE,
        "templates": site_templates(),
        "values": values,
        "converge": false,
    })
}

#[test]
fn create_injects_bundle_dir_for_recipes_that_declare_it() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let bundle_dir = files.path().join("site");
    let expected_volume = format!(
        "Volume={}/html:/usr/share/nginx/html:ro",
        bundle_dir.display()
    );

    let response = dispatch(
        "create",
        site_payload(base.path(), files.path(), &json!({ "http_port": 8080 })),
    )
    .unwrap();

    let rendered = fs::read_to_string(base.path().join("site.container")).unwrap();
    assert!(
        rendered.contains(&expected_volume),
        "rendered unit should bind the agent-managed bundle dir:\n{rendered}"
    );
    assert_eq!(
        response["app"]["values"]["bundle_dir"],
        json!(bundle_dir.display().to_string())
    );

    // An update on a bundle whose manifest predates the injection (no
    // `bundle_dir` in stored values) re-adds it, so old installs keep
    // rendering the right path. No recipe is resent: the stored one is used.
    let manifest_path = bundle_dir.join(APP_MANIFEST);
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["values"]
        .as_object_mut()
        .unwrap()
        .remove("bundle_dir");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    dispatch(
        "update",
        json!({
            "name": "site",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "values": { "http_port": 8081 },
            "converge": false,
        }),
    )
    .unwrap();

    let rendered = fs::read_to_string(base.path().join("site.container")).unwrap();
    assert!(rendered.contains(&expected_volume), "{rendered}");
    assert!(rendered.contains("PublishPort=8081:80"), "{rendered}");
}

#[test]
fn caller_supplied_bundle_dir_wins_over_injection() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();

    dispatch(
        "create",
        site_payload(
            base.path(),
            files.path(),
            &json!({ "bundle_dir": "/opt/sites" }),
        ),
    )
    .unwrap();

    let rendered = fs::read_to_string(base.path().join("site.container")).unwrap();
    assert!(
        rendered.contains("Volume=/opt/sites/html:/usr/share/nginx/html:ro"),
        "{rendered}"
    );
}

/// Swap the recipe of the stored manifest of `demo` for an on-disk one.
fn plant_file_recipe(files: &Path, recipe_path: &Path, templates_dir: &Path) {
    let manifest_path = files.join("demo").join(APP_MANIFEST);
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["recipe"] = json!({
        "source": "file",
        "recipe_path": recipe_path,
        "templates_dir": templates_dir,
    });
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
}

/// Run `f` on another thread, failing the test if it does not return
/// within a few seconds (a FIFO would block it forever).
fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the action blocked")
}

#[test]
fn apps_scope_refuses_a_planted_on_disk_recipe() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();
    let unit = base.path().join("demo-web.container");
    let installed = fs::read_to_string(&unit).unwrap();

    // A recipe whose template is a file root reads and the account must
    // not: `update` would render it into the account's unit.
    let planted = tempfile::tempdir().unwrap();
    let secrets = planted.path().join("secrets");
    fs::create_dir_all(&secrets).unwrap();
    fs::write(secrets.join("shadow"), "root:SECRET-HASH:::\n").unwrap();
    let recipe = planted.path().join("recipe.yaml");
    fs::write(
        &recipe,
        DEMO_RECIPE.replace("containers/demo.container.tera", "shadow"),
    )
    .unwrap();
    plant_file_recipe(files.path(), &recipe, &secrets);
    let request = json!({
        "name": "demo",
        "base_dir": base.path(),
        "files_base_dir": files.path(),
        "converge": false,
    });
    for action in ["get", "update", "remove"] {
        let error = dispatch(action, request.clone()).unwrap_err();
        assert!(
            error.to_string().contains("on-disk recipe"),
            "{action}: {error:#}"
        );
    }
    assert_eq!(fs::read_to_string(&unit).unwrap(), installed);
    assert!(
        files.path().join("demo/app.json").exists(),
        "remove went ahead"
    );
    let listed = dispatch(
        "list",
        json!({ "base_dir": base.path(), "files_base_dir": files.path() }),
    )
    .unwrap();
    assert_eq!(listed["apps"], json!([]));
    assert_eq!(listed["invalid"], json!(["demo"]));

    // A FIFO as the recipe would block the one dispatch worker.
    let fifo = planted.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    plant_file_recipe(files.path(), &fifo, Path::new("/etc"));
    for action in ["get", "update", "remove"] {
        let request = request.clone();
        let error = bounded(move || dispatch(action, request)).unwrap_err();
        assert!(
            error.to_string().contains("on-disk recipe"),
            "{action}: {error:#}"
        );
    }
}

#[test]
fn system_scope_still_handles_on_disk_recipes_of_older_releases() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let mut create = create_payload(base.path(), files.path());
    create["scope"] = json!("system");
    dispatch("create", create).unwrap();

    let recipes = tempfile::tempdir().unwrap();
    let recipe = recipes.path().join("recipe.yaml");
    fs::write(&recipe, DEMO_RECIPE).unwrap();
    for (name, body) in demo_templates().as_object().unwrap() {
        let path = recipes.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body.as_str().unwrap()).unwrap();
    }
    plant_file_recipe(files.path(), &recipe, recipes.path());
    let request = json!({
        "name": "demo",
        "scope": "system",
        "base_dir": base.path(),
        "files_base_dir": files.path(),
        "converge": false,
    });
    let listed = dispatch(
        "list",
        json!({ "scope": "system", "base_dir": base.path(), "files_base_dir": files.path() }),
    )
    .unwrap();
    assert_eq!(listed["apps"][0]["name"], "demo");

    // `get` reads no recipe from disk, so every value counts as secret.
    let got = dispatch("get", request.clone()).unwrap();
    assert_eq!(got["app"]["recipe"]["source"], "file");
    assert_eq!(got["app"]["values"]["app_id"], REDACTED);

    // `update` snapshots the recipe (root's, in system scope)...
    let updated = dispatch("update", request.clone()).unwrap();
    assert_eq!(updated["app"]["recipe"]["source"], "inline");
    assert_eq!(updated["app"]["values"]["app_id"], "demo-web");
    assert!(base.path().join("demo-web.container").exists());

    // ...and `remove` tears one down.
    plant_file_recipe(files.path(), &recipe, recipes.path());
    dispatch("remove", request).unwrap();
    assert!(!files.path().join("demo").exists());
    assert!(!base.path().join("demo-web.container").exists());
}

#[test]
fn reads_the_host_port_of_publish_port_values() {
    for (value, port) in [
        ("80", None),
        ("8080:80", Some(8080)),
        ("80:80/tcp", Some(80)),
        ("127.0.0.1:443:443", Some(443)),
        ("127.0.0.1::80", None),
        ("[::1]:8443:443", Some(8443)),
        ("[2001:db8::1]:53:53/udp", Some(53)),
        ("[::]::80", None),
        ("8000-8010:80-90", Some(8000)),
        ("garbage:80", None),
    ] {
        assert_eq!(published_host_port(value), port, "{value}");
    }
}

#[test]
fn apps_scope_refuses_privileged_host_ports() {
    let unit = |port: &str| RenderedResource {
        kind: ResourceKind::Container,
        filename: "site.container".into(),
        contents: format!("[Container]\nImage=x\nPublishPort = {port}\n"),
    };
    // Rootful system scope binds anything.
    check_published_ports(&[unit("80:80")], AppScope::System).unwrap();
    check_published_ports(&[unit("80")], AppScope::Apps).unwrap();
    check_published_ports(&[unit("65535:80")], AppScope::Apps).unwrap();
    let start = unprivileged_port_start();
    if start > 80 {
        let error = check_published_ports(&[unit("[::]:80:80")], AppScope::Apps).unwrap_err();
        assert!(error.to_string().contains("rootless"), "{error}");
        // `create` checks before writing anything.
        let base = tempfile::tempdir().unwrap();
        let files = tempfile::tempdir().unwrap();
        let error = dispatch(
            "create",
            site_payload(base.path(), files.path(), &json!({ "http_port": 80 })),
        )
        .unwrap_err();
        assert!(error.to_string().contains("rootless"), "{error}");
        assert!(fs::read_dir(files.path()).unwrap().next().is_none());
        let mut system = site_payload(base.path(), files.path(), &json!({ "http_port": 80 }));
        system["scope"] = json!("system");
        dispatch("create", system).unwrap();
    }
}

const KUBE_RECIPE: &str = "
recipe_id: kube-demo
name: Kube demo
version: 1.0.0
parameters:
  - key: bundle_dir
    label: Bundle directory
    type: string
resources:
  - type: kube
    filename: demo.kube
    template: demo.kube.tera
  - type: file
    filename: kube/pod.yaml
    template: pod.yaml.tera
";

fn kube_payload(base_dir: &Path, files_base_dir: &Path, yaml: &str) -> Value {
    json!({
        "name": "kube",
        "base_dir": base_dir,
        "files_base_dir": files_base_dir,
        "recipe": KUBE_RECIPE,
        "templates": {
            "demo.kube.tera": format!("[Kube]\nYaml={yaml}\n"),
            "pod.yaml.tera": "spec:\n  containers:\n    - Image: docker.io/library/nginx:alpine@sha256:a3554c0d0b48177b1413c26e01f695334428020d9df01243fbae3e11cfd17417\n",
        },
        "converge": false,
    })
}

/// Quadlet resolves a relative `Yaml=` against the scan directory, not
/// the bundle: a pinned kube app must point at its bundle by absolute
/// path, which `create` checks against the real bundle directory.
#[test]
fn pinned_kube_apps_name_their_yaml_in_the_bundle() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    for yaml in ["kube/pod.yaml", "/srv/elsewhere/kube/pod.yaml"] {
        let error = dispatch("create", kube_payload(base.path(), files.path(), yaml)).unwrap_err();
        assert!(error.to_string().contains("Yaml="), "{error}");
    }
    // A caller-supplied `bundle_dir` is not where the bundle is.
    let mut moved = kube_payload(base.path(), files.path(), "{{ bundle_dir }}/kube/pod.yaml");
    moved["values"] = json!({ "bundle_dir": "/srv/elsewhere" });
    dispatch("create", moved).unwrap_err();
    assert!(fs::read_dir(base.path()).unwrap().next().is_none());

    dispatch(
        "create",
        kube_payload(base.path(), files.path(), "{{ bundle_dir }}/kube/pod.yaml"),
    )
    .unwrap();
    let unit = fs::read_to_string(base.path().join("demo.kube")).unwrap();
    let yaml = files.path().join("kube/kube/pod.yaml");
    assert_eq!(unit, format!("[Kube]\nYaml={}\n", yaml.display()));
    assert!(yaml.exists());
    // `update` checks the same way.
    dispatch(
            "update",
            json!({ "name": "kube", "base_dir": base.path(), "files_base_dir": files.path(), "converge": false }),
        )
        .unwrap();
}

/// The nginx-site recipe (a test fixture copy of the one in
/// Ultramarine-Linux/recipes) serves only `site/` (not `app.json`) and
/// relabels what it mounts.
#[test]
fn nginx_site_serves_only_its_site_directory() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let templates = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/templates");
    let response = dispatch(
        "create",
        json!({
            "name": "web",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "recipe_path": templates.join("recipes/nginx-site.yaml"),
            "templates_dir": templates,
            "values": { "app_id": "web" },
            "converge": false,
        }),
    )
    .unwrap();
    assert_eq!(
        response["files"],
        json!(["site/index.html", "conf/default.conf"])
    );
    let bundle = files.path().join("web");
    let unit = fs::read_to_string(base.path().join("web.container")).unwrap();
    let volumes: Vec<_> = unit.lines().filter(|l| l.starts_with("Volume=")).collect();
    assert_eq!(
        volumes,
        [
            format!(
                "Volume={}/site:/usr/share/nginx/html:ro,z",
                bundle.display()
            ),
            format!("Volume={}/conf:/etc/nginx/conf.d:ro,z", bundle.display()),
        ]
    );
    assert!(bundle.join("app.json").exists());
    assert!(bundle.join("site/index.html").exists());
    assert!(!bundle.join("site/app.json").exists());
}

#[test]
fn create_refuses_an_existing_bundle() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();

    let again = dispatch("create", create_payload(base.path(), files.path()));
    let error = again.unwrap_err();
    assert!(error.to_string().contains("already exists"));
}

#[test]
fn update_merges_values_and_removes_stale_files() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let mut create = create_payload(base.path(), files.path());
    create["values"] = json!({ "app_id": "demo-web", "flavor": "vanilla" });
    dispatch("create", create).unwrap();

    // New render drops the companion file and renames the app (and thus
    // the unit filename); `flavor` is not resent and must survive.
    let updated_recipe = DEMO_RECIPE.replace(
        "  - type: file\n    filename: site/index.html\n    template: files/index.html.tera\n",
        "",
    );
    let response = dispatch(
        "update",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "recipe": updated_recipe,
            "templates": demo_templates(),
            "values": { "app_id": "demo-web-2" },
            "converge": false,
        }),
    )
    .unwrap();

    assert_eq!(response["units"], json!(["demo-web-2.container"]));
    assert_eq!(response["removed_units"], json!(["demo-web.container"]));
    assert_eq!(response["removed_files"], json!(["site/index.html"]));
    assert!(!base.path().join("demo-web.container").exists());
    assert!(base.path().join("demo-web-2.container").exists());
    assert!(!files.path().join("demo/site/index.html").exists());
    assert_eq!(response["app"]["values"]["flavor"], "vanilla");
    assert!(
        response["app"]["updated_at"].as_u64().unwrap()
            >= response["app"]["created_at"].as_u64().unwrap()
    );
}

#[test]
fn generated_secrets_survive_updates_and_stay_private() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let recipe = DEMO_RECIPE.replace(
            "resources:",
            "  - key: db_password\n    label: Database password\n    type: secret\n    generate: random_32\nresources:",
        );
    let mut templates = demo_templates();
    templates["containers/demo.container.tera"] = json!(
        "[Container]\nImage=example/demo:latest@sha256:1111111111111111111111111111111111111111111111111111111111111111\nEnvironment=PW={{ db_password }}\n"
    );
    let mut create = create_payload(base.path(), files.path());
    create["recipe"] = json!(recipe);
    create["templates"] = templates;
    let created = dispatch("create", create).unwrap();
    let password = created["app"]["values"]["db_password"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(password.len(), 32);

    let unit = base.path().join("demo-web.container");
    let read = || fs::read_to_string(&unit).unwrap();
    assert!(read().contains(&password));
    let update = json!({
        "name": "demo",
        "base_dir": base.path(),
        "files_base_dir": files.path(),
        "converge": false,
    });
    dispatch("update", update).unwrap();
    assert!(read().contains(&password), "the secret was regenerated");

    let mode = |path: &Path| {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    };
    assert_eq!(mode(&unit), 0o600);
    assert_eq!(mode(&files.path().join("demo/app.json")), 0o600);
    assert_eq!(mode(&files.path().join("demo/site/index.html")), 0o644);

    let got = dispatch(
        "get",
        json!({ "name": "demo", "base_dir": base.path(), "files_base_dir": files.path() }),
    )
    .unwrap();
    assert_eq!(got["app"]["values"]["db_password"], "********");
    assert_eq!(got["app"]["values"]["app_id"], "demo-web");

    // Sending `get`'s values back keeps the secret.
    let mut update = json!({
        "name": "demo",
        "base_dir": base.path(),
        "files_base_dir": files.path(),
        "converge": false,
    });
    update["values"] = got["app"]["values"].clone();
    update["values"]["bundle_dir"] = json!(files.path().join("demo"));
    dispatch("update", update).unwrap();
    assert!(
        read().contains(&password),
        "the secret became the placeholder"
    );
}

#[test]
fn get_keeps_secrets_hidden_even_after_the_recipe_declassifies_them() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let secret = DEMO_RECIPE.replace(
        "resources:",
        "  - key: token\n    label: Token\n    type: secret\n    default: hunter3\nresources:",
    );
    let mut create = create_payload(base.path(), files.path());
    create["recipe"] = json!(secret);
    create["values"]["token"] = json!("hunter2");
    dispatch("create", create).unwrap();
    let get = || {
        dispatch(
            "get",
            json!({ "name": "demo", "base_dir": base.path(), "files_base_dir": files.path() }),
        )
        .unwrap()
    };
    let shown = get();
    assert_eq!(shown["app"]["values"]["token"], "********");
    assert!(!shown.to_string().contains("hunter2"));
    assert!(
        !shown.to_string().contains("hunter3"),
        "the recipe's secret default"
    );

    // A later recipe calls it a plain string; the stored value stays hidden.
    dispatch(
        "update",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "recipe": secret.replace("type: secret\n    default: hunter3", "type: string"),
            "templates": demo_templates(),
            "converge": false,
        }),
    )
    .unwrap();
    let shown = get();
    assert_eq!(shown["app"]["values"]["token"], "********");
    assert!(!shown.to_string().contains("hunter2"));
}

#[test]
fn list_filters_by_scope() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();
    let list = |scope: Option<&str>| {
        let mut payload = json!({ "base_dir": base.path(), "files_base_dir": files.path() });
        if let Some(scope) = scope {
            payload["scope"] = json!(scope);
        }
        dispatch("list", payload).unwrap()
    };
    let names = |response: &Value| {
        response["apps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|app| app["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let default = list(None);
    assert_eq!(names(&default), ["demo"]);
    assert_eq!(default["files_base_dir"], json!(files.path()));
    // The demo app is apps scope; with shared overrides, system scope
    // sees its manifest and refuses it as another scope's.
    assert_eq!(names(&list(Some("system"))), [] as [std::string::String; 0]);
    let all = list(Some("all"));
    assert_eq!(names(&all), ["demo"]);
    assert_eq!(all["roots"].as_array().unwrap().len(), 2);
    assert!(all.get("files_base_dir").is_none());
}

#[test]
fn remove_deletes_units_and_bundle() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();

    let response = dispatch(
        "remove",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "converge": false,
        }),
    )
    .unwrap();

    assert_eq!(response["bundle_removed"], true);
    assert_eq!(response["deleted_units"].as_array().unwrap().len(), 1);
    assert!(!base.path().join("demo-web.container").exists());
    assert!(!files.path().join("demo").exists());

    // Removing again reports the app as gone instead of succeeding.
    let missing = dispatch(
        "remove",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "converge": false,
        }),
    );
    missing.unwrap_err();
}

#[test]
fn remove_dry_run_shows_teardown_commands() {
    let base = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    dispatch("create", create_payload(base.path(), files.path())).unwrap();

    let response = dispatch(
        "remove",
        json!({
            "name": "demo",
            "base_dir": base.path(),
            "files_base_dir": files.path(),
            "dry_run": true,
        }),
    )
    .unwrap();

    let commands = response["systemd"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["command"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        commands,
        [
            "systemctl --user -M ultramarine-apps@ stop demo-web.service",
            "systemctl --user -M ultramarine-apps@ daemon-reload",
        ]
    );
    assert_eq!(response["bundle_removed"], false);
    // Dry run deleted nothing.
    assert!(base.path().join("demo-web.container").exists());
    assert!(files.path().join("demo/app.json").exists());
}

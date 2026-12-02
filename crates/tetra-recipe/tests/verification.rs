use std::collections::BTreeMap;

use tetra_recipe::{AppRecipe, RenderedResource, ResourceKind, verification::*};

const RECIPE: &str = "recipe_id: demo\nname: Demo\nversion: '1'\nresources:\n  - type: container\n    filename: demo.container\n    template: demo.tera\n";
const PIN: &str = "docker.io/library/nginx:alpine@sha256:a3554c0d0b48177b1413c26e01f695334428020d9df01243fbae3e11cfd17417";

fn bundle(image: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("demo.tera".into(), format!("[Container]\nImage={image}\n"))])
}

#[test]
fn catalog_integrity_and_opt_out_matrix() {
    for catalog in [
        CatalogKind::Official,
        CatalogKind::Community,
        CatalogKind::Custom,
    ] {
        for image in [PIN, "nginx:latest"] {
            let templates = bundle(image);
            let source = RecipeSource {
                catalog,
                url: Some("https://example.test/recipe".into()),
                sha256: bundle_sha256(RECIPE, &templates),
            };
            let resources = AppRecipe::load_str(RECIPE)
                .unwrap()
                .render_with_templates(&BTreeMap::new(), &templates)
                .unwrap();
            for allow in [false, true] {
                let result = verify_source(RECIPE, &templates, Some(&source), allow)
                    .and_then(|_| verify_images(&resources, allow, None));
                assert_eq!(
                    result.is_ok(),
                    (image == PIN || allow) && (!allow || catalog == CatalogKind::Custom)
                );
            }
            let mut bad = source.clone();
            bad.sha256 = "0".repeat(64);
            verify_source(RECIPE, &templates, Some(&bad), false).unwrap_err();
            verify_source(
                &(RECIPE.to_owned() + "\n"),
                &templates,
                Some(&source),
                false,
            )
            .unwrap_err();
        }
    }
    let templates = bundle("nginx:latest");
    let source = verify_source(RECIPE, &templates, None, false).unwrap();
    assert_eq!(source.catalog, CatalogKind::Custom);
    let resources = AppRecipe::load_str(RECIPE)
        .unwrap()
        .render_with_templates(&BTreeMap::new(), &templates)
        .unwrap();
    verify_images(&resources, false, None).unwrap_err();
}

#[test]
fn canonical_digest_is_unambiguous_and_stable() {
    assert_eq!(
        bundle_sha256("", &BTreeMap::new()),
        "daa263c4011e48aef28bad521f6a2cf5120dcd148fd57de9a5ebff1af83d4e50"
    );
    assert_ne!(
        bundle_sha256("a", &BTreeMap::from([("bc".into(), "d".into())])),
        bundle_sha256("ab", &BTreeMap::from([("c".into(), "d".into())]))
    );
    assert_ne!(
        bundle_sha256("a", &BTreeMap::from([("b".into(), "cd".into())])),
        bundle_sha256("a", &BTreeMap::from([("bc".into(), "d".into())]))
    );
}

fn resource(filename: &str, contents: &str) -> RenderedResource {
    RenderedResource {
        kind: ResourceKind::File,
        filename: filename.into(),
        contents: contents.into(),
    }
}

#[test]
fn covers_quadlet_images_continuations_and_kube_yaml() {
    for (filename, section) in [
        ("a.container", "Container"),
        ("a.image", "Image"),
        ("a.volume", "Volume"),
    ] {
        verify_images(
            &[resource(filename, &format!("[{section}]\nImage={PIN}\n"))],
            false,
            None,
        )
        .unwrap();
        for image in [
            "nginx",
            "nginx@sha256:123",
            "nginx@sha256:zzzz",
            "nginx.image",
            "nginx.build",
        ] {
            verify_images(
                &[resource(filename, &format!("[{section}]\nImage={image}\n"))],
                false,
                None,
            )
            .unwrap_err();
        }
    }
    verify_images(
        &[resource(
            "a.container",
            &format!("[Container]\nImage=\\\n{PIN}\n"),
        )],
        false,
        None,
    )
    .unwrap();
    for directive in [
        "PodmanArgs=--mount=type=image,source=nginx",
        "GlobalArgs=--config=/tmp/config",
        "Mount=type=image,source=nginx",
        "Image=nginx",
    ] {
        verify_images(
            &[resource(
                "a.container",
                &format!("[Container]\nImage={PIN}\n{directive}\n"),
            )],
            false,
            None,
        )
        .unwrap_err();
    }
    verify_images(&[resource("a.pod", "[Pod]\n")], false, None).unwrap_err();
}

#[test]
fn refuses_service_exec_commands() {
    // Exec commands in [Service] run outside the checked directives.
    for unit in ["a.container", "a.kube", "a.volume", "a.network", "a.image"] {
        let section = match unit {
            "a.container" => "Container",
            "a.kube" => "Kube",
            "a.volume" => "Volume",
            "a.network" => "Network",
            _ => "Image",
        };
        for exec in [
            "ExecStartPre=/usr/bin/podman pull nginx",
            "ExecStartPost=/bin/true",
            "ExecStop=/bin/true",
            "ExecReload=/bin/true",
            " ExecCondition = /bin/true",
        ] {
            let error = verify_images(
                &[resource(
                    unit,
                    &format!("[{section}]\nImage={PIN}\n[Service]\n{exec}\n"),
                )],
                false,
                None,
            )
            .unwrap_err();
            assert!(error.to_string().contains("unsupported"), "{unit}: {error}");
        }
    }
    // Other [Service] keys, and Exec= of the container itself, are fine.
    verify_images(
        &[resource(
            "a.container",
            &format!(
                "[Container]\nImage={PIN}\nExec=nginx -g 'daemon off;'\n[Service]\nRestart=always\n"
            ),
        )],
        false,
        None,
    )
    .unwrap();
    // A custom recipe that opts out may keep them.
    verify_images(
        &[resource(
            "a.container",
            "[Container]\nImage=nginx\n[Service]\nExecStartPre=/bin/true\n",
        )],
        true,
        None,
    )
    .unwrap();
}

#[test]
fn kube_yaml_is_a_bundled_file_by_absolute_path() {
    // Quadlet resolves a relative Yaml= against the unit's directory, so a
    // pinned kube unit must name the bundled file by its absolute path in
    // the bundle directory.
    let bundle = std::path::Path::new("/srv/apps/site");
    let kube = resource("a.kube", "[Kube]\nYaml=/srv/apps/site/kube/pod.yaml\n");
    let pod = |spec: &str| resource("kube/pod.yaml", spec);
    let pinned = format!(
        "spec:\n  containers:\n    - image: {PIN}\n  initContainers:\n    - image: {PIN}\n"
    );
    verify_images(&[kube.clone(), pod(&pinned)], false, Some(bundle)).unwrap();
    verify_images(
        &[
            kube.clone(),
            pod("spec:\n  initContainers:\n    - image: nginx\n"),
        ],
        false,
        Some(bundle),
    )
    .unwrap_err();
    // Podman's decoder matches field names case-insensitively.
    for key in ["Image", "IMAGE", "iMaGe", "!custom image"] {
        let error = verify_images(
            &[
                kube.clone(),
                pod(&format!(
                    "spec:\n  containers:\n    - image: {PIN}\n      {key}: nginx\n"
                )),
            ],
            false,
            Some(bundle),
        )
        .unwrap_err();
        assert!(error.to_string().contains("@sha256"), "{key}: {error}");
    }
    for yaml in [
        // Relative: resolved against the scan directory.
        "kube/pod.yaml",
        // Another directory, a traversal, a specifier, quotes.
        "/srv/apps/other/kube/pod.yaml",
        "/srv/apps/site/../site/kube/pod.yaml",
        "%h/.local/share/tetra/quadlets/site/kube/pod.yaml",
        "\"/srv/apps/site/kube/pod.yaml\"",
        // Not a bundled file.
        "/srv/apps/site/kube/other.yaml",
        "/etc/passwd",
    ] {
        verify_images(
            &[
                resource("a.kube", &format!("[Kube]\nYaml={yaml}\n")),
                pod(&pinned),
            ],
            false,
            Some(bundle),
        )
        .unwrap_err();
    }
    // A unit (not a companion) of the same name is not the bundled YAML.
    verify_images(
        &[
            kube.clone(),
            RenderedResource {
                kind: ResourceKind::Container,
                ..pod(&pinned)
            },
        ],
        false,
        Some(bundle),
    )
    .unwrap_err();
    // An absolute companion filename is not in the bundle.
    verify_images(
        &[
            resource("a.kube", "[Kube]\nYaml=/etc/pod.yaml\n"),
            resource("/etc/pod.yaml", &pinned),
        ],
        false,
        Some(bundle),
    )
    .unwrap_err();
    // Without a bundle directory there is nothing to point Yaml= at.
    verify_images(&[kube.clone(), pod(&pinned)], false, None).unwrap_err();
    verify_images(&[kube], false, Some(bundle)).unwrap_err();
}

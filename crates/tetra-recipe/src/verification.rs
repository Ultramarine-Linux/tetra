//! Install-time recipe integrity and rendered image policy (no catalog I/O).
use std::collections::BTreeMap;
use std::path::{Component, Path};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};

use crate::{RenderedResource, ResourceKind};

/// Caller-supplied catalog classification; not proof of publisher identity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogKind {
    Official,
    Community,
    #[default]
    Custom,
}

/// Expected digest of the exact recipe and template bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeSource {
    pub catalog: CatalogKind,
    pub url: Option<String>,
    pub sha256: String,
}

/// A Quadlet unit section the image policy looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Container,
    Image,
    Volume,
    Network,
    Pod,
    Kube,
    Service,
}

/// One `key=value` line of a unit, continuation lines joined, in a section
/// the policy looks at.
#[derive(Debug)]
struct Directive {
    section: Section,
    key: String,
    value: String,
}

/// What a directive that passed the policy provided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Provided {
    PinnedImage,
    BundledYaml,
}

/// SHA-256 of `tetra-recipe-bundle-v1\0`, length-prefixed recipe bytes,
/// template count, then sorted length-prefixed names and bodies.
///
/// All lengths
/// are unsigned 64-bit big-endian byte counts. UTF-8 bytes are not normalized.
#[must_use]
pub fn bundle_sha256(recipe: &str, templates: &BTreeMap<String, String>) -> String {
    fn field(hash: &mut Sha256, bytes: &[u8]) {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    let mut hash = Sha256::new();
    hash.update(b"tetra-recipe-bundle-v1\0");
    field(&mut hash, recipe.as_bytes());
    hash.update((templates.len() as u64).to_be_bytes());
    for (name, body) in templates {
        field(&mut hash, name.as_bytes());
        field(&mut hash, body.as_bytes());
    }
    hash.finalize()
        .iter()
        .flat_map(|byte| {
            let digits = b"0123456789abcdef";
            [
                char::from(digits[(byte >> 4) as usize]),
                char::from(digits[(byte & 15) as usize]),
            ]
        })
        .collect()
}

/// Verify supplied integrity metadata, or record implicit custom provenance.
pub fn verify_source(
    recipe: &str,
    templates: &BTreeMap<String, String>,
    source: Option<&RecipeSource>,
    allow_unpinned: bool,
) -> Result<RecipeSource> {
    let digest = bundle_sha256(recipe, templates);
    if let Some(source) = source {
        ensure!(
            hex_digest(&source.sha256) && source.sha256.eq_ignore_ascii_case(&digest),
            "recipe source sha256 mismatch"
        );
        ensure!(
            !allow_unpinned || source.catalog == CatalogKind::Custom,
            "allow_unpinned_images is only permitted for custom recipes"
        );
        let mut verified = source.clone();
        verified.sha256 = digest;
        Ok(verified)
    } else {
        Ok(RecipeSource {
            catalog: CatalogKind::Custom,
            url: None,
            sha256: digest,
        })
    }
}

fn hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn pinned(image: &str) -> bool {
    image.rsplit_once("@sha256:").is_some_and(|(name, digest)| {
        !name.is_empty()
            && !name.chars().any(char::is_whitespace)
            && !name.contains(['@', '%', '$', '\\', '"', '\''])
            && hex_digest(digest)
    })
}

fn check_image(image: &str) -> Result<()> {
    ensure!(pinned(image), "image `{image}` must use @sha256:<64 hex>");
    Ok(())
}

/// Fail closed on image-bearing Quadlet directives and companion kube YAML.
///
/// Raw argument overrides and image mounts are deliberately unsupported by
/// the pinned policy: they can hide extra image pulls from Quadlet's parser.
/// So are `Exec*=` commands in a unit's `[Service]` section, which run
/// anything (`ExecStartPre=podman pull ...`) outside the checked directives.
///
/// `bundle_dir` is where the bundle's companion files are installed (an
/// app's bundle directory): a kube unit's `Yaml=` must be the absolute path
/// of a bundled file there. Quadlet resolves a relative `Yaml=` against the
/// unit's own directory (the scan directory), not the bundle, so a relative
/// path would name a file that was never verified (or none at all). Without
/// a `bundle_dir`, pinned kube units are refused.
pub fn verify_images(
    resources: &[RenderedResource],
    allow_unpinned: bool,
    bundle_dir: Option<&Path>,
) -> Result<()> {
    if allow_unpinned {
        return Ok(());
    }
    for resource in resources {
        let extension = resource
            .filename
            .rsplit_once('.')
            .map_or("", |(_, ext)| ext);
        if !matches!(
            extension,
            "container" | "image" | "volume" | "network" | "pod" | "kube" | "build"
        ) {
            continue;
        }
        ensure!(
            extension != "pod",
            "pod units are unsupported by the pinned policy (implicit infra image)"
        );
        ensure!(
            extension != "build",
            "build units are unsupported by the pinned image policy"
        );
        let mut image_seen = false;
        let mut yaml_seen = false;
        for directive in logical_lines(&resource.contents) {
            let directive = directive?;
            match check_directive(&directive, resources, bundle_dir)? {
                Some(Provided::PinnedImage) => image_seen = true,
                Some(Provided::BundledYaml) => yaml_seen = true,
                None => {}
            }
        }
        ensure!(
            !matches!(extension, "container" | "image") || image_seen,
            "{} requires a pinned Image directive",
            resource.filename
        );
        ensure!(
            extension != "kube" || yaml_seen,
            "kube unit requires bundled Yaml"
        );
    }
    Ok(())
}

/// The directives of a unit file in the sections the policy looks at, with
/// comments dropped and `\` continuation lines joined. Fails at the end on
/// an unterminated continuation.
fn logical_lines(contents: &str) -> impl Iterator<Item = Result<Directive>> + '_ {
    let mut lines = contents.lines();
    let mut section = None;
    let mut continuation = String::new();
    std::iter::from_fn(move || {
        loop {
            let Some(line) = lines.next() else {
                if continuation.is_empty() {
                    return None;
                }
                continuation.clear();
                return Some(Err(anyhow!("unterminated Quadlet continuation")));
            };
            let line = line.trim();
            if line.starts_with(['#', ';']) {
                continue;
            }
            if let Some(part) = line.strip_suffix('\\') {
                continuation.push_str(part);
                continuation.push(' ');
                continue;
            }
            continuation.push_str(line);
            let logical = std::mem::take(&mut continuation);
            let line = logical.trim();
            if line.starts_with('[') && line.ends_with(']') {
                section = Section::from_header(line);
                continue;
            }
            let (Some(section), Some((key, value))) = (section, line.split_once('=')) else {
                continue;
            };
            return Some(Ok(Directive {
                section,
                key: key.trim().to_owned(),
                value: value.trim().to_owned(),
            }));
        }
    })
}

/// Apply the pinned image policy to one directive. `resources` and
/// `bundle_dir` are where a kube unit's `Yaml=` must point.
fn check_directive(
    directive: &Directive,
    resources: &[RenderedResource],
    bundle_dir: Option<&Path>,
) -> Result<Option<Provided>> {
    let Directive {
        section,
        key,
        value,
    } = directive;
    match key.as_str() {
        "Image" | "InfraImage" => {
            check_image(value)?;
            return Ok(Some(Provided::PinnedImage));
        }
        "PodmanArgs" | "GlobalArgs" if !value.is_empty() => {
            bail!("raw Podman arguments are unsupported by the pinned image policy")
        }
        // Only `type=image` mounts pull an image; bind mounts of a
        // path that happens to contain "image" are fine.
        "Mount" if value.split(',').any(|option| option.trim() == "type=image") => {
            bail!("image mounts are unsupported by the pinned image policy")
        }
        "Yaml" if *section == Section::Kube => {
            let yaml = bundled_yaml(resources, value, bundle_dir)?;
            // Anything that won't parse into JSON (non-string keys,
            // duplicate keys, non-finite floats) is refused rather
            // than skipped.
            let documents: Vec<JsonValue> =
                crate::yaml::from_str_multiple(&yaml.contents).context("kube YAML must parse")?;
            for value in &documents {
                check_yaml(value)?;
            }
            return Ok(Some(Provided::BundledYaml));
        }
        key if *section == Section::Service && key.starts_with("Exec") => {
            bail!("`{key}=` commands are unsupported by the pinned image policy")
        }
        _ => {}
    }
    Ok(None)
}

/// The bundled companion file a pinned kube unit's `Yaml=` names: `value`
/// must be `<bundle_dir>/<filename>` of a `file` resource, spelled as a plain
/// absolute path (no `..`, no `%` specifiers, no quotes).
fn bundled_yaml<'a>(
    resources: &'a [RenderedResource],
    value: &str,
    bundle_dir: Option<&Path>,
) -> Result<&'a RenderedResource> {
    let bundle_dir = bundle_dir.context(
        "pinned kube units need the bundle directory (declare a `bundle_dir` parameter) for \
         an absolute `Yaml=`",
    )?;
    let path = Path::new(value);
    ensure!(
        path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "pinned kube `Yaml={value}` must be an absolute path in the bundle directory `{}` \
         (Quadlet resolves a relative one against the unit's directory)",
        bundle_dir.display()
    );
    resources
        .iter()
        .find(|resource| {
            let filename = Path::new(&resource.filename);
            // An absolute filename would replace `bundle_dir` in the join.
            resource.kind == ResourceKind::File
                && filename
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                && bundle_dir.join(filename) == path
        })
        .with_context(|| {
            format!(
                "pinned kube `Yaml={value}` must name a bundled file in `{}`",
                bundle_dir.display()
            )
        })
}

impl Section {
    fn from_header(line: &str) -> Option<Self> {
        Some(match line {
            "[Container]" => Self::Container,
            "[Image]" => Self::Image,
            "[Volume]" => Self::Volume,
            "[Network]" => Self::Network,
            "[Pod]" => Self::Pod,
            "[Kube]" => Self::Kube,
            "[Service]" => Self::Service,
            _ => return None,
        })
    }
}

/// Check every `image` key in a kube YAML document. Podman decodes kube
/// YAML with `sigs.k8s.io/yaml` (YAML to JSON, then `encoding/json`), which
/// matches field names case-insensitively, so `Image:` and `IMAGE:` are
/// image fields too.
fn check_yaml(value: &JsonValue) -> Result<()> {
    match value {
        // Tags (`!custom image:`) are dropped by the parser, so they can't
        // hide a key's name.
        JsonValue::Object(map) => {
            for (key, value) in map {
                // Only ASCII case matters: of the runes Go folds to ASCII
                // letters (`K`, `ſ`), none is in `image`.
                if key.eq_ignore_ascii_case("image") {
                    check_image(value.as_str().context("kube image must be a string")?)?;
                } else {
                    check_yaml(value)?;
                }
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                check_yaml(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

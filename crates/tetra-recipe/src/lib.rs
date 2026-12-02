//! Tetra's recipe model and rendering engine.
//!
//! This crate is the single source of truth for the recipe schema, its
//! validation, the template bundle digest and the rendered image policy
//! ([`verification`]). Tetra re-exports it as `tetra::catalog`; the recipes
//! repository tooling depends on it directly so catalogs are checked by the
//! same code that installs them, without Tetra's host-agent dependencies.
//!
//! A *recipe* is a YAML document that declares an installable application in a
//! host-neutral way: human-readable metadata, a list of UI parameters the
//! operator must supply, optional host requirements, and a list of *resources*
//! to materialize. Each resource points at a [Tera] template and is rendered
//! into a concrete file — typically a Podman Quadlet systemd unit
//! (`.container`, `.network`, `.volume`, `.pod`, `.kube`) or a plain companion
//! `file` shipped alongside the units.
//!
//! This crate is pure rendering: it does not write files, install units,
//! reload systemd, or enforce the recipe's `requires` list. Those concerns
//! belong to Tetra (`tetra::catalog::WriteRendered` and the `quadlets` and
//! `selinux` agent modules). Tetra exposes the catalog to the control plane
//! through the agent `recipes` module (see `agent/modules/recipes.rs` and
//! `docs/agent-protocol.md`), which supports
//! both a file-backed `render` action (templates on disk) and a `render_inline`
//! action that accepts a template bundle fetched from a remote catalog, so new
//! recipes can be published without shipping a new Tetra build.

pub mod verification;
pub mod yaml;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use rand::{RngExt, distr::Alphanumeric};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use tera::{Context as TeraContext, Tera};

/// A parsed recipe: metadata plus the parameter and resource declarations that
/// drive rendering. This is the top-level schema deserialized from recipe YAML.
///
/// `recipe_id` is the stable key the catalog indexes recipes by; `name`,
/// `description`, `category`, `icon`, `homepage`, `documentation`, and
/// `version` are UI metadata surfaced to the dashboard. `parameters` become keys in the Tera render context, and
/// `resources` are the files to produce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRecipe {
    /// Stable identifier the catalog indexes recipes by and templates can
    /// reference via `{{ recipe_id }}`.
    pub recipe_id: String,
    /// Human-readable name shown in the dashboard.
    pub name: String,
    /// Optional long-form description for the dashboard listing.
    pub description: Option<String>,
    /// Optional grouping label used by the dashboard to organize recipes.
    pub category: Option<String>,
    /// Optional icon asset name/URL for the dashboard.
    pub icon: Option<String>,
    /// Optional link to the upstream project's website. Must be an
    /// `https://` URL (enforced in [`AppRecipe::validate`]), so a dashboard
    /// can render it as a link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Optional link to the upstream docs for running the app, usually its
    /// container docs. Same rules as [`AppRecipe::homepage`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    /// Recipe version, surfaced as metadata; not used to gate rendering.
    pub version: String,
    /// Host capabilities the recipe expects (e.g. `podman`, `quadlets`).
    /// Declarative only — this module does not verify them; the operator or
    /// controller is expected to check before rendering.
    #[serde(default)]
    pub requires: Vec<Requirement>,
    /// User-facing parameters. Each `key` becomes a Tera context key, so
    /// parameter keys must be unique (enforced in [`AppRecipe::validate`]).
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    /// Files to render. Ordering is preserved; see [`Resource::depends_on`]
    /// for ordering hints that are not enforced here.
    #[serde(default)]
    pub resources: Vec<Resource>,
}

/// A host requirement declared by a recipe.
///
/// Serialized with `untagged` so YAML authors may write either a bare string
/// (`requires: [podman]`) or a detailed form
/// (`requires: [{ key: podman, version: ">=5" }]`). Only metadata — the
/// renderer does not check whether the host actually satisfies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Requirement {
    /// Bare requirement name with no version constraint.
    Named(String),
    /// Requirement name with an optional version specifier. The version
    /// format is opaque to this module; the controller interprets it.
    Detailed {
        key: String,
        version: Option<String>,
    },
}

/// A single user-facing parameter declared by a recipe.
///
/// The `key` is what templates reference (e.g. `{{ domain }}`); the remaining
/// fields describe how the dashboard should prompt for and constrain the
/// value. Validation in [`Parameter::validate_json`] mirrors `kind` so that a
/// malformed `values.yaml` fails fast with a clear error instead of producing
/// a broken unit file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parameter {
    /// Context key the template references. Must be unique within a recipe.
    pub key: String,
    /// Human-readable label for the dashboard input field.
    pub label: String,
    /// Value type. Renamed from the YAML `type` field because `type` is a
    /// Rust reserved word.
    #[serde(rename = "type")]
    pub kind: ParameterKind,
    /// Whether the operator must supply a value. Checked during context
    /// building, before any template is rendered.
    #[serde(default)]
    pub required: bool,
    /// Optional placeholder text for the dashboard input field.
    pub placeholder: Option<String>,
    /// Default value used when the operator omits the parameter. Kept as a
    /// `JsonValue` so any scalar (string/bool/int) can serve as a default
    /// without a separate per-type field.
    #[serde(default)]
    pub default: Option<JsonValue>,
    /// Inclusive lower bound for `Integer` parameters.
    pub min: Option<i64>,
    /// Inclusive upper bound for `Integer` parameters.
    pub max: Option<i64>,
    /// Optional auto-generation strategy used when no value and no default
    /// are provided. Currently only [`Generator::Random32`] is supported,
    /// which is useful for secrets that should differ per install.
    pub generate: Option<Generator>,
    /// Allowed values for `Choice` parameters. Must be non-empty when
    /// `kind == Choice` (enforced in [`AppRecipe::validate`]).
    #[serde(default)]
    pub options: Vec<String>,
}

impl Parameter {
    pub fn json_value(&self, values: &BTreeMap<String, JsonValue>) -> Result<JsonValue> {
        let value = values.get(&self.key).or(self.default.as_ref()).cloned();
        let value = value.or_else(|| {
            self.generate
                .map(Generator::generate)
                .map(JsonValue::String)
        });
        let value = if value.is_none() && self.required {
            bail!("missing required parameter `{}`", self.key);
        } else {
            value.unwrap_or(JsonValue::Null)
        };
        self.validate_json(&value)?;
        Ok(value)
    }
    pub fn validate_json(&self, value: &JsonValue) -> Result<()> {
        // An unset optional parameter is `Null`; templates handle it with
        // Tera's `default` filter.
        if value.is_null() && !self.required {
            return Ok(());
        }
        match self.kind {
            // `Secret` validates exactly like `String`: the distinction is a UI
            // hint, not a separate value type.
            ParameterKind::String | ParameterKind::Secret => {
                let Some(text) = value.as_str() else {
                    bail!("parameter `{}` must be a string", self.key);
                };
                // Values land on unit-file lines (`Environment=KEY={{ value }}`),
                // where a newline would add a directive of the caller's choosing.
                if text.chars().any(char::is_control) {
                    bail!(
                        "parameter `{}` must be a single line without control characters",
                        self.key
                    );
                }
            }
            ParameterKind::Integer => {
                let Some(number) = value.as_i64() else {
                    bail!("parameter `{}` must be an integer", self.key);
                };
                if self.min.is_some_and(|min| number < min) {
                    bail!("parameter `{}` is below its minimum", self.key);
                }
                if self.max.is_some_and(|max| number > max) {
                    bail!("parameter `{}` is above its maximum", self.key);
                }
            }
            ParameterKind::Boolean => {
                if !matches!(value, JsonValue::Bool(_)) {
                    bail!("parameter `{}` must be a boolean", self.key);
                }
            }
            ParameterKind::Choice => {
                let Some(choice) = value.as_str() else {
                    bail!("parameter `{}` must be a choice string", self.key);
                };
                if !self.options.iter().any(|option| option == choice) {
                    bail!("parameter `{}` has an unsupported choice", self.key);
                }
            }
        }
        Ok(())
    }
}

/// The type of value a [`Parameter`] holds, which drives both dashboard input
/// rendering and runtime validation in [`Parameter::validate_json`].
///
/// `Secret` validates identically to `String` but signals to the dashboard
/// that the input should be masked and not logged; it is not a cryptographic
/// guarantee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParameterKind {
    String,
    Secret,
    Integer,
    Boolean,
    Choice,
}

/// Strategy for auto-generating a parameter value when the operator supplies
/// neither a value nor a default. See [`Generator::generate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Generator {
    /// Generate a 32-character alphanumeric string. Intended for per-install
    /// secrets (e.g. random database passwords) so two hosts don't share one.
    #[serde(rename = "random_32")]
    Random32,
}
impl Generator {
    #[must_use]
    pub fn generate(self) -> String {
        match self {
            Self::Random32 => rand::rng()
                .sample_iter(&Alphanumeric)
                .take(32)
                .map(char::from)
                .collect(),
        }
    }
}

/// A single output file declared by a recipe.
///
/// Both `filename` and `template` are run through Tera, so a filename like
/// `{{ app_id }}.container` is resolved using the same context as the template
/// body. `condition` allows optional resources (e.g. a Redis sidecar) to be
/// skipped based on parameter values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    /// What kind of unit/file this is. Renamed from the YAML `type` field.
    /// Determines the Quadlet extension appended in [`ResourceKind::ext`].
    #[serde(rename = "type")]
    pub kind: ResourceKind,
    /// Output filename, rendered through Tera so it can embed parameter
    /// values (e.g. `{{ app_id }}.container`).
    pub filename: String,
    /// Template name/path passed to the template loader. For the file-backed
    /// renderer this is a path under `templates_dir`; for `render_inline` it
    /// is a key in the in-memory template bundle.
    pub template: String,
    /// Optional predicate controlling whether this resource is rendered.
    /// Uses the tiny DSL parsed by [`condition_matches`].
    #[serde(default)]
    pub condition: Option<String>,
    /// Other resource filenames this one conceptually depends on. Declared
    /// as metadata for callers/templates; the renderer itself processes
    /// resources in declared order and does not topologically sort.
    #[serde(default)]
    pub depends_on: Vec<String>,
}

/// The kind of file a [`Resource`] produces.
///
/// The Quadlet variants map 1:1 to Podman Quadlet systemd unit extensions
/// (see [`ResourceKind::ext`]). `File` is the escape hatch for companion
/// content (e.g. an `index.html`) that ships alongside the units and is
/// installed separately via the `quadlets.install.files` agent action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Container,
    Image,
    Network,
    Volume,
    Pod,
    Kube,
    File,
}
impl ResourceKind {
    /// Map a resource kind to the Quadlet systemd unit extension it produces.
    ///
    /// Pitfall: this includes the `.` prefix for the extension.
    ///
    /// `File` returns an empty extension because companion files keep their own
    /// names (e.g. `index.html`) rather than following the Quadlet naming scheme.
    #[must_use]
    pub const fn ext(&self) -> &'static str {
        match self {
            Self::Container => ".container",
            Self::Image => ".image",
            Self::Network => ".network",
            Self::Volume => ".volume",
            Self::Pod => ".pod",
            Self::Kube => ".kube",
            Self::File => "",
        }
    }

    /// Mode a rendered file is installed with: Quadlet units can hold
    /// secrets (`Environment=MYSQL_PASSWORD=...`), companion files are read
    /// by containers through bind mounts.
    #[must_use]
    pub const fn mode(self) -> u32 {
        match self {
            Self::File => 0o644,
            _ => 0o600,
        }
    }
}

/// A fully rendered resource returned to the caller or agent.
///
/// `Serialize` only — these values flow out to the dashboard or to disk and
/// are never parsed back into this module, so `Deserialize` is intentionally
/// omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedResource {
    pub kind: ResourceKind,
    pub filename: String,
    pub contents: String,
}

/// Options for the file-backed render pipeline.
///
/// [`RenderOptions::render`] only reads `recipe_path`, `values_path` and
/// `templates_dir`. `output_dir` and `dry_run` are for the caller that writes
/// the result (Tetra's `RenderedResource::from_files`): writing is skipped
/// when `dry_run` is set *or* `output_dir` is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderOptions {
    pub recipe_path: PathBuf,
    pub values_path: Option<PathBuf>,
    pub templates_dir: PathBuf,
    pub output_dir: Option<PathBuf>,
    pub dry_run: bool,
}

impl RenderOptions {
    /// Load the recipe and values and render every resource, without writing
    /// anything to disk.
    pub fn render(&self) -> Result<Vec<RenderedResource>> {
        let recipe = AppRecipe::load(&self.recipe_path)?;
        let values = load_values(self.values_path.as_deref())?;
        recipe.render(&values, &self.templates_dir)
    }
}

/// Load the operator-supplied parameter values from a YAML file.
///
/// Returns an empty map when `path` is `None` so callers can uniformly rely on
/// recipe defaults and generators for any un-supplied parameters.
pub fn load_values<P: AsRef<Path>>(path: Option<P>) -> Result<BTreeMap<String, JsonValue>> {
    let Some(path) = path else {
        return Ok(BTreeMap::new());
    };
    let path = path.as_ref();
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read values `{}`", path.display()))?;
    yaml::from_str(&text)
        .with_context(|| format!("failed to parse values YAML `{}`", path.display()))
}

/// Evaluate a resource's `condition` predicate against the render context.
///
/// This is a deliberately tiny DSL — not a full expression evaluator — to
/// keep recipes auditable. It supports three forms:
/// - `key == literal` / `key != literal` for equality against a literal
///   parsed by [`parse_condition_literal`];
/// - a bare `key`, interpreted as truthiness: a boolean value wins, `null`
///   or a missing key is false, and any other type is an error.
///
/// An empty or missing condition is treated as always-true so unconditional
/// resources (the common case) require no extra YAML.
fn condition_matches(
    condition: Option<&str>,
    context: &BTreeMap<String, JsonValue>,
) -> Result<bool> {
    let Some(condition) = condition
        .map(str::trim)
        .filter(|condition| !condition.is_empty())
    else {
        return Ok(true);
    };

    let eq = condition.split_once("==");
    if let Some((key, expected)) = eq.or_else(|| condition.split_once("!=")) {
        let key = key.trim();
        let expected = parse_condition_literal(expected.trim());
        return Ok((context.get(key) == Some(&expected)) ^ eq.is_none());
    }

    match context.get(condition) {
        Some(JsonValue::Bool(value)) => Ok(*value),
        // Missing or null keys default to false so an unset optional
        // parameter doesn't accidentally enable a conditional resource.
        Some(JsonValue::Null) | None => Ok(false),
        Some(_) => bail!("condition `{condition}` does not resolve to a boolean"),
    }
}

#[must_use]
fn unquote_str<'s>(value: &'s str) -> &'s str {
    let unquote_str_inner = |value: &'s str| value.strip_prefix('"')?.strip_suffix('"');
    unquote_str_inner(value).unwrap_or(value)
}

/// Parse the right-hand side of a `==` / `!=` condition into a comparable
/// JSON value.
///
/// Surrounding double quotes are stripped so quoted strings compare as
/// strings (`domain == "cloud.example.test"`); `true`/`false` and integers
/// are recognized as their native types; anything else is treated as a bare
/// string literal. There is no null/float/list syntax — by design.
fn parse_condition_literal(value: &str) -> JsonValue {
    match unquote_str(value) {
        "true" => JsonValue::Bool(true),
        "false" => JsonValue::Bool(false),
        other => other.parse::<i64>().map_or_else(
            |_| JsonValue::String(other.to_owned()),
            |i| JsonValue::Number(i.into()),
        ),
    }
}

/// Tera filter `systemd_quote`: `value` as one double-quoted word of a
/// systemd or Quadlet setting, so spaces, quotes, `\\` and `%` specifiers in
/// it stay literal: `Environment={{ ("KEY=" ~ value) | systemd_quote }}`.
fn systemd_quote(value: &str, _: tera::Kwargs, _: &tera::State) -> String {
    let mut quoted = String::with_capacity(value.len().saturating_add(2));
    quoted.push('"');
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(c);
            }
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

/// Render-context keys the renderer sets, which parameters may not use.
const RESERVED_KEYS: &[&str] = &[
    "recipe_id",
    "name",
    "version",
    "recipe",
    "resource",
    "resource_filename",
    "resource_name",
];

macro_rules! assert_not_empty {
    ($value:expr => $msg:literal) => {
        if $value.is_empty() {
            bail!($msg);
        }
    };
}

pub const BUNDLE_DIR: &str = "bundle_dir";

impl AppRecipe {
    /// The `bundle_dir` the recipe renders with (its value or default), which a
    /// pinned kube unit's `Yaml=` must point into: there is no installed bundle
    /// to check against when only rendering.
    #[must_use]
    pub fn bundle_dir(&self, values: &BTreeMap<String, JsonValue>) -> Option<PathBuf> {
        let parameter = self.parameters.iter().find(|p| p.key == BUNDLE_DIR)?;
        parameter
            .json_value(values)
            .ok()?
            .as_str()
            .map(PathBuf::from)
    }

    /// Parse and validate a recipe from an in-memory YAML string.
    ///
    /// Used by the agent `render_inline` / `context_inline` actions, where the
    /// recipe body arrives over the wire rather than from the local filesystem.
    pub fn load_str(text: &str) -> Result<Self> {
        let recipe: Self = yaml::from_str(text).context("failed to parse recipe YAML")?;
        recipe.validate()?;
        Ok(recipe)
    }

    /// Read, parse, and validate a recipe from a YAML file on disk.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to open recipe `{}`", path.display()))?;
        let recipe: Self = yaml::from_str(&text)
            .with_context(|| format!("failed to load recipe YAML `{}`", path.display()))?;
        recipe.validate()?;
        Ok(recipe)
    }

    /// Validate recipe-level invariants that deserialization alone can't enforce.
    ///
    /// Called from both load paths ([`AppRecipe::load`] / [`AppRecipe::load_str`])
    /// and again at the top of rendering, so inline bundles arriving over the
    /// wire get the same scrutiny as on-disk recipes. The checks are kept
    /// intentionally cheap: they catch schema mistakes that would otherwise
    /// surface as confusing Tera or filesystem errors later.
    pub fn validate(&self) -> Result<()> {
        assert_not_empty!(self.recipe_id.trim() => "recipe_id is required");
        assert_not_empty!(self.name.trim() => "name is required");
        assert_not_empty!(self.version.trim() => "version is required");
        assert_not_empty!(self.resources => "at least one resource is required");
        for (field, url) in [
            ("homepage", &self.homepage),
            ("documentation", &self.documentation),
        ] {
            if let Some(url) = url {
                validate_link(field, url)?;
            }
        }

        // Parameter keys become Tera context keys, so duplicates would silently
        // shadow each other. Reject them up front with a precise error.
        let mut parameters = BTreeSet::new();
        for parameter in &self.parameters {
            let key = parameter.key.trim();
            assert_not_empty!(key => "parameter key is required");
            if !parameters.insert(key) {
                bail!("duplicate parameter `{key}`");
            }
            // The renderer sets these itself; a parameter of the same name
            // would be silently replaced.
            if RESERVED_KEYS.contains(&key) {
                bail!("parameter key `{key}` is reserved");
            }
            // A Choice parameter with no options can never validate, so catch
            // it here rather than failing at first render time.
            if parameter.kind == ParameterKind::Choice && parameter.options.is_empty() {
                bail!("choice parameter `{key}` must define options");
            }
        }

        Ok(())
    }

    /// Render a recipe using templates loaded from a directory on disk.
    ///
    /// Each resource's `template` field is interpreted as a path relative to
    /// `templates_dir`. Used by the CLI and the agent `recipes.render` action.
    pub fn render<P: AsRef<Path>>(
        &self,
        values: &BTreeMap<String, JsonValue>,
        templates_dir: P,
    ) -> Result<Vec<RenderedResource>> {
        self.render_with_loader(values, |template| {
            let templates_dir = templates_dir.as_ref();
            let template_path = templates_dir.join(template);
            fs::read_to_string(&template_path)
                .with_context(|| format!("failed to read template `{}`", template_path.display()))
        })
    }

    /// Render a recipe using an in-memory template bundle keyed by template name.
    ///
    /// This is the path used by the agent `recipes.render_inline` action: the
    /// dashboard ships a remote catalog bundle (recipe YAML + named templates) to
    /// the host, so new recipes can be published without a Tetra upgrade as long
    /// as this module understands the recipe schema.
    pub fn render_with_templates(
        &self,
        values: &BTreeMap<String, JsonValue>,
        templates: &BTreeMap<String, String>,
    ) -> Result<Vec<RenderedResource>> {
        self.render_with_loader(values, |template| {
            templates
                .get(template)
                .with_context(|| format!("template `{template}` is missing from bundle"))
        })
    }

    /// Shared core of [`render`](Self::render) and
    /// [`render_with_templates`](Self::render_with_templates).
    ///
    /// `load_template` abstracts over the two ways templates can arrive (disk
    /// vs. in-memory bundle) so the rendering logic only exists once.
    ///
    /// Rendering is two-pass per resource: the *filename* is rendered first (so
    /// it can embed parameter values like `{{ app_id }}.container`), and then the
    /// template body is rendered with three extra context keys injected —
    /// `resource` (the full resource declaration), `resource_filename` (the
    /// rendered filename), and `resource_name` (the Quadlet unit basename, see
    /// [`resource_name`]). This lets a template reference its own unit name, which
    /// is useful for cross-unit references such as `Volume=` mounts.
    fn render_with_loader<S: AsRef<str>>(
        &self,
        values: &BTreeMap<String, JsonValue>,
        load_template: impl Fn(&str) -> Result<S>,
    ) -> Result<Vec<RenderedResource>> {
        let context = self.build_context(values)?;
        // Built once: every resource starts from the same base context, so
        // one resource's `resource*` keys never leak into the next one's
        // filename or condition.
        let base = TeraContext::from_serialize(&context).context("failed to build context")?;
        let mut tera = Tera::default();
        tera.register_filter("systemd_quote", systemd_quote);
        let mut rendered = Vec::new();

        for resource in &self.resources {
            // Skip optional resources whose declared predicate does not hold.
            if !condition_matches(resource.condition.as_deref(), &context)? {
                continue;
            }

            // First pass: resolve the filename with the base context only.
            let filename = tera
                .render_str(&resource.filename, &base, false)
                .with_context(|| format!("failed to render filename `{}`", resource.filename))?;
            // Second pass: let the body see its own rendered filename and
            // unit name.
            let mut tera_context = base.clone();
            tera_context.insert("resource", resource);
            tera_context.insert("resource_filename", &filename);
            tera_context.insert(
                "resource_name",
                filename.trim_end_matches(resource.kind.ext()),
            );
            let template = load_template(&resource.template)?;
            let contents = tera
                .render_str(template.as_ref(), &tera_context, false)
                .with_context(|| format!("failed to render template `{}`", resource.template))?;

            rendered.push(RenderedResource {
                kind: resource.kind,
                filename,
                contents,
            });
        }

        Ok(rendered)
    }

    /// Resolve a recipe's parameter context and return it as a JSON object for
    /// the agent protocol.
    ///
    /// Backs the `recipes.context` and `recipes.context_inline` actions, which let
    /// the dashboard preview what values a render *would* use (after defaults,
    /// generators, and validation) without actually rendering any templates.
    pub fn context_for_agent(&self, values: &BTreeMap<String, JsonValue>) -> Result<JsonValue> {
        let context = self.build_context(values)?;
        let object: JsonMap<String, JsonValue> = context.into_iter().collect();
        Ok(JsonValue::Object(object))
    }

    /// Pin generated values (such as `random_32` secrets) into `values`, so
    /// they are stored with the app and stay the same across updates instead
    /// of being generated afresh on every render.
    pub fn fill_generated(&self, values: &mut BTreeMap<String, JsonValue>) {
        for parameter in &self.parameters {
            if let Some(generator) = parameter.generate
                && parameter.default.is_none()
                && !values.contains_key(&parameter.key)
            {
                values.insert(
                    parameter.key.clone(),
                    JsonValue::String(generator.generate()),
                );
            }
        }
    }

    /// Keys of the parameters holding secrets.
    pub fn secret_keys(&self) -> impl Iterator<Item = &str> {
        self.parameters
            .iter()
            .filter(|parameter| parameter.kind == ParameterKind::Secret)
            .map(|parameter| parameter.key.as_str())
    }

    /// Build the Tera render context for a recipe.
    ///
    /// The context always exposes `recipe_id`, `name`, `version`, and the full
    /// `recipe` object (so templates can introspect metadata or iterate
    /// parameters). Each declared parameter is then resolved and inserted under
    /// its own key.
    ///
    /// Parameter resolution priority (first match wins):
    /// 1. An explicit operator-supplied value from `values`;
    /// 2. the recipe's declared `default`;
    /// 3. a value produced by the parameter's `generate` strategy;
    /// 4. for `required` parameters, a hard error (we must not silently render
    ///    with a missing value);
    /// 5. otherwise `Null`, which optional parameters can handle in-template via
    ///    Tera's `default` filter.
    ///
    /// Every resolved value is type-checked by [`Parameter::validate_json`] before
    /// being inserted, so a bad `values.yaml` fails before any template runs.
    fn build_context(
        &self,
        values: &BTreeMap<String, JsonValue>,
    ) -> Result<BTreeMap<String, JsonValue>> {
        let ctx = [
            (
                "recipe_id".into(),
                JsonValue::String(self.recipe_id.clone()),
            ),
            ("name".into(), JsonValue::String(self.name.clone())),
            ("version".into(), JsonValue::String(self.version.clone())),
            (
                "recipe".into(),
                serde_json::to_value(self).context("failed to serialize recipe metadata")?,
            ),
        ];
        let ctx = ctx.into_iter().map(Ok);
        ctx.chain(
            self.parameters
                .iter()
                .map(|parameter| Ok((parameter.key.clone(), parameter.json_value(values)?))),
        )
        .collect()
    }
}

/// A recipe link must be an `https://` URL with a host and no whitespace or
/// control characters: dashboards render it as a link, so `javascript:` and
/// friends must never get through.
fn validate_link(field: &str, url: &str) -> Result<()> {
    let Some(rest) = url.strip_prefix("https://") else {
        bail!("{field} must be an https:// URL");
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("{field} must be an https:// URL");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nextcloud_recipe() -> AppRecipe {
        yaml::from_str(
            r#"
recipe_id: nextcloud
name: Nextcloud
description: Self-hosted file sharing and collaboration
category: productivity
icon: nextcloud.svg
version: 1.0.0
parameters:
  - key: domain
    label: Domain name
    type: string
    required: true
  - key: enable_redis
    label: Enable Redis
    type: boolean
    default: true
resources:
  - type: container
    filename: "{{ recipe_id }}-app.container"
    template: app.container.tera
  - type: container
    filename: "{{ recipe_id }}-redis.container"
    template: redis.container.tera
    condition: "enable_redis == true"
"#,
        )
        .unwrap()
    }

    #[test]
    fn parses_new_recipe_schema() {
        let recipe = nextcloud_recipe();

        assert_eq!(recipe.recipe_id, "nextcloud");
        assert_eq!(recipe.parameters.len(), 2);
        assert_eq!(recipe.resources.len(), 2);
        assert_eq!(recipe.homepage, None);
        assert_eq!(recipe.documentation, None);
    }

    #[test]
    fn parses_and_checks_links() {
        let yaml = serde_saphyr::to_string(&nextcloud_recipe()).unwrap();
        // Unset links stay out of the serialized recipe (and the template
        // context built from it).
        assert!(!yaml.contains("homepage"));

        let with = |homepage: &str| {
            AppRecipe::load_str(&format!(
                "{yaml}homepage: {homepage}\ndocumentation: https://docs.example.com/install#docker\n"
            ))
        };
        let recipe = with("https://nextcloud.com/").unwrap();
        assert_eq!(recipe.homepage.as_deref(), Some("https://nextcloud.com/"));
        assert_eq!(
            recipe.documentation.as_deref(),
            Some("https://docs.example.com/install#docker")
        );

        for bad in [
            "http://nextcloud.com/",
            "javascript:alert(1)",
            "https://",
            "https:///path",
            "'https://a.example/ b'",
            "//nextcloud.com",
        ] {
            let error = with(bad).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("homepage must be an https:// URL"),
                "{bad}: {error:#}"
            );
        }
    }

    #[test]
    fn filters_conditional_resources() {
        let recipe = nextcloud_recipe();
        let values = BTreeMap::from([
            (
                "domain".into(),
                JsonValue::String("cloud.example.com".into()),
            ),
            ("enable_redis".into(), JsonValue::Bool(false)),
        ]);

        let context = recipe.build_context(&values).unwrap();

        assert!(!condition_matches(Some("enable_redis == true"), &context).unwrap());
        assert!(condition_matches(Some("enable_redis != true"), &context).unwrap());
    }

    #[test]
    fn renders_resource_templates() {
        let templates = tempfile::tempdir().unwrap();
        fs::write(
            templates.path().join("app.container.tera"),
            "[Container]\nContainerName={{ recipe_id }}\nEnvironment=DOMAIN={{ domain }}\n",
        )
        .unwrap();
        fs::write(
            templates.path().join("redis.container.tera"),
            "[Container]\nContainerName={{ recipe_id }}-redis\n",
        )
        .unwrap();

        let values = BTreeMap::from([(
            "domain".into(),
            JsonValue::String("cloud.example.com".into()),
        )]);

        let rendered = nextcloud_recipe()
            .render(&values, templates.path())
            .unwrap();

        assert_eq!(rendered.len(), 2);
        assert_eq!(rendered[0].filename, "nextcloud-app.container");
        assert!(rendered[0].contents.contains("DOMAIN=cloud.example.com"));
        assert_eq!(rendered[1].filename, "nextcloud-redis.container");
    }

    #[test]
    fn renders_file_resources_without_quadlet_extension() {
        let templates = tempfile::tempdir().unwrap();
        fs::write(
            templates.path().join("site.container.tera"),
            "[Container]\nContainerName={{ app_id }}\nVolume={{ bundle_dir }}:/usr/share/nginx/html:ro\n",
        )
        .unwrap();
        fs::write(
            templates.path().join("index.html.tera"),
            "<h1>{{ site_title }}</h1>\n",
        )
        .unwrap();
        let recipe: AppRecipe = yaml::from_str(
            r#"
recipe_id: nginx-site
name: Nginx static site
version: 0.1.0
parameters:
  - key: app_id
    label: App ID
    type: string
    default: demo-web
  - key: bundle_dir
    label: Bundle directory
    type: string
    default: /var/lib/tetra/quadlets/demo-web
  - key: site_title
    label: Site title
    type: string
    default: Demo Web
resources:
  - type: container
    filename: "{{ app_id }}.container"
    template: site.container.tera
  - type: file
    filename: index.html
    template: index.html.tera
"#,
        )
        .unwrap();

        let rendered = recipe.render(&BTreeMap::new(), templates.path()).unwrap();

        assert_eq!(rendered.len(), 2);
        assert_eq!(rendered[0].filename, "demo-web.container");
        assert!(
            rendered[0]
                .contents
                .contains("/var/lib/tetra/quadlets/demo-web")
        );
        assert_eq!(rendered[1].kind, ResourceKind::File);
        assert_eq!(rendered[1].filename, "index.html");
        assert_eq!(rendered[1].contents, "<h1>Demo Web</h1>\n");
    }

    #[test]
    fn systemd_quote_keeps_values_one_literal_word() {
        let recipe = AppRecipe::load_str(
            "recipe_id: d\nname: D\nversion: '1'\nparameters:\n  - {key: proxies, label: x, type: string}\nresources:\n  - {type: container, filename: d.container, template: t}\n",
        )
        .unwrap();
        let templates = BTreeMap::from([(
            "t".into(),
            "Environment={{ (\"TRUSTED_PROXIES=\" ~ proxies) | systemd_quote }}".into(),
        )]);
        let values = BTreeMap::from([(
            "proxies".into(),
            JsonValue::String(r#"10.0.0.0/8 "a\b" 100%h"#.into()),
        )]);
        let rendered = recipe.render_with_templates(&values, &templates).unwrap();
        assert_eq!(
            rendered[0].contents,
            r#"Environment="TRUSTED_PROXIES=10.0.0.0/8 \"a\\b\" 100%%h""#
        );
    }

    #[test]
    fn string_values_cannot_add_unit_file_lines() {
        let recipe = nextcloud_recipe();
        for bad in ["x\n[Container]\nPodmanArgs=--privileged", "x\r", "x\0"] {
            let values = BTreeMap::from([("domain".into(), JsonValue::String(bad.into()))]);
            let error = recipe.build_context(&values).unwrap_err();
            assert!(error.to_string().contains("single line"), "{error}");
        }
        let values = BTreeMap::from([("domain".into(), JsonValue::String("a b".into()))]);
        recipe.build_context(&values).unwrap();
    }

    #[test]
    fn resource_keys_do_not_leak_between_resources() {
        let recipe = AppRecipe::load_str(
            r#"
recipe_id: demo
name: Demo
version: 0.1.0
resources:
  - type: container
    filename: "a.container"
    template: a
  - type: file
    filename: "{{ resource_name | default(value='none') }}.txt"
    template: b
"#,
        )
        .unwrap();
        let templates = BTreeMap::from([
            (
                "a".into(),
                "[Container]\nContainerName={{ resource_name }}\n".into(),
            ),
            ("b".into(), "{{ resource_filename }}".into()),
        ]);
        let rendered = recipe
            .render_with_templates(&BTreeMap::new(), &templates)
            .unwrap();
        assert_eq!(rendered[0].contents, "[Container]\nContainerName=a\n");
        // The second filename does not see the first resource's name.
        assert_eq!(rendered[1].filename, "none.txt");
        assert_eq!(rendered[1].contents, "none.txt");
        assert_eq!(rendered[0].kind.mode(), 0o600);
        assert_eq!(rendered[1].kind.mode(), 0o644);

        for key in ["name", "resource_name"] {
            let error = AppRecipe::load_str(&format!(
                "recipe_id: d\nname: D\nversion: '1'\nparameters:\n  - {{key: {key}, label: x, type: string}}\nresources:\n  - {{type: file, filename: f, template: t}}\n"
            ))
            .unwrap_err();
            assert!(error.to_string().contains("reserved"), "{error}");
        }
    }

    #[test]
    fn renders_recipe_with_inline_template_bundle() {
        let recipe: AppRecipe = yaml::from_str(
            r#"
recipe_id: nginx-site
name: Nginx static site
version: 0.1.0
parameters:
  - key: app_id
    label: App ID
    type: string
    default: demo-web
resources:
  - type: container
    filename: "{{ app_id }}.container"
    template: containers/nginx.container.tera
"#,
        )
        .unwrap();
        let templates = BTreeMap::from([(
            "containers/nginx.container.tera".into(),
            "[Container]\nContainerName={{ app_id }}\n".into(),
        )]);

        let rendered = recipe
            .render_with_templates(&BTreeMap::new(), &templates)
            .unwrap();

        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0].filename, "demo-web.container");
        assert_eq!(
            rendered[0].contents,
            "[Container]\nContainerName=demo-web\n"
        );
    }
}

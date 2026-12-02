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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRecipe {
    pub recipe_id: String,
    pub name: String,
    pub description: Option<String>,
    pub category: Option<String>,
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    pub version: String,
    #[serde(default)]
    pub requires: Vec<Requirement>,
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    #[serde(default)]
    pub resources: Vec<Resource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Requirement {
    Named(String),
    Detailed {
        key: String,
        version: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parameter {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: ParameterKind,
    #[serde(default)]
    pub required: bool,
    pub placeholder: Option<String>,
    #[serde(default)]
    pub default: Option<JsonValue>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub generate: Option<Generator>,
    #[serde(default)]
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParameterKind {
    String,
    Secret,
    Integer,
    Boolean,
    Choice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Generator {
    #[serde(rename = "random_32")]
    Random32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    #[serde(rename = "type")]
    pub kind: ResourceKind,
    pub filename: String,
    pub template: String,
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedResource {
    pub kind: ResourceKind,
    pub filename: String,
    pub contents: String,
}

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
        // an unset optional parameter is Null, templates deal with it using Tera's `default` filter
        if value.is_null() && !self.required {
            return Ok(());
        }
        match self.kind {
            // Secret is just a UI hint, it validates exactly like String
            ParameterKind::String | ParameterKind::Secret => {
                let Some(text) = value.as_str() else {
                    bail!("parameter `{}` must be a string", self.key);
                };
                // values land on unit-file lines (`Environment=KEY={{ value }}`) where a newline
                // would add whatever directive the caller wants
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

impl ResourceKind {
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

    // quadlet units can hold secrets (`Environment=MYSQL_PASSWORD=...`) and companion
    // files get read by containers through bind mounts
    #[must_use]
    pub const fn mode(self) -> u32 {
        match self {
            Self::File => 0o644,
            _ => 0o600,
        }
    }
}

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

// deliberately tiny (not a real expression evaluator) so recipes stay auditable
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
        // missing or null keys are false so an unset optional parameter can't
        // accidentally turn on a conditional resource
        Some(JsonValue::Null) | None => Ok(false),
        Some(_) => bail!("condition `{condition}` does not resolve to a boolean"),
    }
}

#[must_use]
fn unquote_str<'s>(value: &'s str) -> &'s str {
    let unquote_str_inner = |value: &'s str| value.strip_prefix('"')?.strip_suffix('"');
    unquote_str_inner(value).unwrap_or(value)
}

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

impl AppRecipe {
    // there's no installed bundle to check a pinned kube unit's `Yaml=` against
    // when we're only rendering, so it has to point in here
    #[must_use]
    pub fn bundle_dir(&self, values: &BTreeMap<String, JsonValue>) -> Option<PathBuf> {
        let parameter = self.parameters.iter().find(|p| p.key == BUNDLE_DIR)?;
        parameter
            .json_value(values)
            .ok()?
            .as_str()
            .map(PathBuf::from)
    }

    pub fn load_str(text: &str) -> Result<Self> {
        let recipe: Self = yaml::from_str(text).context("failed to parse recipe YAML")?;
        recipe.validate()?;
        Ok(recipe)
    }

    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to open recipe `{}`", path.display()))?;
        Self::load_str(&text).with_context(|| format!("failed to load recipe `{}`", path.display()))
    }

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

        // parameter keys become Tera context keys, so dupes would silently shadow each other
        let mut parameters = BTreeSet::new();
        for parameter in &self.parameters {
            let key = parameter.key.trim();
            assert_not_empty!(key => "parameter key is required");
            if !parameters.insert(key) {
                bail!("duplicate parameter `{key}`");
            }
            // the renderer sets these itself, a parameter with the same name would get silently replaced
            if RESERVED_KEYS.contains(&key) {
                bail!("parameter key `{key}` is reserved");
            }
            if parameter.kind == ParameterKind::Choice && parameter.options.is_empty() {
                bail!("choice parameter `{key}` must define options");
            }
        }

        Ok(())
    }

    pub fn render_with_templates(
        &self,
        values: &BTreeMap<String, JsonValue>,
        templates: &BTreeMap<String, String>,
    ) -> Result<Vec<RenderedResource>> {
        let context = self.build_context(values)?;
        // built once so one resource's `resource*` keys never leak into the next
        // one's filename or condition
        let base = TeraContext::from_serialize(&context).context("failed to build context")?;
        let mut tera = Tera::default();
        tera.register_filter("systemd_quote", systemd_quote);
        let mut rendered = Vec::new();

        for resource in &self.resources {
            if !condition_matches(resource.condition.as_deref(), &context)? {
                continue;
            }

            let filename = tera
                .render_str(&resource.filename, &base, false)
                .with_context(|| format!("failed to render filename `{}`", resource.filename))?;
            let mut tera_context = base.clone();
            tera_context.insert("resource", resource);
            tera_context.insert("resource_filename", &filename);
            tera_context.insert(
                "resource_name",
                filename.trim_end_matches(resource.kind.ext()),
            );
            let template = templates.get(&resource.template).with_context(|| {
                format!("template `{}` is missing from bundle", resource.template)
            })?;
            let contents = tera
                .render_str(template, &tera_context, false)
                .with_context(|| format!("failed to render template `{}`", resource.template))?;

            rendered.push(RenderedResource {
                kind: resource.kind,
                filename,
                contents,
            });
        }

        Ok(rendered)
    }

    pub fn context_for_agent(&self, values: &BTreeMap<String, JsonValue>) -> Result<JsonValue> {
        let context = self.build_context(values)?;
        let object: JsonMap<String, JsonValue> = context.into_iter().collect();
        Ok(JsonValue::Object(object))
    }

    // pinned so generated secrets stay the same across updates instead of
    // getting regenerated on every render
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

    pub fn secret_keys(&self) -> impl Iterator<Item = &str> {
        self.parameters
            .iter()
            .filter(|parameter| parameter.kind == ParameterKind::Secret)
            .map(|parameter| parameter.key.as_str())
    }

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

// dashboards render these as links, so `javascript:` and friends can't get through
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
        // unset links stay out of the serialized recipe (and the template context built from it)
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
        let templates = BTreeMap::from([
            (
                "app.container.tera".into(),
                "[Container]\nContainerName={{ recipe_id }}\nEnvironment=DOMAIN={{ domain }}\n"
                    .into(),
            ),
            (
                "redis.container.tera".into(),
                "[Container]\nContainerName={{ recipe_id }}-redis\n".into(),
            ),
        ]);

        let values = BTreeMap::from([(
            "domain".into(),
            JsonValue::String("cloud.example.com".into()),
        )]);

        let rendered = nextcloud_recipe()
            .render_with_templates(&values, &templates)
            .unwrap();

        assert_eq!(rendered.len(), 2);
        assert_eq!(rendered[0].filename, "nextcloud-app.container");
        assert!(rendered[0].contents.contains("DOMAIN=cloud.example.com"));
        assert_eq!(rendered[1].filename, "nextcloud-redis.container");
    }

    #[test]
    fn renders_file_resources_without_quadlet_extension() {
        let templates = BTreeMap::from([
            (
                "site.container.tera".into(),
                "[Container]\nContainerName={{ app_id }}\nVolume={{ bundle_dir }}:/usr/share/nginx/html:ro\n".into(),
            ),
            (
                "index.html.tera".into(),
                "<h1>{{ site_title }}</h1>\n".into(),
            ),
        ]);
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

        let rendered = recipe
            .render_with_templates(&BTreeMap::new(), &templates)
            .unwrap();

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
        // the second filename doesn't see the first resource's name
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

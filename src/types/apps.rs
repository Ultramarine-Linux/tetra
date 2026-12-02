use std::collections::BTreeMap;

use serde_json::Value as JsonValue;

use crate::catalog::verification::{RecipeSource, verify_source};
use crate::catalog::{AppRecipe, RenderedResource};
use crate::prelude::*;

use super::{SelinuxOptions, ServiceScope, default_true};

// no per-user scope on purpose, every user app is a rootless Quadlet of the one
// `ultramarine-apps` account no matter who installed it. a payload or stored
// manifest that still says `user` gets refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppScope {
    #[default]
    Apps,
    System,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppListScope {
    #[default]
    Apps,
    System,
    All,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct QuadletLocation {
    #[serde(default)]
    pub scope: AppScope,
    pub base_dir: Option<PathBuf>,
    pub files_base_dir: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
pub struct AppRequest {
    pub name: String,
    #[serde(flatten)]
    pub location: QuadletLocation,
    #[serde(default = "default_true")]
    pub converge: bool,
    #[serde(default)]
    pub dry_run: bool,
}

// only `snapshot` reads the paths of the `File` form, everything else works on
// the inline snapshot it returns. manifests store snapshots, so a stored `File`
// source is from an older release and only system scope (root owns its
// manifests) accepts one.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum AppRecipeSource {
    Inline {
        recipe: String,
        #[serde(default)]
        templates: BTreeMap<String, String>,
    },
    File {
        recipe_path: PathBuf,
        templates_dir: PathBuf,
    },
}

#[derive(Debug, Deserialize)]
pub struct AppCreateRequest {
    pub source: Option<RecipeSource>,
    #[serde(default)]
    pub allow_unpinned_images: bool,
    pub name: String,
    #[serde(flatten)]
    pub location: QuadletLocation,
    pub recipe: Option<String>,
    #[serde(default)]
    pub templates: BTreeMap<String, String>,
    pub recipe_path: Option<PathBuf>,
    pub templates_dir: Option<PathBuf>,
    pub values_path: Option<PathBuf>,
    #[serde(default)]
    pub values: BTreeMap<String, JsonValue>,
    #[serde(default)]
    pub selinux: Option<SelinuxOptions>,
    #[serde(default = "default_true")]
    pub converge: bool,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Deserialize)]
pub struct AppUpdateRequest {
    pub source: Option<RecipeSource>,
    pub allow_unpinned_images: Option<bool>,
    pub name: String,
    #[serde(flatten)]
    pub location: QuadletLocation,
    pub recipe: Option<String>,
    pub templates: Option<BTreeMap<String, String>>,
    pub recipe_path: Option<PathBuf>,
    pub templates_dir: Option<PathBuf>,
    #[serde(default)]
    pub values: BTreeMap<String, JsonValue>,
    #[serde(default)]
    pub selinux: Option<SelinuxOptions>,
    #[serde(default = "default_true")]
    pub converge: bool,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Deserialize)]
pub struct AppGetRequest {
    pub name: String,
    #[serde(flatten)]
    pub location: QuadletLocation,
}

#[derive(Debug, Deserialize)]
pub struct AppListRequest {
    #[serde(default)]
    pub scope: AppListScope,
    pub base_dir: Option<PathBuf>,
    pub files_base_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppManifest {
    // old manifests don't have provenance until their next update (implicit custom policy)
    #[serde(default)]
    pub source: Option<RecipeSource>,
    #[serde(default)]
    pub allow_unpinned_images: bool,
    pub version: u32,
    pub name: String,
    pub scope: AppScope,
    pub recipe_id: String,
    pub recipe_version: String,
    pub recipe: AppRecipeSource,
    #[serde(default)]
    pub values: BTreeMap<String, JsonValue>,
    // redaction uses this snapshot so editing a recipe file can't declassify a stored value
    #[serde(default)]
    pub secret_keys: std::collections::BTreeSet<String>,
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    // unix seconds
    pub created_at: u64,
    pub updated_at: u64,
}

impl AppListScope {
    #[must_use]
    pub const fn scopes(self) -> &'static [AppScope] {
        match self {
            Self::Apps => &[AppScope::Apps],
            Self::System => &[AppScope::System],
            Self::All => &[AppScope::Apps, AppScope::System],
        }
    }
}

impl From<AppScope> for ServiceScope {
    fn from(scope: AppScope) -> Self {
        match scope {
            AppScope::Apps => Self::Apps,
            AppScope::System => Self::System,
        }
    }
}

impl AppRecipeSource {
    // read every template once (even conditional ones) so verification and rendering
    // can't see different versions of the bytes
    pub fn snapshot(&self) -> Result<Self> {
        match self {
            Self::Inline { .. } => Ok(self.clone()),
            Self::File {
                recipe_path,
                templates_dir,
            } => {
                let recipe = read_recipe(recipe_path)?;
                let parsed = AppRecipe::load_str(&recipe)?;
                let mut templates = BTreeMap::new();
                for resource in parsed.resources {
                    let path = crate::agent::tree::safe_join(templates_dir, &resource.template)?;
                    let template =
                        crate::agent::tree::Tree::trusted(templates_dir).read_to_string(&path)?;
                    templates.insert(resource.template, template);
                }
                Ok(Self::Inline { recipe, templates })
            }
        }
    }

    pub fn verify(
        &self,
        source: Option<&RecipeSource>,
        allow_unpinned: bool,
    ) -> Result<RecipeSource> {
        let Self::Inline { recipe, templates } = self else {
            bail!("recipe verification requires a snapshot");
        };
        verify_source(recipe, templates, source, allow_unpinned)
    }

    // a `File` source is refused here, reading its paths is `snapshot`'s job alone
    pub fn load(&self) -> Result<AppRecipe> {
        match self {
            Self::Inline { recipe, .. } => AppRecipe::load_str(recipe),
            Self::File { .. } => bail!("an on-disk recipe must be snapshotted first"),
        }
    }

    // generated values get added to `values` first so callers store them
    pub fn render(
        &self,
        values: &mut BTreeMap<String, JsonValue>,
    ) -> Result<(AppRecipe, Vec<RenderedResource>)> {
        let recipe = self.load()?;
        let Self::Inline { templates, .. } = self else {
            unreachable!("`load` refuses on-disk recipes");
        };
        recipe.fill_generated(values);
        let resources = recipe.render_with_templates(values, templates)?;
        Ok((recipe, resources))
    }
}

// `O_NONBLOCK` so a FIFO can't hang the dispatch worker
fn read_recipe(path: &Path) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let context = || format!("failed to read recipe `{}`", path.display());
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .with_context(context)?;
    ensure!(
        file.metadata().with_context(context)?.is_file(),
        "recipe `{}` is not a regular file",
        path.display()
    );
    String::from_utf8(crate::agent::tree::read_bounded(file, path)?)
        .with_context(|| format!("recipe `{}` is not valid UTF-8", path.display()))
}

impl AppCreateRequest {
    pub fn recipe_source(&self) -> Result<AppRecipeSource> {
        match (&self.recipe, &self.recipe_path) {
            (Some(recipe), None) => Ok(AppRecipeSource::Inline {
                recipe: recipe.clone(),
                templates: self.templates.clone(),
            }),
            (None, Some(recipe_path)) => Ok(AppRecipeSource::File {
                recipe_path: recipe_path.clone(),
                templates_dir: self
                    .templates_dir
                    .clone()
                    .context("`templates_dir` is required with `recipe_path`")?,
            }),
            (Some(_), Some(_)) => bail!("pass either `recipe` or `recipe_path`, not both"),
            (None, None) => {
                bail!("`create` requires either `recipe` (inline) or `recipe_path` (file)")
            }
        }
    }
}

impl AppUpdateRequest {
    // heads up: an inline recipe without `templates` replaces the bundle with an
    // empty one. you can only leave it out when the stored source is reused as-is.
    pub fn recipe_source(&self) -> Result<Option<AppRecipeSource>> {
        match (&self.recipe, &self.recipe_path) {
            (Some(recipe), None) => Ok(Some(AppRecipeSource::Inline {
                recipe: recipe.clone(),
                templates: self.templates.clone().unwrap_or_default(),
            })),
            (None, Some(recipe_path)) => Ok(Some(AppRecipeSource::File {
                recipe_path: recipe_path.clone(),
                templates_dir: self
                    .templates_dir
                    .clone()
                    .context("`templates_dir` is required with `recipe_path`")?,
            })),
            (Some(_), Some(_)) => bail!("pass either `recipe` or `recipe_path`, not both"),
            (None, None) => Ok(None),
        }
    }
}

impl AppManifest {
    #[must_use]
    pub fn services(&self) -> Vec<String> {
        self.units
            .iter()
            .filter_map(|unit| unit_service_name(unit))
            .collect()
    }
}

fn unit_service_name(filename: &str) -> Option<String> {
    let (stem, extension) = filename.rsplit_once('.')?;
    match extension {
        "container" | "kube" => Some(format!("{stem}.service")),
        "pod" => Some(format!("{stem}-pod.service")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn apps_default_to_the_apps_account_and_user_scope_is_gone() {
        let list: AppListRequest = serde_json::from_value(json!({})).unwrap();
        assert_eq!(list.scope, AppListScope::Apps);
        let system: AppListRequest = serde_json::from_value(json!({ "scope": "system" })).unwrap();
        assert_eq!(system.scope, AppListScope::System);
        let error = serde_json::from_value::<AppListRequest>(json!({ "scope": "user" }))
            .unwrap_err()
            .to_string();
        assert!(error.contains("unknown variant `user`"), "{error}");
        assert_eq!(ServiceScope::from(AppScope::Apps), ServiceScope::Apps);
        assert_eq!(ServiceScope::from(AppScope::System), ServiceScope::System);
    }

    #[test]
    fn manifest_derives_service_names_from_unit_filenames() {
        let manifest = AppManifest {
            source: None,
            allow_unpinned_images: false,
            version: 1,
            name: "demo".into(),
            scope: AppScope::System,
            recipe_id: "demo-web".into(),
            recipe_version: "0.1.0".into(),
            recipe: AppRecipeSource::Inline {
                recipe: String::new(),
                templates: BTreeMap::new(),
            },
            values: BTreeMap::new(),
            secret_keys: std::collections::BTreeSet::new(),
            units: [
                "demo-web.container",
                "site.kube",
                "pair.pod",
                "demo-net.network",
                "demo-data.volume",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            files: Vec::new(),
            created_at: 0,
            updated_at: 0,
        };

        assert_eq!(
            manifest.services(),
            ["demo-web.service", "site.service", "pair-pod.service"]
        );
    }
}

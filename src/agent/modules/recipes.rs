use std::collections::BTreeMap;

use serde_json::Value as JsonValue;
use serde_json::json;

use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::{actions, module_impl};

use crate::{
    catalog::{
        AppRecipe, FileRender,
        verification::{RecipeSource, verify_images, verify_source},
    },
    prelude::*,
};

#[derive(Clone, Copy, Debug)]
pub struct RecipesModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "recipes",
    feature: "recipes",
    description: "Render app recipes into Quadlet resources and expose template context.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "render",
        "render_inline",
        "context",
        "context_inline",
    ],
    // `render` writes its output when given an `output_dir`, so it has to run once as root,
    // not twice under `run_as: both`
    privileged_actions: &["render"],
};

module_impl!(RecipesModule, INFO, Action);

actions!(Action [payload user] => {
    Render: FileRender => {
        let (resources, source) = payload.render()?;
        Ok(json!({ "resources": resources, "source": source }))
    },
    RenderInline {
        recipe: String,
        source: Option<RecipeSource>,
        #[serde(default)]
        allow_unpinned_images: bool,
        #[serde(default)]
        templates: BTreeMap<String, String>,
        #[serde(default)]
        values: BTreeMap<String, JsonValue>,
    } => {
        let source = verify_source(&payload.recipe, &payload.templates,
            payload.source.as_ref(), payload.allow_unpinned_images)?;
        let recipe = AppRecipe::load_str(&payload.recipe)?;
        let resources =
            recipe.render_with_templates(&payload.values, &payload.templates)?;
        verify_images(&resources, payload.allow_unpinned_images,
            recipe.bundle_dir(&payload.values).as_deref())?;
        Ok(json!({ "recipe": recipe, "resources": resources, "source": source }))
    },
    Context {
        recipe_path: PathBuf,
        #[serde(default)]
        values: BTreeMap<String, JsonValue>,
    } => {
        let recipe = AppRecipe::load(payload.recipe_path)?;
        let context = recipe.context_for_agent(&payload.values)?;
        Ok(json!({ "context": context }))
    },
    ContextInline {
        recipe: String,
        #[serde(default)]
        values: BTreeMap<String, JsonValue>,
    } => {
        let recipe = AppRecipe::load_str(&payload.recipe)?;
        let context = recipe.context_for_agent(&payload.values)?;
        Ok(json!({ "recipe": recipe, "context": context }))
    },
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_writes_so_it_is_privileged() {
        assert!(INFO.is_privileged("render"));
        for action in ["render_inline", "context", "context_inline"] {
            assert!(!INFO.is_privileged(action), "{action}");
        }
    }
}

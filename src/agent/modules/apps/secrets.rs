use serde_json::Value as JsonValue;

use crate::agent::module_support::REDACTED;
use crate::types::AppManifest;

// this never touches the filesystem. an app with an on-disk recipe (old
// system scope manifests, whose `secret_keys` may well be empty) treats every
// key as secret, since reading the recipe is what `update`'s snapshot is for
pub(super) fn secrets(manifest: &AppManifest) -> impl Fn(&str) -> bool + use<> {
    secrets_of(manifest, inline_recipe(manifest).as_ref())
}

fn inline_recipe(manifest: &AppManifest) -> Option<crate::catalog::AppRecipe> {
    match &manifest.recipe {
        crate::types::AppRecipeSource::Inline { recipe, .. } => {
            crate::catalog::AppRecipe::load_str(recipe).ok()
        }
        crate::types::AppRecipeSource::File { .. } => None,
    }
}

fn secrets_of(
    manifest: &AppManifest,
    inline: Option<&crate::catalog::AppRecipe>,
) -> impl Fn(&str) -> bool + use<> {
    let current: Option<std::collections::BTreeSet<String>> =
        inline.map(|recipe| recipe.secret_keys().map(str::to_owned).collect());
    let stored = manifest.secret_keys.clone();
    move |key| stored.contains(key) || current.as_ref().is_none_or(|current| current.contains(key))
}

pub(super) fn redact_secrets(manifest: &mut AppManifest) {
    let inline = inline_recipe(manifest);
    let is_secret = secrets_of(manifest, inline.as_ref());
    for (key, value) in &mut manifest.values {
        if is_secret(key) {
            *value = JsonValue::String(REDACTED.to_owned());
        }
    }
    if let crate::types::AppRecipeSource::Inline { recipe, templates } = &mut manifest.recipe {
        // template bodies are the rendered units and companions, which `quadlets.read`
        // keeps with admins, and a template can spell out a secret itself (a literal or
        // a `default(...)`). names stay so the page can still say what the recipe ships
        for body in templates.values_mut() {
            REDACTED.clone_into(body);
        }
        let secret_default = inline.as_ref().is_none_or(|parsed| {
            parsed
                .parameters
                .iter()
                .any(|p| p.kind == crate::catalog::ParameterKind::Secret && p.default.is_some())
        });
        if secret_default {
            REDACTED.clone_into(recipe);
        }
    }
}

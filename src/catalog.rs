//! Recipe catalog and rendering engine.
//!
//! Re-exported from the `tetra-recipe` crate (`crates/tetra-recipe`), which
//! owns the recipe schema, validation, bundle digest and image policy. The
//! only part kept here is [`FileRender`], rendering a recipe on disk and
//! writing the result, which needs the agent's confined file reader and
//! writer.

pub use tetra_recipe::*;

use crate::agent::tree::write_under;
use crate::prelude::*;
use crate::types::AppRecipeSource;
use verification::{RecipeSource, verify_images};

/// A recipe and templates on disk to render, and where to write the result.
///
/// The payload of the agent `recipes.render` action, and what the CLI
/// `render` command builds.
#[derive(Debug, Deserialize)]
pub struct FileRender {
    pub recipe_path: PathBuf,
    pub templates_dir: PathBuf,
    pub source: Option<RecipeSource>,
    #[serde(default)]
    pub allow_unpinned_images: bool,
    pub values_path: Option<PathBuf>,
    pub output_dir: Option<PathBuf>,
    #[serde(default)]
    pub dry_run: bool,
}

impl FileRender {
    /// Snapshot and verify the bundle, render it with generated values
    /// filled in, check its images, and write each resource under
    /// `output_dir` unless `dry_run` or there is no `output_dir`.
    ///
    /// Returns the rendered resources and the verified provenance.
    ///
    /// # Errors
    /// Fails when a file cannot be read, verification or rendering fails, or
    /// a rendered filename escapes `output_dir`.
    pub fn render(self) -> Result<(Vec<RenderedResource>, RecipeSource)> {
        let bundle = AppRecipeSource::File {
            recipe_path: self.recipe_path,
            templates_dir: self.templates_dir,
        }
        .snapshot()?;
        let source = bundle.verify(self.source.as_ref(), self.allow_unpinned_images)?;
        let mut values = load_values(self.values_path.as_ref())?;
        let (recipe, resources) = bundle.render(&mut values)?;
        verify_images(
            &resources,
            self.allow_unpinned_images,
            recipe.bundle_dir(&values).as_deref(),
        )?;
        if let Some(output_dir) = self.output_dir {
            for resource in &resources {
                write_under(
                    &output_dir,
                    &resource.filename,
                    resource.contents.as_bytes(),
                    resource.kind.mode(),
                    self.dry_run,
                )?;
            }
        }
        Ok((resources, source))
    }
}

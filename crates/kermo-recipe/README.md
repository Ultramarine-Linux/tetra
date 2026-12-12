# kermo-recipe

the recipe model behind [Kermo](../../README.md): the recipe schema, parameter
validation and Tera rendering, the template bundle digest (`bundle_sha256`),
and the rendered image policy (`verify_images`). Kermo re-exports it as
`kermo::catalog`

the recipes repo tooling (`Ultramarine-Linux/recipes`) depends on this crate
so catalogs get checked by exactly the code that installs them, without
pulling in Kermo's host-agent deps. it's the single source of truth for recipe
schema, validation, digest, and image policy, so change those here and not
in a copy

see [`docs/recipes.md`](../../docs/recipes.md) for the recipe format

# recipe authoring guide

recipes are YAML documents that declare how to render a host app into Podman
Quadlet units and companion files. the Ultramarine Server dashboard uses them
so people can install and configure apps without touching a terminal.

this covers the recipe schema, how templates work, and how to test recipes
locally.

## recipe schema overview

a recipe has these top-level sections:

| Section | Purpose |
|---------|---------|
| `recipe_id`, `name`, `description`, `category`, `icon`, `homepage`, `documentation`, `version` | metadata the dashboard/catalog shows. `homepage` (the project's site) and `documentation` (its docs) are optional and have to be `https://` URLs, Tetra rejects anything else |
| `requires` | host capabilities the recipe expects (like `podman`, `quadlets`). declarative only, NOT enforced at render time |
| `parameters` | user-facing inputs that become template variables |
| `resources` | files to render (Quadlet units and companion files) |

### minimal example

```yaml
recipe_id: demo-app
name: Demo App
description: A minimal example application
category: web
icon: demo
homepage: https://example.com/
documentation: https://example.com/docs/
version: 1.0.0

requires:
  - podman
  - quadlets

parameters:
  - key: app_id
    label: App ID
    type: string
    required: true
    default: demo-app

resources:
  - type: container
    filename: "{{ app_id }}.container"
    template: containers/demo.container.tera
```

## parameters

each parameter becomes a variable in the Tera template context. parameter
`key` has to be unique within the recipe.

### supported types

| YAML `type` | Rust type | Dashboard behavior |
|-------------|-----------|-------------------|
| `string` | `String` | free-form text input |
| `secret` | `String` | masked input. the value isn't logged, and `apps.get` shows it as `********` |
| `integer` | `i64` | numeric input with optional `min`/`max` |
| `boolean` | `bool` | toggle/checkbox |
| `choice` | `String` | dropdown, requires an `options` list |

### parameter fields

```yaml
parameters:
  - key: domain
    label: Domain name
    type: string
    required: true
    placeholder: cloud.example.com

  - key: host_port
    label: Host port
    type: integer
    required: true
    default: 8080
    min: 1
    max: 65535

  - key: enable_redis
    label: Enable Redis caching
    type: boolean
    default: true

  - key: protocol
    label: Public protocol
    type: choice
    required: true
    default: https
    options:
      - https
      - http

  - key: db_password
    label: Database password
    type: secret
    required: true
    generate: random_32
```

**field reference**

- `key`: template variable name (like `{{ domain }}`), unique within a recipe
- `label`: human-readable label the dashboard shows
- `type`: one of the supported types above
- `required`: whether a value has to be provided. defaults to `false`
- `placeholder`: optional hint text for empty inputs
- `default`: value used when the operator doesn't supply one
- `min` / `max`: inclusive bounds for `integer` parameters
- `generate`: auto-generation strategy when there's no value and no default. only `random_32` exists right now (good for passwords/keys). when an app is installed with `apps.create`, the generated value gets stored in the app's manifest, so `apps.update` reuses it instead of generating a new one
- `options`: required for `choice`, the list of allowed strings

### value resolution order

when a recipe renders, each parameter resolves in this order:

1. explicit value from the operator (`values.yaml` or the dashboard form)
2. the recipe's `default`
3. the parameter's `generate` strategy (like `random_32`)
4. if `required: true` and none of the above, rendering fails with a clear error
5. otherwise `Null` (templates can use Tera's `default` filter)

## resources

resources are the files Tetra produces from a recipe. each one declares a
`type`, output `filename`, source `template`, and optionally `condition` and
`depends_on`.

### resource types

| `type` | Output extension | Typical use |
|--------|------------------|-------------|
| `container` | `.container` | Podman container Quadlet unit |
| `image` | `.image` | digest-pinned image pull Quadlet unit |
| `network` | `.network` | Podman network Quadlet unit |
| `volume` | `.volume` | Podman volume Quadlet unit |
| `pod` | `.pod` | Podman pod Quadlet unit |
| `kube` | `.kube` | Podman kube Quadlet unit |
| `file` | (none) | companion file (like `index.html`, nginx config) |

### resource fields

```yaml
resources:
  - type: container
    filename: "{{ app_id }}.container"
    template: containers/app.container.tera
    depends_on:
      - "{{ app_id }}-db.container"

  - type: container
    filename: "{{ app_id }}-redis.container"
    template: containers/redis.container.tera
    condition: "enable_redis == true"
```

- `filename`: rendered through Tera, so it can embed parameter values
- `template`: path relative to `templates_dir` (disk) or a key in the inline bundle
- `condition`: optional predicate string. supported operators are `==`, `!=`, `<`, `>`, `<=`, `>=`. the right-hand side is parsed as a string, boolean, integer, or null literal. resources whose condition doesn't hold get skipped
- `depends_on`: metadata for dashboards, the renderer doesn't enforce it

### conditional resources

use `condition` to make a resource optional based on a parameter value:

```yaml
parameters:
  - key: enable_redis
    label: Enable Redis caching
    type: boolean
    default: true

resources:
  - type: container
    filename: "{{ app_id }}-redis.container"
    template: containers/redis.container.tera
    condition: "enable_redis == true"
```

## templates

resources come from rendering [Tera](https://keats.github.io/tera/docs/)
templates. Tetra renders in two passes, each with its own context:

1. **base context**, used to render `filename`:
   - `recipe_id`
   - `name`
   - `version`
   - `recipe` (full recipe metadata object)
   - every parameter `key`

2. **enriched context**, used to render the template body:
   - all the base context keys
   - `resource`: the full resource declaration
   - `resource_filename`: the already-rendered filename
   - `resource_name`: the unit basename (filename without the Quadlet extension)

### example template: container unit

```ini
[Unit]
Description={{ name }} application
Requires={{ app_id }}-db.service
After={{ app_id }}-db.service
{% if enable_redis %}Wants={{ app_id }}-redis.service
After={{ app_id }}-redis.service
{% endif %}

[Container]
ContainerName={{ app_id }}-app
Image=docker.io/library/nextcloud:latest@sha256:301e07b7f661c122752cc2c01b76f15036a156f2b6d794c76621b7d0a6bb8a50
Network={{ app_id }}-net.network
{% if trusted_proxies %}Environment=TRUSTED_PROXIES={{ trusted_proxies }}
{% endif %}
PublishPort={{ host_port }}:80

[Service]
Restart=always

[Install]
WantedBy=default.target
```

### example template: volume unit

```ini
[Volume]
VolumeName={{ resource_name }}
```

`resource_name` resolves to the filename without the `.volume` extension, so
cross-unit references stay consistent.

## testing recipes locally

### render to disk

```sh
cargo run -- render my-recipe.yaml \
  --templates-dir ./templates \
  --values my-values.yaml \
  --output-dir ./quadlets
```

### dry-run preview

```sh
cargo run -- render my-recipe.yaml \
  --templates-dir ./templates \
  --values my-values.yaml \
  --dry-run
```

### values file format

`values.yaml` is just a YAML map:

```yaml
domain: cloud.example.com
enable_redis: true
host_port: 8081
```

### validation errors

Tetra validates recipes before rendering. common ones:

- missing or empty `recipe_id`, `name`, or `version`
- duplicate parameter `key` values
- `choice` parameter without `options`
- missing required parameter values
- template file not found under `templates_dir`. every resource's template is
  read before rendering, even ones whose `condition` is false

## inline recipes (agent protocol)

the dashboard can ship recipes without installing them on the host first. the
agent `recipes.render_inline` and `recipes.context_inline` actions (and
`apps.create`) take:

- `recipe`: the full recipe YAML as a string
- `templates`: a map of template name → template body (`context_inline`
  doesn't use it)
- `values`: the parameter value map

so a remote catalog can publish new recipes without a Tetra update, as long
as the agent understands the recipe schema.

## install-time source verification and image pinning

`apps.create/update` and `recipes.render/render_inline` take
`source: {catalog: "official"|"community"|"custom", url?, sha256}` and
`allow_unpinned_images` (default false). `sha256` is 64 hex characters with no
prefix. supplied digests have to match, even for custom recipes. an omitted
source means custom, it does **not** mean you get to use mutable tags.
official/community opting out is an error. verification happens before any
output/install writes, even in dry runs. the CLI `render` command runs the
same pipeline as `recipes.render`, as a custom recipe with unpinned images
refused. context-only actions don't enforce this install policy.
Tetra never fetches catalogs, recipe URLs, or registry metadata.

### canonical bundle digest (v1)

SHA-256 covers this byte stream:

1. ASCII `tetra-recipe-bundle-v1` followed by one NUL byte
2. recipe byte length (unsigned 64-bit big-endian), then the exact UTF-8 recipe bytes
3. template count (unsigned 64-bit big-endian)
4. templates in ascending UTF-8 name byte order: name byte length (u64 BE), exact
   name bytes, body byte length (u64 BE), exact body bytes

no YAML reserialization, newline conversion, whitespace trimming, or Unicode
normalization. values, catalog classification, and URL are excluded. inline
bundles include **all** supplied templates, even unused ones. disk bundles
include unique `resources[].template` names, conditional resources included,
and paths have to resolve under `templates_dir` without symlinks. unreferenced
disk files are excluded. disk recipes/templates get snapshotted once, so
verification and rendering use the same bytes. apps store that inline
snapshot, so later updates never silently follow disk edits. Rust callers can
use `catalog::verification::bundle_sha256` to compute the digest.

this checks integrity against the caller's expected digest, **not** publisher
identity. official/community are claims the caller makes. the dashboard has to
get the expected digest through a trusted catalog channel. `url` is audit
metadata, not a fetch instruction or a signature.

### rendered image policy

every `Image=` in container/image/image-backed-volume units has to end in
`@sha256:<64 hex>`. repeated directives and systemd continuations get checked.
`.image` is also available as the recipe resource type `image`. `ImageTag=`
aliases aren't image pulls, consumers still have to use a digest. references
like `Image=foo.image` or `foo.build` are refused, use registry digests
directly. container/image units have to have an Image directive.

kube units need `Yaml=` naming a companion `file` resource by its absolute
path in the app's bundle directory, spelled plainly (no `..`, `%` specifiers or
quotes): declare a `bundle_dir` parameter and write
`Yaml={{ bundle_dir }}/kube/pod.yaml`. Quadlet resolves a relative `Yaml=`
against the unit's own directory (the Quadlet scan directory, see
[`quadlet.go`](https://github.com/containers/podman/blob/v5.6.0/pkg/systemd/quadlet/quadlet.go)),
not the bundle, so a relative path would point at a file that never got
checked. `apps.create`/`update` check against the real bundle directory (a
caller-supplied `bundle_dir` somewhere else fails). `recipes.render`/`render_inline`
check against the `bundle_dir` the recipe renders with, and refuse pinned kube
units without one. every YAML document is parsed and every `image` key is
checked, matched case-insensitively like Podman's decoder does (`Image:`
counts), including containers, initContainers, and ephemeralContainers.
external YAML paths/URLs are refused. raw `PodmanArgs`/`GlobalArgs`, image
mounts, `Exec*=` commands in a unit's `[Service]` section
(`ExecStartPre=podman pull ...` runs anything), build units, and pod units
(implicit infra-image pulls) aren't supported by the pinned policy and need the
explicit custom-only opt-out. this is an image policy, not a sandbox for
arbitrary host config in admin-supplied recipes.
see the [Quadlet documentation](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html).

Tetra doesn't ship recipes. the official and community ones live in
[Ultramarine-Linux/recipes](https://github.com/Ultramarine-Linux/recipes),
and its checks require every `Image=` to be pinned as `name@sha256:<digest>`.
tags stay in for humans, Podman accepts `tag@digest` and pulls the digest.
refresh pins on purpose when you update templates, installing never resolves
tags.

`AppManifest.source` stores verified provenance with the computed lowercase
digest, and `allow_unpinned_images` records the policy. old manifests load
with no source and pinning on. on update, omitted fields keep the existing
provenance and policy when the recipe is reused. a replacement recipe without
a source becomes custom and resets the opt-out to false unless it's explicitly
requested again. every update rechecks the stored/replacement bundle and the
newly rendered images.

## packaging notes

- keep template paths relative so the same recipe works with `--templates-dir`
  in dev and in production deployments
- use `file` resources for companion content (nginx configs, static HTML) and
  install them with the `quadlets.install.files` agent action
- bind-mount companion *subdirectories* of the bundle, never the bundle itself,
  because `apps` keeps `app.json` (the app's values, secrets included) at the
  bundle root. the official `nginx-site` recipe puts content in `site/` and its
  nginx config in `conf/`, and mounts `Volume={{ bundle_dir }}/site:/usr/share/nginx/html:ro,z`.
  use `,z` (shared `container_file_t`), not `,Z`. the bundle belongs to the
  apps account so rootless Podman can relabel it, but Tetra rewrites its files
  on every update, and `,Z`'s per-container MCS categories would get relabeled
  recursively on every start without isolating anything (all apps share the
  account, and the content is public anyway)
- in apps scope (rootless), `apps.create`/`update` refuse a `PublishPort=`
  whose host port is below the host's `net.ipv4.ip_unprivileged_port_start`
  (1024 by default), whatever the parameter's `min` says. system scope binds
  any port. keep `min: 1` for recipes meant for both scopes
- `requires` is metadata for the dashboard/catalog. the renderer itself
  doesn't check that Podman or Quadlets are installed

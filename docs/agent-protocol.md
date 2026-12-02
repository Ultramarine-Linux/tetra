# Tetra agent protocol

this is the JSON command envelope the Tetra host agent speaks. `tetra
agent-dispatch` takes the same envelope the module transports carry, so you can
poke at it locally.

## Connection negotiation

local clients (the dashboard container and the server OOBE) connect over the
Unix socket `/run/tetra/tetra.sock` (`tetra agent-serve`) and speak the session
protocol from [auth-protocol.md](auth-protocol.md): users log in through Tetra
and every request carries a session token. module commands go through the
`module.dispatch` operation using the envelope below. production installs don't
listen on the network at all.

for local dev, `agent-ws-serve` (built with `--features dev-listener`) serves
the same WebSocket session protocol on loopback TCP. build it and run it with
the same privileges and PAM setup as the daemon (so usually root):

```sh
cargo build --features dev-listener
sudo target/debug/tetra agent-ws-serve \
  --listen 127.0.0.1:7780 --client dashboard
```

`--listen` refuses non-loopback addresses. TCP has no peer credentials, so
`--client dashboard|oobe` (default `dashboard`) gets applied to every
connection, which means any local process can claim that client. it uses the
same Tetra-issued session tokens and `AuthService` as the Unix socket. it's
dev-only and has no TLS. see
[auth-protocol.md](auth-protocol.md#development-tcp-listener).

the outbound connection to a remote control plane is optional and ships
disabled. it only runs while `remote.enabled` is `true` in
`/etc/tetra/tetra.json`, and turning it off drops a live session. it's WSS with
mTLS, run by `tetra agent-serve` when `remote.enabled` is set, or standalone
with `tetra agent-connect`. the JSON command envelope below is the stable
application payload the transport carries.

transport config:

```json
{
  "control_plane_url": "wss://dashboard.example.com/tetra/agent",
  "client_cert_path": "/var/lib/tetra/remote/client.crt",
  "client_key_path": "/var/lib/tetra/remote/client.key",
  "server_ca_path": "/var/lib/tetra/remote/server-ca.crt"
}
```

fields (all required):

- `control_plane_url`: endpoint the agent connects to. has to be `wss://`,
  any other scheme gets refused
- `client_cert_path`: agent client cert for mTLS
- `client_key_path`: private key for the client cert
- `server_ca_path`: CA bundle used to verify the dashboard/control-plane server
  cert

you can set the same fields as `remote.transport` in `/etc/tetra/tetra.json`.
without them, Tetra uses the enrollment `tetra enroll` wrote.

run the outbound agent. after `tetra enroll` you don't need any flags (`--config`
and `--host-id` override the enrollment):

```sh
tetra agent-connect
tetra agent-connect --config /etc/tetra/agent-transport.json --host-id host-01
```

### Recommended lifecycle

1. `enroll`: `tetra enroll` (only while `remote.enabled` is true) sends a CSR
   with the `clientAuth` extended key usage. once it's approved the controller
   returns the signed client cert, its server CA, a stable host id and the
   `wss://` URL. see [remote-enrollment.md](remote-enrollment.md)
2. `connect`: the agent opens `control_plane_url` with mTLS and the dashboard
   verifies the client cert
3. `hello`: right after the WSS opens, the agent sends a small hello frame with
   agent metadata. the dashboard uses it to mark the host online
4. `capabilities`: the dashboard sends `agent.capabilities` as its first
   command (the hello frame carries no capabilities) and should cache the
   enabled module/action set per connection
5. `dispatch`: the dashboard sends one `AgentCommand` per operation. the agent
   replies with the matching `AgentResponse.id`
6. `heartbeat`: agent and dashboard swap pings or heartbeat frames so stale
   connections can get closed
7. `reconnect`: on disconnect, the agent reconnects with backoff and redoes
   hello/capability negotiation
8. `renew`: at two-thirds of its client cert's lifetime, the agent sends a
   `renew` frame with a new CSR. the controller answers `renewed` or
   `renew_failed`, and the agent reconnects with the new cert. see
   [remote-enrollment.md](remote-enrollment.md#certificate-renewal)

### Transport frames

a simple frame format is enough for the first WSS implementation:

```json
{
  "type": "hello",
  "host_id": "host-01",
  "agent_version": "0.1.0",
  "protocol_version": "2026-10-18",
  "hostname": "fedora-server",
  "os": "linux",
  "arch": "x86_64"
}
```

command frame:

```json
{
  "type": "command",
  "command": {
    "id": "cmd-001",
    "module": "settings",
    "action": "get_system",
    "payload": {}
  }
}
```

response frame:

```json
{
  "type": "response",
  "response": {
    "id": "cmd-001",
    "ok": true,
    "payload": {
      "os": "linux",
      "arch": "x86_64",
      "family": "unix"
    }
  }
}
```

heartbeat frame:

```json
{
  "type": "ping",
  "id": "ping-001",
  "sent_at": "2026-06-29T12:00:00Z"
}
```

the matching heartbeat response can be:

```json
{
  "type": "pong",
  "id": "ping-001",
  "sent_at": "2026-06-29T12:00:00Z"
}
```

### Dashboard addressing model

the dashboard should route commands by host id, not network address. a
typical internal model looks like:

```json
{
  "host_id": "host-01",
  "display_name": "fedora-server",
  "connection_state": "online",
  "last_seen_at": "2026-06-29T12:00:00Z",
  "capabilities": {
    "modules": []
  }
}
```

when a user clicks an action in the dashboard:

1. find the active WSS connection for `host_id`
2. generate a unique command `id`
3. send a `command` frame containing the `AgentCommand`
4. wait for a `response` frame with the same `id`
5. update UI state from `ok`, `payload`, or `error`

if the host is offline, the dashboard can either reject the request right away
or queue only explicitly safe operations. don't queue host-mutating commands
across reconnects unless the user explicitly confirms that's what they want.

### Authentication and authorization

use mTLS for transport identity:

- the agent validates the dashboard/server cert with `server_ca_path`
- the dashboard validates the agent/client cert
- the dashboard maps the client cert identity to exactly one host id

on the host, an mTLS session is authorized as the remote controller, which can
run every module action, including payload fields that are admin-only on the
local socket. Tetra records each remote action in its action log with
`origin: "remote"` and the host id. the `user` field of a command from the
control plane is ignored, so remote commands run as root, except reads of a
module whose default is the apps account (`podman`, see [run as](#run-as)),
which run as `ultramarine-apps` unless the payload says `"run_as": "root"`.

keep command authorization separate from transport authentication:

- only authorized dashboard users should be able to create commands
- dangerous actions should need explicit UI confirmation
- preview with a dry run before sending a mutating command without
  `"dry_run": true`
- record the dashboard user, command id, host id, module, action, payload hash,
  and response outcome in an audit log

commands aren't signed. the mTLS session is what authenticates them.

### Reconnect and idempotency

agents should reconnect with bounded exponential backoff and jitter. on each
new connection, the dashboard should treat in-flight command ids from the old
connection as unknown unless it already got a response.

controller guidance:

- generate globally unique command ids (ULIDs or UUIDs)
- treat command responses as at-most-once from the current connection
- keep mutating workflows explicit and visible to the user
- use `dry_run: true` to preview host command plans
- re-fetch capabilities after every reconnect

commands run one at a time on the host. when Tetra's queue is full it answers
with an `error` frame (`Tetra command queue is full; retry after backoff`)
instead of a `response`, so retry with backoff. a host command that runs longer
than 15 minutes gets killed and its action fails.

## Protocol contract

every request is a single-command JSON envelope:

```json
{
  "id": "cmd-001",
  "module": "settings",
  "action": "get_system",
  "payload": {},
  "signature": null
}
```

fields:

- `id`: controller-generated correlation id. the response echoes it
- `module`: module name, like `settings`, `services`, or `quadlets`
- `action`: module-specific action
- `payload`: action-specific object. defaults to `null` when omitted, which
  every action reads as `{}`, so actions that take no payload or whose fields
  all have defaults (like `power.reboot` or `remote_access.tailscale_disable`
  with `dry_run`) accept it. same as unknown fields elsewhere, the fields of an
  object given to an action that takes no payload are ignored
- `signature`: optional and ignored, except an empty string gets rejected.
  commands aren't signed or verified on the local socket or the WSS session
- `user`: set by Tetra, not the caller. on the local socket it's the session's
  user, so unprivileged actions run as that user. in commands from a remote
  controller it's cleared, so they run as root

responses always look like this:

```json
{
  "id": "cmd-001",
  "ok": true,
  "payload": {}
}
```

errors return `ok: false` and an `error` string:

```json
{
  "id": "cmd-001",
  "ok": false,
  "error": "unknown module `missing`"
}
```

controllers should treat a response as failed when `ok` is false, even if the
transport succeeded.

## Discovery

use dispatcher capabilities to find the enabled modules and actions:

```json
{
  "id": "cmd-capabilities",
  "module": "agent",
  "action": "capabilities",
  "payload": {}
}
```

response payload:

```json
{
  "modules": [
    {
      "name": "settings",
      "feature": "core",
      "description": "Agent and host settings that are always available.",
      "status": "available",
      "actions": ["capabilities", "get_system", "set_hostname", "set_keymap", "set_locale", "set_timezone"],
      "privileged_actions": ["set_hostname", "set_keymap", "set_locale", "set_timezone"]
    }
  ]
}
```

every module also supports:

- `capabilities`: returns that module's `ModuleInfo`
- `plan`: returns `{module, feature, status, requested}`, echoing the payload.
  it's a lightweight planning endpoint, not a dry-run replacement

the dispatcher answers both for every module, whether or not the module's
`actions` lists them.

## Shared conventions

### Run as

unprivileged actions (reads like `podman.containers`, `virtual_machines.list`
or `selinux.booleans`) run their host commands as the signed-in user, so a user
sees their own session VMs. the exception is `podman`, whose reads run as
`ultramarine-apps`, the account every user app runs under (see [apps](#apps)),
so the Containers page shows the apps' containers. privileged actions always
run as root. an unprivileged action's payload can add `"run_as"`:

- `"user"`: as the signed-in user (the default, except in `podman` and
  `services.list`/`status` in apps scope)
- `"apps"`: as `ultramarine-apps` (the default in `podman`, and for
  `services.list`/`status` with `"scope": "apps"`)
- `"root"`: as root, showing the host's view (rootful containers, every VM)
- `"both"`: runs the action as the signed-in user and as root, and returns
  `{"user": {"ok": true, "result": ...}, "root": {"ok": false, "error": "..."}}`.
  refused for privileged actions and when there's no signed-in user

Tetra switches users with `runuser -u <user> --`, setting `XDG_RUNTIME_DIR`
to `/run/user/<uid>` when that user's manager is running (so rootless Podman
and `systemctl --user` can find it, and the apps account's lingers). the
`run_as` a module uses when there isn't one is its `Mod::default_run_as`. the
dispatcher applies it, so modules never pick users themselves.

`run_as` gets stripped from the payload before the module sees it. `"root"`
and `"both"` are admin-only. `"user"` and `"apps"` are open to anyone who can
run the action. commands from the remote controller, the setup session and the
`agent-dispatch` CLI have no user and run as root (as `ultramarine-apps` in
`podman`).

### Dry run

mutating actions execute by default. put `"dry_run": true` in the action
payload to get the command or write plan back without touching the host.

dry-run command response shape:

```json
{
  "command": "systemctl restart example.service",
  "status": null,
  "stdout": "",
  "stderr": "",
  "dry_run": true
}
```

executed command response shape:

```json
{
  "command": "systemctl restart example.service",
  "status": 0,
  "stdout": "",
  "stderr": "",
  "dry_run": false
}
```

### SELinux options

modules that create or manage files/paths can take a shared `selinux` object:

```json
{
  "selinux": {
    "enabled": true,
    "path": "/srv/media",
    "path_pattern": "/srv/media(/.*)?",
    "context_type": "samba_share_t",
    "recursive": true
  }
}
```

fields:

- `enabled`: optional boolean. handy when a caller only wants `restorecon`
- `path`: path to relabel. if omitted, the module can use its managed path
- `path_pattern`: exact `semanage fcontext` pattern. if omitted and
  `context_type` is set, the agent derives it from `path` (recursive paths use
  `PATH(/.*)?`)
- `context_type`: SELinux type passed to `semanage fcontext -a -t`
- `recursive`: adds `-R` to `restorecon` and affects the default `path_pattern`

actions that support it:

- `apps.create`
- `apps.update`
- `files.write`
- `quadlets.write`
- `quadlets.install`
- `storage.mount`
- `storage.configure`
- `samba.set_config`
- `nfs.set_config`

`network.set_config` always relabels the keyfile with its default context and
rejects `path`, `path_pattern` and `context_type`.

SELinux operation results come back as a `selinux` array of command result
objects.

## Common command result

a lot of command-backed actions return:

```json
{
  "command": "podman ps --all --format json",
  "status": 0,
  "stdout": "...",
  "stderr": "",
  "dry_run": false
}
```

some reads also parse `stdout` into a stable JSON field, like `data`,
`services`, `domains`, `domain`, `booleans`, or `file_contexts`.

## Modules

the enabled module set depends on build features. default features are
`apps`, `files`, `recipes`, `selinux`, `services`, `quadlets`,
`reverse-proxy`, `podman`, `samba`, `nfs`, `users`, `storage`, `network`,
`power`, `updates` and `remote-access`. `virtual-machines` is optional.
`settings` is always compiled.

actions listed as privileged (`privileged_actions` in `capabilities`) always
run as root. the rest run as the session's user (through `runuser`) on the
local socket, and as root for remote controllers and the setup session, unless
`run_as` or the module's default says otherwise (see [run as](#run-as)).

payload values that become positional args of a host command (service,
container, VM and account names, paths given to `df`, `umount`, `mount`,
`restorecon` or `semanage`, etc) can't be empty or start with `-`, so they can
never get read as an option. unknown payload fields are ignored unless a
section says otherwise.

request payloads are plain JSON objects. payload types shared across modules
(like `ServiceScope`, `AppScope`, and the `apps` module's `App*` requests) are
defined in `src/types/`, and the shared `SelinuxOptions` lives in
`src/agent/module_support.rs`. all of them are deserialized with `serde`.

### settings

always available.

actions:

- `get_system`
- `set_hostname` (privileged)
- `set_keymap` (privileged)
- `set_locale` (privileged)
- `set_timezone` (privileged)

request:

```json
{ "module": "settings", "action": "get_system", "payload": {} }
```

payload response:

```json
{
  "os": "linux",
  "arch": "x86_64",
  "family": "unix"
}
```

the setters return the command result and accept `dry_run`:

- `set_hostname` `{ "hostname": "server" }` runs `hostnamectl set-hostname`
- `set_keymap` `{ "layout": "de", "variant": "nodeadkeys" }` runs
  `localectl set-x11-keymap`, which sets the console keymap too. `layout`
  (comma-separated for several) and the optional `variant` are 1-64 letters,
  digits, `_`, `-` or `,`
- `set_locale` `{ "locale": "de_DE.UTF-8" }` sets `LANG` with
  `localectl set-locale`. locales start with a letter and contain letters,
  digits, `_`, `.`, `-` or `@`
- `set_timezone` `{ "timezone": "Europe/Berlin" }` runs
  `timedatectl set-timezone` with an IANA name: a letter first, then letters,
  digits, `_`, `-`, `+` or `/`, no `..` and no trailing `/`

### files

feature: `files`

actions:

- `read`
- `write` (privileged)

`read` payload:

```json
{ "path": "/etc/example.conf" }
```

`read` returns `{path, contents}`. both actions only take a regular file, so a
FIFO, device, socket or directory gets refused (without blocking on it).
`read` refuses files bigger than 16 MiB and files that aren't UTF-8. `write`
creates the file if it has to and otherwise replaces its contents in place,
keeping its owner, mode and SELinux label.

`write` payload:

```json
{
  "path": "/etc/example.conf",
  "contents": "enabled=true\n",
  "dry_run": true,
  "selinux": {
    "context_type": "etc_t"
  }
}
```

`write` response payload:

```json
{
  "path": "/etc/example.conf",
  "written": false,
  "dry_run": true,
  "selinux": []
}
```

### recipes

feature: `recipes`

actions:

- `render` (privileged: it writes `output_dir`, so `run_as: both` is refused)
- `render_inline`
- `context`
- `context_inline`

`render` and `render_inline` accept `source: {catalog: "official"|"community"|"custom",
url?, sha256}` and `allow_unpinned_images: false`. the digest covers the exact
recipe and template bytes using the
[canonical v1 algorithm](recipes.md#canonical-bundle-digest-v1). no source means
custom with pinning enforced. only custom can explicitly opt out. an
official/community opt-out or any digest mismatch is an error before anything
gets written, dry runs included. responses include verified `source` metadata
and the computed digest. context actions are unchanged. nothing fetches
catalogs. see [image policy and limitations](recipes.md#rendered-image-policy).

`render` payload (`templates_dir` is a directory holding the templates the
recipe names. Tetra doesn't ship templates, and the catalog's recipes in
[Ultramarine-Linux/recipes](https://github.com/Ultramarine-Linux/recipes)
reach hosts inline through `render_inline`):

```json
{
  "recipe_path": "tests/fixtures/schema.yaml",
  "templates_dir": "/srv/recipes/templates",
  "values_path": "examples/nextcloud.values.yaml",
  "output_dir": "./quadlets",
  "dry_run": true
}
```

response payload:

```json
{
  "resources": [
    {
      "kind": "Container",
      "filename": "nextcloud-app.container",
      "contents": "[Container]\n..."
    },
    {
      "kind": "File",
      "filename": "index.html",
      "contents": "<h1>Hello</h1>\n"
    }
  ]
}
```

recipe resource kinds include Quadlet resources (`container`, `network`,
`volume`, `image`, `pod`, `kube`) and `file` companion resources. companion
file resources are meant to be installed through `quadlets.install.files`,
under the mutable companion-file bundle directory.

`render_inline` payload:

```json
{
  "recipe": "recipe_id: nginx-site\nname: Nginx static site\nversion: 0.1.0\n...",
  "templates": {
    "containers/nginx-site.container.tera": "[Container]\nContainerName={{ app_id }}\nImage=docker.io/library/nginx:alpine@sha256:a3554c0d0b48177b1413c26e01f695334428020d9df01243fbae3e11cfd17417\n"
  },
  "values": {
    "app_id": "demo-web"
  }
}
```

the response holds the parsed `recipe`, rendered `resources`, and verified
`source`. `render_inline` writes nothing.

it's meant for recipe bundles a dashboard or control plane fetched from a
remote catalog. Tetra doesn't need an update when new recipes get published,
as long as the bundle uses a recipe schema the installed Tetra understands.

recommended remote catalog shape:

```json
{
  "version": 1,
  "recipes": [
    {
      "id": "nginx-site",
      "name": "Nginx static site",
      "description": "Serve static files with nginx.",
      "category": "web",
      "recipe": "recipe_id: nginx-site\n...",
      "templates": {
        "containers/nginx-site.container.tera": "[Container]\n..."
      }
    }
  ]
}
```

`context_inline` takes the same `recipe` and `values` fields as
`render_inline` (no `templates`) and returns the parsed `recipe` and the
resolved parameter `context` without rendering templates.

`render` and `context` read the recipe, templates and values from host paths,
and `render` writes to `output_dir` unless `dry_run` is set, so both are
admin-only on the local socket. so is `render_inline` (a template can loop for
a really long time on the one-at-a-time queue). only `context_inline` can be
granted.

`context` payload:

```json
{
  "recipe_path": "tests/fixtures/schema.yaml",
  "values": {
    "domain": "cloud.example.test"
  }
}
```

the response payload has a `context` object with recipe metadata and resolved
parameter values.

### quadlets

feature: `quadlets`

actions:

- `list`
- `read`
- `write` (privileged)
- `delete` (privileged)
- `validate`
- `install` (privileged)
- `list_files`

shared payload fields:

- `scope`: `"apps"` (the default) or `"system"`, same as `apps`. apps scope is
  the rootless Quadlets of the `ultramarine-apps` account, no matter who's
  signed in. system scope is rootful, for real system services. the `"user"`
  scope from earlier releases (the signed-in user's home) is gone and refused,
  bc user apps belong to the shared apps account, not whoever installed them
- `base_dir`: optional override. useful for tests and custom deployments
- `files_base_dir`: optional override for companion files

default Quadlet unit directories:

- apps scope: `~ultramarine-apps/.config/containers/systemd`
  (`/var/lib/ultramarine-apps/...`, the home comes from the account database)
- system scope: `/etc/containers/systemd`

default companion file directories:

- apps scope: `~ultramarine-apps/.local/share/tetra/quadlets`
- system scope: `/var/lib/tetra/quadlets`

during `install`, companion files get written under a per-Quadlet bundle
directory derived from the first Quadlet resource name. so `app.container`
companion files default to `~ultramarine-apps/.local/share/tetra/quadlets/app`
in apps scope and `/var/lib/tetra/quadlets/app` in system scope.

in apps scope, every file and directory Tetra writes below the account's home
is handed to `ultramarine-apps` (`fchown` on the open file before it gets its
final name. modes stay `0600` for units and `0644` for companions, directories
are `0755` and the home `0700`), and the `write` and `install` responses say so
with `"owner": "ultramarine-apps"` (`"root"` in system scope). since the
account (and so an app container's root) owns that tree, no path in it is ever
followed through a symlink:

- a symlink at a directory on the way fails the action
  (`... contains a symlink; refusing to follow it`)
- one at the file being written gets replaced
- `delete` removes the symlink itself
- `read` refuses anything but a regular file with a single link
- listings skip symlinks (`apps.list` reports a symlinked bundle as invalid)

a write is refused if the home belongs to anyone but the account or Tetra.
without root (tests, dev) files keep their owner. see
[architecture.md](architecture.md#files-in-the-apps-home). `quadlets` only
writes files: run `services.daemon_reload` with `"scope": "apps"` afterwards,
and use `apps.create` (which also prepares the account, see [apps](#apps)) to
install apps.

supported Quadlet filename extensions:

- `.container`
- `.kube`
- `.network`
- `.pod`
- `.volume`

`list` payload:

```json
{ "scope": "apps" }
```

`write` payload:

```json
{
  "scope": "system",
  "filename": "app.container",
  "contents": "[Container]\nImage=example/app:latest\n",
  "dry_run": true,
  "selinux": {
    "context_type": "container_unit_file_t"
  }
}
```

`install` payload:

```json
{
  "scope": "system",
  "dry_run": true,
  "resources": [
    {
      "filename": "app.container",
      "contents": "[Container]\nImage=example/app:latest\n"
    }
  ],
  "files": [
    {
      "filename": "index.html",
      "contents": "<h1>Hello</h1>\n"
    },
    {
      "filename": "nginx/default.conf",
      "contents": "server {}\n"
    }
  ],
  "selinux": {
    "context_type": "container_unit_file_t",
    "recursive": true
  }
}
```

`resources` get validated as Quadlet files and written to the Quadlet unit
directory. `files` are companion files written under the mutable
companion-file bundle directory. they support nested relative paths and get
rejected if the path escapes the bundle directory.

validation (`validate`, `write`, `install`) checks the extension, that the
contents aren't empty, and that they contain a Quadlet section header
(`[Container]`, `[Kube]`, `[Network]`, `[Pod]` or `[Volume]`). it's not a full
`quadlet -dryrun`. files are written atomically, unit files with mode `0600`
(they can hold secrets) and companion files `0644`. `read`, `write`, `delete`
and `install` refuse a path that's absolute, contains `..` or passes through a
symlink below the base directory.

`list_files` payload:

```json
{ "scope": "apps" }
```

`list_files` returns every regular file under the selected base directory,
companion files included:

```json
{
  "base_dir": "/var/lib/ultramarine-apps/.config/containers/systemd",
  "files_base_dir": "/var/lib/ultramarine-apps/.local/share/tetra/quadlets",
  "files": [
    {
      "filename": "app.container",
      "path": "/var/lib/ultramarine-apps/.config/containers/systemd/app.container",
      "quadlet": true
    },
    {
      "filename": "app/index.html",
      "path": "/var/lib/ultramarine-apps/.local/share/tetra/quadlets/app/index.html",
      "quadlet": false
    }
  ]
}
```

to read a companion file from the companion-file directory, put
`"companion": true` in the `read` payload.

`delete` payload:

```json
{
  "scope": "apps",
  "filename": "app.container",
  "dry_run": true
}
```

### apps

feature: `apps`

cooks recipes into installed Quadlet-backed apps and manages their lifecycle.
an app is a named bundle: rendered Quadlet units land in the Quadlet scan
directory, and companion files plus a manifest (`app.json`) live under a
per-app directory inside the companion-file data root (same roots the
`quadlets` module uses).

every action takes `scope`, an `AppScope`:

- `"apps"` (the default): a rootless app of the `ultramarine-apps` system
  account (UID/GID 242, home `/var/lib/ultramarine-apps`). units go to its
  `~/.config/containers/systemd`, the bundle to its
  `~/.local/share/tetra/quadlets/<name>`, all owned by the account (see
  [quadlets](#quadlets)), and the services run in its lingering user manager
  (`systemctl --user -M ultramarine-apps@`)
- `"system"`: a rootful app, for real system services:
  `/etc/containers/systemd`, `/var/lib/tetra/quadlets/<name>` (root's) and
  the system manager

the manifest records the scope, and `get`, `update` and `remove` refuse an app
whose manifest names another scope, so an app stays where it was installed.
apps that older releases installed in system scope keep working with
`"scope": "system"` (they just don't show up in apps scope).

`list` takes `scope`: `"apps"` (the default), `"system"` or `"all"`, and
returns `{apps: [...], invalid: [...], roots: [{scope, files_base_dir}]}`,
plus `files_base_dir` when only one scope is listed. each app carries its
`scope`. any `scope` other than `"apps"`, on any `apps` or `quadlets` action,
needs the `system_services` grant, since system scope belongs to the system
services page. Tetra doesn't migrate those apps. reinstalling one in apps scope
(and moving its data) is on the admin. a `"user"` scope (the per-user home from
older releases) is refused, and a manifest that says `user` gets listed as
`invalid`. the manifest records the recipe source, parameter values, installed
unit filenames, and companion files so `update` can re-render and `remove` can
clean up without the caller resending the recipe.

request payloads deserialize into the `App*` types in `src/types/apps.rs`
(`AppCreateRequest`, `AppUpdateRequest`, `AppGetRequest`, `AppListRequest`,
`AppRequest` for `remove`), and the manifest is the serialized `AppManifest`
type. the recipe source is `AppRecipeSource`: exactly one of an inline recipe
(`recipe` plus optional `templates`) or an on-disk recipe (`recipe_path` plus
optional `templates_dir`). an on-disk recipe is read once, when `create` or
`update` gets it, and stored as an inline snapshot. a stored manifest with an
on-disk recipe (from an older release) is only accepted in system scope.
apps-scope manifests live in the apps account's home, which that account (and
so its containers) can write, so `get`, `update` and `remove` refuse one that
names an on-disk recipe and it gets listed as `invalid`. `get` never reads a
recipe from disk. for a system-scope on-disk recipe it shows every value as
`"********"`, since it can't tell which ones are secrets.

actions:

- `list`
- `get`
- `create` (privileged)
- `update` (privileged)
- `remove` (privileged)

`create`/`update` also accept `source: {catalog: "official"|"community"|"custom",
url?, sha256}` and `allow_unpinned_images`. pinning is on by default and only
custom can explicitly opt out. supplied source digests always get checked
before install writes. missing source on create/replacement means custom. on
an update without a replacement recipe, an omitted source and opt-out keep the
manifest's policy. a replacement resets the policy unless it's explicitly
supplied. the manifest records the verified `source` (computed digest
included) and `allow_unpinned_images`, and disk recipes are stored as inline
snapshots. old manifests deserialize with no source and pinning on. see
[verification algorithm and image policy](recipes.md#install-time-source-verification-and-image-pinning).

app names can contain letters, digits, `.`, `_`, and `-`, and can't start with
`.` or `-`.

`create` payload (inline recipe):

```json
{
  "name": "my-site",
  "scope": "apps",
  "recipe": "id: nginx-site\n...",
  "templates": {
    "app.container": "[Container]\nImage=docker.io/library/nginx:alpine@sha256:a3554c0d0b48177b1413c26e01f695334428020d9df01243fbae3e11cfd17417\n"
  },
  "values": {
    "app_id": "my-site"
  },
  "selinux": {
    "context_type": "container_unit_file_t",
    "recursive": true
  },
  "converge": false,
  "dry_run": true
}
```

or load the recipe from disk:

```json
{
  "name": "my-site",
  "recipe_path": "/srv/recipes/site.yaml",
  "templates_dir": "/srv/recipes/templates",
  "values_path": "/srv/recipes/values.yaml"
}
```

inline `values` get merged over the optional `values_path` file, so recipe
defaults and per-instance overrides can ship in one call.

if the recipe declares a `bundle_dir` parameter and the caller doesn't give it
a value, `create` and `update` inject the app's bundle directory path (e.g.
`/var/lib/ultramarine-apps/.local/share/tetra/quadlets/my-site`) so templates
can bind-mount companion files with `Volume={{ bundle_dir }}/...` without the
caller knowing the agent's layout. an explicitly supplied `bundle_dir` always
wins, and recipes that don't declare the parameter aren't affected (undeclared
values never reach the render context). mount subdirectories
(`Volume={{ bundle_dir }}/site:/usr/share/nginx/html:ro,z`), not the bundle
root, which holds `app.json`. a pinned kube unit's `Yaml=` has to be
`{{ bundle_dir }}/<bundled file>` in the real bundle directory (see the
[image policy](recipes.md#rendered-image-policy)).

`create` renders the recipe, writes the Quadlet units and companion files,
writes `<bundle>/app.json`, optionally applies SELinux contexts to the bundle,
and (unless `converge` is `false`) prepares the apps account (apps scope), runs
`systemctl daemon-reload`, then starts the derived services. Quadlet services
are generated units, which `systemctl enable` refuses. a unit's `[Install]`
section (e.g. `WantedBy=default.target`) is what starts it at boot. service
names come from unit filenames: `.container` and `.kube` units map to
`<stem>.service`, `.pod` units to `<stem>-pod.service`, and network and volume
units have no service. `converge` defaults to `true`. `create` and `update`
never run `systemctl enable` or `disable`.

preparing the apps account (`account` in the response, empty in system scope
or with `converge: false`) makes sure the host can run rootless apps, skipping
whatever's already there:

1. subordinate UIDs and GIDs, which `systemd-sysusers` doesn't allocate:
   when `/etc/subuid` or `/etc/subgid` has no range for `ultramarine-apps`
   (by name or UID), `usermod --add-subuids FIRST-LAST --add-subgids
   FIRST-LAST ultramarine-apps` with the first free range of 65536 IDs from
   524288 up, the same way `useradd` picks them (Fedora's
   `SUB_UID_MIN`/`COUNT`)
2. lingering: `loginctl enable-linger ultramarine-apps` unless
   `/var/lib/systemd/linger/ultramarine-apps` exists (the packaged
   `tetra.tmpfiles.conf` creates it), then `systemctl start user@242.service`,
   so the account's manager is up before Tetra talks to it
3. on SELinux hosts, unless `/var/lib/tetra/apps-storage-labels` records that
   it's done: `semanage fcontext -a -e /var/lib/containers/storage
   /var/lib/ultramarine-apps/.local/share/containers/storage` (skipped when
   the policy's `file_contexts.subs` already has it), creating that directory
   (owned by the account) and `restorecon -R` on it, so rootless storage gets
   the labels of rootful storage (a home under `/var/lib` gets none of the
   `HOME_DIR` rules that label rootless storage in `/home`). the record only
   gets written once `restorecon` succeeds, so a failed relabel is retried on
   the next converge

the account has to exist (`systemd-sysusers`), otherwise converging in apps
scope fails. rootless containers can't publish ports below 1024 unless the
host lowers `net.ipv4.ip_unprivileged_port_start`, so in apps scope `create`
and `update` refuse a `PublishPort=` host port below it (best effort, kube
`hostPort` and raw `PodmanArgs` aren't parsed). put a reverse proxy in front
instead. units have to use `WantedBy=default.target` (like the shipped recipes
do) bc the user manager has no `multi-user.target`.

a parameter with a `generate` strategy (like `random_32`) and neither a value
nor a default gets generated once and stored in the manifest with the other
values, so later `update`s keep it instead of generating a new secret.
`app.json` is written atomically and private (`0600`, owned by the apps
account in apps scope, root in system scope) since it holds those values. the
`create` and `update` responses return the manifest as stored, secrets
included. only `get` redacts them.

response:

```json
{
  "app": {
    "version": 1,
    "name": "my-site",
    "scope": "apps",
    "recipe_id": "nginx-site",
    "recipe_version": "0.1.0",
    "recipe": { "source": "inline", "recipe": "...", "templates": {} },
    "values": { "app_id": "my-site" },
    "units": ["my-site.container"],
    "files": ["index.html"],
    "created_at": 1750000000,
    "updated_at": 1750000000
  },
  "base_dir": "/var/lib/ultramarine-apps/.config/containers/systemd",
  "bundle_dir": "/var/lib/ultramarine-apps/.local/share/tetra/quadlets/my-site",
  "owner": "ultramarine-apps",
  "manifest_path": "/var/lib/ultramarine-apps/.local/share/tetra/quadlets/my-site/app.json",
  "units": ["my-site.container"],
  "files": ["index.html"],
  "services": ["my-site.service"],
  "account": [],
  "systemd": [],
  "selinux": [],
  "written": true,
  "dry_run": false
}
```

`list` payload:

```json
{ "scope": "apps" }
```

returns one summary per app plus an `invalid` array naming bundle directories
whose manifest couldn't be read (corrupted bundles or stray unmanaged
directories):

```json
{
  "files_base_dir": "/var/lib/ultramarine-apps/.local/share/tetra/quadlets",
  "apps": [
    {
      "name": "my-site",
      "recipe_id": "nginx-site",
      "recipe_version": "0.1.0",
      "scope": "apps",
      "units": ["my-site.container"],
      "services": ["my-site.service"],
      "created_at": 1750000000,
      "updated_at": 1750000000,
      "bundle_dir": "/var/lib/ultramarine-apps/.local/share/tetra/quadlets/my-site"
    }
  ],
  "invalid": []
}
```

`get` payload:

```json
{ "name": "my-site", "scope": "apps" }
```

returns the manifest plus the unit listing (each unit with its absolute path
and an `exists` flag), the companion files and the derived services. `get` is
open to users granted `apps: view`, so the values of the recipe's `secret`
parameters get replaced with `"********"` (every value does, if the stored
recipe can't be read). template bodies in `recipe.templates` are `"********"`
too, since they're the app's units and files (`quadlets.read` is admin-only).
template names are kept. `update` renders from the stored templates, so you
don't need to send anything back.

`update` payload:

```json
{
  "name": "my-site",
  "values": { "app_id": "my-site" },
  "dry_run": true
}
```

loads the stored manifest, optionally replaces the recipe source (same fields
as `create`, for recipe upgrades), merges `values` per key over the stored
values so previously collected secrets don't have to be resent, re-renders,
installs the new bundle, deletes units and companion files that aren't
rendered anymore, rewrites the manifest, and (unless `converge` is `false`)
runs `daemon-reload` and restarts the derived services. the response adds
`removed_units` and `removed_files`.

a value of `"********"` for a secret parameter (for any parameter, if the
recipe can't be read) is ignored and the stored value kept, so you can send
the values from `get` back unchanged.

`remove` payload:

```json
{
  "name": "my-site",
  "scope": "apps",
  "converge": true,
  "dry_run": true
}
```

stops the derived services (failures get reported inline in the `systemd`
array and tolerated), deletes the Quadlet units, runs `daemon-reload`, and
removes the bundle directory. volumes Podman created for the app's `.volume`
units are kept on purpose.

`create`, `update`, and `remove` all honor `dry_run`, which previews the file
writes and the exact `usermod`, `loginctl`, `semanage` and `systemctl`
commands without touching the host. in apps scope those are
`systemctl --user -M ultramarine-apps@ daemon-reload` and
`systemctl --user -M ultramarine-apps@ start|restart|stop <service>`.
`converge: false` skips systemd entirely, which is useful for staging files on
hosts without systemd.

### services

feature: `services`

backed by `systemctl` and `journalctl`.

actions:

- `list`
- `status`
- `logs`
- `daemon_reload` (privileged)
- `start` (privileged)
- `stop` (privileged)
- `restart` (privileged)
- `enable` (privileged)
- `disable` (privileged)

every action takes an optional `scope`:

- `system` (the default): the system manager
- `user`: the user manager of whoever the command runs as (`systemctl
  --user`, `journalctl --user`)
- `apps`: the user manager of `ultramarine-apps`, where apps-scope apps run.
  as root (privileged actions, `run_as: root`) that's `systemctl --user -M
  ultramarine-apps@`, and `logs` reads `journalctl _UID=<uid>
  _SYSTEMD_USER_UNIT=<service>`. reads with `"run_as": "apps"` use plain
  `--user` as the account itself. a signed-in user's own `runuser` can't reach
  the account's manager, so `list` and `status` in this scope default to
  `run_as: apps`. `logs` doesn't: journald keeps a system UID's entries in the
  system journal, which the account can't read, so it runs as the signed-in
  user (who reads them through the journal's ACLs, same as an admin) or as
  root

`list` payload:

```json
{ "scope": "apps", "run_as": "apps" }
```

the response payload has the raw command output and parsed `services`:

```json
{
  "services": [
    {
      "unit": "sshd.service",
      "load": "loaded",
      "active": "active",
      "sub": "running",
      "description": "OpenSSH server daemon"
    }
  ]
}
```

`status` payload:

```json
{ "service": "sshd.service" }
```

`logs` payload:

```json
{ "service": "sshd.service", "lines": 100 }
```

`lines` defaults to 100.

mutation payload (`start`, `stop`, `restart`, `enable`, `disable` run
`systemctl <action> <service>`):

```json
{ "service": "sshd.service", "dry_run": true }
```

`daemon_reload` runs `systemctl daemon-reload`, e.g. after writing Quadlet
files with the `quadlets` module:

```json
{ "scope": "system", "dry_run": true }
```

### selinux

feature: `selinux`

backed by `sestatus`, `getenforce`, `getsebool`, `setsebool`, `semanage`, and
`restorecon`.

actions:

- `status`
- `enforce` (privileged)
- `booleans`
- `set_boolean` (privileged)
- `file_contexts`
- `add_file_context` (privileged)
- `delete_file_context` (privileged)
- `restore_context` (privileged)

`status` payload:

```json
{}
```

the response payload has parsed `selinux` status fields.

`booleans` payload:

```json
{}
```

response payload:

```json
{
  "booleans": [
    {
      "name": "virt_use_nfs",
      "enabled": false,
      "value": "off"
    }
  ]
}
```

`set_boolean` payload:

```json
{
  "name": "virt_use_nfs",
  "value": true,
  "persistent": true,
  "dry_run": true
}
```

`add_file_context` payload:

```json
{
  "path_pattern": "/srv/media(/.*)?",
  "context_type": "samba_share_t",
  "dry_run": true
}
```

`delete_file_context` payload:

```json
{
  "path_pattern": "/srv/media(/.*)?",
  "dry_run": true
}
```

`restore_context` payload:

```json
{
  "path": "/srv/media",
  "recursive": true,
  "dry_run": true
}
```

### storage

feature: `storage`

actions:

- `list`
- `status`
- `zfs`
- `mount` (privileged)
- `unmount` (privileged)
- `configure` (privileged)

`list` returns parsed `/proc/mounts` and `/proc/partitions` data.

`zfs` is read-only discovery. it reports whether the ZFS kernel module or CLI
tools are there and, when they are, returns `pools` and `datasets` from
`zpool list` and `zfs list`. no ZFS support returns `available: false` with
empty arrays, not an error.

`status` only includes the same `zfs` discovery object when its payload sets
`"zfs": true`, since discovery spawns `zpool` and `zfs`.

`status` payload:

```json
{ "path": "/srv/data", "zfs": false }
```

`mount` payload:

```json
{
  "source": "/dev/disk/by-label/data",
  "target": "/srv/data",
  "fstype": "xfs",
  "options": "defaults",
  "dry_run": true,
  "selinux": {
    "context_type": "container_file_t",
    "recursive": true
  }
}
```

`mount` response payload has:

```json
{
  "mount": { "command": "mount ..." },
  "selinux": []
}
```

`unmount` payload:

```json
{ "path": "/srv/data", "dry_run": true }
```

`configure` payload:

```json
{
  "fstab_path": "/etc/fstab",
  "entry": "/dev/disk/by-label/data /srv/data xfs defaults 0 0",
  "dry_run": true
}
```

`configure` appends `entry` to `fstab_path` (default `/etc/fstab`). the entry
has to be one line of 2 to 6 fields and not a comment. the response has
`fstab_path`, `configured`, `dry_run` and `selinux`.

`status` runs `df -h PATH` and returns `{result}`, plus `zfs` when asked.
`mount` runs `mount [-t fstype] [-o options] source target`.

### samba

feature: `samba`

actions:

- `list_shares`
- `get_config`
- `set_config` (privileged)
- `reload` (privileged)
- `enable` (privileged)
- `disable` (privileged)

default config path: `/etc/samba/smb.conf`

`list_shares` and `get_config` payload:

```json
{ "path": "/etc/samba/smb.conf" }
```

`set_config` payload:

```json
{
  "path": "/etc/samba/smb.conf",
  "contents": "[media]\npath = /srv/media\nread only = no\n",
  "dry_run": true,
  "selinux": {
    "path": "/srv/media",
    "context_type": "samba_share_t",
    "recursive": true
  }
}
```

service actions accept:

```json
{ "dry_run": true }
```

`list_shares` returns `{path, shares}`, `get_config` returns `{path, contents}`.
`set_config` replaces the whole file in place (send the complete `smb.conf`,
`[global]` included), keeping its owner, mode and label. the shared `selinux`
object defaults its `path` to the config file, so pass the share directory if
you want that labeled. same as `files`, the config has to be a regular file
and reads are capped at 16 MiB. `reload` runs
`systemctl reload-or-restart smb.service`. `enable` and `disable` run
`systemctl enable --now`/`disable --now` on it.

`set_config` is admin-only on the local socket (an `smb.conf` can run commands
as root), and users granted `sharing` can only use the default `path`.

### nfs

feature: `nfs`

actions:

- `list_exports`
- `get_config`
- `set_config` (privileged)
- `reload` (privileged)
- `enable` (privileged)
- `disable` (privileged)

default config path: `/etc/exports`

`list_exports` and `get_config` payload:

```json
{ "path": "/etc/exports" }
```

`set_config` payload:

```json
{
  "path": "/etc/exports",
  "contents": "/srv/export *(rw,sync,no_subtree_check)\n",
  "dry_run": true,
  "selinux": {
    "path": "/srv/export",
    "context_type": "public_content_rw_t",
    "recursive": true
  }
}
```

service actions accept:

```json
{ "dry_run": true }
```

`list_exports` returns `{path, exports}`, `get_config` returns
`{path, contents}`. `set_config` replaces the whole file in place, like
`samba.set_config`. `reload` runs `exportfs -ra`. `enable` and `disable` run
`systemctl enable --now`/`disable --now` on `nfs-server.service`.

`set_config` is admin-only on the local socket (an export with
`no_root_squash` is root-equivalent), and users granted `sharing` can only use
the default `path`.

### network

feature: `network`

actions:

- `interfaces`
- `status`
- `dns`
- `routes`
- `configure` (privileged)
- `confirm` (privileged)
- `pending` (privileged)
- `get_config` (privileged)
- `set_config` (privileged)
- `reload` (privileged)
- `scan_wifi` (privileged)
- `connect_wifi` (privileged)

`interfaces` returns interface names, types, MAC addresses, and operstate from
`/sys/class/net`, plus each interface's IPv4 and IPv6 `addresses`:

```json
{
  "name": "eth0",
  "type": "ethernet",
  "operstate": "up",
  "mac": "52:54:00:12:34:56",
  "addresses": [
    { "interface": "eth0", "family": "ipv6", "address": "2001:db8::2", "prefix_length": 64, "scope": "global" },
    { "interface": "eth0", "family": "ipv6", "address": "fe80::5054:ff:fe12:3456", "prefix_length": 64, "scope": "link-local" }
  ]
}
```

`type` comes from the interface's sysfs directory:

- `wifi`: a wireless device (`DEVTYPE=wlan` in `uevent`, or a `wireless` or
  `phy80211` entry). only these work with `scan_wifi` and `connect_wifi`
- `ethernet`: a physical Ethernet device: link `type` is `1`
  (`ARPHRD_ETHER`), it has a `device` link, and its `uevent` has no `DEVTYPE`
  (so it's not wireless, a WWAN modem, a VLAN, a bridge, a bond, ...). only
  these work with `configure`
- `other`: everything else, like loopback, bridges, bonds, VLANs, veth pairs,
  WWAN modems, Podman networks, Tailscale and other tun devices, and other
  virtual interfaces

`scope` is derived from the address prefix, not the kernel's scope field:
`global`, `private` (RFC 1918 and RFC 6598 IPv4), `ula` (`fc00::/7`),
`link-local`, `loopback`, `multicast` or `unspecified`. `global`, `private`
and `ula` count as routable.

`dns` returns the current `/etc/resolv.conf` contents in `resolv_conf` (or
`null` when it's unavailable). `routes` returns the parsed JSON output of
`ip -json route show`. both are read-only.

`status` payload:

```json
{ "interface": "enp1s0" }
```

the response has the raw `ip -json addr show` output parsed into `data`, and
the same classified `addresses` list as `interfaces`.

`configure` writes a NetworkManager keyfile for one Ethernet interface from
structured settings. Tetra validates the payload, writes
`/etc/NetworkManager/system-connections/<name>.nmconnection` with mode `0600`
and its default SELinux label, then loads and activates it.

```json
{
  "interface": "eth0",
  "name": "eth0",
  "ipv4": { "method": "disabled" },
  "ipv6": {
    "method": "manual",
    "addresses": [{ "address": "2001:db8:10::2", "prefix_length": 64 }],
    "gateway": "fe80::1",
    "dns": ["2606:4700:4700::1111"]
  },
  "dry_run": false
}
```

- `name` is the profile name and keyfile stem. it defaults to `interface`.
  rewriting an existing profile keeps its UUID
- `ipv4.method`: `auto` (DHCP, the default), `manual` or `disabled`
- `ipv6.method`: `auto` (SLAAC, plus DHCPv6 as NetworkManager decides, the
  default), `dhcp`, `manual`, `link-local` or `disabled`
- `addresses` (required with `manual`, rejected otherwise) take a
  `prefix_length` of 1-32 for IPv4 and 1-128 for IPv6. `gateway` is optional
  and only allowed with `manual`, and an IPv6 gateway can be link-local. `dns`
  is allowed unless the family is `disabled` or `link-local`. every address
  has to match its section's family
- at least one family has to give the host a routable address, so both
  families `disabled` (or IPv4 `disabled` with IPv6 `link-local`) gets
  rejected
- `wired_8021x` (optional) adds wired 802.1X as the keyfile's `[802-1x]`
  section: `{eap, identity, anonymous_identity?, password?, ca_cert?,
  client_cert?, private_key?, private_key_password?, domain_suffix_match?,
  phase2?}`. `eap` is `tls`, `peap`, `ttls`, `pwd` or `md5`. `tls` needs
  `client_cert` and `private_key` and takes no `password`, the others need
  `password`. `phase2` and `anonymous_identity` are for `peap` and `ttls`:
  `phase2` is `mschapv2` (the default), `gtc` or `md5` for `peap`, and any of
  those or `mschap`, `pap` or `chap` for `ttls`. a `tls` key without
  `private_key_password` is assumed unencrypted
  (`private-key-password-flags=4`, so NetworkManager doesn't ask for one)
- `ca_cert`, `client_cert` and `private_key` are each an absolute path or PEM
  contents (up to 64 KiB, starting with `-----BEGIN `). NetworkManager reads
  these files as root, so a path has to name a regular file under `/etc/pki/`
  once symlinks are resolved (not, say, some other service's private key
  somewhere else, or a FIFO or device). the keyfile names the resolved path,
  so it always points at the file that got checked. Tetra stores PEM contents
  under `/etc/pki/tetra/802-1x/<profile>/` (directories `0700`, files `0600`,
  root only, default SELinux label), named by a hash of the contents, and
  writes those paths into the keyfile. once a change settles (applied,
  confirmed or rolled back), files the on-disk profile doesn't name anymore
  get deleted, and the directory with the last one (if the profile can't be
  read, nothing gets deleted). so a path under `/etc/pki/tetra/802-1x/` is
  only accepted inside the profile's own directory (`<name>` for `configure`,
  `wifi-<interface>` for `connect_wifi`), since another profile's files can
  get deleted when that profile changes. a change that's rolled back, and a
  `connect_wifi` profile that never came up, take their new files with them.
  a `configure` profile that fails to activate isn't undone right away. it
  goes through safe apply (below) like any other change, so it's rolled back,
  new files and all, unless it's confirmed, the interface had no routable
  address before, or one of those addresses is still there (e.g. the previous
  profile stayed up)
- `ca_cert` is what authenticates the network's authentication server.
  without it (and without `domain_suffix_match`), `tls`, `peap` and `ttls`
  accept any server cert, so a rogue access point or switch port can pretend
  to be the network and, for `peap` and `ttls`, grab the inner credentials
- `domain_suffix_match` (`tls`, `peap` and `ttls` only) is a domain name. the
  authentication server's cert has to name it or a subdomain
  (`802-1x.domain-suffix-match`). without `ca_cert`, that cert is checked
  against the system CAs (`system-ca-certs=true`)
- the keyfile in `configure` and `connect_wifi` responses has passwords
  replaced with `<redacted>`. passwords, `private_key_password` and key
  contents never show up on a command line, in those responses, in an error
  or in the action log. `get_config` (admin only) returns keyfiles as stored,
  passwords included
- unknown fields are rejected

with `dry_run`, the response holds the `path`, `uuid` and rendered `keyfile`
and nothing gets written. otherwise the response also reports `applied`,
`activation_error` (or `null`), `addresses_before`, `addresses_after`,
`gateways_before` and `gateways_after`.

safe apply: before writing anything, Tetra records the interface's routable
addresses and the gateways of its default routes, and creates a
NetworkManager checkpoint of the interface's device (`CheckpointCreate` over
D-Bus, with `DELETE_NEW_CONNECTIONS`). if none of those addresses comes back
shortly after activation, or the interface had default routes and none of
their gateways did, the change needs confirmation. if the profile also failed
to activate, it's undone immediately (through the checkpoint) and the action
fails. otherwise the response has `"confirmation_required": true`, a
`confirmation_token`, `rollback_in_seconds` (60), `rollback_by`
(`networkmanager`, or `tetra` without a checkpoint) and `checkpoint` (its
D-Bus path, or `null`). a change that keeps the host reachable destroys its
checkpoint right away and doesn't need confirmation.

unless the caller sends `confirm` in that window, NetworkManager itself rolls
the device back to the checkpoint: it restores the previously active profile
(on disk too), reactivates it, and deletes any profile the change added. this
happens inside NetworkManager, so it doesn't depend on Tetra. a Tetra crash or
restart inside the window, or in the middle of applying, still gets the old
network back. a few seconds later Tetra finishes the rollback: it puts the
previous keyfile back byte for byte (also for a changed profile that wasn't
the active one, which the checkpoint doesn't cover), removes a new keyfile
NetworkManager didn't, and reactivates the previous profile if NetworkManager
didn't.

the pending change, previous keyfile included, is recorded in
`/var/lib/tetra/network/pending.json` (directory `0700`, file `0600`, root
only) until it settles, so `pending` and `confirm` keep working after a Tetra
restart. Tetra picks the record up on its first network action after starting.
if the rollback is overdue by then (Tetra was down past the deadline), or
NetworkManager restarted and dropped the checkpoint without rolling back (it
only keeps checkpoints in memory), Tetra rolls the change back itself at the
deadline, after a reboot too. if NetworkManager can't create a checkpoint (no
D-Bus, NetworkManager older than 1.6, or another tool's checkpoint already
covering the device), Tetra logs a warning and rolls back by itself from the
same record (`rollback_by: "tetra"`). in that case a Tetra restart inside the
window delays the rollback until Tetra is back. only one change can be
waiting for confirmation at a time.

the checkpoint only covers the configured interface's device, but
`DELETE_NEW_CONNECTIONS` makes its rollback delete every profile added
anywhere while the change was pending (including in-memory profiles
NetworkManager generates for devices that showed up meanwhile, like a new
container's veth).

`confirm` payload:

```json
{ "token": "..." }
```

the change usually cuts the connection its response went out on, so `pending`
(no payload) returns the change waiting for confirmation, if there is one:
`{"pending": {"confirmation_token", "interface", "path",
"rollback_in_seconds", "rollback_by", "checkpoint"}}` or `{"pending": null}`.
`confirm` destroys the checkpoint. it fails if the change was already rolled
back, or if NetworkManager is unreachable (then the change stays pending and
still rolls back). `set_config` refuses the keyfile of a pending change. when a
change needs confirmation, the outbound control-plane session drops and
redials immediately instead of waiting out its idle timeout, so a controller
should call `pending` and `confirm` after it reconnects.

`scan_wifi` lists the networks a wireless interface can see, from
`nmcli device wifi list`:

```json
{ "interface": "wlan0", "rescan": true }
```

`rescan: true` always scans first and `false` never does. by default
NetworkManager scans when its last scan is more than 30 seconds old. the
response is `{"networks": [...]}`, strongest first, one entry per SSID:

```json
{ "ssid": "Home", "security": "wpa-personal", "signal": 82, "frequency": 5180, "in_use": true }
```

`security` is `open`, `wpa-personal` (WPA2 or WPA3), `wpa-enterprise`
(802.1X) or `unknown` (WEP, OWE, WPA3-Enterprise 192-bit and anything else
`connect_wifi` can't join). hidden networks aren't listed.

`connect_wifi` writes
`/etc/NetworkManager/system-connections/wifi-<interface>.nmconnection` (mode
`0600`, default SELinux label) and activates it. each interface gets one Wi-Fi
profile, so connecting to another network replaces it and keeps its UUID.

```json
{
  "interface": "wlan0",
  "ssid": "Home",
  "hidden": false,
  "security": { "type": "wpa-personal", "password": "..." },
  "dry_run": false
}
```

- `security.type` is `open`, `wpa-personal` with `password`, or
  `wpa-enterprise` with the same fields as `wired_8021x` above, except `eap`
  can't be `md5` (it derives no keys to encrypt Wi-Fi with)
- key management gets decided when connecting, from the scan: for networks
  the scan shows as WPA3-only, Tetra uses SAE (`key-mgmt=sae`), whose
  passwords are 1-128 characters. otherwise WPA-PSK (`key-mgmt=wpa-psk`),
  whose passwords are 8-63 printable ASCII characters or 64 hex digits
- a network the last scan didn't see gets written with `hidden=true`, same as
  any network sent with `hidden: true`. if the scan itself fails (e.g. the
  interface isn't a Wi-Fi device, or its radio is off), `connect_wifi` fails
  with that error and writes nothing
- IPv4 and IPv6 use `auto`
- unknown fields are rejected

the password only goes into the keyfile. it's never on a command line, and
the `keyfile` in responses shows `<redacted>`. `connect_wifi` uses the same
safe apply as `configure` (including `confirmation_required` when the
interface lost every address it had). if the profile doesn't come up (e.g. a
wrong password), Tetra restores the previous profile, or removes the new one,
and returns an error. with `dry_run`, nothing is scanned or written, so the
preview shows `key-mgmt=wpa-psk` and `hidden` only as sent, the password is
only checked against SAE's rules, and the response's `note` says so.

`get_config` and `set_config` give raw access to keyfiles, limited to regular
`.nmconnection` files directly inside `/etc/NetworkManager/system-connections/`.
paths that are relative, contain `..`, point elsewhere, or name a symlink or
other non-regular file get rejected. `set_config` replaces the file atomically
with mode `0600` and relabels it with `restorecon`.

`get_config` payload:

```json
{ "path": "/etc/NetworkManager/system-connections/example.nmconnection" }
```

`set_config` payload:

```json
{
  "path": "/etc/NetworkManager/system-connections/example.nmconnection",
  "contents": "[connection]\nid=example\n",
  "dry_run": true
}
```

`reload` payload:

```json
{ "dry_run": true }
```

### reverse_proxy

feature: `reverse-proxy`

manages Caddy sites for hosted services, one `*.caddyfile` per domain in
`/etc/caddy/Caddyfile.d`, which terra-caddy's default Caddyfile imports. the
filename is the domain with `.` swapped for `_` (`app.example.com` becomes
`app_example_com.caddyfile`).

actions:

- `list`
- `render`
- `write` (privileged)
- `delete` (privileged)
- `reload` (privileged)

every action except `reload` takes `config_dir` to use another directory.
only admins and remote controllers can set it, everyone else gets the default.

`list` takes `{}` and returns `{config_dir, sites}`, sorted by domain. a site is
`{filename, path, domain, upstream, tls}`. only files Tetra wrote get listed:
ones whose first line is `# Managed by Tetra reverse_proxy` and that have a
readable `# tetra:` metadata line. the dashboard's and the OOBE's own sites
aren't listed.

`render` and `write` payload:

```json
{
  "domain": "app.example.com",
  "upstream": "127.0.0.1:8080",
  "tls": true,
  "reload": true,
  "dry_run": false
}
```

`write` creates or replaces the site:

```caddyfile
# Managed by Tetra reverse_proxy
# tetra: {"domain":"app.example.com","upstream":"127.0.0.1:8080","tls":true}
app.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

- `domain` gets trimmed, lowercased and stripped of a trailing dot, then has
  to be a DNS name: dot-separated labels of 1-63 letters, digits and inner
  hyphens, 253 characters max. no wildcards
- `upstream` gets trimmed and has to be one address made only of letters,
  digits, `.`, `-`, `_`, `:`, `[`, `]` and `/`, containing a `:` (host and
  port), like `127.0.0.1:8080` or `[::1]:8080`. whitespace, braces and
  newlines are refused, so a payload can't sneak extra upstreams or
  directives into the site
- `tls` defaults to `true` (Caddy's automatic HTTPS). `false` writes an
  `http://domain` site address, served over plain HTTP with no cert
- the file is written atomically with mode `0644` (Caddy reads it as
  `caddy`), creating `config_dir` if it has to
- `write` and `delete` refuse an existing file that doesn't start with the
  managed header (an operator's own site), and domains whose filename would
  collide with one of Tetra's own sites (`00-ultramarine-dashboard.caddyfile`,
  `00-ultramarine-setup.caddyfile`)
- with `reload: true` (default `false`), Caddy gets reloaded after the change
  (`systemctl reload caddy.service`). a failed reload doesn't fail the action,
  since the file already changed. its error comes back in `reload_error`

`render` previews the site without writing: `{config_dir, filename, contents,
site, dry_run, reload}`. `write` returns `{config_dir, filename, path,
contents, site, written, dry_run, reload, reload_error}`, where `reload` is the
reload's command result or `null`.

`delete` payload:

```json
{ "domain": "app.example.com", "reload": true, "dry_run": false }
```

it removes the site (a missing file isn't an error) and returns
`{config_dir, filename, path, deleted, dry_run, reload, reload_error}`.

`reload` takes `{ "dry_run": false }` and runs `systemctl reload
caddy.service`.

`list` and `render` need `network: view`. `write`, `delete` and `reload` need
`network: manage`.

sites that released versions up to 0.2.3 wrote to
`/etc/caddy/tetra-sites/<domain>.caddy` get moved here when `tetra
agent-serve` starts (see "Caddy" in [auth-protocol.md](auth-protocol.md#caddy)).

### podman

feature: `podman`

actions:

- `containers`
- `inspect`
- `images`
- `volumes`
- `networks`
- `logs`
- `start` (privileged)
- `stop` (privileged)
- `restart` (privileged)
- `remove` (privileged)

reads run as `ultramarine-apps` by default, so they show the containers,
images, volumes and networks of user apps. send `"run_as": "root"` (admins)
for rootful ones, or `"run_as": "user"` for the signed-in user's own (see
[run as](#run-as)). mutations always run as root, so they act on rootful
containers. manage apps through `apps` and `services` with `"scope": "apps"`
instead.

list actions return raw command output plus parsed JSON in `data`.

`inspect` returns `podman inspect NAME` output in `data`. environment values
get replaced with `********` (`Config.Env` and the `--env`/`-e` args in
`Config.CreateCommand`, in both `data` and `stdout`), since apps keep secrets
there (`Environment=DB_PASSWORD=...`) and the Containers page can be granted
to non-admins. `"show_env": true` returns them unredacted and is admin-only.

`inspect` payload:

```json
{ "name": "app", "show_env": false }
```

`logs` payload:

```json
{ "name": "app", "lines": 100 }
```

`lines` defaults to 100. `logs` returns the command result without parsing.

mutation payload (`start`, `stop`, `restart`, and `remove`, which runs
`podman rm` without `--force`):

```json
{ "name": "app", "dry_run": true }
```

### users

feature: `users`

actions:

- `list`
- `groups`
- `status`
- `create` (privileged)
- `update` (privileged)
- `delete` (privileged)
- `set_password` (privileged)
- `set_authorized_keys` (privileged)
- `add_admin` (privileged)

every action except `list`, `groups` and `status` is privileged.

account names (`name`) and the `groups` of `update` have to be 1-32
characters from `A-Z a-z 0-9 _ . -`, can't start with `-` or `.`, can't be all
digits, and can end in `$`. anything else gets refused before a command runs,
so a name can never be read as an option.

`list` parses `/etc/passwd`. `groups` parses `/etc/group`.

`status` and `delete` payload:

```json
{ "name": "alice", "dry_run": true }
```

`create` payload:

```json
{
  "name": "alice",
  "shell": "/bin/bash",
  "home": "/home/alice",
  "system": false,
  "dry_run": true
}
```

`update` payload:

```json
{
  "name": "alice",
  "shell": "/bin/bash",
  "home": "/home/alice",
  "groups": ["wheel", "podman"],
  "dry_run": true
}
```

`set_password` payload:

```json
{
  "name": "alice",
  "password_hash": "$y$j9T$...",
  "dry_run": true
}
```

`password_hash` is a `crypt(3)` hash the way `/etc/shadow` stores it:
printable ASCII without spaces or `:`. Tetra feeds `name:password_hash` to
`chpasswd --encrypted` on stdin, so the hash is never on a command line, and
the response's `command` (also in errors and the action log) shows
`chpasswd --encrypted <<< 'alice:<password hash>'` instead.

`set_authorized_keys` replaces `~/.ssh/authorized_keys` for an existing
account:

```json
{
  "name": "alice",
  "keys": ["ssh-ed25519 AAAAC3Nza... alice@laptop"],
  "dry_run": true
}
```

- up to 100 keys, each one line of at most 16 KiB with no control
  characters, with an OpenSSH key type (`ssh-…`, `ecdsa-sha2-…`, `sk-ssh-…`,
  `sk-ecdsa-sha2-…`). an empty list empties the file
- `.ssh` is `0700` and the file `0600`, both owned by the user. Tetra writes
  through directory handles without following symlinks, so a symlinked `.ssh`
  or `authorized_keys` can't redirect the write. on SELinux hosts it then runs
  `restorecon -R` on `.ssh`
- the response has `name`, `path`, the number of `keys`, `written` and the
  `selinux` command results

`add_admin` adds an existing account to the `ultramarine-admin` group
(`usermod --append --groups`), which makes it a dashboard admin:

```json
{ "name": "alice", "dry_run": true }
```

the group has to exist on the host. a setup session can only call `add_admin`
while there's no eligible admin yet (see `docs/auth-protocol.md`). a setup
session can only call `set_password`, `set_authorized_keys` and `add_admin` on
accounts it created with `create`, never on `root`, and can't set `home`.

### virtual_machines

feature: `virtual-machines`

backed by `virsh` and `journalctl`.

actions:

- `list`
- `status`
- `logs`
- `start` (privileged)
- `stop` (privileged)
- `restart` (privileged)
- `create` (privileged)
- `delete` (privileged)

`list` returns parsed `domains`.

`status` payload:

```json
{ "name": "vm1" }
```

the response has parsed `domain` info.

`logs` payload:

```json
{ "lines": 100 }
```

mutation payloads:

```json
{ "name": "vm1", "dry_run": true }
```

`create` payload:

```json
{ "xml_path": "/var/lib/libvirt/images/vm1.xml", "dry_run": true }
```

`logs` returns the `libvirtd.service` journal (`lines` defaults to 100).
`start` runs `virsh start`, `stop` a graceful `virsh shutdown`, `restart`
`virsh reboot`, `create` registers a persistent domain with `virsh define`,
and `delete` runs `virsh undefine`, which keeps the disk images.

### power

feature: `power`

actions:

- `reboot` (privileged)
- `poweroff` (privileged)

both take `{ "dry_run": false }` and answer before the host goes down: Tetra
starts a transient timer (`systemd-run --on-active=3 --unit=tetra-power-<action>
systemctl <action>`) and returns `{ "action", "in_seconds": 3, "dry_run",
"command" }`.

### updates

feature: `updates`

actions:

- `get_policy`
- `set_policy` (privileged)

the policy is `automatic` (a timer installs updates) or `notify` (the timer is
off, nothing gets downloaded or installed until an admin does it, and nothing
sends a notification either, the name is historical lol). Tetra picks the
timer for the install variant: on bootc hosts (`/run/ostree-booted` exists)
`bootc-fetch-apply-updates.timer`, which stages the new image and reboots into
it, otherwise `dnf5-automatic.timer` from `dnf5-plugin-automatic`.
`dnf5 automatic` only downloads by default (`apply_updates = no`), so on those
hosts `automatic` also installs
`/etc/systemd/system/dnf5-automatic.service.d/50-tetra.conf`, which runs it
with `--installupdates` (overriding `apply_updates`, the rest of
`/etc/dnf/automatic.conf` like `reboot` still applies), and `notify` removes
it.

`set_policy` payload:

```json
{ "policy": "automatic", "dry_run": true }
```

it runs `systemctl enable --now` (`automatic`) or `disable --now` (`notify`)
on the timer, installs or removes the drop-in (with a `systemctl
daemon-reload` when it changes) on package-based hosts, and only then stores
the policy in `updates.json` in Tetra's state directory
(`/var/lib/tetra/updates.json`, versioned like the auth files). a failing
`disable` (e.g. when `dnf5-plugin-automatic` isn't installed, so the timer
doesn't exist) gets listed in `commands` with its `error` and isn't fatal as
long as `systemctl is-enabled` doesn't report the timer `enabled` afterwards.
a failing `enable` is fatal. rewriting the file keeps fields a newer release
added, and a file only a newer release can read is an error before anything
changes (dry runs included). the response has `policy`, `variant` (`bootc` or
`mutable`), `timer`, `stored`, `dry_run` and the `commands` run (or planned).

`get_policy` takes `{}` (or `null`) and returns:

```json
{
  "policy": "automatic",
  "variant": "mutable",
  "timer": "dnf5-automatic.timer",
  "timer_enabled": true,
  "effective": "automatic",
  "mismatch": false
}
```

- `policy` is the stored policy, `null` until one gets set
- `timer_enabled` is whether `systemctl is-enabled` reports the timer
  `enabled`
- `effective` is what the host actually does: `automatic` when the timer is
  enabled (on package-based hosts, with Tetra's drop-in), `notify` when it's
  not, and `null` when `dnf5-automatic.timer` is enabled without the drop-in
  (then it only installs if `/etc/dnf/automatic.conf` says so)
- `mismatch` is `true` when a stored `policy` differs from `effective`, e.g.
  after someone changed the timer outside Tetra. running `set_policy` again
  brings the host back in line

### remote_access

feature: `remote-access`

actions (all privileged):

- `status`
- `tailscale_up`
- `tailscale_disable`
- `cloudflared_set_token`
- `cloudflared_disable`

`tailscaled.service` and `cloudflared.service` ship disabled, and these
actions turn them on and off. credentials never show up on a command line, in
a unit file, in a response or in the action log. the tunnel token is sealed
with `systemd-creds` under `/var/lib/tetra/secrets/`, and the Tailscale auth
key isn't kept at all. payload credentials are refused unless they're 1-4096
printable ASCII characters without spaces. responses list the `commands` run
(or, with `dry_run`, planned).

`tailscale_up` payload:

```json
{ "auth_key": "tskey-auth-...", "serve": true, "funnel": false, "dry_run": false }
```

- the key gets written to a new file just for this call in `/run/tetra`
  (`tailscale-auth-key-<pid>-<random>`, created exclusively, mode `0600`) for
  `tailscale up --auth-key=file:<path>` and deleted right after. Tetra keeps
  no copy, tailscaled keeps its own node key
- Tetra installs `tailscaled.service.d/50-tetra.conf`
  (`TS_PERMIT_CERT_UID=caddy`) so Caddy can get the node's `*.ts.net` cert,
  and restarts tailscaled the first time it does that
- after `tailscale serve reset`, `serve` (the default) forwards Caddy's HTTPS
  port as raw TCP on the tailnet (`tailscale serve --bg --tcp=<port>
  tcp://127.0.0.1:<port>`). `funnel: true` does the same on the internet with
  `tailscale funnel`, only on ports 443, 8443 and 10000. the port is the
  access port (443 by default). with neither, nothing gets forwarded
- `tailscale up` (`--timeout=60s`) and the forwarding command (run under
  `timeout 60s`) fail after 60 seconds instead of hanging forever, e.g.
  without internet access or while Serve or Funnel isn't enabled in the
  tailnet's policy. the failure then gets undone like any other
- the response has `enabled`, `serve`, `funnel`, `target`, `dry_run` and the
  node's `hostname` (its `*.ts.net` name), which `access.set` should use so
  the dashboard works over Tailscale
- if a step fails, the error comes back after undoing what the call set up:
  the drop-in if it installed it, and tailscaled (`systemctl disable --now`)
  unless it was enabled or running before. when only the forwarding step
  failed, the node stays logged in to the tailnet
- the port is read from `access.json` in Tetra's state directory when
  `tailscale_up` runs, dry runs included. an unreadable file is an error, not
  port 443. while the drop-in is installed, `access.set` refuses to change the
  port (`conflict`), so run `tailscale_disable`, change the port, then
  `tailscale_up` again
- Tailscale forwards raw TCP without the PROXY protocol, so Caddy, the
  dashboard, `PAM_RHOST`, the logs and every per-address limit see all
  tailnet and Funnel clients as `127.0.0.1` (see "Clients forwarded by
  Tailscale" in `docs/auth-protocol.md`)

`tailscale_disable` takes `{ "dry_run": false }`: it resets serve, runs
`systemctl disable --now tailscaled.service` and removes the drop-in. a
failing `disable` (e.g. without tailscaled installed) gets listed in
`commands` with its `error` and doesn't stop the cleanup. `enabled` then
reports whether the unit is still enabled.

`cloudflared_set_token` payload:

```json
{ "token": "eyJ...", "dry_run": false }
```

it seals the token and installs `cloudflared.service.d/50-tetra.conf`, which
loads it with `LoadCredentialEncrypted=`, points `TUNNEL_TOKEN_FILE` at it and
runs `cloudflared --no-autoupdate tunnel run`, then reloads systemd and
enables and restarts `cloudflared.service`. `cloudflared_disable` stops and
disables it and removes the drop-in and the sealed token. same as
`tailscale_disable`, a failing `disable` is reported, not fatal.

`status` takes `{}` (or `null`) and returns:

```json
{
  "tailscale": { "enabled": true, "serve": true, "funnel": false, "hostname": "server.tail1234.ts.net" },
  "cloudflared": { "enabled": false }
}
```

`hostname` is only there while tailscaled is running.

## Controller guidance

1. start with `agent.capabilities` and hide unsupported modules/actions
2. default destructive UI controls to `dry_run: true` for a preview, then send
   the same command with `dry_run: false` (or omitted) after confirmation
3. treat `payload.command` as diagnostic output, not a stable API identity
4. prefer parsed fields like `services`, `data`, `booleans`, and `domains`
   when they're there
5. on Fedora hosts, put SELinux config near path-based workflows: Samba
   shares, NFS exports, Podman/Quadlet storage, network config files, and
   generic file writes
6. keep and show `error` strings from failed responses. module errors include
   command failures and payload validation failures

## Minimal controller flow

```json
{
  "id": "1",
  "module": "agent",
  "action": "capabilities",
  "payload": {}
}
```

```json
{
  "id": "2",
  "module": "recipes",
  "action": "render",
  "payload": {
    "recipe_path": "tests/fixtures/schema.yaml",
    "templates_dir": "/srv/recipes/templates",
    "values_path": "examples/nextcloud.values.yaml",
    "dry_run": true
  }
}
```

```json
{
  "id": "3",
  "module": "quadlets",
  "action": "install",
  "payload": {
    "scope": "apps",
    "dry_run": true,
    "resources": [
      {
        "filename": "nextcloud-app.container",
        "contents": "[Container]\nImage=nextcloud:latest\n"
      }
    ]
  }
}
```

```json
{
  "id": "4",
  "module": "services",
  "action": "restart",
  "payload": {
    "service": "nextcloud-app.service",
    "scope": "apps",
    "dry_run": true
  }
}
```

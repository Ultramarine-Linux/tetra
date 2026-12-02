# Tetra

Tetra is the host agent and recipe renderer for the [Ultramarine Server Dashboard](https://github.com/Ultramarine-Linux/dashboard).
it's one dispatcher plus a pile of independent, feature-gated modules: apps,
files, recipes, SELinux, services, Quadlets, reverse proxy (Caddy), Podman,
Samba, NFS, users, storage, network, power, updates, remote access (Tailscale,
Cloudflare Tunnel), and virtual machines. the `settings` module is always
compiled so the control plane can discover basic host facts

local clients (the dashboard container and the server OOBE) talk to Tetra over
a Unix socket at `/run/tetra/tetra.sock` (`agent-serve`). that's the only
listener a production install runs, Tetra doesn't listen on the network.
Tetra identifies the client from the socket's peer credentials and is the only
authority for login and authorization. users log in with a password (PAM) plus
TOTP, or a passkey, and every request after login carries a Tetra-issued
session token (login, setup-code redemption, the app access check and
`shell.open` take none, see the "no token" operations). see
[docs/auth-protocol.md](docs/auth-protocol.md)

there's also an outbound mTLS WSS connection (`wss://` only) to a remote
control plane. it's off unless `remote.enabled` is set in `/etc/tetra/tetra.json`

for development, `agent-ws-serve` (the `dev-listener` feature) serves the
same Tetra session protocol as the Unix socket over loopback TCP. TCP has no
peer credentials, so `--client dashboard|oobe` (default `dashboard`) applies
to every connection. any local process can claim that client identity but
still needs a valid Tetra session. it's dev-only and refuses non-loopback
binds. see [the session protocol](docs/auth-protocol.md#development-tcp-listener)

the local `agent-dispatch` command takes the same command envelope shape for
one-shot debugging. see [docs/agent-protocol.md](docs/agent-protocol.md) for
the controller-facing API, connection negotiation, and the agent protocol reference

recipes are YAML and Quadlet generation uses Tera templates. a recipe declares
metadata, UI parameters, requirements, and a list of resources to render

## documentation

- [Agent protocol reference](docs/agent-protocol.md): connection negotiation, auth, and the full module action catalog
- [Session protocol](docs/auth-protocol.md): login, sessions, permissions and first-boot setup on the local socket
- [Dashboard auth guide](docs/dashboard-auth-guide.md): how the dashboard and OOBE should call Tetra for login and authorization
- [Recipe authoring guide](docs/recipes.md): writing recipes, parameters, templates, and resources
- [Architecture overview](docs/architecture.md): crate layout, dispatcher, queue, transports, and how to add a module
- [Remote enrollment](docs/remote-enrollment.md): the controller side of `tetra enroll` and the outbound mTLS connection
- [Troubleshooting](docs/troubleshooting.md): common problems with TLS, identity, the dev listener, recipe rendering, SELinux, and queue backpressure

## feature flags

default build features:

- `apps`
- `files`
- `recipes`
- `selinux`
- `services`
- `quadlets`
- `reverse-proxy`
- `podman`
- `samba`
- `nfs`
- `users`
- `storage`
- `network`
- `power`
- `updates`
- `remote-access`

optional extras:

- `virtual-machines`
- `dev-listener`: the dev-only loopback TCP session listener
  (`agent-ws-serve`). keep it off in release builds
- `testing`: exposes `tetra::auth::testing` (fake PAM, accounts, sealer and
  host) for integration tests

build with every module:

```sh
cargo build --all-features
```

build with only recipe rendering and Quadlet management:

```sh
cargo build --no-default-features --features recipes,quadlets
```

## render recipes

Tetra doesn't ship recipes. the app recipes and their Tera templates live in
[Ultramarine-Linux/recipes](https://github.com/Ultramarine-Linux/recipes),
and the dashboard fetches them and sends them to Tetra inline. each recipe
keeps its templates in its own `templates/` directory, so to render one locally
clone that repo and point `--templates-dir` at it:

```sh
git clone https://github.com/Ultramarine-Linux/recipes ../recipes
cargo run -- render ../recipes/recipes/official/nginx-site/recipe.yaml \
  --templates-dir ../recipes/recipes/official/nginx-site/templates --output-dir ./quadlets
```

recipes that also use the recipes repo's `shared/` templates need both
directories, which `--templates-dir` can't express. render those with
`cargo run -p recipes -- render <id>` in the recipes repo instead. it goes
through the same code (`tetra-recipe`) with the templates the published
bundle carries

preview without writing anything:

```sh
cargo run -- render ../recipes/recipes/official/nginx-site/recipe.yaml \
  --templates-dir ../recipes/recipes/official/nginx-site/templates --dry-run
```

parameter values are a plain YAML map:

```yaml
domain: cloud.example.com
enable_redis: true
```

pass them with:

```sh
cargo run -- render recipe.yaml --values values.yaml --templates-dir templates --output-dir ./quadlets
```

## agent commands

### local dispatch

the one-shot CLI takes the same JSON command envelope the transports use:

```json
{
  "id": "cmd-1",
  "module": "settings",
  "action": "get_system",
  "payload": {}
}
```

run it (with no file it reads the command from stdin):

```sh
cargo run -- agent-dispatch examples/settings.command.json
```

`agent-dispatch` calls the modules directly with no login, authorization or
action log, so it's for local debugging only

`examples/apps.command.json` shows a dry-run `apps.create` that cooks an
inline recipe into an installed app bundle

### local socket (production)

`agent-serve` is the host agent daemon. it serves the session protocol
([docs/auth-protocol.md](docs/auth-protocol.md)) to local clients over a Unix
socket. only the `ultramarine-dashboard` and `ultramarine-oobe` accounts can
connect (`--dashboard-user`/`--oobe-user`). under systemd the socket comes
from `tetra.socket` through socket activation, otherwise Tetra binds
`--socket` (default `/run/tetra/tetra.sock`) with mode `0660`:

```sh
cargo run -- agent-serve \
  --socket /tmp/tetra.sock \
  --identity-dir /tmp/tetra-identity \
  --state-dir /tmp/tetra-state
```

clients open a WebSocket over the Unix stream (the HTTP `Host` and path are
ignored). with Node's `ws`, use `ws+unix:///run/tetra/tetra.sock`

### loopback session server (development)

`agent-ws-serve` runs the host daemon on loopback TCP instead of the Unix
socket. it's only built with `dev-listener` and uses the same `AuthService`,
PAM/TOTP or passkey login, session tokens, grants, and action log as
`agent-serve`. on a server that usually means running it as root, so the
example uses scratch state to avoid reusing the host's login database:

```sh
cargo build --features dev-listener
sudo target/debug/tetra agent-ws-serve \
  --listen 127.0.0.1:7780 --client dashboard \
  --identity-dir /tmp/tetra-identity --state-dir /tmp/tetra-state
```

`--client` takes `dashboard` or `oobe` and defaults to `dashboard`. TCP has no
peer credentials, so the selected client applies to every connection. any
local process that reaches the port gets that client identity, but every
operation still needs what it needs on the socket (a valid Tetra session,
except the "no token" ones like login). handshakes with an `Origin` header
(so, from a web page in a browser) get a 403, connect from a backend.
`--listen` rejects non-loopback addresses. there's no TLS because this
loopback-only dev endpoint isn't a remote transport and can't replace the
process credentials of the Unix socket anyway. use the Unix socket in
production. see [docs/auth-protocol.md](docs/auth-protocol.md#development-tcp-listener)
for connection and frame details

### outbound WSS control plane (remote control)

remote control ships disabled. `agent-serve` only connects out while
`remote.enabled` is `true` in the runtime config, `/etc/tetra/tetra.json`
(override with `--config` or `TETRA_CONFIG`). a missing file means remote
control is off, and an unreadable or invalid file turns it off too

after [`tetra enroll`](#host-enrollment) the gate is all the config needs.
the host id, control-plane URL and mTLS material come from the enrollment:

```json
{ "remote": { "enabled": true } }
```

`remote.host_id` and `remote.transport` override the enrollment when set:

```json
{
  "remote": {
    "enabled": true,
    "host_id": "host-01",
    "transport": {
      "control_plane_url": "wss://dashboard.example.com/tetra/agent",
      "client_cert_path": "/var/lib/tetra/remote/client.crt",
      "client_key_path": "/var/lib/tetra/remote/client.key",
      "server_ca_path": "/var/lib/tetra/remote/server-ca.crt"
    }
  }
}
```

`examples/tetra.json` has the full shape. Tetra re-reads the file on `SIGHUP`
(`systemctl reload tetra.service`). enabling remote control starts the mTLS
session, disabling it drops any live session immediately, and a reload that
leaves `remote` unchanged keeps the current session

`agent-connect` runs the same outbound session standalone. it uses the
enrollment by default, and `--config` (a transport file) and `--host-id`
override it. same gate: it refuses to start unless `remote.enabled` is
`true`, and drops the session when a `SIGHUP` reload turns it off or finds
the enrollment gone:

```sh
cargo run -- agent-connect --runtime-config examples/tetra.json
cargo run -- agent-connect --config examples/transport.json --host-id myhost \
  --runtime-config examples/tetra.json
```

## systemd

`systemd/tetra.socket` creates `/run/tetra/tetra.sock` as `root:tetra`, mode
`0660`, and socket-activates `systemd/tetra.service`, which runs
`agent-serve` and keeps identity under `/var/lib/tetra/identity` and login
state under `/var/lib/tetra` (root only). the service doesn't bind a TCP port.
`systemd/tetra-setup-code.service` shows the first-boot setup code on the
console until setup completes. `pam/ultramarine-dashboard` is the PAM service
for dashboard passwords and `pam/tetra-shell` is the one web shells use
(`agent-serve --shell-pam-service`). both go in `/etc/pam.d`

`systemd/tetra.sysusers.conf` creates the `tetra` group with the fixed GID
**241**, picked from Fedora's system range (201-999) outside the 0-200 range
the `setup` package reserves. the dashboard's rootful container has to keep the
host UID of `ultramarine-dashboard` and get the group by number. in its
Quadlet: `Volume=/run/tetra/tetra.sock:/run/tetra/tetra.sock` and
`GroupAdd=241`. the OOBE service uses `SupplementaryGroups=tetra`. a host whose
`tetra` group already existed with another GID keeps it (`systemd-sysusers`
doesn't change existing groups, and falls back to a dynamic GID if 241 is
taken). `agent-serve` logs a warning in that case and you have to fix the
group with `groupmod -g 241 tetra`

### the apps account

user apps run rootless under one system account, `ultramarine-apps`, which
`systemd/tetra.sysusers.conf` also creates with the fixed UID and GID
**242** (same range and reasoning as the `tetra` group) and the home
`/var/lib/ultramarine-apps`. it can't log in: no password, `nologin` shell,
and Tetra refuses it as a dashboard user. packaging:

- install `systemd/tetra.sysusers.conf` as
  `/usr/lib/sysusers.d/tetra.conf` and `systemd/tetra.tmpfiles.conf` as
  `/usr/lib/tmpfiles.d/tetra.conf` (`%sysusers_create_compat` and
  `%tmpfiles_create` in the spec, bootc images apply both at boot).
  `systemd-sysusers` only records the home, so the tmpfiles snippet creates
  it (`0700`, owned by the account)
- **linger.** the tmpfiles snippet also creates
  `/var/lib/systemd/linger/ultramarine-apps`, which is what
  `loginctl enable-linger` records. logind starts the account's user manager
  at boot, so app services run without anyone logging in. Tetra runs
  `loginctl enable-linger` itself if the flag is missing
- **subordinate IDs.** rootless Podman needs `/etc/subuid` and `/etc/subgid`
  ranges, which `systemd-sysusers` doesn't allocate (and `useradd -r` only
  does with `-F`). Tetra adds them on the first `apps.create`/`update` that
  converges: the first free 65536 IDs from 524288 (Fedora's
  `SUB_UID_MIN`/`SUB_UID_COUNT`), with `usermod --add-subuids FIRST-LAST
  --add-subgids FIRST-LAST ultramarine-apps`, skipped when the account (by
  name or UID) already has a range. doing it at runtime instead of in a
  scriptlet keeps it right on bootc, where `/etc` is per machine and the
  account only exists after first boot
- **SELinux.** a home under `/var/lib` gets none of the `HOME_DIR` rules that
  label rootless storage in `/home`, so Tetra adds `semanage fcontext -a -e
  /var/lib/containers/storage
  /var/lib/ultramarine-apps/.local/share/containers/storage` unless
  `file_contexts.subs` already has it, creates the storage and relabels it
  with `restorecon -R`, once (recorded in
  `/var/lib/tetra/apps-storage-labels`). images can apply the same rule at
  build time instead
- `agent-serve` logs a warning when the account is missing or its UID/GID
  isn't 242 (`usermod -u 242 -g 242` fixes it, then re-own the files in the
  home)

apps installed by earlier releases are system-scope (rootful) and keep
working with `"scope": "system"`. Tetra doesn't migrate them. see the
`apps` section of [docs/agent-protocol.md](docs/agent-protocol.md)

## host enrollment

remote control is outbound only: the host dials the controller over WSS and
authenticates with an mTLS client certificate. nothing listens on the network
and no inbound address gets registered

`tetra enroll` gets that certificate with a device authorization flow:

1. Tetra checks that `remote.enabled` is `true` in `/etc/tetra/tetra.json`
   and refuses to run otherwise. it also refuses if the host is already
   enrolled
2. it generates a fresh ECDSA P-256 key pair and a CSR with the `clientAuth`
   extended key usage. the private key never leaves the host
3. it sends the CSR to the controller, prints a verification URL and a short
   approval code, and waits for an admin to approve the request
4. on approval the controller signs the CSR and returns the client
   certificate, the CA bundle for its WSS endpoint, the host id and the
   `wss://` control-plane URL. Tetra checks that the certificate is for its
   key, allows `clientAuth`, and is currently valid
5. Tetra stores everything root-only under `/var/lib/tetra/remote`
   (directory `0700`, files `0600`) and reloads `tetra.service`, which then
   connects out

```sh
tetra enroll --dashboard-url https://control.example.com --display-name host-01
```

| file                                    | contents                                       |
| --------------------------------------- | ---------------------------------------------- |
| `/var/lib/tetra/remote/client.key`      | client private key, generated on the host      |
| `/var/lib/tetra/remote/client.crt`      | client certificate signed by the controller    |
| `/var/lib/tetra/remote/server-ca.crt`   | CA bundle that verifies the controller's WSS   |
| `/var/lib/tetra/remote/controller.json` | host id, control-plane URL and enrollment URL  |

the controller URL has to be `https://` since the server CA comes over that
connection. `--insecure` allows `http://` and invalid TLS, for local dev only.
`--skip-service` skips the `systemctl` calls, for containers and the OOBE.
`--enrollment-dir` (or `TETRA_ENROLLMENT_DIR`) changes the storage directory
for `enroll`, `unenroll`, `agent-serve` and `agent-connect`

setting `remote.enabled` back to `false` (and reloading) stops the connection
but keeps the enrollment, so turning it back on reconnects without
re-enrolling. to actually remove the enrollment:

```sh
tetra unenroll
```

that deletes the client key, certificate, server CA and controller record and
reloads `tetra.service`, which drops any live session. it works whether or not
remote control is enabled. it does NOT contact the controller, so remove or
revoke the host there too

the controller-side API is in
[docs/remote-enrollment.md](docs/remote-enrollment.md)

## authentication and authorization

local clients authenticate users through Tetra and send a session token with
every request after login (except the "no token" operations). Tetra
authorizes each action from the user's admin status (`ultramarine-admin` or
`wheel`) and per-page grants. see [docs/auth-protocol.md](docs/auth-protocol.md).
outbound WSS uses mTLS for transport identity, with the client certificate
from `tetra enroll`. its commands run with full rights, always as root, and
get recorded as remote actions. commands aren't signed on either production
transport. the dev TCP listener uses the same Tetra-issued session protocol
as the Unix socket

console recovery: `sudo tetra auth reset-2fa <user>` removes a user's TOTP and
recovery codes, and `sudo tetra setup code` prints the first-boot setup code.
on a host that already has an eligible admin, `sudo tetra setup complete`
finishes setup without the OOBE

to discover enabled modules and actions, send:

```json
{
  "id": "cmd-capabilities",
  "module": "agent",
  "action": "capabilities",
  "payload": {}
}
```

each module also has its own `capabilities` action

## SELinux

Fedora and other SELinux installs can use the `selinux` module to inspect
SELinux status, list and set booleans, manage file-context rules with
`semanage fcontext`, and run `restorecon` after managed file changes

modules that create or manage paths also take a shared `selinux` payload to
apply file-context rules and relabel paths in the same action. for example,
labeling a Samba share path while updating generated config:

```json
{
  "id": "cmd-samba-config",
  "module": "samba",
  "action": "set_config",
  "payload": {
    "contents": "[media]\npath = /srv/media\n",
    "dry_run": true,
    "selinux": {
      "path": "/srv/media",
      "context_type": "samba_share_t",
      "recursive": true
    }
  }
}
```

# troubleshooting

common problems running, developing, and deploying Tetra

## build issues

### `cargo build` fails with missing OpenSSL / rustls errors

Tetra uses `tokio-tungstenite` with `rustls-tls-native-roots`. make sure you
have system CA certificates and an up to date Rust (it needs edition 2024)

```sh
# On Fedora / Ultramarine. pam-devel and clang-devel are needed to generate
# the libpam bindings; openssl-devel for webauthn-rs.
sudo dnf install openssl-devel pam-devel clang-devel ca-certificates

# Update Rust if edition 2024 is not recognized
rustup update
```

### module not found when building with `--no-default-features`

the `settings` module is always compiled, everything else is feature-gated.
if you turn off defaults, list the features you need explicitly:

```sh
cargo build --no-default-features --features recipes,quadlets
```

`Cargo.toml` has the full feature list

## identity and TLS

### `agent-connect` fails with TLS certificate verification errors

check that the transport config points at valid PEM files and that the server
CA is trusted:

```json
{
  "control_plane_url": "wss://dashboard.example.com/tetra/agent",
  "client_cert_path": "/var/lib/tetra/remote/client.crt",
  "client_key_path": "/var/lib/tetra/remote/client.key",
  "server_ca_path": "/var/lib/tetra/remote/server-ca.crt"
}
```

usual suspects:
- `control_plane_url` isn't `wss://`. Tetra refuses `ws://` and any other
  scheme, and also refuses a config without all three TLS paths
- files are missing or have the wrong permissions
- `server_ca_path` doesn't match the CA that signed the server certificate
- the hostname in `control_plane_url` doesn't match the certificate SAN

### leftover files in `/etc/tetra` from the old `tetra enroll`

hosts enrolled before outbound enrollment might still have these from the old
inbound flow:

- `/etc/tetra/enrollment.json`
- `/etc/tetra/enrollment.env`
- `/etc/tetra/tetra.key`
- `/etc/tetra/tetra.crt`

Tetra doesn't read them anymore and the dev `agent-ws-serve` listener doesn't
use them either. outbound enrollment lives in `/var/lib/tetra/remote`. just
delete them:

```sh
sudo rm -f /etc/tetra/enrollment.json /etc/tetra/enrollment.env \
  /etc/tetra/tetra.key /etc/tetra/tetra.crt
```

keep `/etc/tetra/tetra.json`, that's the runtime config. a host enrolled the
old way has no outbound enrollment, so run `tetra enroll` again if it should
be remotely controlled

### `unrecognized subcommand 'agent-ws-serve'`

the TCP listener is dev-only and only compiled with the `dev-listener`
feature. build with `cargo build --features dev-listener`. release builds
leave it out on purpose, local clients use the Unix socket at
`/run/tetra/tetra.sock`

### `agent-ws-serve` refuses to bind to a non-loopback address

that's on purpose. the dev listener always refuses non-loopback binds, even
if a TLS certificate is available. use `127.0.0.1:7780` (the default) or
`[::1]:7780`. it's not a remote transport: production clients use the Unix
socket and outbound remote control uses mTLS WSS

### host identity is not generated

the host Ed25519 identity is generated on first start and stored under
`/var/lib/tetra/identity` by default. Tetra runs as root and keeps
`/var/lib/tetra` root-only (`0700`), so make sure root can write to it:

```sh
sudo mkdir -p /var/lib/tetra/identity
sudo chown -R root:root /var/lib/tetra
sudo chmod 0700 /var/lib/tetra
```

`--identity-dir` (on `agent-serve` and `agent-ws-serve`) overrides the default
path. the `TETRA_IDENTITY_DIR` env var is NOT read

## development TCP listener

this only applies to `agent-ws-serve` built with `--features dev-listener`.
it runs the same session protocol and `AuthService` as the Unix socket,
per-request authorization included

### a connection is treated as the wrong client

TCP has no peer credentials, so `--client` applies to every connection. it
takes `dashboard` or `oobe` and defaults to `dashboard`. restart with
`--client oobe` to test the OOBE flow. this isn't an identity check: any
local process that reaches the port gets the configured client identity,
which is why the listener has to stay loopback-only and unshipped

### `auth.password` fails on the development listener

the dev listener uses the same PAM service as `agent-serve` (default
`ultramarine-dashboard`), account eligibility rules, rate limits,
TOTP/passkey setup, and session state. set up the host's PAM stack and run
Tetra with the same privileges and state directory as the daemon. a
successful login returns a Tetra session token, send it on every later request

## recipe rendering

### `render` fails with "failed to read `<templates-dir>/...`"

template paths in the recipe are relative to `--templates-dir`, and every
resource's template gets read up front, even one whose `condition` is false.
symlinks below the templates directory aren't followed. check that the
template file actually exists under that directory:

```sh
ls "${TEMPLATES_DIR}/containers/my-app.container.tera"
```

### rendered filenames contain literal `{{ ... }}`

filename fields go through Tera. if you see raw template syntax in the output,
the parameter key is missing from the context. make sure:
- the parameter is declared in `parameters`
- it has a value, default, or `generate` strategy

### `choice` parameter fails validation

a `choice` parameter needs at least one option:

```yaml
parameters:
  - key: protocol
    type: choice
    options:
      - https
      - http
```

### recipe validation rejects duplicate keys

parameter `key` values have to be unique within a recipe. look for accidental
duplicates, including parameters that only differ in `label`

## SELinux

### files created by Tetra are not labeled correctly

modules that manage paths take a shared `selinux` payload. make sure the
controller includes it when calling actions that create or modify files:

```json
{
  "id": "cmd-1",
  "module": "samba",
  "action": "set_config",
  "payload": {
    "contents": "[media]\npath = /srv/media\n",
    "selinux": {
      "path": "/srv/media",
      "context_type": "samba_share_t",
      "recursive": true
    }
  }
}
```

without `selinux` the module won't relabel paths. you can run `restorecon`
by hand afterward

### `semanage` is not available

the `selinux` module needs `policycoreutils-python-utils` (or whatever your
platform calls the package that provides `semanage` and `restorecon`)

```sh
sudo dnf install policycoreutils-python-utils
```

## queue and backpressure

### dashboard receives `queue_full`

the bounded dispatch queue holds 64 commands by default and runs them one at a
time. if the host is busy with a slow mutation (like an image pull during
`systemctl start`), new commands get rejected until there's room. the local
socket answers `queue_full` and the outbound WSS session sends an `error`
frame (`Tetra command queue is full; retry after backoff`)

what to do:
- retry with exponential backoff
- don't flood the agent with parallel mutating requests. the queue serializes
  host mutations on purpose

### an action fails after 15 minutes with "failed to run"

every host command a module runs gets killed (with its process group) after
15 minutes (`COMMAND_TIMEOUT`), so a hung `systemctl`, `podman` or `virsh`
can't block the queue forever. check the unit or tool on the host
(`systemctl status`, `journalctl -u`) and retry

### commands time out but still execute

the queue worker sends the response through a oneshot channel. if the caller
times out or disconnects before getting the response, the command still ran.
use command IDs for idempotency and reconciliation instead of trusting only
the transport response

## network changes

### a network change was rolled back, or `network.confirm` fails

a `network.configure` or `network.connect_wifi` change that cut the host off
needs `network.confirm` within 60 seconds (see `network` in
[agent-protocol.md](agent-protocol.md)). Tetra arms that rollback as a
NetworkManager checkpoint, so NetworkManager rolls back even if Tetra is
stopped or restarting. `confirm` fails with "already rolled back" if it shows
up after that. `network.pending` (which survives Tetra restarts) shows the
token and the seconds left. to see checkpoints and the record Tetra keeps:

```sh
busctl --json=short get-property org.freedesktop.NetworkManager \
  /org/freedesktop/NetworkManager org.freedesktop.NetworkManager Checkpoints
sudo cat /var/lib/tetra/network/pending.json
journalctl -u NetworkManager | grep -i checkpoint
```

to keep a change by hand (say, with Tetra down), destroy the checkpoint and
remove the record, otherwise Tetra rolls the change back when it starts:

```sh
sudo busctl call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
  org.freedesktop.NetworkManager CheckpointDestroy o /org/freedesktop/NetworkManager/Checkpoint/N
sudo rm /var/lib/tetra/network/pending.json
```

### "no NetworkManager checkpoint" in the journal

Tetra couldn't create a checkpoint. either NetworkManager's D-Bus API is
unreachable (`busctl` missing, D-Bus down) or too old, or another checkpoint
(Cockpit's, or a stale one) already covers the device, which NetworkManager
refuses. Tetra then rolls back by itself, and a Tetra restart inside the
window delays that until Tetra is back. list checkpoints like above. one left
by another tool rolls back or expires on its own

## web shell

### `shell.open` fails with `internal`, or the terminal closes right away

the `tetra.service` journal has the reason (`failed to start a web shell`)
and the shell's own unit has the rest:

```sh
journalctl -u tetra.service -g "web shell"
journalctl -t systemd -g tetra-shell     # or: journalctl -u 'tetra-shell-*'
```

- `/etc/pam.d/tetra-shell` is missing: PAM falls back to `/etc/pam.d/other`,
  which denies, and the unit fails with "PAM failed". install
  `pam/tetra-shell` there, or point `agent-serve --shell-pam-service`
  (`TETRA_SHELL_PAM_SERVICE`) at another service like `login`
- `/run/nologin` exists (during boot or shutdown): `pam_nologin` refuses
  everyone but root, and web shells are never root's
- the account's login shell isn't an absolute path, or the account can't log
  in anymore (locked, expired): Tetra refuses before starting anything

running shells show up as `tetra-shell-<uid>-<random>.service`
(`systemctl list-units 'tetra-shell-*'`) and as logind sessions
(`loginctl`). `systemctl stop` on the unit ends one. Tetra stops a shell's
unit whenever the shell ends, and on startup stops any `tetra-shell-*` units
a previous run left behind (journal: `stopping … leftover web shell unit(s)`)

## logging and debugging

### where Tetra logs

Tetra writes to stderr, which systemd sends to the journal:

```sh
journalctl -u tetra.service
```

there's no log level to raise, `RUST_LOG` isn't read. module actions, access
changes and grant changes are also in the action log (`admin.actions`, or
`/var/lib/tetra/audit/actions.jsonl`)

### dry-run before applying mutations

most module actions support `dry_run: true`. use it to preview changes without
touching host state:

```json
{
  "id": "cmd-1",
  "module": "quadlets",
  "action": "install",
  "payload": {
    "scope": "system",
    "dry_run": true,
    "resources": [
      { "filename": "my-app.container", "contents": "..." }
    ]
  }
}
```

### one-shot local dispatch

`agent-dispatch` is the fastest way to test a module by itself:

```sh
echo '{"id":"cmd-1","module":"settings","action":"get_system","payload":{}}' \
  | cargo run -- agent-dispatch
```

or put the command in a file:

```sh
cargo run -- agent-dispatch examples/settings.command.json
```

## getting more help

- the [agent protocol reference](agent-protocol.md) has frame shapes and action contracts
- the [architecture overview](architecture.md) covers how the pieces fit together
- `examples/` has sample command envelopes and transport configs

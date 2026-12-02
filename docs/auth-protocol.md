# Tetra session protocol (local socket)

the API local clients (the dashboard and the server OOBE) use on
`/run/tetra/tetra.sock`. Tetra is the only authority for login and
authorization: it verifies passwords, TOTP codes and passkeys, issues session
tokens, and checks every request against the caller's role and grants. local
clients only hold Tetra-issued tokens. the dev-only `agent-ws-serve` listener
serves this exact protocol on loopback TCP (it's not a second auth system).

for how the dashboard should drive these operations, see
[dashboard-auth-guide.md](dashboard-auth-guide.md). module actions themselves
(`services.list`, `users.create`, ...) are documented in
[agent-protocol.md](agent-protocol.md)

protocol version: `2026-10-session-v1`

## connection

1. connect to `/run/tetra/tetra.sock` and open a WebSocket over the stream
   (the HTTP `Host` and path get ignored. with Node's `ws`, use
   `ws+unix:///run/tetra/tetra.sock`)
2. Tetra reads the peer's credentials (`SO_PEERCRED`) and identifies the
   client:
   - the UID of `ultramarine-dashboard` is the **dashboard**
   - the UID of `ultramarine-oobe` is the **OOBE**
   - anyone else, root included, gets an `error` frame (`forbidden`) and the
     connection gets closed

   the account names can be changed with `tetra agent-serve
   --dashboard-user/--oobe-user`. the socket is `root:tetra 0660`, so both
   clients also need the `tetra` group, which has the fixed GID 241
   (`systemd/tetra.sysusers.conf`, the dashboard Quadlet uses `GroupAdd=241`)
3. Tetra sends `hello`:

```json
{
  "type": "hello",
  "protocol_version": "2026-10-session-v1",
  "client": "dashboard",
  "host_fingerprint": "base64url Ed25519 public key",
  "setup_required": false,
  "passkeys_available": true
}
```

## development TCP listener

build with `--features dev-listener`, then run `tetra agent-ws-serve` to serve
the same session protocol over WebSocket on loopback TCP. use the same
privileges and PAM setup as the daemon (usually root):

```sh
cargo build --features dev-listener
sudo target/debug/tetra agent-ws-serve \
  --listen 127.0.0.1:7780 --client dashboard
```

`--listen` rejects non-loopback addresses. TCP has no peer credentials, so
`--client dashboard|oobe` (default `dashboard`) applies to every connection,
and any local process that can connect gets treated as that client. every
request still uses the session tokens and authorization described below. the
listener is dev-only, has no TLS, and must not be exposed to other hosts. use
the Unix socket in prod. remote controllers use the outbound mTLS connection,
not this local session protocol.

## frames

requests:

```json
{
  "type": "request",
  "id": "c0ffee",
  "token": "tts_…",
  "op": "module.dispatch",
  "params": { "module": "services", "action": "list", "payload": {} }
}
```

- `id`: any string, echoed in the response. use unique ids, since requests run
  concurrently and responses can come back out of order
- `token`: the session token. required for every operation except the ones
  marked "no token" below
- `params`: operation parameters. missing params mean `{}`. unknown fields get
  rejected

responses:

```json
{ "type": "response", "id": "c0ffee", "ok": true, "result": { } }
{ "type": "response", "id": "c0ffee", "ok": false,
  "error": { "code": "forbidden", "message": "…", "retry_after": 30 } }
```

a frame that isn't valid JSON gets `{"type": "error", "error": {...}}` with no
`id`

### error codes

| Code | Meaning |
| --- | --- |
| `bad_request` | malformed or unknown parameters |
| `unknown_operation` | no such `op` |
| `unauthenticated` | missing, expired or revoked token. log in again |
| `forbidden` | authenticated, but not allowed |
| `invalid_credentials` | wrong password, code or passkey, or an unknown, ineligible or locked account. deliberately not more specific |
| `password_expired` | right password, but it expired. change it on the console or over SSH |
| `rate_limited` | retry after `retry_after` seconds |
| `passkeys_unavailable` | the server is in IP mode or has no access config |
| `wrong_client` | the token or operation belongs to the other local client |
| `setup_complete` | setup already completed |
| `setup_incomplete` | setup can't complete yet (no eligible admin) |
| `not_found` | no such session, passkey, enrollment, account or launcher entry (including entries the caller can't see) |
| `conflict` | already enrolled or already registered |
| `action_failed` | the module action ran and failed, `message` has its error |
| `queue_full` | Tetra's command queue is full, retry after backoff |
| `reauth_required` | the operation adds or removes a way to log in and the session is more than 10 minutes old. log in again and retry |
| `limit_reached` | too many web shells open, for the user or on the host. close one first |
| `internal` | Tetra failed, details are only in the journal |

## who can log in

an account can log in when all of these hold, checked on every login
(passkeys included) and again on every request:

- UID is at least `UID_MIN` from `/etc/login.defs`
- the shell is listed in `/etc/shells` and isn't `nologin`/`false`
- the shadow entry isn't locked (`!`, `*`) and isn't expired
- it isn't `ultramarine-apps`
- PAM's account stack (`/etc/pam.d/ultramarine-dashboard`) accepts it

locking, deleting or renaming an account ends its sessions on the next
request. a successful `users.set_password` or `users.delete` (not a dry run)
invalidates every session of the named account, including the caller's own.
the dispatcher bumps the account's persisted session epoch under its store
lock, so this works the same for local `module.dispatch`, remote controller
commands and `agent-dispatch` in another process. existing sessions and shell
keepalives fail on their next authorization check. failed commands and dry
runs don't change the epoch. if persisting the invalidation fails, that's
reported as an action failure even though the account command already
succeeded.

## sessions

a token (`tts_` + 43 characters) only gets issued after full authentication:

- password, plus TOTP or a recovery code if the user enrolled TOTP, or
- a passkey alone, or
- the setup code (setup session, OOBE only)

tokens are bound to the client they were issued to. user sessions last 12
hours and expire after 1 hour without use. setup sessions last 2 hours. a user
can have at most 32 sessions, and a new login past that ends the user's least
recently used session. Tetra only stores token hashes, and sessions survive a
Tetra restart.

## operations

### login (no token)

**`auth.password`** `{username, password, remote_addr?}`

`remote_addr` is the browser's address, passed to PAM as `PAM_RHOST`

```json
{ "status": "authenticated", "token": "tts_…",
  "session": { "id": "…", "client": "dashboard", "kind": "user", "method": "password",
               "uid": 1000, "username": "alice", "created_at": 0, "expires_at": 0,
               "last_seen": 0, "current": false },
  "user": { "uid": 1000, "username": "alice", "admin": false } }
```

or, when TOTP is enrolled:

```json
{ "status": "second_factor_required", "pending": "…",
  "methods": ["totp", "recovery_code"], "expires_at": 0 }
```

failures: `invalid_credentials`, `password_expired` (only for accounts that
can log in to the dashboard, for everyone else a right but expired password is
`invalid_credentials`). repeated wrong passwords lock password logins to the
dashboard through `pam_faillock`. the dashboard keeps its own tally in
`/var/lib/tetra/faillock`, so dashboard failures never lock console or SSH
logins and theirs never lock the dashboard. `deny=` and `unlock_time=` come
from `/etc/security/faillock.conf`. unlock with
`faillock --dir /var/lib/tetra/faillock --user NAME --reset`. a lockout
doesn't block passkey logins: those only run the account stack, which has no
`pam_faillock`, and Tetra limits passkey ceremonies per address instead.

**`auth.second_factor`** `{pending, code}` or `{pending, recovery_code}`

returns the `authenticated` result. a pending login lasts 5 minutes and allows
5 wrong codes. wrong codes are also counted per account, across logins and
restarts: after 10 wrong TOTP codes in a row, each further TOTP attempt waits
twice as long as the last (capped at 15 minutes) and gets `rate_limited`
without the code being checked. the pending login is kept. recovery codes are
too strong to guess, so they keep working during the wait. a right code resets
the count. the same limit applies to the operations that need a current code
(`account.totp_*`). a TOTP code is only accepted once, and recovery codes are
single use.

**`auth.passkey_begin`** `{username?, conditional?, remote_addr?}`

```json
{ "ceremony": "…", "options": { "publicKey": { … } }, "expires_at": 0 }
```

`options` is a WebAuthn `PublicKeyCredentialRequestOptions` wrapper to pass to
`navigator.credentials.get()` (after base64url decoding the binary fields)

the primary form has no `username`: a discoverable challenge with an empty
`allowCredentials`, and Tetra identifies the user from the credential's user
handle. passkeys get registered as discoverable credentials when the
authenticator can store one, so this works for them. `conditional: true`
keeps `mediation: "conditional"` for autofill UI.

with a `username` (the fallback for keys that couldn't store a discoverable
credential) the challenge lists that user's credentials and never uses
conditional mediation. for any other `username` (unknown, not allowed to log
in, or no passkeys) it lists one decoy credential derived from the name, which
no authenticator holds.

ceremonies expire after 5 minutes and are single use. `remote_addr` is the
browser's IP address: each address (IPv6 by `/64`) can have 16 pending
ceremonies, and a 17th replaces its oldest, so one client can't eat the shared
limit of 4096. (clients forwarded by Tailscale all count as `127.0.0.1`, see
[Clients forwarded by Tailscale](#clients-forwarded-by-tailscale).) without a
valid IP address the ceremony only counts against the shared limit. the decoy
looks like one platform passkey, so it hides users with exactly that. a user
with several passkeys or security keys can still be told apart.

**`auth.passkey_finish`** `{ceremony, credential, remote_addr?}`

`credential` is the `PublicKeyCredential` from the browser, JSON-encoded.
returns the `authenticated` result with `method: "passkey"`.

### setup (no token)

**`setup.status`** `{}` → `{setup_required, passkeys_available}`. with a setup
or admin token it also returns `admin_exists`.

**`setup.redeem`** `{code, remote_addr?}` (OOBE only)

`remote_addr` is the browser's address as Caddy reported it to the OOBE (same
field as on `auth.password`). Tetra logs it with every attempt and uses it for
a per-address throttle.

```json
{ "status": "authenticated", "token": "tts_…", "session": { "kind": "setup", … },
  "admin_exists": false }
```

errors: `wrong_client` (not the OOBE), `invalid_credentials`, `rate_limited`
with `retry_after`, `setup_complete`. two limits apply:

- **per address** (only when `remote_addr` is given): 3 free wrong codes, then
  a 30 second wait that doubles with every further wrong code, capped at one
  hour. the source port is ignored (`ip`, `ip:port`, `[ipv6]:port`), IPv6
  addresses are counted per /64, and every `remote_addr` that isn't an IP
  address shares one bucket. attempts refused here never reach the global
  counter, so one address needs about 11 hours of guessing to force a
  rotation instead of under an hour. concurrent attempts from one address are
  checked one after another, so they can't all slip past the check. it doesn't
  stop a client that changes its address, and it trusts whatever `remote_addr`
  the OOBE passes on. kept in memory
- **global** (unchanged): 3 free wrong codes, then a doubling wait capped at 5
  minutes. the code gets replaced after 20 wrong attempts. stored, so it
  survives restarts. this is what stops guessing from many addresses

### app access check (no token)

**`launcher.can_access`** `{uid, id}` (dashboard only) → `{allowed}`

whether the account `uid` can open launcher entry `id`, by the same rules as
`launcher.list` (see [Launcher](#launcher)). it's for the dashboard's OIDC
provider and Caddy `forward_auth`, which can run without the user's session
(e.g. an app refreshing its tokens). it takes no token because it only answers
yes or no about an entry, and only to the dashboard (the OOBE gets
`wrong_client`). `allowed` is `false` for unknown or hidden entries, unknown
UIDs and accounts that can't log in (see [Who can log in](#who-can-log-in)),
so the answer doesn't reveal whether an entry exists.

### session

| Op | Params | Result |
| --- | --- | --- |
| `session.info` | | `{session, user, permissions}`. `permissions` is `{"all": true}` for admins, `{page: level}` for users, `{"setup": ["module.action", ...], "operations": [...]}` for the setup session |
| `session.logout` | | `{revoked: 1}` |
| `session.list` | `uid?` (admins only for other users) | `{sessions: [...]}` |
| `session.revoke` | `id` | `{revoked}`. own sessions, or any user session for admins |

### account (user sessions)

| Op | Params | Result |
| --- | --- | --- |
| `account.status` | | `{totp_enrolled, recovery_codes_left, passkeys, passkeys_available}` |
| `account.totp_begin` | | `{enrollment, secret, otpauth_uri, expires_at}`. `conflict` if already enrolled |
| `account.totp_confirm` | `enrollment, code` | `{recovery_codes: [10 codes]}`, shown once |
| `account.totp_disable` | `code` or `recovery_code` | `{totp_enrolled: false}` |
| `account.recovery_regenerate` | `code` or `recovery_code` | `{recovery_codes}` |
| `account.passkey_register_begin` | `name?` | `{ceremony, options, expires_at}`. pass `options` to `navigator.credentials.create()`. asks for a discoverable credential (`residentKey: "preferred"`) so usernameless login works, keys that can't store one still register |
| `account.passkey_register_finish` | `ceremony, credential, name?` | `{id, name, created_at}` |
| `account.passkey_list` | | `{passkeys: [{id, name, created_at, last_used_at}]}` |
| `account.passkey_remove` | `id` | `{removed}` |

`account.totp_begin`, `account.passkey_register_begin` and
`account.passkey_remove` need a session from the last 10 minutes
(`reauth_required` otherwise), so a stolen session can't plant a credential
that outlives it. `totp_disable` and `recovery_regenerate` already need the
second factor itself.

### authorization

| Op | Params | Result |
| --- | --- | --- |
| `authz.catalog` | | `{pages: [{page, label, grantable: ["view", "manage"], default}]}`. `label` is the name to show, like `"System services"` |
| `admin.grants_get` | `uid?` | one user's `{uid, grants, effective}` or `{grants: {uid: {page: level}}}` |
| `admin.grants_set` | `uid, grants: {page: "view" \| "manage" \| null}` | `{uid, grants, effective}`. `null` removes a grant |
| `admin.sessions_revoke` | `uid` | `{revoked}`. also invalidates sessions not loaded yet |
| `admin.actions` | `limit?` (100), `origin?` (`local`, `setup`, `remote`) | `{actions: [...]}`, newest first |

`admin.*` operations need an admin

the action log (`admin.actions`) records every module action run through
`module.dispatch` or by a remote controller, the operations `access.set`,
`setup.complete`, `admin.grants_set`, `admin.sessions_revoke`,
`launcher.set`, `launcher.remove` and `launcher.public_set` (as `module` and
`action`, like `admin` and `grants_set`), and web shells opening and closing
(module `shell`, actions `open` and `close`, see [Web shell](#web-shell)). an
entry is `{at, origin, client?, uid?, username?, host_id?, command_id, module,
action, ok, error?, detail?}`. `detail` is text Tetra composes itself, like a
shell's unit and why it ended. requests refused before anything ran
(`forbidden`, `bad_request` for operations, or a `shell.open` whose ticket
isn't accepted) don't get recorded.

### launcher

the launcher is the dashboard's Services page: the apps a user can open. each
entry has an id, a name, an icon, a URL, a visibility, a `public` flag and a
source.

| Op | Params | Result |
| --- | --- | --- |
| `launcher.list` | | `{entries: [entry]}`, the entries the caller can see, in stored order |
| `launcher.get` | `id` | `{entry}`. `not_found` for missing entries and for entries the caller can't see alike |
| `launcher.set` | `id?, entry: {name, icon, url, visibility, public}` | `{entry}`. without `id` adds an entry, with `id` replaces it (`not_found` if there isn't one) |
| `launcher.remove` | `id` | `{removed: id}` |
| `launcher.public_get` | | `{enabled, path}` |
| `launcher.public_set` | `enabled` | `{enabled, path}` |

`launcher.list` and `launcher.get` need `launcher: view`, which every user
has. the other operations need an admin. the setup session has no launcher.
changes get recorded in the action log.

an entry as admins see it:

```json
{ "id": "Vb3sQe1xKp0a", "name": "Photos", "icon": "lucide:image",
  "url": "https://photos.example.com/",
  "visibility": { "kind": "members", "users": ["alice"], "groups": ["media"] },
  "public": false, "source": "manual" }
```

everyone else only gets `id`, `name`, `icon` and `url`: no visibility, public
flag, source, unit names, status or logs.

- `visibility` is `{"kind": "everyone"}` (every user who can log in),
  `{"kind": "admins"}`, or `{"kind": "members", "users": [...], "groups":
  [...]}` (the listed usernames and members of the listed groups, primary
  groups included). admins see and can open every entry. group membership is
  read on every request
- `icon` is `null`, an icon name (up to 64 letters, digits, `-`, `_`, `.`,
  `:`, and the dashboard decides how to draw it), or a small image as a
  `data:image/{png,jpeg,gif,webp,svg+xml};base64,…` URL of at most 64 KiB
- `url` is any absolute `http` or `https` URL with a host, stored as given
- `source` is `manual` for entries added with `launcher.set`. `catalog` is
  reserved for apps installed from the catalog (not available yet). their URL
  is built from the app's route and `access.json` (domain mode:
  `https://<app>.<hostname>/` or `https://<hostname>/<path>/`, IP mode:
  `https://<ip>:<port>/`, IPv6 in brackets), so it follows access mode
  changes. replacing an entry keeps its source

**public page.** when an admin turns it on with
`launcher.public_set {enabled: true}`, Tetra writes a static page listing the
entries marked `public` (names, icons and URLs only, whatever their
visibility) to `/var/lib/tetra-public/index.html` (`tetra agent-serve
--public-dir`). the dashboard's Caddy site serves it without a login at
`/public/`. it's off by default, and while it's off the file doesn't exist and
the route answers 404. Tetra regenerates the page whenever entries or the
setting change, after `access.set`, and on startup. the page loads nothing
from other origins (its CSP only allows inline styles and `data:` images).

### web shell

a signed-in user can open a terminal on the host, running their own login
shell as themselves (never as root, `sudo` inside it asks for their password
like normal). the dashboard runs in a container and never starts host
processes: Tetra owns the PTY, and the dashboard just relays bytes between the
browser and the socket. there's no other listener.

| Op | Params | Result |
| --- | --- | --- |
| `shell.ticket` | | `{ticket, expires_at}` |
| `shell.open` | `ticket, cols?, rows?` | see below. only as the first request of a new connection |

**`shell.ticket`** (dashboard user sessions only) returns a single-use ticket
for the caller's own account, bound to the session that asked (its id, UID and
username). tickets only live in memory, expire after 30 seconds and are gone
once redeemed. each user can have 16 pending, and a 17th replaces their oldest
(4096 total). the setup session gets `forbidden`, the OOBE `wrong_client`.
every signed-in user can open a shell by default. it's listed as `shell.open`
(`Authenticated`) in the authorization table so it can be restricted later.
remote controllers never get a shell since they don't use the socket's
operations.

**`shell.open`** `{ticket, cols?, rows?}` turns a connection into a shell.
open a new connection to the socket (dashboard only), wait for `hello`, and
send it as the connection's first request:

```json
{ "type": "request", "id": "sh-1", "op": "shell.open",
  "params": { "ticket": "…", "cols": 120, "rows": 40 } }
```

`cols` and `rows` default to 80 by 24 and must be between 1 and 1000. no token
needed, the ticket is the credential. redeeming it uses it up, then checks its
session again (still live, same account under the same name, the account can
still log in and open a shell). errors come back as a normal `response` and
the connection gets closed: `invalid_credentials` (unknown, expired or used
ticket, ask for a new one), `unauthenticated` (the session ended),
`forbidden`, `wrong_client`, `bad_request`, `limit_reached` (4 shells per
user, 16 on the host) or `internal` (the shell didn't start). `shell.open`
anywhere else, like on a connection that already carried a request, is
`bad_request` and doesn't use the ticket up.

on success Tetra answers

```json
{ "type": "response", "id": "sh-1", "ok": true,
  "result": { "uid": 1000, "username": "alice",
              "unit": "tetra-shell-1000-1a2b3c4d5e6f.service",
              "cols": 120, "rows": 40, "idle_timeout": 1800,
              "max_lifetime": 14400 } }
```

and from then on the connection only carries the shell:

- **binary messages** are terminal bytes, both ways: what the user types to
  Tetra, what the shell writes to the dashboard. an input message can be at
  most 1 MiB (bigger ones end the shell with `protocol_error`), so split big
  pastes
- **text messages** are JSON control frames. from the dashboard,
  `{"type": "resize", "cols": 120, "rows": 40}`. text that isn't a known,
  valid control frame gets ignored. from Tetra, once, right before it closes
  the connection: `{"type": "exit", "status": 0, "reason": "exited"}`.
  `status` is the shell's exit status when it exited by itself with one,
  otherwise `null`. `reason` is `exited`, `session_ended` (logout, revocation
  or expiry of the session, or its account can't log in or open a shell
  anymore), `idle_timeout` (no input for 30 minutes, meaning no binary message
  and no valid `resize` from the dashboard. output doesn't count, so a
  forgotten `tail -f` or `watch` can't keep a shell alive), `max_lifetime`
  (open for 4 hours, no matter how it's used) or `protocol_error`

closing the connection ends the shell. so does the end of its session, which
Tetra checks every 5 seconds while the shell runs. input counts as using the
session (`last_seen`), so a session doesn't expire while its shell is in use
(the 12-hour limit still applies). input is anything the dashboard sends:
keystrokes, but also stuff xterm.js sends by itself (mouse and focus reports,
answers to terminal queries), so a dashboard that keeps sending keeps the
shell and its session from going idle. `max_lifetime` still ends it.

how Tetra runs it: Tetra opens a PTY pair itself and runs

```text
systemd-run --quiet --pty --collect --service-type=exec --send-sighup
    --expand-environment=no --unit=tetra-shell-<uid>-<random>
    --uid=<uid> -p PAMName=tetra-shell -p WorkingDirectory=-~
    -p TimeoutStopSec=10s --setenv=TERM=xterm-256color -- <login shell> -l
```

with the PTY as its controlling terminal, in a new session, with an empty
environment apart from `PATH`, `TERM` and `LANG`. the shell runs in its own
transient service with systemd's clean environment (`HOME`, `USER`, `SHELL`
and `TERM`, nothing of Tetra's like `LISTEN_FDS`), in the user's home
directory, with the user's groups. the PAM service `tetra-shell`
(`pam/tetra-shell`, installed as `/etc/pam.d/tetra-shell`, `agent-serve
--shell-pam-service` picks another) runs the account stack (`pam_nologin`,
expiry) and the session stack like a console login: the user's SELinux
context, the audit `loginuid`, limits, and a logind session with
`XDG_RUNTIME_DIR`, so `systemctl --user` and rootless Podman work. its auth
stack is `pam_deny` and systemd never runs it. resizes reach the shell through
systemd-run (`SIGWINCH`).

whenever a shell ends, for whatever reason, Tetra stops its unit (`SIGTERM`
and `SIGHUP` to everything in it, `SIGKILL` after 10 seconds) and hangs up
systemd-run if it's still running. that includes the shell exiting and
systemd-run exiting by itself (detached with `^]` three times, which leaves the
unit running), and the connection then ends with `exited`. same as SSH,
processes the user deliberately moved out of the unit (`systemd-run --user`,
user services with `loginctl enable-linger`) don't get stopped. output waits
when the dashboard reads slower than the shell writes, so neither side buffers
without bound. if Tetra stops, systemd kills its systemd-run processes, which
hangs up every shell's terminal, and `tetra.service`'s `ExecStopPost=` stops
every `tetra-shell-*.service`, so a shell that ignores `SIGHUP` goes too. if
Tetra crashes and gets restarted, the new run stops every
`tetra-shell-*.service` it didn't start itself.

### access and setup completion

| Op | Params | Result |
| --- | --- | --- |
| `access.get` | | `{access, passkeys_available}` |
| `access.set` | `mode: "domain" \| "ip", hostname, port?, dashboard_upstream?, challenge?: "http-01" \| "dns-01", dns_provider?, dns_credentials?` | `{access, passkeys_available, dashboard_url, dashboard_site: {path, contents, changed}, caddy, dashboard_env}` |
| `setup.complete` | | `{complete: true, dashboard_url, handoff_in_seconds, handoff}` |

`access.set` and `setup.complete` need the setup session or an admin

- `access.set` regenerates the dashboard's Caddy site
  (`/etc/caddy/Caddyfile.d/00-ultramarine-dashboard.caddyfile`), stores
  `/var/lib/tetra/access.json` and reloads Caddy (see [Caddy](#caddy)). the
  site also routes `/public/` to the launcher's public page
- every parameter (including `dns_credentials`) gets checked, and the site,
  the credential files and the dashboard's environment get rendered, before
  anything changes, so a `bad_request` leaves the host how it was. then the
  site is written, then the DNS-01 credentials get replaced or forgotten, then
  `access.json` and the passkey relying party get updated. reloading Caddy and
  updating the dashboard's `ORIGIN` come last. their failures show up in
  `caddy.error` and `dashboard_env.error`, not as a failed request, since the
  new config is already in place. concurrent `access.set` requests run one
  after another
- domain mode (custom domains and Tailscale `*.ts.net` names) uses automatic
  HTTPS and enables passkeys, with the hostname as the RP ID and
  `https://hostname[:port]` as the origin. Caddy gets certs for `*.ts.net`
  names from tailscaled, so those take `http-01` (the default), never
  `dns-01`. to reach the dashboard over Tailscale, set the node's `*.ts.net`
  name (from `remote_access.tailscale_up` or `status`) as the hostname
- while Tailscale is set up (`remote_access.tailscale_up` installed its
  `tailscaled.service` drop-in and `tailscale_disable` hasn't removed it),
  `access.set` refuses to change the port with `conflict` and changes nothing,
  since Tailscale forwards the port that was configured when `tailscale_up`
  ran. run `remote_access.tailscale_disable`, change the port, then
  `remote_access.tailscale_up` again
- IP mode uses `tls internal` and disables passkeys
- `port` defaults to 443. ports 0, 80 (plain HTTP in Caddy), 2019 (Caddy's
  admin endpoint), 6623 (the OOBE's site), 6624 (the OOBE itself) and the port
  of `dashboard_upstream` (3972 by default) are refused with `bad_request`,
  because Caddy listens on every address and would collide with those
  listeners. same goes for a `dashboard_upstream` on 443 when `port` is
  omitted
- `dashboard_upstream` defaults to `127.0.0.1:3972` (`tetra agent-serve
  --dashboard-upstream`). it must be `host:port` and nothing else: an IPv4
  address, a bracketed IPv6 address or a DNS name, and a decimal port, no
  scheme or path (`bad_request` otherwise). its port can't be 0, 80, 2019,
  6623 or 6624 either (`bad_request`), since Caddy or the OOBE listens there
- changing the hostname invalidates passkeys registered under the old one
- `dashboard_url` is `https://hostname[:port]`, IPv6 addresses bracketed
- every `access.set` writes `ORIGIN=<dashboard_url>` to
  `/etc/ultramarine-dashboard/env` (other lines, mode and owner are kept,
  since the file might hold the dashboard's secrets. a new file is root-only
  `0600`) and, if the file changed, restarts
  `ultramarine-dashboard.service` if it's running
  (`systemctl --no-block try-restart`, since the dashboard might be the
  caller). `dashboard_env` reports `{path, origin, changed, error,
  restart_error}`

**certificate challenge.** in domain mode `challenge` defaults to `http-01`.
with `dns-01`, Caddy proves control of the domain through the DNS provider:

- `dns_provider` is one of the caddy-dns modules built into terra-caddy:
  `cloudflare`, `porkbun`, `desec`, `route53`, `hetzner`, `ovh`, `gandi`,
  `linode`, `powerdns`, `rfc2136`, `acmedns`
- `dns_credentials` is an object keyed like the module's Caddy JSON config:

  | Provider | Keys (secret ones in bold) |
  | --- | --- |
  | `cloudflare`, `hetzner`, `linode` | **`api_token`** |
  | `porkbun` | **`api_key`**, **`api_secret_key`** |
  | `desec` | **`token`** |
  | `route53` | `access_key_id`, **`secret_access_key`**, `region` (optional) |
  | `ovh` | `endpoint`, `application_key`, **`application_secret`**, **`consumer_key`** |
  | `gandi` | **`bearer_token`** |
  | `powerdns` | `server_url`, **`api_token`** |
  | `rfc2136` | `server`, `key_name`, `key_alg`, **`key`** |
  | `acmedns` | `server_url`, `subdomain`, `username`, **`password`** |

  unknown or missing keys are `bad_request`. secrets must be one line, and the
  other values can only contain letters, digits and `. - _ : / @ + =`
- `dns_credentials` can be left out to keep the credentials stored for the
  same provider (e.g. when only the port changes)
- `dns-01` is refused in IP mode. `dns_provider` and `dns_credentials` are
  refused with `http-01`, and switching to `http-01` deletes the stored
  credentials

credentials never show up in `access.json`, a Caddyfile, a response or a log.
Tetra seals them in `/var/lib/tetra/secrets/tetra-dns-credentials.cred` and
writes the secret ones to `/etc/caddy/tetra-dns.env` (`root:caddy`, `0640`) as
`TETRA_DNS_<KEY>`. a drop-in, `/etc/systemd/system/caddy.service.d/50-tetra.conf`,
loads that file with `EnvironmentFile=`, and the site refers to the values as
`{env.TETRA_DNS_<KEY>}` runtime placeholders, so even Caddy's adapted config
only holds the placeholder. non-secret settings get written into the site
literally, because not every module expands placeholders in them. when the
environment changes, Caddy gets restarted with `--no-block` (a restart waits
for in-flight requests, and this one might be going through Caddy),
otherwise it gets reloaded. `caddy` reports `{restarted, reloaded, error}`.

**`setup.complete`** requires at least one eligible admin. it writes
`/var/lib/tetra/setup-complete`, which disables the setup code permanently,
removes the published code, and ends every setup session. then it hands over
to the dashboard:

1. `systemctl --no-block start ultramarine-dashboard.service` (the unit
   generated from the dashboard's Quadlet). it doesn't wait for the start,
   which can take minutes when the dashboard's image gets pulled first
2. a transient timer, `tetra-setup-handoff`, runs `tetra setup
   finish-handoff` (with the daemon's `--state-dir` and `--caddy-sites-dir`)
   `handoff_in_seconds` (5) seconds later. that stops and disables
   `ultramarine-server-oobe.service` and `tetra-setup-code.service` (one at a
   time, a unit that isn't installed gets skipped), then removes the OOBE's
   Caddy site and reloads Caddy. when stopping a unit fails, the site stays,
   so the handoff gets retried

the transient timer doesn't survive a reboot, and starting it can fail, so
`tetra agent-serve` also finishes the handoff on startup on a host whose setup
completed but whose OOBE site is still there. failures get logged.

the response comes back before the OOBE is stopped, so it can show a final
screen with `dashboard_url` (`null` if `access.set` was never called).
`handoff` reports `{dashboard_started, dashboard_error, oobe_stop_scheduled,
oobe_error}`, and a failure there doesn't undo setup completion.
`dashboard_started` means the start job was queued. a dashboard that fails
while starting shows up in `systemctl status ultramarine-dashboard`, not here.

### module actions

**`module.dispatch`** `{module, action, payload?}`

runs a module action (see [agent-protocol.md](agent-protocol.md)). the result
is the action's payload. a failed action is `action_failed`, and a full
command queue is `queue_full`. unprivileged actions run as the session's user
through `runuser`, privileged ones (and every action of the setup session) as
root. module actions run one at a time on the host, and a host command that
takes longer than 15 minutes gets killed and the action fails. every
dispatched action that passes authorization gets recorded in the action log.

## authorization

- **admins** (members of `ultramarine-admin` or `wheel`, checked on every
  action) can run everything
- **other users** have `launcher: view` by default (the Services page, i.e.
  the apps shared with them), plus their grants. `manage` implies `view`
- **every signed-in user** can open their own [web shell](#web-shell)
  (`shell.open` in the table is `Authenticated`). the setup session can't
- **the setup session** can only run the module actions the OOBE needs, each
  named individually (list in `src/auth/authz.rs`, `SETUP_ALLOWED`):
  `agent.capabilities`, `settings.set_hostname/set_keymap/set_locale/set_timezone`,
  `users.create/set_password/set_authorized_keys/add_admin`,
  `power.reboot/poweroff`, `network.interfaces/status/scan_wifi/connect_wifi/configure/confirm/pending`,
  `updates.set_policy`, and
  `remote_access.status/tailscale_up/tailscale_disable/cloudflared_set_token/cloudflared_disable`.
  no `services.*`, no raw network config (`network.get_config/set_config`), no
  `reverse_proxy.*` and no `users.update` (it can change group memberships).
  `users.add_admin` is refused once an eligible admin exists.
  `users.set_password`, `users.set_authorized_keys` and `users.add_admin` only
  accept an account the same setup session created with `users.create` (not a
  dry run), and never `root`, so the setup code can't take over an existing
  account like an admin Readymade created, or make root, a service account or
  the installer's user an admin (`SETUP_OWN_ACCOUNTS_ONLY`). of the socket
  operations it can only use `session.info`, `session.logout`,
  `setup.status`, `setup.complete`, `access.get`, `access.set` and
  `module.dispatch` (`Op::setup_allowed`). anything else is `forbidden`
- `capabilities` and `plan` of every module, and `settings.get_system`, are
  open to any signed-in user. the setup session only gets the actions listed
  above (`agent.capabilities` among them), so `settings.get_system` and every
  other `capabilities` or `plan` action are `forbidden` for it
- actions not in the table are admin-only

| Page | `view` | `manage` (grantable) | Administrator only |
| --- | --- | --- | --- |
| `launcher` (default) | `launcher.list/get` | n/a | `launcher.set/remove/public_get/public_set` |
| (any signed-in user) | `shell.open` (`shell.ticket`): the user's own shell | n/a | n/a |
| `system_services` | `services.list/status/logs` (systemd units and their journal, not a default, grant it explicitly) | n/a | start, stop, restart, enable, disable, daemon_reload |
| `apps` | `apps.list/get` (`get` shows secret values and template bodies as `********`), `quadlets.list/validate/list_files`, `recipes.context_inline` | n/a | apps create/update/remove, quadlets read (unit files hold app secrets)/write/delete/install, `recipes.render/context` (read paths as root), `recipes.render_inline` (templates can loop for a really long time) |
| `containers` | `podman.containers/inspect/images/volumes/networks/logs` (as `ultramarine-apps` by default, `inspect` hides environment values) | n/a | podman start/stop/restart/remove, `inspect` with `show_env` |
| `storage` | `storage.list/status/zfs` | n/a | `storage.mount/unmount/configure` |
| `sharing` | `samba.list_shares/get_config`, `nfs.list_exports/get_config` (default config path only) | `samba/nfs.reload` | samba/nfs `set_config` (the files can run commands as root), enable, disable |
| `network` | `network.interfaces/status/dns/routes`, `reverse_proxy.list/render` | `reverse_proxy.write/delete/reload` | `network.get_config/set_config/reload/configure/confirm/pending/scan_wifi/connect_wifi`, `remote_access.*` |
| `virtual_machines` | `virtual_machines.list/status/logs` | n/a | start, stop, restart, create, delete |
| `settings` | `selinux.status/booleans/file_contexts`, `updates.get_policy` | n/a | `settings.set_hostname/set_keymap/set_locale/set_timezone`, `updates.set_policy`, `power.reboot/poweroff`, SELinux changes |
| `users` | `users.list/status/groups` | n/a | create, update, delete, set_password, set_authorized_keys, add_admin |
| `files` | n/a | n/a | `files.read/write` |

some payload fields need more than the action itself (`RESTRICTED_FIELDS`):

- `scope` other than `"apps"` on `apps` and `quadlets` actions (system scope,
  or `"all"` on `apps.list`) needs the `system_services` grant, since system
  scope holds the rootful system services
- payload fields that point an action at arbitrary host paths are admin-only:
  `config_dir` on `reverse_proxy` actions, `base_dir`/`files_base_dir` on
  `quadlets` and `apps` actions, `home` on `users` actions, and `path` on
  `samba` and `nfs` actions, which can only be left out or set to the default
  (`/etc/samba/smb.conf`, `/etc/exports`)
- so is `run_as` on any module's action, unless it's `"user"` or `"apps"` (the
  signed-in user's own view, or that of the `ultramarine-apps` account user
  apps run under). running a read as root shows the host's view (rootful
  containers and their environment, every VM)
- so is `show_env: true` on `podman.inspect`, which would show the apps'
  secrets

otherwise the request is `forbidden`. the setup session and granted users
always get the default directories, remote controllers can set them. stored
grants that aren't grantable anymore (like `files: view` from an earlier
release) get ignored. grants stored under the page's earlier name,
`services`, are read as `system_services`.

managing users, reading or writing files (the files module runs as root on any
path), settings or storage (mounting is root-equivalent), and anything that
manages rootful systemd units, containers or VMs, is never grantable. app
management (`apps.create/update/remove`, `quadlets.write/delete/install`)
stays admin-only even though apps run rootless under `ultramarine-apps` by
default now: its payloads can read recipes from host paths and relabel paths
as root (`selinux`), system scope is still rootful, and every app shares the
one account, so one app's units could read another's secrets.

remote controllers (the outbound mTLS connection) are authorized as a
`RemoteController` principal that can run everything. each of their actions
gets recorded with `origin: "remote"`.

## first-boot setup code

- until `/var/lib/tetra/setup-complete` exists, the server is in setup mode,
  even if an admin already exists (e.g. one created by Readymade)
- `tetra-setup-code.service` runs `tetra setup code --publish` at boot. it
  generates the code once (`XXXX-XXXX`, sealed in
  `/var/lib/tetra/auth/setup-code.json`) and writes it to
  `/run/tetra/setup-code` (root-only, for the console screen) and
  `/run/issue.d/50-tetra-setup.issue` (getty login banner, mode `0600`, read
  by agetty as root). the banner lists `https://\4:6623` and
  `https://[\6]:6623`, using agetty's IPv4/IPv6 issue escapes, so use whichever
  address family your network has. these escapes pick a configured interface
  and fall back to hostname resolution
  ([agetty(8)](https://man7.org/linux/man-pages/man8/agetty.8.html)). it's
  never shown over SSH
- the code stays the same across reboots until setup completes or the
  wrong-code limit replaces it. Tetra republishes a replaced code itself
- `sudo tetra setup code` prints the current code (and, like `--publish`,
  writes it to the console, so the printed code is always the one shown).
  publishing only creates the files. `/run/tetra` keeps the socket unit's
  `0755` mode so the OOBE can reach the socket
- `sudo tetra setup code` prints the code and, once Caddy has created its
  internal CA, a second line `CA SHA-256 AA:BB:…` with the fingerprint of the
  CA's root cert, which the console screen shows so people can check the cert
  warning the OOBE gets. `--json` prints
  `{"code": ..., "ca_fingerprint": ... | null}` instead. Caddy creates the CA
  the first time it serves the OOBE's site, so right after first boot the
  fingerprint might still be `null`
- publishing also writes the OOBE's Caddy site (see [Caddy](#caddy)), which is
  why `tetra-setup-code.service` runs before `caddy.service`. once setup has
  completed it leaves the site alone, only the handoff removes it
- `sudo tetra setup complete` finishes setup from the console, with the same
  check as `setup.complete` (an eligible admin must exist), then starts the
  dashboard (`--no-block`) and stops the OOBE right away. use it on upgraded
  hosts and dev machines that never had an OOBE run
- the console commands (`tetra setup code`, `complete`, `finish-handoff`) take
  the same `--state-dir` (`TETRA_STATE_DIR`) and `--caddy-sites-dir`
  (`TETRA_CADDY_SITES_DIR`) as `tetra agent-serve`. set them the same way when
  the daemon uses other directories

## Caddy

Tetra writes its sites to `/etc/caddy/Caddyfile.d/*.caddyfile`. terra-caddy's
default `/etc/caddy/Caddyfile` already ends with
`import Caddyfile.d/*.caddyfile`, so no extra import line needed. a server
config package that ships its own Caddyfile has to keep that line. files in
that directory that Tetra didn't write never get touched.

| File | Written by |
| --- | --- |
| `00-ultramarine-dashboard.caddyfile` | `access.set` |
| `00-ultramarine-setup.caddyfile` | `tetra setup code` while setup is incomplete, removed by the handoff |
| `<domain>.caddyfile` | `reverse_proxy.write` |

released versions up to 0.2.3 wrote `reverse_proxy` sites to
`/etc/caddy/tetra-sites/<domain>.caddy`. when `tetra agent-serve` starts it
moves the ones Tetra wrote (starting with `# Managed by Tetra reverse_proxy`)
to `/etc/caddy/Caddyfile.d/<domain>.caddyfile` and reloads Caddy, leaving
other files, and any whose new name is already taken, where they are. an
`import` of the old directory in a Caddyfile can be removed after that. they
go to `/etc/caddy/Caddyfile.d`, where `reverse_proxy` keeps its sites, even
when `--caddy-sites-dir` names another directory (that option only moves the
dashboard's and the OOBE's sites).

the OOBE's site serves port 6623 on every address, IPv4 and IPv6, with a cert
from Caddy's internal CA, and proxies to the OOBE on `127.0.0.1:6624`:

```caddyfile
https://:6623 {
	tls internal {
		on_demand
	}
	reverse_proxy 127.0.0.1:6624
}
```

the site has no hostname (browsers might use any of the server's addresses),
so certs get issued on demand. Caddy allows that without an `ask` endpoint
because only the internal CA issues them. it doesn't `bind` explicitly:
Caddy's default wildcard listener covers IPv4 and IPv6 and still works on
hosts with IPv6 disabled.

this is an accepted setup-only risk: any client that reaches port 6623 can
make Caddy issue and store an internal cert for whatever SNI name it sends,
without limit. an `ask` endpoint or `permission` module would need the global
options of the main Caddyfile, which Tetra doesn't own, and the server's
addresses aren't known when the site gets written at boot (DHCP, or Wi-Fi
joined during setup), so they can't be listed instead. the cost is disk and
CPU, not impersonation: the certs and keys stay inside Caddy, which only
serves them on this port, no public CA is involved, and the site gets removed
when setup completes.

Caddy's admin API listens on `localhost:2019` by default, where any local user
can read and replace the running config (including asking it to expand
`{env.*}` placeholders, which is about as bad as it sounds). the server config
package should move it to a Unix socket in a directory only root and `caddy`
can reach (the `admin` global option in `/etc/caddy/Caddyfile`).

## credentials for other services

the Cloudflare Tunnel token and DNS-01 credentials are sealed with
`systemd-creds` (TPM2 when available, no PCR binding) under their credential
name in `/var/lib/tetra/secrets/<name>.cred`. each file is a normal encrypted
systemd credential. the Tailscale auth key isn't stored at all:

- `remote_access.tailscale_up {auth_key, serve?: true, funnel?: false}` writes
  the key to a new file of the call's own in `/run/tetra`
  (`tailscale-auth-key-<pid>-<random>`, created exclusively, root-only `0600`)
  for `tailscale up --auth-key=file:<path>` and deletes it right after,
  whether or not that worked. Tetra keeps no copy (tailscaled keeps its own
  node key). it then forwards Caddy's HTTPS port (the access port, 443 by
  default) as raw TCP: on the tailnet with `tailscale serve --bg
  --tcp=<port> tcp://127.0.0.1:<port>` (the default), or on the internet with
  `tailscale funnel` instead, only when `funnel: true` is sent (Funnel allows
  ports 443, 8443 and 10000). Caddy terminates TLS, so the dashboard, apps,
  the public page and forward-auth work like on the LAN once `access.set` uses
  the node's `*.ts.net` name, which the response returns as `hostname`. Caddy
  gets that name's cert from tailscaled, which
  `/etc/systemd/system/tailscaled.service.d/50-tetra.conf`
  (`TS_PERMIT_CERT_UID=caddy`) allows. tailscaled gets restarted once when
  that drop-in is first installed. the port is read from `access.json` when
  `tailscale_up` runs (dry runs too), and an unreadable file is an error, not
  port 443. if a step fails, the call undoes what it set up (the drop-in if it
  installed it, and tailscaled unless it was enabled or running before) and
  returns the error. connections forwarded by Tailscale reach Caddy from
  `127.0.0.1`, see [Clients forwarded by Tailscale](#clients-forwarded-by-tailscale)
- `remote_access.cloudflared_set_token {token}` installs
  `/etc/systemd/system/cloudflared.service.d/50-tetra.conf`, which loads the
  sealed token with `LoadCredentialEncrypted=` and points cloudflared's
  `TUNNEL_TOKEN_FILE` at it, then enables and restarts `cloudflared.service`
- `remote_access.tailscale_disable` resets `tailscale serve`, stops and
  disables tailscaled, and deletes Tetra's drop-in. `cloudflared_disable`
  stops and disables cloudflared and deletes its drop-in and the sealed token.
  both clean up even when `systemctl disable --now` fails (e.g. when the
  service isn't installed), and the failure gets listed in `commands`
- `remote_access.status` returns
  `{tailscale: {enabled, serve, funnel, hostname?}, cloudflared: {enabled}}`.
  `tailscaled.service` and `cloudflared.service` ship disabled

credentials never get passed as command-line arguments, so they can't leak
through error messages, the action log or `ps`.

### clients forwarded by Tailscale

`tailscale serve` and `tailscale funnel` forward raw TCP from tailscaled to
Caddy on `127.0.0.1`, without the PROXY protocol (that would need a listener
wrapper in terra-caddy's main Caddyfile). so every tailnet and Funnel client
reaches Caddy, and through it the dashboard, as `127.0.0.1`. this is accepted,
and it means:

- Caddy's logs and the `remote_addr` the dashboard passes to Tetra show
  `127.0.0.1`, and so do `PAM_RHOST` on `auth.password` and the action log
- all of these clients share one per-address bucket. with Funnel that's
  everyone on the internet: together they get the 16 pending passkey
  ceremonies one address can have, so on a busy Funnel one visitor's new
  ceremony can replace another's pending one (the shared limit of 4096 doesn't
  change). anything else that limits by address treats them as one client
- the setup-code throttle isn't affected: the OOBE's port (6623) is never
  forwarded by Tailscale (`access.set` refuses it as the dashboard's port)

## stored state

all under `/var/lib/tetra` (`0700`, files `0600`, root only):

| Path | Contents |
| --- | --- |
| `auth/store-key.cred` | 32-byte store key sealed with `systemd-creds` (TPM2 + host key when a TPM exists, no PCR binding) |
| `auth/users/<uid>.json` | TOTP secret (encrypted with the store key), recovery code hashes, passkeys, session epoch |
| `auth/grants.json` | grants per UID |
| `auth/sessions.json` | session token hashes |
| `auth/setup-code.json` | encrypted setup code and wrong-attempt state |
| `faillock/` | `pam_faillock` tally, only for dashboard password logins |
| `access.json` | access mode, hostname, port, dashboard upstream, cert challenge and DNS provider (no credentials) |
| `launcher.json` | launcher entries and the public page setting |
| `secrets/<name>.cred` | credentials for other services, each sealed with `systemd-creds` ([details](#credentials-for-other-services)) |
| `updates.json` | update policy (`automatic` or `notify`) |
| `setup-complete` | setup completion marker |
| `audit/actions.jsonl` | action log (rotated at 4 MiB) |

the public page is the one launcher file outside this directory:
`/var/lib/tetra-public/index.html` (`0644`, directory `0755`), so Caddy can
read it. it only holds what the page shows.

every file carries `schema` and `compat` versions. a Tetra build refuses a
file whose `compat` is newer than it understands, and keeps unknown fields
when it rewrites a file, so rolling back one release keeps working. values a
newer release added to a stored list (a permission page or level, a session's
client, kind or method, a launcher visibility, source or route kind) are kept
as-is and grant nothing: unknown grants get ignored, unknown sessions aren't
accepted (and get dropped once their `expires_at` passes), entries with an
unknown visibility only show to admins, and unknown sources or route kinds
open the stored URL. an `access.json` with an unknown mode reads as no access
config until `access.set` replaces it. action log lines that can't be read get
left out of `admin.actions`.

## console recovery

```sh
sudo tetra auth reset-2fa alice            # TOTP and recovery codes
sudo tetra auth reset-2fa alice --passkeys # also passkeys
```

both log the user out everywhere. they don't need the store key, so they also
recover users whose TOTP secrets can't be decrypted anymore (e.g. after
clearing the TPM).

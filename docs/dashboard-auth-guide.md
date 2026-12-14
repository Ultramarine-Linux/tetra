# dashboard guide: login and authorization through Tetra

how the dashboard (and the OOBE) should use Tetra for login, sessions and
permissions. the full API reference is [auth-protocol.md](auth-protocol.md)

the rule: **the dashboard never decides who someone is or what they can do.**
it relays credentials to Tetra, stores the token Tetra hands back, and sends
that token with every request. Tetra rejects anything the user isn't allowed
to do, so hiding UI is a convenience, not a security boundary.

## 1. running the dashboard so Tetra recognizes it

- run the dashboard as a rootful system Quadlet with no user namespace, so its
  processes keep the host UID of the `ultramarine-dashboard` account (pass that
  UID numerically, since names in `User=` resolve inside the image)
- bind-mount the socket into the container
  (`Volume=/run/tetra/tetra.sock:/run/tetra/tetra.sock`) and add the `tetra`
  group (it owns the socket) by its fixed GID: `GroupAdd=241`

- the OOBE service runs with `User=ultramarine-oobe` and
  `SupplementaryGroups=tetra`
- Tetra identifies the client from the socket's peer credentials. a connection
  from any other UID gets refused

## 2. one connection, many users

keep one WebSocket connection (or a small pool) to the socket in the SvelteKit
server (Node's `ws`, `ws+unix:///run/tetra/tetra.sock`). requests carry their
own token, so one connection serves every browser session. requests run
concurrently, so match responses by `id`, not by order.

```ts
// Sketch, server-side only.
const pending = new Map<string, (r: Response) => void>();
socket.on("message", (data) => {
  const frame = JSON.parse(data.toString());
  if (frame.type === "hello") { hello = frame; return; }
  if (frame.type === "response") pending.get(frame.id)?.(frame), pending.delete(frame.id);
});

function call(op: string, params: unknown, token?: string): Promise<Response> {
  const id = crypto.randomUUID();
  socket.send(JSON.stringify({ type: "request", id, token, op, params }));
  return new Promise((resolve) => pending.set(id, resolve));
}
```

never expose the Tetra connection or tokens to browser JavaScript. the browser
only gets an opaque cookie

## 3. storing the token

- after a successful login, put the Tetra token in an `HttpOnly`, `Secure`,
  `SameSite=Strict` cookie, or keep it in a server-side session keyed by a
  random cookie
- don't cache the user's identity or permissions longer than one page load.
  call `session.info` when you need them (Tetra re-checks the account and admin
  status on every request anyway)
- on `unauthenticated`, clear the cookie and send the user to the login page.
  this happens on expiry (1 hour idle, 12 hours total), logout, revocation, a
  second-factor reset from the console, when the account gets locked, when an
  admin sets its password or deletes it (`users.set_password`,
  `users.delete`), or when the user's 33rd session pushes out the least
  recently used one (32 sessions per user)
- on logout, call `session.logout` before clearing the cookie

## 4. password login

```text
browser ──username/password──▶ dashboard ──auth.password──▶ Tetra
```

1. call `auth.password {username, password, remote_addr}`. set `remote_addr`
   to the browser's address from Caddy's `X-Forwarded-For`
2. if `status` is `authenticated`, store `token` and you're done
3. if `status` is `second_factor_required`, keep `pending` server-side (with
   the login form state) and ask for a code. then call
   `auth.second_factor {pending, code}`, or `{pending, recovery_code}` if the
   user picked "use a recovery code"
4. show one generic message for `invalid_credentials`. Tetra deliberately
   doesn't say whether the user exists, the password was wrong or the account
   is locked. for `password_expired`, tell the user to change the password on
   the console or over SSH
5. if the pending login expires (5 minutes) or the user gets the code wrong 5
   times, the answer is `invalid_credentials`, so restart at the password step.
   after 10 wrong TOTP codes in a row for the account (across logins), Tetra
   answers `rate_limited` with `retry_after` and keeps the pending login. show
   the wait, let the user retry on the same form, and offer the recovery-code
   option (that one keeps working)

don't add your own rate limiting that leaks account state. `pam_faillock` in
Tetra's PAM stack handles lockout. it keeps a dashboard-only tally, so a
lockout here doesn't affect console or SSH logins, and it doesn't block
passkey logins (a locked-out user with a passkey can still sign in with it).

## 5. passkeys

check `hello.passkeys_available` (or `account.status`) before showing passkey
UI. in IP mode every passkey operation returns `passkeys_unavailable`, so show
"passkeys need a domain name" instead.

the browser runs the ceremony and Tetra creates and checks the challenge. the
dashboard just relays JSON. binary fields (`challenge`, `user.id`, credential
ids) are base64url strings in Tetra's JSON, so decode them before calling
`navigator.credentials` and encode the results back. a helper like
`@github/webauthn-json` or SimpleWebAuthn's browser `startRegistration` /
`startAuthentication` does this for you.

**login with autofill (primary)**

passkeys are registered as discoverable credentials, so the login page doesn't
need a username first:

1. when the login page loads, call
   `auth.passkey_begin {conditional: true, remote_addr}` →
   `{ceremony, options}`. set `remote_addr` like you do for `auth.password`
   (pending ceremonies are limited per address). only send the address Caddy
   saw (the last `X-Forwarded-For` entry Caddy appended), never a value the
   browser can pick, or one client can spread its ceremonies over made-up
   addresses
2. browser: give the username field `autocomplete="username webauthn"` and
   call `navigator.credentials.get(options)` (with `mediation:
   "conditional"`, which `options` carries) without awaiting it before the
   form is usable. the browser offers the user's passkeys in the username
   autofill
3. when it resolves, `auth.passkey_finish {ceremony, credential, remote_addr}`
   → the `authenticated` result. a passkey alone is a full login, no TOTP
   prompt
4. a "Sign in with a passkey" button can do the same without `conditional`
   (modal browser prompt). if the user submits the password form instead,
   abort the pending `navigator.credentials.get` call. begin a new ceremony
   when the old one expires (5 minutes) or gets used

**login with a username (fallback)**

some security keys can't store discoverable credentials and only work when
Tetra lists them. offer this after a username is entered, e.g. as "Use a
security key":

1. `auth.passkey_begin {username, remote_addr}` → `{ceremony, options}`
2. browser: `navigator.credentials.get(options)` (modal, no autofill)
3. `auth.passkey_finish` like above

for a username without passkeys Tetra returns a decoy and the browser finds no
matching key. show the same "no passkey found" message and offer the password
form.

**registration** (logged-in user, e.g. under account settings)

adding or removing a passkey, and starting TOTP enrollment, needs a login from
the last 10 minutes. on `reauth_required`, send the user through the login
form again (same username), then retry the step with the new token.

1. `account.passkey_register_begin {name}` → `{ceremony, options}`. the options
   ask for a discoverable credential (`residentKey: "preferred"`), pass them
   through unchanged
2. browser: `navigator.credentials.create(options)`
3. `account.passkey_register_finish {ceremony, credential}`

keep the `ceremony` id server-side with the browser session. it's single-use
and expires after 5 minutes.

## 6. TOTP enrollment

1. `account.totp_begin` → `{enrollment, secret, otpauth_uri}`. render
   `otpauth_uri` as a QR code in the dashboard (Tetra doesn't render images)
   and show `secret` for manual entry
2. ask for the first code, then call `account.totp_confirm {enrollment, code}`
3. show the 10 `recovery_codes` once, with a "download" and an "I saved them"
   step. Tetra only stores hashes and can't show them again

use `account.totp_disable {code}` and `account.recovery_regenerate {code}` for
the settings page. both need a current code. if a user loses everything, an
admin runs `sudo tetra auth reset-2fa <user>` on the console.

## 7. permissions in the UI

- `session.info` returns `permissions`:
  - `{"all": true}` for admins
  - `{"launcher": "view", "network": "manage", …}` for everyone else.
    `launcher: view` is the default every user has and backs the Services page
    (section 8). systemd units and their logs are the separate
    `system_services` page, which users only get if an admin granted it
- show a page when the user has at least `view` on it, and enable mutating
  controls with `manage`
- some actions are admin-only no matter the grants, see the table in
  [auth-protocol.md](auth-protocol.md#authorization)
- always handle `forbidden` from `module.dispatch`, since the table can change
  and admin status gets re-checked on every action

the grant editor (admins only):

1. `authz.catalog` lists the pages, their display `label` and which levels
   each can be granted. only offer those
2. `admin.grants_get {uid}` shows a user's grants and effective permissions
3. `admin.grants_set {uid, grants: {"storage": "view", "network": null}}`
   changes them. `null` removes a grant. changes apply on the user's next
   request

other admin tools: `session.list {uid}`, `admin.sessions_revoke {uid}` (log a
user out everywhere) and `admin.actions {origin: "remote"}` (remote action
log). the action log also records grant changes, session revocations,
`access.set`, `setup.complete` and launcher changes, next to module actions.

## 8. the Services page (launcher)

the landing page for every user is the list of apps they can open. build it
from `launcher.list` with the user's token, never from `services.*` (those are
systemd units, and non-admins normally can't call them).

- `launcher.list` → `{entries: [{id, name, icon, url}]}`. Tetra already
  filtered the list for this user, so show all of it. `icon` is `null`, an
  icon name or a `data:image/…` URL. treat every field as untrusted text when
  rendering, and open `url` as a plain link
- `launcher.get {id}` → `{entry}` for the edit form or a deep link. an entry
  the user can't see is `not_found`, same as a deleted one
- admins also get `visibility`, `public` and `source` on each entry. only show
  them the editor and save with
  `launcher.set {id?, entry: {name, icon, url, visibility, public}}` (no `id`
  adds an entry) and `launcher.remove {id}`. `bad_request` carries a message
  you can show next to the form
- the public page is a separate admin setting: `launcher.public_get` and
  `launcher.public_set {enabled}`. when it's on, everyone (logged in or not)
  can see the names, icons and URLs of entries marked `public` at
  `https://<dashboard>/public/`. say so next to the switch and the per-entry
  checkbox

**letting users into apps.** when the OIDC provider is about to issue or
refresh tokens for an app, or a Caddy `forward_auth` request hits the
dashboard, ask Tetra with `launcher.can_access {uid, id}` → `{allowed}` and
refuse unless `allowed` is `true`. `id` is the app's launcher entry (keep the
mapping from OIDC client or host to entry id in the dashboard). this operation
takes no token, so it also works for token refreshes when the user has no
dashboard session. pass the UID Tetra reported for the user at login
(`session.info`), never one taken from the request. it applies the same rules
as the list, so a user can get into exactly the apps they can see.

## 9. running module actions

send `module.dispatch {module, action, payload}` with the user's token. keep
the existing `dry_run` preview flow from [agent-protocol.md](agent-protocol.md).
the result is the action's payload. a failed action returns `action_failed`
with the module's error text, and a full queue returns `queue_full` (retry with
backoff). module actions run one at a time, so a slow one (like an image pull
in `systemctl start`) holds up the rest. host commands get killed after 15
minutes.

some payload fields are admin-only (`base_dir`, `files_base_dir`,
`config_dir`, `users.home`, and a non-default `path` on `samba`/`nfs`). a user
who sends one gets `forbidden`, so leave them out of forms for everyone else.
`apps.get` shows secret parameter values as `"********"`, and sending that
value back in `apps.update` keeps the stored secret.

## 10. Web shell

the terminal page gives a signed-in user a shell on the host, as themselves.
the dashboard doesn't start it and must not try to, since it runs in a
container with no access to host processes. Tetra opens the PTY and runs the
user's login shell, and the dashboard just pipes bytes between the browser's
WebSocket and a second connection to Tetra's socket. nothing else listens
([protocol details](auth-protocol.md#web-shell)).

```text
browser (xterm.js) ⇄ dashboard WebSocket ⇄ dashboard server ⇄ /run/tetra/tetra.sock ⇄ Tetra ⇄ PTY ⇄ shell
```

1. when the user opens the terminal page, call `shell.ticket` with their token
   on your normal connection. the ticket is for that user only, works once, and
   expires after 30 seconds, so ask for it right before step 2 and never send
   it to the browser

   ```json
   { "type": "request", "id": "t1", "token": "tts_…", "op": "shell.ticket" }
   { "type": "response", "id": "t1", "ok": true,
     "result": { "ticket": "…", "expires_at": 1750000030 } }
   ```
2. open a **new** WebSocket to the same socket
   (`ws+unix:///run/tetra/tetra.sock`), one per terminal, wait for `hello`,
   and send `shell.open` as its first request:

   ```ts
   const shell = new WebSocket("ws+unix:///run/tetra/tetra.sock");
   shell.binaryType = "nodebuffer";
   shell.once("message", () => { // hello
     shell.send(JSON.stringify({
       type: "request", id: crypto.randomUUID(), op: "shell.open",
       params: { ticket, cols: term.cols, rows: term.rows },
     }));
   });
   ```

3. the next message is the `response`. if `ok` is `false`, Tetra closes the
   connection:

   | error code | what to do |
   | --- | --- |
   | `invalid_credentials` | ticket expired or already used, get a new one and try once more |
   | `unauthenticated` | the session ended, send the user to the login page |
   | `limit_reached` | say they have too many terminals open (4 per user, 16 on the server) |
   | `bad_request`, `forbidden`, `wrong_client`, `internal` | show the message |

   if `ok` is `true`, the connection is now the terminal:
   - browser → dashboard → Tetra: send what xterm.js gives you (`onData`,
     encoded as UTF-8, `onBinary` as is) as **binary** messages, max 1 MiB
     each (split bigger pastes, since a bigger message ends the shell with
     `protocol_error`). send `{"type": "resize", "cols": …, "rows": …}` as a
     **text** message when the terminal size changes (xterm.js `onResize`)
   - Tetra → dashboard → browser: write **binary** messages to the terminal
     unchanged. a **text** message is `{"type": "exit", "status", "reason"}`,
     sent once, right before Tetra closes the connection. `status` is `null`
     unless the shell exited by itself with a status. show:

     | `reason` | message |
     | --- | --- |
     | `exited` | "session ended" (with `status`) |
     | `session_ended` | "you were logged out" (logout, revocation, expiry, locked account) |
     | `idle_timeout` | "closed after 30 minutes without input" (any input counts, output doesn't) |
     | `max_lifetime` | "closed after 4 hours" |
     | `protocol_error` | "the terminal sent too much at once" |
4. pipe both ways without buffering more than a few messages. when the
   browser is slow, stop reading from Tetra (back-pressure keeps the shell
   waiting instead of filling memory). when the browser's WebSocket closes,
   close the Tetra connection, which ends the shell. also close it when the
   user's dashboard session ends (Tetra ends the shell by itself within 5
   seconds of a logout, revocation or expiry too)

never reuse a shell connection for requests, and never send `shell.open` on
the shared request connection (`bad_request`). the `result` of `shell.open`
has the shell's `uid`, `username` and transient `unit`, plus its
`idle_timeout` and `max_lifetime` in seconds, for display. any input (binary
message or valid `resize`) resets the idle timer and keeps the user's session
from expiring for inactivity, including stuff xterm.js sends by itself like
mouse and focus reports. never send input the user didn't cause (keep-alives),
or idle shells never end before `max_lifetime`. opening and closing shells
gets recorded in the action log (module `shell`). every signed-in user can
open a shell, the setup session and the OOBE can't.

## 11. OOBE flow

the OOBE runs unprivileged as `ultramarine-oobe` on `127.0.0.1:6624`. Tetra
puts it behind Caddy on port 6623 of every address (IPv4 and IPv6) with a cert
from Caddy's internal CA, so browsers show a cert warning. the console shows
the CA's SHA-256 fingerprint (`tetra setup code`) next to the setup code so
people can compare it. every host change goes through Tetra with the setup
session.

1. connect as `ultramarine-oobe`. `hello.setup_required` tells you whether
   setup is still open
2. ask the user for the setup code shown on the server's console and call
   `setup.redeem {code, remote_addr}`, with the browser's address as Caddy
   reported it (the last `X-Forwarded-For` entry). handle `rate_limited` by
   showing `retry_after`: one address gets slowed down after 3 wrong codes, and
   all addresses after 3 wrong codes total
3. with the setup token, through `module.dispatch`:
   - keyboard, language and time zone: `settings.set_keymap {layout, variant?}`,
     `settings.set_locale {locale}`, `settings.set_timezone {timezone}`
   - if `admin_exists` is `false`, create the first admin: `users.create
     {name}`, `users.set_password {name, password_hash}`, then
     `users.add_admin {name}` (adds `ultramarine-admin`, refused once an admin
     exists). optionally `users.set_authorized_keys {name, keys}` to install
     SSH keys. the setup session can only set the password and keys of accounts
     it created itself, can only make those admins (never `root`, an existing
     admin or any other existing account), and can't pass `home` to
     `users.create`
   - hostname (`settings.set_hostname`) and network: `network.interfaces` and
     `network.status` to show the current state. for Wi-Fi,
     `network.scan_wifi {interface}` and `network.connect_wifi {interface,
     ssid, security: {type: "open" | "wpa-personal" | "wpa-enterprise", ...}}`
     (it fails and leaves the old network in place if the network doesn't come
     up). for Ethernet, `network.configure` (optionally with
     `wired_8021x: {eap, identity, password?, ca_cert?, client_cert?,
     private_key?, private_key_password?, domain_suffix_match?, phase2?}`,
     certs and keys as PEM contents or paths, Wi-Fi Enterprise takes the same
     fields) and `network.confirm` once the new settings work. a change often
     drops the OOBE's connection. after reconnecting, `network.pending` returns
     the change still waiting on confirmation (with its `confirmation_token`),
     if any, even after a Tetra restart. an unconfirmed change gets rolled back
     after 60 seconds by NetworkManager itself (a checkpoint), so the old
     network comes back even if Tetra restarted in the meantime. the `keyfile`
     in the response has 802.1X passwords redacted
   - updates: `updates.set_policy {policy: "automatic" | "notify"}`. Tetra
     knows whether the host is bootc or package-based and picks the timer
   - remote access, if wanted: `remote_access.tailscale_up {auth_key, serve,
     funnel}` (serve defaults to `true`, funnel to `false`. it returns the
     node's `*.ts.net` `hostname`, which goes to `access.set` so the dashboard
     works over the tailnet) and `remote_access.cloudflared_set_token {token}`.
     Tetra seals the tunnel token and doesn't keep the Tailscale auth key at
     all (tailscaled keeps its own node key), so drop both from the OOBE's
     memory and state once sent. `remote_access.status` shows what's on.
     Tailscale forwards the dashboard's port as it is when `tailscale_up` runs
     (443 unless `access.set` set another), and while Tailscale is set up
     `access.set` refuses to change the port (`conflict`) until
     `remote_access.tailscale_disable`. so for a port other than 443, pass it
     to `access.set` before `tailscale_up`, and keep it when setting the
     `*.ts.net` hostname
   - `power.reboot` and `power.poweroff` answer first and act 3 seconds later
4. set the access mode with `access.set {mode, hostname, port?}` (`port` can't
   be 0, 80, 2019, 6623, 6624 or the dashboard's own port, 3972 by default).
   in domain mode add `challenge: "http-01"`, or `challenge: "dns-01"` with
   `dns_provider` and `dns_credentials` (keys as in the caddy-dns module's
   config). Refused ports and the credential keys per provider are listed in
   [auth-protocol.md](auth-protocol.md#access-and-setup-completion).
   Tetra writes the dashboard's Caddy site, hands DNS credentials to Caddy
   without writing them into any Caddyfile, writes the dashboard's `ORIGIN`
   and returns `dashboard_url`. a `bad_request` (e.g. credentials that don't
   match the provider) changes nothing. a failed Caddy reload or `ORIGIN`
   update shows up in `caddy.error` or `dashboard_env.error` of a successful
   result, so check those
5. call `setup.complete`. it fails with `setup_incomplete` until an eligible
   admin exists. on success the setup code stops working, setup sessions end,
   the console stops showing the code, and Tetra starts the dashboard without
   waiting for it (its first start might pull the image and take minutes).
   the result is `{complete, dashboard_url, handoff_in_seconds, handoff}`.
   show a final screen pointing at `dashboard_url`, since Tetra stops and
   disables the OOBE (and removes its Caddy site) after `handoff_in_seconds`,
   and tell the user the dashboard might need a sec to come up

the setup session is limited to these actions and to the operations
`session.info`, `session.logout`, `setup.status`, `setup.complete`,
`access.get`, `access.set` and `module.dispatch`. anything else returns
`forbidden`, including `services.*`, `network.set_config` and `users.update`.
to support another OOBE step, add its actions one by one to `SETUP_ALLOWED` in
`src/auth/authz.rs`.

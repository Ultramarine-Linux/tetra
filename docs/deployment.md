# deploying Kermo

## systemd units and PAM

`../systemd/kermo.socket` creates `/run/kermo/kermo.sock` as `root:kermo`, mode
`0660`, and socket-activates `../systemd/kermo.service`, which runs
`agent-serve` and keeps identity under `/var/lib/kermo/identity` and login
state under `/var/lib/kermo` (root only). the service doesn't bind any TCP
port. without systemd, `agent-serve` binds `--socket` (default
`/run/kermo/kermo.sock`) itself with the same mode. only the
`ultramarine-dashboard` and `ultramarine-oobe` accounts can connect
(`--dashboard-user`/`--oobe-user`)

`systemd/kermo-setup-code.service` shows the first-boot setup code on the
console until setup completes. `pam/ultramarine-dashboard` is the PAM service
for dashboard passwords and `pam/kermo-shell` is the one web shells run under
(`agent-serve --shell-pam-service`). both go in `/etc/pam.d`

## the `kermo` group

`../systemd/kermo.sysusers.conf` creates the `kermo` group with the fixed GID
**241**, from Fedora's system range (201–999), outside the 0–200 range the
`setup` package reserves. the dashboard's rootful container has to keep the
host UID of `ultramarine-dashboard` and get the group by number. in its
Quadlet: `Volume=/run/kermo/kermo.sock:/run/kermo/kermo.sock` and
`GroupAdd=241`. the OOBE service uses `SupplementaryGroups=kermo`

`systemd-sysusers` doesn't change existing groups and falls back to a dynamic
GID if 241 is taken, so a host can end up with a different GID. `agent-serve`
logs a warning when that happens. fix it with `groupmod -g 241 kermo`

## the apps account

user apps run rootless under one system account, `ultramarine-apps`, which
`../systemd/kermo.sysusers.conf` also creates with the fixed UID and GID **242**
and the home `/var/lib/ultramarine-apps`. it can't log in (no password,
`nologin` shell), and Kermo refuses it as a dashboard user

- install `../systemd/kermo.sysusers.conf` as `/usr/lib/sysusers.d/kermo.conf`
  and `../systemd/kermo.tmpfiles.conf` as `/usr/lib/tmpfiles.d/kermo.conf`
  (`%sysusers_create_compat` and `%tmpfiles_create` in the spec, bootc images
  apply both at boot). `systemd-sysusers` only records the home, so the
  tmpfiles snippet creates it (`0700`, owned by the account)
- **linger.** the tmpfiles snippet also creates
  `/var/lib/systemd/linger/ultramarine-apps`, so logind starts the account's
  user manager at boot and app services run without anyone logging in. Kermo
  runs `loginctl enable-linger` itself if the flag is missing
- **subordinate IDs.** `systemd-sysusers` doesn't allocate `/etc/subuid` and
  `/etc/subgid` ranges, and rootless Podman needs them. Kermo adds them on the
  first `apps.create`/`update` that converges: the first free 65536 IDs from
  524288 (Fedora's `SUB_UID_MIN`/`SUB_UID_COUNT`), via `usermod
  --add-subuids FIRST-LAST --add-subgids FIRST-LAST ultramarine-apps`,
  skipped when the account (by name or UID) already has a range. doing this
  at runtime instead of in a scriptlet keeps it right on bootc, where `/etc`
  is per machine and the account only exists after first boot
- **SELinux.** a home under `/var/lib` doesn't get any of the `HOME_DIR` rules
  that label rootless storage in `/home`, so Kermo adds `semanage fcontext -a
  -e /var/lib/containers/storage
  /var/lib/ultramarine-apps/.local/share/containers/storage` unless
  `file_contexts.subs` already has it, then creates the storage and relabels
  it with `restorecon -R` once (recorded in
  `/var/lib/kermo/apps-storage-labels`). images can apply the same rule at
  build time instead
- `agent-serve` logs a warning when the account is missing or its UID/GID
  isn't 242. `usermod -u 242 -g 242` fixes it, and then files in the home
  need to be re-owned

apps installed by older releases are system-scope (rootful) and keep working
with `"scope": "system"`. Kermo doesn't migrate them. see the `apps` section
of [agent-protocol.md](agent-protocol.md)

## remote control

remote control ships disabled. `agent-serve` only connects out while
`remote.enabled` is `true` in `/etc/kermo/kermo.json` (override with
`--config` or `KERMO_CONFIG`). a missing, unreadable or invalid file means
remote control is off

after `kermo enroll`, the gate is all the config needs, since the host id,
control-plane URL and mTLS material come from the enrollment:

```json
{ "remote": { "enabled": true } }
```

`remote.host_id` and `remote.transport` override the enrollment when they're
set. [`examples/kermo.json`](../examples/kermo.json) has the full shape

Kermo re-reads the file on `SIGHUP` (`systemctl reload kermo.service`).
turning remote control on starts the mTLS session, turning it off drops any
live session right away, and a reload that leaves `remote` alone keeps the
current session

`agent-connect` runs the same outbound session by itself. it uses the
enrollment by default, with `--config` (a transport file) and `--host-id` as
overrides. it obeys the same gate and drops the session when a reload turns it
off or finds the enrollment gone:

```sh
cargo run -- agent-connect --runtime-config examples/kermo.json
cargo run -- agent-connect --config examples/transport.json --host-id myhost \
  --runtime-config examples/kermo.json
```

remote commands run with full rights, always as root, and get recorded as
remote actions. commands aren't signed on either production transport

## host enrollment

the host dials the controller over WSS and authenticates with an mTLS client
cert. nothing listens on the network and no inbound address gets registered.
`kermo enroll` gets the cert with a device authorization flow:

1. Kermo refuses to run unless `remote.enabled` is `true`, or if the host is
   already enrolled
2. it generates an ECDSA P-256 key pair and a CSR with the `clientAuth`
   extended key usage. the private key never leaves the host
3. it sends the CSR to the controller, prints a verification URL and a short
   approval code, and waits for an admin to approve
4. on approval the controller returns the signed client cert, the CA bundle
   for its WSS endpoint, the host id and the `wss://` control-plane URL.
   Kermo checks that the cert matches its key, allows `clientAuth`, and is
   currently valid
5. Kermo stores everything root-only under `/var/lib/kermo/remote`
   (directory `0700`, files `0600`) and reloads `kermo.service`, which then
   connects out

```sh
kermo enroll --dashboard-url https://control.example.com --display-name host-01
```

| file                                    | contents                                      |
| --------------------------------------- | --------------------------------------------- |
| `/var/lib/kermo/remote/client.key`      | client private key, generated on the host     |
| `/var/lib/kermo/remote/client.crt`      | client cert signed by the controller          |
| `/var/lib/kermo/remote/server-ca.crt`   | CA bundle that verifies the controller's WSS  |
| `/var/lib/kermo/remote/controller.json` | host id, control-plane URL and enrollment URL |

the controller URL has to use `https://`, since the server CA arrives over
that connection. `--insecure` allows `http://` and invalid TLS, for local dev
only. `--skip-service` skips the `systemctl` calls, for containers and the
OOBE. `--enrollment-dir` (or `KERMO_ENROLLMENT_DIR`) changes the storage
directory for `enroll`, `unenroll`, `agent-serve` and `agent-connect`

setting `remote.enabled` back to `false` stops the connection but keeps the
enrollment, so turning it back on reconnects without re-enrolling.
`kermo unenroll` deletes the key, cert, server CA and controller record and
reloads `kermo.service`, dropping any live session. it works whether or not
remote control is on. it doesn't contact the controller, so remove or revoke
the host there too

the controller side is in [remote-enrollment.md](remote-enrollment.md)

## console recovery

`sudo kermo auth reset-2fa <user>` removes a user's TOTP and recovery codes,
and `sudo kermo setup code` prints the first-boot setup code. on a host that
already has an eligible admin, `sudo kermo setup complete` finishes setup
without the OOBE. see [auth-protocol.md](auth-protocol.md)

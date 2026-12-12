# Kermo

Kermo is the host agent behind the
[Ultramarine Server Dashboard](https://github.com/Ultramarine-Linux/dashboard).
it manages apps, files, services, Quadlets, Caddy, Podman, Samba, NFS, users,
storage, networking, power, updates, SELinux, remote access (Tailscale,
Cloudflare Tunnel) and virtual machines, each one a feature-gated module behind
one dispatcher. it also renders app recipes (YAML plus Tera templates) into
Quadlet files

local clients (the dashboard container and the server OOBE) talk to Kermo over
a Unix socket at `/run/kermo/kermo.sock`. Kermo doesn't listen on the network.
it identifies clients by their socket peer credentials and handles login
itself: a PAM password plus TOTP, or a passkey, and after that every request
carries a Kermo-issued session token. there's also an outbound mTLS connection
to a remote control plane, but it's off unless you turn it on

## building

```sh
cargo build                                              # default modules
cargo build --all-features                               # everything
cargo build --no-default-features --features recipes,quadlets
```

every module except `virtual-machines` is on by default, and `settings` is
always compiled. two features are dev-only: `dev-listener` adds
`agent-ws-serve`, a loopback TCP version of the socket protocol, and `testing`
exposes fakes in `kermo::auth::testing` for integration tests

## running

```sh
# the daemon, with scratch state
cargo run -- agent-serve --socket /tmp/kermo.sock \
  --identity-dir /tmp/kermo-identity --state-dir /tmp/kermo-state

# one command, no login or authorization (local debugging only)
cargo run -- agent-dispatch examples/settings.command.json

# render a recipe from Ultramarine-Linux/recipes
cargo run -- render ../recipes/recipes/official/nginx-site/recipe.yaml \
  --templates-dir ../recipes/recipes/official/nginx-site/templates \
  --values values.yaml --dry-run
```

clients open a WebSocket over the Unix stream. with Node's `ws`, use
`ws+unix:///run/kermo/kermo.sock`. Kermo doesn't ship recipes, they live in
[Ultramarine-Linux/recipes](https://github.com/Ultramarine-Linux/recipes)

## documentation

- [agent protocol](docs/agent-protocol.md): command envelope, capabilities, and every module action
- [session protocol](docs/auth-protocol.md): login, sessions, permissions, first-boot setup, and the dev TCP listener
- [dashboard auth guide](docs/dashboard-auth-guide.md): how the dashboard and OOBE call Kermo
- [recipes](docs/recipes.md): writing and rendering recipes
- [architecture](docs/architecture.md): crate layout, dispatcher, queue, and adding a module
- [deployment](docs/deployment.md): systemd units, the `kermo` group and apps account, remote control, `kermo enroll`
- [remote enrollment](docs/remote-enrollment.md): the controller side of enrollment
- [troubleshooting](docs/troubleshooting.md)

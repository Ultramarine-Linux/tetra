//! Network interface inspection and NetworkManager keyfile management.
//!
//! This module splits host networking into two concerns:
//!
//! - *Live state* (`interfaces`, `status`) is read from `/sys/class/net` sysfs
//!   and `ip -json addr show`, so callers can see what is currently up.
//!   `interfaces` reports each interface's [`InterfaceKind`] (`wifi`,
//!   `ethernet`, or `other`) as `type`. Both report every address with a
//!   scope (`global`, `private`, `ula`, `link-local`, ...) derived from its
//!   prefix; see [`addresses`].
//! - *Persistent configuration* is managed as NetworkManager *keyfiles*:
//!   INI-style `.nmconnection` profiles under
//!   `/etc/NetworkManager/system-connections/`.
//!
//! `configure` is the structured path: it takes an interface plus `ipv4` and
//! `ipv6` sections and optional wired 802.1X settings, validates them
//! ([`keyfile`]), writes the keyfile `0600`
//! with its default SELinux label, loads and activates it, and rolls it back
//! unless confirmed if the interface lost every routable address it had
//! ([`apply`]), through a NetworkManager checkpoint ([`checkpoint`]) so the
//! rollback does not depend on Tetra staying up. `get_config`/`set_config` remain for raw keyfile access, but
//! only for regular `.nmconnection` files directly inside that directory
//! ([`paths`]). All of these are privileged.
//!
//! `scan_wifi` lists the networks a wireless interface can see, and
//! `connect_wifi` writes a Wi-Fi keyfile for it and activates it through the
//! same safe apply, undoing the profile if it does not come up ([`wifi`]).
//! Passwords only ever go into the `0600` keyfile. Both are privileged.

mod addresses;
mod apply;
mod certs;
mod checkpoint;
mod host;
mod keyfile;
mod ops;
mod paths;
#[cfg(test)]
mod tests;
mod wifi;

use std::sync::{Arc, LazyLock};

use serde_json::json;

use crate::prelude::*;
use crate::{actions, module_impl};

use crate::agent::host_command::{CommandResult, HostCommand};
use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::types::{
    DryRunRequest, NetworkConfigRequest, NetworkConfigureRequest, NetworkConfirmRequest,
    NetworkConnectWifiRequest, NetworkInterfaceRequest, NetworkScanWifiRequest,
    NetworkWriteConfigRequest,
};
use addresses::parse_ip_addr_json;
use apply::SafeApply;
use host::{read_interfaces, read_optional};
use ops::{configure, connect_wifi, get_config, scan_wifi, set_config};
use paths::SYSTEM_CONNECTIONS_DIR;

/// Marker type for the network module. Stateless apart from the pending
/// rollback held by [`SAFE_APPLY`] (and NetworkManager); all behavior lives in the [`Mod`] impl
/// and the static [`INFO`] descriptor.
#[derive(Clone, Copy, Debug)]
pub struct NetworkModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "network",
    feature: "network",
    description: "Inspect and configure host network interfaces, addresses, DNS, and routes.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "interfaces",
        "status",
        "dns",
        "routes",
        "configure",
        "confirm",
        "pending",
        "get_config",
        "set_config",
        "reload",
        "scan_wifi",
        "connect_wifi",
    ],
    privileged_actions: &[
        "configure",
        "confirm",
        "pending",
        "get_config",
        "set_config",
        "reload",
        "scan_wifi",
        "connect_wifi",
    ],
};

/// The host's single safe-apply state, shared by `configure` and `confirm`.
static SAFE_APPLY: LazyLock<SafeApply> =
    LazyLock::new(|| SafeApply::new(Arc::new(NetworkManagerHost)));

/// Pick up a network change a previous Tetra left awaiting confirmation.
///
/// Its rollback is re-armed, or done now if it is overdue (see [`apply`]).
/// Every network action does this on first use; calling it at startup also
/// covers a host where none is sent.
pub fn recover_pending() {
    SAFE_APPLY.recover();
}

/// A connection profile `configure` or `connect_wifi` writes.
struct Profile {
    /// Its keyfile.
    path: PathBuf,
    /// Its UUID: the existing profile's, or a new one. Rewriting a profile
    /// keeps its UUID, so NetworkManager treats it as the same connection
    /// rather than a new one.
    uuid: String,
    /// Where its PEM contents are stored ([`certs`]).
    certs: PathBuf,
}

/// Where the kernel lists network interfaces.
const SYSFS_NET: &str = "/sys/class/net";

/// What kind of device an interface is, as reported in `interfaces` and
/// checked by `configure` (Ethernet) and the Wi-Fi actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum InterfaceKind {
    /// A wireless (cfg80211) device.
    Wifi,
    /// A physical Ethernet device: link type `ARPHRD_ETHER`, backed by a
    /// device, with no `DEVTYPE` (so not wireless, WWAN, a VLAN, ...).
    Ethernet,
    /// Anything else: loopback, bridges, bonds, VLANs, veth, tun, WWAN
    /// modems, and other links.
    Other,
}

/// [`NetworkHost`] backed by `ip`, `nmcli`, and `restorecon`.
struct NetworkManagerHost;

actions!(Action [payload user action] => {
    Interfaces => {
        let addresses = HostCommand::new("ip")
            .args(["-json", "addr", "show"])
            .for_action(&INFO, action, user)
            .run()
            .ok()
            .and_then(|result: CommandResult| serde_json::from_str(&result.stdout).ok())
            .map_or_default(|data: Value| parse_ip_addr_json(&data));
        Ok(json!({ "interfaces": read_interfaces(Path::new(SYSFS_NET), &addresses).unwrap_or_default() }))
    },
    Status: NetworkInterfaceRequest => {
        // `ip -json addr show` returns structured JSON we pass through
        // verbatim in `data`; an optional `dev <name>` narrows the scope.
        // `addresses` adds a prefix-based scope to every address.
        if let Some(interface) = &payload.interface {
            keyfile::validate_interface(interface)?;
        }
        let args = payload.ip_args();
        let mut response = HostCommand::new("ip")
            .args(&args)
            .for_action(&INFO, action, user)
            .run()?
            .into_json_stdout()?;
        response["addresses"] = serde_json::to_value(parse_ip_addr_json(&response["data"]))?;
        Ok(response)
    },
    Dns => Ok(json!({ "resolv_conf": read_optional("/etc/resolv.conf") })),
    Routes => HostCommand::new("ip")
        .args(["-json", "route", "show"])
        .for_action(&INFO, action, user)
        .run()?
        .into_json_stdout(),
    Configure: NetworkConfigureRequest => {
        configure(
            &payload,
            Path::new(SYSTEM_CONNECTIONS_DIR),
            Path::new(certs::CERTS_DIR),
            &SAFE_APPLY,
        )
    },
    Confirm: NetworkConfirmRequest => SAFE_APPLY.confirm(&payload.token),
    Pending => Ok(SAFE_APPLY.pending()),
    GetConfig: NetworkConfigRequest => {
        get_config(&payload, Path::new(SYSTEM_CONNECTIONS_DIR))
    },
    SetConfig: NetworkWriteConfigRequest => {
        SAFE_APPLY.ensure_settled(&payload.path)?;
        set_config(&payload, Path::new(SYSTEM_CONNECTIONS_DIR))
    },
    Reload: DryRunRequest => {
        Ok(HostCommand::new("systemctl")
            .args(["reload-or-restart", "NetworkManager.service"])
            .for_action(&INFO, action, user)
            .dry_run(payload.dry_run)
            .run()?
            .into_json())
    },
    ScanWifi: NetworkScanWifiRequest => {
        Ok(json!({ "networks": scan_wifi(&payload.interface, payload.rescan)? }))
    },
    ConnectWifi: NetworkConnectWifiRequest => {
        connect_wifi(
            &payload,
            Path::new(SYSTEM_CONNECTIONS_DIR),
            Path::new(certs::CERTS_DIR),
            &SAFE_APPLY,
            &|interface| scan_wifi(interface, Some(false)),
        )
    },
});

module_impl!(NetworkModule, INFO, Action);

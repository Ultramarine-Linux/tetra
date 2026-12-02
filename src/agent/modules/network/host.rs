//! Reading live interface state and driving NetworkManager on the real host.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::json;

use crate::agent::host_command::{CommandResult, HostCommand};
use crate::agent::selinux::restorecon;
use crate::prelude::*;

use super::addresses::{InterfaceAddress, parse_ip_addr_json};
use super::apply::NetworkHost;
use super::{InterfaceKind, NetworkManagerHost, SYSFS_NET, checkpoint};

/// Classifies the interface whose sysfs directory is `dir`
/// (`/sys/class/net/<interface>`). Missing attributes count as absent.
pub(super) fn interface_kind(dir: &Path) -> InterfaceKind {
    let uevent = fs::read_to_string(dir.join("uevent")).unwrap_or_default();
    let devtype = uevent
        .lines()
        .find_map(|line| line.strip_prefix("DEVTYPE="));
    if devtype == Some("wlan") || dir.join("wireless").exists() || dir.join("phy80211").exists() {
        return InterfaceKind::Wifi;
    }
    // `type` 1 is ARPHRD_ETHER; only physical devices have a `device` link.
    // Any `DEVTYPE` (`wwan`, `vlan`, `bridge`, `bond`, ...) means something
    // other than plain Ethernet, even with a device behind it.
    let link_type = fs::read_to_string(dir.join("type")).unwrap_or_default();
    if devtype.is_none() && link_type.trim() == "1" && dir.join("device").exists() {
        return InterfaceKind::Ethernet;
    }
    InterfaceKind::Other
}

/// Classifies `interface`, failing if the host has no such interface.
fn existing_interface_kind(interface: &str) -> Result<InterfaceKind> {
    let dir = Path::new(SYSFS_NET).join(interface);
    ensure!(dir.exists(), "interface `{interface}` does not exist");
    Ok(interface_kind(&dir))
}

/// `configure` writes `type=ethernet` profiles; refuse anything else so a
/// wrong interface choice fails up front instead of at activation.
pub(super) fn ensure_ethernet(interface: &str) -> Result<()> {
    ensure!(
        existing_interface_kind(interface)? == InterfaceKind::Ethernet,
        "interface `{interface}` is not an Ethernet device"
    );
    Ok(())
}

/// `scan_wifi` and `connect_wifi` need a wireless device.
pub(super) fn ensure_wireless(interface: &str) -> Result<()> {
    ensure!(
        existing_interface_kind(interface)? == InterfaceKind::Wifi,
        "interface `{interface}` is not a Wi-Fi device"
    );
    Ok(())
}

impl NetworkManagerHost {
    fn nmcli(args: &[&str]) -> Result<CommandResult> {
        HostCommand::new("nmcli").args(args).run()
    }
}

impl NetworkHost for NetworkManagerHost {
    fn routable_addresses(&self, interface: &str) -> Result<Vec<IpAddr>> {
        let result = HostCommand::new("ip")
            .args(["-json", "addr", "show", "dev", interface])
            .run()?;
        let data: Value = serde_json::from_str(&result.stdout)
            .context("failed to parse `ip -json addr show` output")?;
        Ok(parse_ip_addr_json(&data)
            .into_iter()
            .filter(|address| address.scope.is_routable())
            .map(|address| address.address)
            .collect())
    }

    fn default_gateways(&self, interface: &str) -> Result<Vec<IpAddr>> {
        let mut gateways = Vec::new();
        for family in ["-4", "-6"] {
            let result = HostCommand::new("ip")
                .args([
                    "-json", family, "route", "show", "default", "dev", interface,
                ])
                .run()?;
            let routes: Value = serde_json::from_str(&result.stdout)
                .context("failed to parse `ip -json route show` output")?;
            gateways.extend(
                routes
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|route| route["gateway"].as_str()?.parse::<IpAddr>().ok()),
            );
        }
        Ok(gateways)
    }

    fn active_connection(&self, interface: &str) -> Option<String> {
        Self::nmcli(&["-g", "GENERAL.CON-UUID", "device", "show", interface])
            .ok()
            .map(|result| result.stdout.trim().to_owned())
            .filter(|uuid| !uuid.is_empty())
    }

    fn relabel(&self, path: &Path) -> Result<()> {
        restorecon(path, &["-v"], false).map(drop)
    }

    fn load(&self, path: &Path) -> Result<()> {
        Self::nmcli(&["connection", "load", &path.to_string_lossy()]).map(drop)
    }

    fn activate(&self, uuid: &str) -> Result<()> {
        Self::nmcli(&["--wait", "30", "connection", "up", "uuid", uuid]).map(drop)
    }

    fn deactivate(&self, uuid: &str) -> Result<()> {
        Self::nmcli(&["--wait", "30", "connection", "down", "uuid", uuid]).map(drop)
    }

    fn delete(&self, uuid: &str) -> Result<()> {
        Self::nmcli(&["--wait", "30", "connection", "delete", "uuid", uuid]).map(drop)
    }

    fn checkpoint_create(&self, interface: &str, timeout: Duration) -> Result<String> {
        checkpoint::create(interface, whole_seconds(timeout))
    }

    fn checkpoint_adjust(&self, checkpoint: &str, timeout: Duration) -> Result<()> {
        checkpoint::adjust_timeout(checkpoint, whole_seconds(timeout))
    }

    fn checkpoint_destroy(&self, checkpoint: &str) -> Result<()> {
        checkpoint::destroy(checkpoint)
    }

    fn checkpoint_rollback(&self, checkpoint: &str) -> Result<()> {
        checkpoint::rollback(checkpoint)
    }

    fn checkpoints(&self) -> Result<Vec<String>> {
        checkpoint::list()
    }
}

/// `duration` in whole seconds for NetworkManager, at least one: zero
/// would mean no timeout.
fn whole_seconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX).max(1)
}

pub(super) fn read_optional(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|contents| contents.trim().to_owned())
}

/// Reads the live interface list from `sysfs_root` (`/sys/class/net`).
///
/// Each entry exposes `operstate` (up/down) and `address` (MAC) as plain text
/// files. Missing attributes are tolerated via `unwrap_or_default` (e.g.
/// virtual or bond devices may not report an operstate), so a single unreadable
/// file does not fail the whole snapshot. Each interface also reports its
/// [`InterfaceKind`] as `type` and lists its IPv4 and IPv6 `addresses` from
/// `addresses`. Results are sorted by name for stable output to the control
/// plane.
pub(super) fn read_interfaces(
    sysfs_root: &Path,
    addresses: &[InterfaceAddress],
) -> Result<Vec<Value>> {
    let mut interfaces = Vec::new();
    let entries = fs::read_dir(sysfs_root)
        .with_context(|| format!("failed to read {}", sysfs_root.display()))?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let operstate = fs::read_to_string(entry.path().join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_owned();
        let address = fs::read_to_string(entry.path().join("address"))
            .unwrap_or_default()
            .trim()
            .to_owned();
        let addresses: Vec<_> = addresses
            .iter()
            .filter(|address| address.interface == name)
            .collect();
        let kind = interface_kind(&entry.path());
        interfaces.push(json!({ "name": name, "type": kind, "operstate": operstate, "mac": address, "addresses": addresses }));
    }
    interfaces.sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
    Ok(interfaces)
}

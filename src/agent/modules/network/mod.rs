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

static SAFE_APPLY: LazyLock<SafeApply> =
    LazyLock::new(|| SafeApply::new(Arc::new(NetworkManagerHost)));

// every network action does this on first use, calling
// it at startup also covers a host that never gets one
pub fn recover_pending() {
    SAFE_APPLY.recover();
}

struct Profile {
    path: PathBuf,
    // rewriting a profile keeps its UUID so NetworkManager
    // treats it as the same connection, not a new one
    uuid: String,
    certs: PathBuf,
}

const SYSFS_NET: &str = "/sys/class/net";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum InterfaceKind {
    Wifi,
    Ethernet,
    Other,
}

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

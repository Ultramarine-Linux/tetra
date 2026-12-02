//! Checks on the host ports an app's units publish.

use crate::catalog::{RenderedResource, ResourceKind};
use crate::prelude::*;
use crate::types::AppScope;

/// First port the apps account may bind without privileges: the host's
/// `net.ipv4.ip_unprivileged_port_start` (which covers IPv6 too), 1024 when
/// it cannot be read. Rootless port forwarders (pasta, rootlessport) bind
/// in the host's network namespace as the account.
pub(super) fn unprivileged_port_start() -> u16 {
    fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(1024)
}

/// In apps scope, refuse a rendered `PublishPort=` whose host port the apps
/// account cannot bind (see [`unprivileged_port_start`]), so the mistake is
/// an error now rather than a service that fails to start. This checks the
/// units Tetra installs, whatever recipe parameter (and its `min`) produced
/// the port; system scope is rootful and binds anything. Best effort: ports
/// published by kube YAML (`hostPort`) or raw `PodmanArgs` are not parsed.
pub(super) fn check_published_ports(resources: &[RenderedResource], scope: AppScope) -> Result<()> {
    if scope != AppScope::Apps {
        return Ok(());
    }
    let start = unprivileged_port_start();
    for resource in resources {
        if !matches!(resource.kind, ResourceKind::Container | ResourceKind::Pod) {
            continue;
        }
        for line in resource.contents.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key.trim() != "PublishPort" {
                continue;
            }
            if let Some(port) = published_host_port(value.trim())
                && port < start
            {
                bail!(
                    "{}: `PublishPort={}` binds host port {port}, but rootless apps can only \
                     bind ports from {start} up; pick a higher port or put a reverse proxy in \
                     front",
                    resource.filename,
                    value.trim()
                );
            }
        }
    }
    Ok(())
}

/// The (lowest) host port of a `PublishPort=` value, `[[ip:][host]:]container[/proto]`
/// with an IPv6 `ip` in brackets and ports possibly ranges (`8000-8010`), or
/// `None` when it leaves the host port to Podman or cannot be parsed.
pub(super) fn published_host_port(value: &str) -> Option<u16> {
    let value = value.split_once('/').map_or(value, |(ports, _)| ports);
    // Drop a bracketed IPv6 address; what is left is `:host:container`.
    let value = match value.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.1.strip_prefix(':')?,
        None => value,
    };
    let parts: Vec<&str> = value.split(':').collect();
    let host = match parts.as_slice() {
        [_container] => return None,
        [host, _container] => *host,
        [_ip, host, _container] => *host,
        // An unbracketed IPv6 address is not valid here; Podman rejects it.
        _ => return None,
    };
    let low = host.split_once('-').map_or(host, |(low, _)| low);
    low.trim().parse().ok()
}

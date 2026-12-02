use crate::catalog::{RenderedResource, ResourceKind};
use crate::prelude::*;
use crate::types::AppScope;

// rootless port forwarders (pasta, rootlessport) bind in the
// host netns as the apps account. the sysctl covers IPv6 too
pub(super) fn unprivileged_port_start() -> u16 {
    fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(1024)
}

// best effort: ports published by kube yaml (`hostPort`) or raw `PodmanArgs` aren't parsed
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

// format is `[[ip:][host]:]container[/proto]`, IPv6 ips in brackets, ports can be ranges
pub(super) fn published_host_port(value: &str) -> Option<u16> {
    let value = value.split_once('/').map_or(value, |(ports, _)| ports);
    let value = match value.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.1.strip_prefix(':')?,
        None => value,
    };
    let parts: Vec<&str> = value.split(':').collect();
    let host = match parts.as_slice() {
        [_container] => return None,
        [host, _container] => *host,
        [_ip, host, _container] => *host,
        // podman rejects an unbracketed IPv6 address anyway
        _ => return None,
    };
    let low = host.split_once('-').map_or(host, |(low, _)| low);
    low.trim().parse().ok()
}

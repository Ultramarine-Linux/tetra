//! Facts about the host, and events, shared by modules and transports.

/// Signalled when a network change needs confirmation. `notify_one` keeps a
/// permit, so a change made by a command this session is still dispatching
/// is not missed.
pub(crate) static NETWORK_CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Best-effort kernel hostname. systemd does not set `HOSTNAME` for
/// services (it is a shell variable), so read it from procfs first.
pub(crate) fn hostname() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

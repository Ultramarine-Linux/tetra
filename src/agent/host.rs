// notify_one keeps a permit, so a change made by a command that's still
// dispatching doesn't get missed
pub(crate) static NETWORK_CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

// systemd doesn't set HOSTNAME for services (it's a shell variable), so read
// procfs first
pub(crate) fn hostname() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

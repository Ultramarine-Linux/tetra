//! SELinux labeling shared by modules that create or manage host paths.

use crate::prelude::*;

use serde_json::json;

use super::{host_command::HostCommand, module_support::positional};
use crate::types::SelinuxOptions;

/// Whether the host has SELinux enabled.
#[must_use]
pub fn selinux_enabled() -> bool {
    Path::new("/sys/fs/selinux/enforce").exists()
}

/// Apply SELinux file-context labeling to a path as part of a module action.
///
/// Two phases:
/// 1. If `context_type` is set, run `semanage fcontext -a -t <type>
///    <pattern>` to register the persistent label rule. The pattern is taken
///    from `path_pattern` if present, otherwise derived from `path` (with
///    `(/.*)?` appended when `recursive` is set, matching the convention
///    `restorecon` expects).
/// 2. If `path` is set, run `restorecon [-R] -v <path>` to apply the label
///    immediately. `restorecon` reads the fcontext database, so it must run
///    *after* the `semanage` call.
///
/// Returns one [`Value`] per operation performed (so the dashboard can show
/// what was done), and is a no-op when the options are absent or `enabled`
/// is `false` and no other field triggers a label.
///
/// `default_path` is the path the calling module is already acting on (e.g.
/// the Samba share directory); it's used only when the caller didn't pass an
/// explicit `path` in the options. This lets the dashboard send a minimal
/// `{ "context_type": "samba_share_t" }` payload and have the module's own
/// context fill in the path.
///
/// Dry-run mode propagates to both `semanage` and `restorecon` calls, so a
/// dry-run preview of the *whole* action (e.g. write smb.conf + label it)
/// shows the exact commands without changing the host.
///
/// # Errors
/// An error is returned if `context_type` is set but no pattern can be derived.
/// Command errors are also propagated.
pub fn apply_selinux(
    options: Option<&SelinuxOptions>,
    default_path: Option<&Path>,
    dry_run: bool,
) -> Result<Vec<Value>> {
    // Build the default `semanage fcontext` pattern for `path`. Recursive
    // labeling appends `(/.*)?` so that `restorecon` relabels the whole subtree;
    // non-recursive labeling targets just the path itself.
    let default_fcontext_pattern = |path: Option<&String>, recursive: bool| {
        path.map(|path| {
            if recursive {
                format!("{path}(/.*)?")
            } else {
                path.to_owned()
            }
        })
    };

    let Some(options) = options else {
        return Ok(Vec::new());
    };

    if !options.enabled
        && options.path.is_none()
        && options.path_pattern.is_none()
        && options.context_type.is_none()
    {
        return Ok(Vec::new());
    }

    let path = (options.path.clone())
        .or_else(|| default_path.map(|path| path.to_string_lossy().into_owned()));
    let mut operations = Vec::new();

    if let Some(context_type) = &options.context_type {
        let pattern = (options.path_pattern.clone())
            .or_else(|| default_fcontext_pattern(path.as_ref(), options.recursive))
            .context("SELinux context_type requires path, path_pattern, or default path")?;
        let context_type = positional("context_type", context_type)?;
        let pattern = positional("path_pattern", &pattern)?;
        let fcontext = |verb| {
            HostCommand::new("semanage")
                .args(["fcontext", verb, "-t", context_type, pattern])
                .dry_run(dry_run)
                .run()
        };
        // `-a` refuses a pattern that already has a local rule (the second
        // `apps.update` with the same options); `-m` changes that rule.
        let result = match fcontext("-a") {
            Err(_) if !dry_run => fcontext("-m")?,
            result => result?,
        };
        operations.push(json!(result));
    }

    if let Some(path) = path.as_deref() {
        let mut args = Vec::new();
        args.extend(options.recursive.then_some("-R"));
        args.extend_from_slice(&["-v", positional("path", path)?]);
        operations.push(
            HostCommand::new("restorecon")
                .args(&args)
                .dry_run(dry_run)
                .run()?
                .into_json(),
        );
    }

    Ok(operations)
}

/// Run `restorecon <flags> <path>` so `path` gets the policy's default
/// label.
///
/// Skipped on hosts without SELinux, except in a dry run, which always
/// previews it. Returns the commands run, as module responses list them.
///
/// # Errors
/// Fails when `restorecon` fails.
pub fn restorecon(path: &Path, flags: &[&str], dry_run: bool) -> Result<Vec<Value>> {
    if !dry_run && !selinux_enabled() {
        return Ok(Vec::new());
    }
    let path = path.to_string_lossy();
    let mut args = flags.to_vec();
    args.push(&path);
    Ok(vec![
        HostCommand::new("restorecon")
            .args(&args)
            .dry_run(dry_run)
            .run()?
            .into_json(),
    ])
}

/// # Errors
/// See [`apply_selinux`].
pub fn relabel_written(
    path: &Path,
    selinux: Option<&SelinuxOptions>,
    dry_run: bool,
) -> Result<Value> {
    let selinux = apply_selinux(selinux, Some(path), dry_run)?;
    Ok(json!({
        "path": path,
        "written": !dry_run,
        "dry_run": dry_run,
        "selinux": selinux,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinux_helper_builds_fcontext_and_restorecon_commands() {
        let options = SelinuxOptions {
            enabled: true,
            path: None,
            path_pattern: None,
            context_type: Some("samba_share_t".into()),
            recursive: true,
        };
        let operations =
            apply_selinux(Some(&options), Some(Path::new("/srv/share")), true).unwrap();

        assert_eq!(operations.len(), 2);
        assert_eq!(
            operations[0]["command"],
            "semanage fcontext -a -t samba_share_t /srv/share(/.*)?"
        );
        assert_eq!(operations[1]["command"], "restorecon -R -v /srv/share");
    }

    #[test]
    fn selinux_helper_is_noop_when_not_requested() {
        let operations = apply_selinux(
            Some(&SelinuxOptions::default()),
            Some(Path::new("/srv/share")),
            true,
        )
        .unwrap();
        assert_eq!(operations, Vec::<Value>::new());
    }
}

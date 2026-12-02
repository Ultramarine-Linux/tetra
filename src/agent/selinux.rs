use crate::prelude::*;

use serde_json::json;

use super::{host_command::HostCommand, module_support::positional};
use crate::types::SelinuxOptions;

#[must_use]
pub fn selinux_enabled() -> bool {
    Path::new("/sys/fs/selinux/enforce").exists()
}

// restorecon reads the fcontext db, so it has to run after semanage
pub fn apply_selinux(
    options: Option<&SelinuxOptions>,
    default_path: Option<&Path>,
    dry_run: bool,
) -> Result<Vec<Value>> {
    // (/.*)? so restorecon relabels the whole subtree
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
        // -a refuses a pattern that already has a local rule (the second
        // apps.update with the same options), -m changes that rule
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

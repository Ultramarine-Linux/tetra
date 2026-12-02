//! The action bodies behind `configure`, `connect_wifi`, `scan_wifi`, and raw keyfile access.

use serde_json::json;

use crate::agent::host_command::HostCommand;
use crate::agent::selinux::restorecon;
use crate::prelude::*;
use crate::types::{
    NetworkConfigRequest, NetworkConfigureRequest, NetworkConnectWifiRequest,
    NetworkWriteConfigRequest, SelinuxOptions, WifiSecurity, Wired8021x,
};

use super::apply::{Change, SafeApply};
use super::host::{ensure_ethernet, ensure_wireless};
use super::paths::{keyfile_path_for, read_keyfile, validate_keyfile_path, write_keyfile};
use super::{Profile, certs, keyfile, wifi};

pub(super) fn scan_wifi(interface: &str, rescan: Option<bool>) -> Result<Vec<wifi::Network>> {
    keyfile::validate_interface(interface)?;
    ensure_wireless(interface)?;
    let rescan = match rescan {
        Some(true) => "yes",
        Some(false) => "no",
        None => "auto",
    };
    let result = HostCommand::new("nmcli")
        .args([
            "--terse",
            "--escape",
            "yes",
            "--fields",
            wifi::SCAN_FIELDS,
            "device",
            "wifi",
            "list",
            "--rescan",
            rescan,
            "ifname",
            interface,
        ])
        .run()?;
    Ok(wifi::parse_scan(&result.stdout))
}

/// Validate, render, and (outside dry-run) apply a Wi-Fi profile as
/// `wifi-<interface>.nmconnection` in `dir`. `scan` lists the networks the
/// (validated) interface can see, to tell WPA3-only and hidden networks
/// apart, and fails if it is not a Wi-Fi device or cannot scan; it is not
/// run in dry-run, so key management is only decided when connecting.
pub(super) fn connect_wifi(
    payload: &NetworkConnectWifiRequest,
    dir: &Path,
    certs_dir: &Path,
    safe_apply: &SafeApply,
    scan: &dyn Fn(&str) -> Result<Vec<wifi::Network>>,
) -> Result<Value> {
    keyfile::validate_interface(&payload.interface)?;
    let seen = if payload.dry_run {
        None
    } else {
        scan(&payload.interface)?
            .into_iter()
            .find(|network| network.ssid == payload.ssid)
    };
    let key_management = if seen.as_ref().is_some_and(|network| network.sae_only) {
        wifi::KeyManagement::Sae
    } else {
        wifi::KeyManagement::WpaPsk
    };
    // A network the scan did not see is probed for, in case it is hidden.
    let hidden = payload.hidden || (!payload.dry_run && seen.is_none());
    // Without a scan, a dry run cannot know whether the network takes SAE,
    // so it only checks the password against SAE's wider rules.
    let checked_as = if payload.dry_run {
        wifi::KeyManagement::Sae
    } else {
        key_management
    };
    let name = wifi::connection_name(&payload.interface);
    let mut request = payload.clone();
    wifi::validate(&mut request, checked_as, &cert_roots(certs_dir, &name))?;

    let profile = Profile::locate(&name, dir, certs_dir)?;
    let pem_files = profile.externalize(match &mut request.security {
        WifiSecurity::WpaEnterprise(settings) => Some(settings),
        _ => None,
    });
    let contents = wifi::render(&request, key_management, hidden, &profile.uuid);
    let shown = wifi::render_redacted(&request, key_management, hidden, &profile.uuid);

    if payload.dry_run {
        let mut response = profile.dry_run(&shown);
        response["note"] = "nothing was scanned, so key management is decided when connecting: \
                            a network the scan shows as WPA3-only gets key-mgmt=sae (passwords \
                            of 1-128 characters) instead of wpa-psk (8-63), and one it does not \
                            see gets hidden=true"
            .into();
        return Ok(response);
    }

    let response = safe_apply
        .apply_or_revert(&profile.change(&payload.interface, &contents, &pem_files))
        .with_context(|| format!("could not connect to `{}`", payload.ssid))?;
    let mut response = profile.finish(response, shown);
    response["ssid"] = payload.ssid.clone().into();
    response["security"] = match &payload.security {
        WifiSecurity::Open {} => "open",
        WifiSecurity::WpaPersonal { .. } => "wpa-personal",
        WifiSecurity::WpaEnterprise(_) => "wpa-enterprise",
    }
    .into();
    Ok(response)
}

/// Validate, render, and (outside dry-run) safely apply a structured
/// configuration as the keyfile `<name>.nmconnection` in `dir`.
pub(super) fn configure(
    payload: &NetworkConfigureRequest,
    dir: &Path,
    certs_dir: &Path,
    safe_apply: &SafeApply,
) -> Result<Value> {
    let name = keyfile::connection_name(payload);
    let mut request = payload.clone();
    keyfile::validate(&mut request, &cert_roots(certs_dir, name))?;
    let profile = Profile::locate(name, dir, certs_dir)?;
    let pem_files = profile.externalize(request.wired_8021x.as_deref_mut());
    let contents = keyfile::render(&request, &profile.uuid);
    let shown = keyfile::render_redacted(&request, &profile.uuid);

    if payload.dry_run {
        return Ok(profile.dry_run(&shown));
    }

    ensure_ethernet(&payload.interface)?;
    let response = safe_apply.apply(&profile.change(&payload.interface, &contents, &pem_files))?;
    Ok(profile.finish(response, shown))
}

/// Where `profile`'s 802.1X certificate and key paths may point: the
/// host's certificate store, except other profiles' directories in
/// `certs_dir`, the one Tetra keeps PEM contents in (inside it, except in
/// tests).
fn cert_roots<'a>(certs_dir: &'a Path, profile: &'a str) -> keyfile::CertRoots<'a> {
    keyfile::CertRoots {
        pki: Path::new(keyfile::PKI_DIR),
        tetra: certs_dir,
        profile,
    }
}

impl Profile {
    /// The profile `name`, with its keyfile in `dir` and its certificates
    /// in `certs_dir`.
    fn locate(name: &str, dir: &Path, certs_dir: &Path) -> Result<Self> {
        let path = keyfile_path_for(dir, name)?;
        let uuid = read_keyfile(&path)?
            .as_deref()
            .and_then(keyfile::existing_uuid)
            .unwrap_or_else(keyfile::new_uuid);
        Ok(Self {
            path,
            uuid,
            certs: certs_dir.join(name),
        })
    }

    /// Point `settings`' PEM contents at the files they are stored as,
    /// returning those files for [`SafeApply`] to write.
    fn externalize(&self, settings: Option<&mut Wired8021x>) -> Vec<certs::PemFile> {
        settings.map_or_default(|settings| certs::externalize(settings, &self.certs))
    }

    /// The change writing `contents` (and `pem_files`) as this profile.
    fn change<'a>(
        &'a self,
        interface: &'a str,
        contents: &'a str,
        pem_files: &'a [certs::PemFile],
    ) -> Change<'a> {
        Change {
            interface,
            path: &self.path,
            uuid: &self.uuid,
            contents: contents.as_bytes(),
            certs: Some(&self.certs),
            pem_files,
        }
    }

    /// A dry run's response: where the profile would go and, with
    /// passwords redacted, what it would hold. PEM contents would be
    /// stored as files, which `keyfile` already points at.
    fn dry_run(self, keyfile: &str) -> Value {
        json!({ "path": self.path, "uuid": self.uuid, "keyfile": keyfile, "applied": false, "dry_run": true })
    }

    /// Completes [`SafeApply`]'s response with the profile's UUID and
    /// redacted keyfile.
    fn finish(self, mut response: Value, keyfile: String) -> Value {
        response["uuid"] = self.uuid.into();
        response["keyfile"] = keyfile.into();
        response["dry_run"] = false.into();
        response
    }
}

pub(super) fn get_config(payload: &NetworkConfigRequest, dir: &Path) -> Result<Value> {
    let path = validate_keyfile_path(dir, &payload.path)?;
    let contents =
        read_keyfile(&path)?.with_context(|| format!("`{}` does not exist", path.display()))?;
    let contents = String::from_utf8(contents)
        .with_context(|| format!("`{}` is not valid UTF-8", path.display()))?;
    Ok(json!({ "path": path, "contents": contents }))
}

pub(super) fn set_config(payload: &NetworkWriteConfigRequest, dir: &Path) -> Result<Value> {
    let path = validate_keyfile_path(dir, &payload.path)?;
    // The keyfile always gets its default label; letting a caller choose
    // other paths or types would turn this into a root-run `semanage`.
    if let Some(SelinuxOptions {
        path: label_path,
        path_pattern,
        context_type,
        ..
    }) = &payload.selinux
    {
        ensure!(
            label_path.is_none() && path_pattern.is_none() && context_type.is_none(),
            "set_config always applies the keyfile's default SELinux label; \
             selinux.path, path_pattern and context_type are not accepted"
        );
    }
    // Only touch the filesystem outside dry-run; SELinux planning below
    // still runs so the response previews the relabel.
    if !payload.dry_run {
        write_keyfile(&path, payload.contents.as_bytes())?;
    }
    let selinux = restorecon(&path, &["-v"], payload.dry_run)?;
    Ok(json!({
        "path": path,
        "written": !payload.dry_run,
        "dry_run": payload.dry_run,
        "selinux": selinux,
    }))
}

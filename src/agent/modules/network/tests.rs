use crate::agent::modules::Act;
use crate::types::{SelinuxOptions, WifiSecurity};
use itertools::Itertools;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use super::apply::NetworkHost;
use super::host::interface_kind;
use super::*;
use apply::fake::FakeHost;

/// Safe apply on `host`, keeping its state in `dir`.
fn test_apply(host: &Arc<FakeHost>, dir: &Path) -> SafeApply {
    SafeApply::with_state(
        Arc::clone(host) as Arc<dyn NetworkHost>,
        dir.join("state/pending.json"),
    )
}

#[test]
fn dns_read_returns_a_stable_shape() {
    let response = Dns {}.handle(None).unwrap();
    assert!(response.get("resolv_conf").is_some());
}

#[test]
fn configuration_actions_are_privileged() {
    for action in [
        "configure",
        "confirm",
        "pending",
        "get_config",
        "set_config",
        "reload",
        "scan_wifi",
        "connect_wifi",
    ] {
        assert!(INFO.is_privileged(action), "{action}");
        assert!(INFO.actions.contains(&action), "{action}");
    }
}

#[test]
fn dry_run_set_config_does_not_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connection.nmconnection");
    fs::write(&path, "[connection]\nid=old\n").unwrap();

    let response = set_config(
        &NetworkWriteConfigRequest {
            path: path.clone(),
            contents: "[connection]\nid=new\n".into(),
            dry_run: true,
            selinux: None,
        },
        dir.path(),
    )
    .unwrap();

    assert_eq!(response["written"], false);
    assert_eq!(
        response["selinux"][0]["command"],
        format!("restorecon -v {}", path.display())
    );
    assert_eq!(fs::read_to_string(path).unwrap(), "[connection]\nid=old\n");
}

#[test]
fn set_config_writes_keyfiles_with_mode_0600() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("eth0.nmconnection");
    set_config(
        &NetworkWriteConfigRequest {
            path: path.clone(),
            contents: "[connection]\nid=eth0\n".into(),
            dry_run: false,
            selinux: None,
        },
        dir.path(),
    )
    .unwrap();

    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let response = get_config(&NetworkConfigRequest { path }, dir.path()).unwrap();
    assert_eq!(response["contents"], "[connection]\nid=eth0\n");
}

#[test]
fn raw_config_rejects_paths_outside_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("target.nmconnection");
    fs::write(&target, "secret").unwrap();
    let link = dir.path().join("link.nmconnection");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let escape = dir.path().join("../target.nmconnection");

    for path in [
        PathBuf::from("/etc/shadow"),
        PathBuf::from("/etc/NetworkManager/system-connections/eth0.nmconnection"),
        target.clone(),
        link,
        escape,
        dir.path().join("eth0.conf"),
    ] {
        get_config(&NetworkConfigRequest { path: path.clone() }, dir.path()).unwrap_err();
        set_config(
            &NetworkWriteConfigRequest {
                path,
                contents: "x".into(),
                dry_run: false,
                selinux: None,
            },
            dir.path(),
        )
        .unwrap_err();
    }
    assert_eq!(fs::read_to_string(target).unwrap(), "secret");
}

#[test]
fn set_config_rejects_custom_selinux_targets() {
    let dir = tempfile::tempdir().unwrap();
    let error = set_config(
        &NetworkWriteConfigRequest {
            path: dir.path().join("connection.nmconnection"),
            contents: "[connection]\nid=new\n".into(),
            dry_run: true,
            selinux: Some(SelinuxOptions {
                context_type: Some("shadow_t".into()),
                path_pattern: Some("/etc(/.*)?".into()),
                ..SelinuxOptions::default()
            }),
        },
        dir.path(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("default SELinux label"));
}

#[test]
fn dry_run_configure_renders_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let payload: NetworkConfigureRequest = serde_json::from_value(json!({
        "interface": "eth0",
        "ipv4": { "method": "disabled" },
        "ipv6": {
            "method": "manual",
            "addresses": [{ "address": "2001:db8::2", "prefix_length": 64 }],
            "gateway": "fe80::1"
        },
        "dry_run": true
    }))
    .unwrap();

    let response = configure(&payload, dir.path(), &dir.path().join("certs"), &SAFE_APPLY).unwrap();

    assert_eq!(
        response["path"],
        dir.path().join("eth0.nmconnection").to_str().unwrap()
    );
    assert_eq!(response["applied"], false);
    let keyfile = response["keyfile"].as_str().unwrap();
    assert!(keyfile.contains("[ipv6]\nmethod=manual\naddress1=2001:db8::2/64\ngateway=fe80::1\n"));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn configure_responses_do_not_echo_8021x_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let payload: NetworkConfigureRequest = serde_json::from_value(json!({
        "interface": "eth0",
        "wired_8021x": { "eap": "peap", "identity": "alice", "password": "hunter2-8021x" },
        "dry_run": true
    }))
    .unwrap();

    let response = configure(&payload, dir.path(), &dir.path().join("certs"), &SAFE_APPLY).unwrap();

    let keyfile = response["keyfile"].as_str().unwrap();
    assert!(keyfile.contains("[802-1x]\neap=peap;\nidentity=alice\npassword=<redacted>\n"));
    assert!(!response.to_string().contains("hunter2-8021x"));
}

fn wifi_request(ssid: &str, password: &str) -> NetworkConnectWifiRequest {
    serde_json::from_value(json!({
        "interface": "wlan0",
        "ssid": ssid,
        "security": {"type": "wpa-personal", "password": password},
    }))
    .unwrap()
}

fn seen(ssid: &str, sae_only: bool) -> Vec<wifi::Network> {
    wifi::parse_scan(&format!(
        " :{}:80:2437 MHz:WPA3:(none):pair_ccmp {}",
        ssid.bytes().map(|byte| format!("{byte:02X}")).join(""),
        if sae_only { "sae" } else { "psk sae" }
    ))
}

#[test]
fn connect_wifi_writes_the_passphrase_only_to_the_keyfile() {
    let dir = tempfile::tempdir().unwrap();
    let host = FakeHost::with(&[], None);
    let apply = test_apply(&host, dir.path());
    let request = wifi_request("Home", "wifi-S3CRET-pass");

    let response = connect_wifi(
        &request,
        dir.path(),
        &dir.path().join("certs"),
        &apply,
        &|_| Ok(seen("Home", true)),
    )
    .unwrap();

    let path = dir.path().join("wifi-wlan0.nmconnection");
    let keyfile = fs::read_to_string(&path).unwrap();
    assert!(
        keyfile.contains("key-mgmt=sae\npsk=wifi-S3CRET-pass\n"),
        "{keyfile}"
    );
    assert!(!keyfile.contains("hidden"));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!response.to_string().contains("S3CRET"), "{response}");
    assert_eq!(response["ssid"], "Home");
    assert_eq!(response["security"], "wpa-personal");
    let uuid = response["uuid"].as_str().unwrap();
    assert_eq!(host.calls(), ["load".to_owned(), format!("up {uuid}")]);

    // Reconnecting keeps the profile; a network missing from the scan
    // is probed for as hidden, with WPA-PSK.
    let again = connect_wifi(
        &wifi_request("Attic", "another-pass"),
        dir.path(),
        &dir.path().join("certs"),
        &apply,
        &|_| Ok(seen("Home", false)),
    )
    .unwrap();
    assert_eq!(again["uuid"], uuid);
    let keyfile = fs::read_to_string(&path).unwrap();
    assert!(keyfile.contains("hidden=true\n"));
    assert!(keyfile.contains("key-mgmt=wpa-psk\npsk=another-pass\n"));
}

#[test]
fn a_failed_scan_fails_the_connection_instead_of_guessing() {
    let dir = tempfile::tempdir().unwrap();
    let host = FakeHost::with(&[], None);
    let apply = test_apply(&host, dir.path());

    let error = connect_wifi(
        &wifi_request("Home", "wifi-S3CRET-pass"),
        dir.path(),
        &dir.path().join("certs"),
        &apply,
        &|_| bail!("nmcli: Wi-Fi radio is off"),
    )
    .unwrap_err();

    assert!(format!("{error:#}").contains("radio is off"), "{error:#}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    assert_eq!(host.calls(), [] as [std::string::String; 0]);
}

#[test]
fn connect_wifi_checks_the_interface_name_before_scanning() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = wifi_request("Home", "wifi-S3CRET-pass");
    request.interface = "../wlan0".into();

    let error = connect_wifi(
        &request,
        dir.path(),
        &dir.path().join("certs"),
        &SAFE_APPLY,
        &|_| panic!("scanned an invalid interface"),
    )
    .unwrap_err();

    assert!(
        error.to_string().contains("not a valid interface name"),
        "{error}"
    );
}

#[test]
fn wifi_profiles_cannot_use_another_profiles_stored_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    let other = certs.join("eth0/ca-cert.pem");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fs::write(&other, PEM_CA).unwrap();
    let mut request = enterprise_request();
    let WifiSecurity::WpaEnterprise(settings) = &mut request.security else {
        unreachable!()
    };
    settings.ca_cert = Some(other.to_string_lossy().into_owned());

    let error = connect_wifi(&request, dir.path(), &certs, &SAFE_APPLY, &|_| {
        Ok(Vec::new())
    })
    .unwrap_err();

    assert!(
        error.to_string().contains("another profile's directory"),
        "{error}"
    );
    assert!(!dir.path().join("wifi-wlan0.nmconnection").exists());
}

#[test]
fn a_wifi_profile_that_does_not_come_up_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let host = FakeHost::with(&[], None);
    host.fail_every_activation();
    let apply = test_apply(&host, dir.path());

    let error = connect_wifi(
        &wifi_request("Home", "wrong-S3CRET-pass"),
        dir.path(),
        &dir.path().join("certs"),
        &apply,
        &|_| Ok(seen("Home", false)),
    )
    .unwrap_err();

    let message = format!("{error:#}");
    assert!(message.contains("could not connect to `Home`"), "{message}");
    assert!(!message.contains("S3CRET"), "{message}");
    assert!(!dir.path().join("wifi-wlan0.nmconnection").exists());
    assert!(host.calls().last().unwrap().starts_with("delete "));
}

const PEM_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIBVQ-S3CRET-key\n-----END PRIVATE KEY-----\n";
const PEM_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIBca\n-----END CERTIFICATE-----\n";

fn enterprise_request() -> NetworkConnectWifiRequest {
    serde_json::from_value(json!({
        "interface": "wlan0",
        "ssid": "Corp",
        "security": {
            "type": "wpa-enterprise",
            "eap": "tls",
            "identity": "host/server",
            "ca_cert": PEM_CA,
            "client_cert": PEM_CA,
            "private_key": PEM_KEY,
            "private_key_password": "key-S3CRET-pass",
            "domain_suffix_match": "radius.example.com",
        },
    }))
    .unwrap()
}

#[test]
fn enterprise_wifi_stores_pem_files_and_points_the_keyfile_at_them() {
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    let host = FakeHost::with(&[], None);
    let apply = test_apply(&host, dir.path());

    let response = connect_wifi(&enterprise_request(), dir.path(), &certs, &apply, &|_| {
        Ok(Vec::new())
    })
    .unwrap();

    let keyfile = fs::read_to_string(dir.path().join("wifi-wlan0.nmconnection")).unwrap();
    let profile_certs = certs.join("wifi-wlan0");
    let key = fs::read_dir(&profile_certs)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("private-key-")
        })
        .unwrap();
    assert_eq!(fs::read_to_string(&key).unwrap(), PEM_KEY);
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&profile_certs).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(
        keyfile.contains(&format!("private-key={}\n", key.display())),
        "{keyfile}"
    );
    assert!(keyfile.contains("domain-suffix-match=radius.example.com\n"));
    assert!(keyfile.contains("private-key-password=key-S3CRET-pass\n"));
    assert!(!keyfile.contains("BEGIN"));
    // Neither the key nor its password reaches the response.
    assert!(!response.to_string().contains("S3CRET"), "{response}");
    assert!(!format!("{:?}", enterprise_request()).contains("S3CRET"));

    // Switching to a network without certificates removes them once the
    // change settles.
    connect_wifi(
        &wifi_request("Home", "another-pass"),
        dir.path(),
        &certs,
        &apply,
        &|_| Ok(Vec::new()),
    )
    .unwrap();
    assert!(!profile_certs.exists());
}

#[test]
fn certificates_of_a_profile_that_does_not_come_up_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    let host = FakeHost::with(&[], None);
    host.fail_every_activation();
    let apply = test_apply(&host, dir.path());

    let error = connect_wifi(&enterprise_request(), dir.path(), &certs, &apply, &|_| {
        Ok(Vec::new())
    })
    .unwrap_err();

    assert!(!format!("{error:#}").contains("S3CRET"));
    assert!(!certs.join("wifi-wlan0").exists());
}

#[test]
fn dry_run_configure_shows_where_wired_pem_files_would_go() {
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    let payload: NetworkConfigureRequest = serde_json::from_value(json!({
        "interface": "eth0",
        "wired_8021x": {
            "eap": "peap",
            "identity": "alice",
            "password": "hunter2-8021x",
            "ca_cert": PEM_CA,
            "domain_suffix_match": "Example.COM",
        },
        "dry_run": true
    }))
    .unwrap();

    let response = configure(&payload, dir.path(), &certs, &SAFE_APPLY).unwrap();

    let keyfile = response["keyfile"].as_str().unwrap();
    assert!(
        keyfile.contains(&format!(
            "ca-cert={}",
            certs.join("eth0/ca-cert-").display()
        )),
        "{keyfile}"
    );
    assert!(keyfile.contains("domain-suffix-match=example.com\n"));
    assert!(!certs.exists());
}

#[test]
fn dry_run_connect_wifi_does_not_scan_or_write() {
    let dir = tempfile::tempdir().unwrap();
    // Too short for WPA-PSK, but a WPA3-only network would take it.
    for password in ["wifi-S3CRET-pass", "S3CRET"] {
        let request: NetworkConnectWifiRequest = serde_json::from_value(json!({
            "interface": "wlan0",
            "ssid": "Home",
            "security": {"type": "wpa-personal", "password": password},
            "dry_run": true,
        }))
        .unwrap();

        let response = connect_wifi(
            &request,
            dir.path(),
            &dir.path().join("certs"),
            &SAFE_APPLY,
            &|_| panic!("dry run scanned"),
        )
        .unwrap();

        assert_eq!(response["applied"], false);
        assert!(response["note"].as_str().unwrap().contains("key-mgmt=sae"));
        assert!(
            response["keyfile"]
                .as_str()
                .unwrap()
                .contains("psk=<redacted>")
        );
        assert!(!response.to_string().contains("S3CRET"));
        assert!(!dir.path().join("wifi-wlan0.nmconnection").exists());
    }
}

#[test]
fn configure_keeps_the_existing_uuid() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("uplink.nmconnection"),
        "[connection]\nid=uplink\nuuid=0b0c3a52-4f43-4b6b-9a54-2d1b0f5e8c11\n",
    )
    .unwrap();
    let payload: NetworkConfigureRequest = serde_json::from_value(json!({
        "interface": "eth0",
        "name": "uplink",
        "dry_run": true
    }))
    .unwrap();

    let response = configure(&payload, dir.path(), &dir.path().join("certs"), &SAFE_APPLY).unwrap();

    assert_eq!(response["uuid"], "0b0c3a52-4f43-4b6b-9a54-2d1b0f5e8c11");
}

#[test]
fn configure_rejects_invalid_requests_before_touching_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let payload: NetworkConfigureRequest = serde_json::from_value(json!({
        "interface": "eth0",
        "ipv4": { "method": "disabled" },
        "ipv6": { "method": "disabled" }
    }))
    .unwrap();

    configure(&payload, dir.path(), &dir.path().join("certs"), &SAFE_APPLY).unwrap_err();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// Builds a fake sysfs whose `class/net` (the returned path) holds a
/// Wi-Fi card, a physical NIC, a USB modem, a veth, a bridge, a tun,
/// and loopback,
/// laid out like the kernel's.
fn fake_sysfs() -> (tempfile::TempDir, PathBuf) {
    let sysfs = tempfile::tempdir().unwrap();
    let net = sysfs.path().join("class/net");
    let devices = sysfs.path().join("devices");
    let iface = |name: &str, link_type: &str, uevent: &str, device: bool, extra: &[&str]| {
        let dir = net.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("type"), format!("{link_type}\n")).unwrap();
        fs::write(dir.join("uevent"), format!("INTERFACE={name}\n{uevent}")).unwrap();
        fs::write(dir.join("operstate"), "up\n").unwrap();
        if device {
            let target = devices.join(name);
            fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, dir.join("device")).unwrap();
        }
        for entry in extra {
            fs::create_dir_all(dir.join(entry)).unwrap();
        }
    };
    iface(
        "wlan0",
        "1",
        "DEVTYPE=wlan\n",
        true,
        &["wireless", "phy80211"],
    );
    iface("enp1s0", "1", "", true, &[]);
    iface("veth0", "1", "", false, &[]);
    iface("wwan0", "1", "DEVTYPE=wwan\n", true, &[]);
    iface("br0", "1", "DEVTYPE=bridge\n", false, &["bridge"]);
    iface("tailscale0", "65534", "", false, &[]);
    iface("lo", "772", "", false, &[]);
    (sysfs, net)
}

#[test]
fn interface_kind_tells_wifi_ethernet_and_virtual_links_apart() {
    let (_sysfs, net) = fake_sysfs();
    let kind = |name: &str| interface_kind(&net.join(name));
    assert_eq!(kind("wlan0"), InterfaceKind::Wifi);
    assert_eq!(kind("enp1s0"), InterfaceKind::Ethernet);
    assert_eq!(kind("veth0"), InterfaceKind::Other);
    // A WWAN modem is a device with an Ethernet link type, but no NIC.
    assert_eq!(kind("wwan0"), InterfaceKind::Other);
    assert_eq!(kind("br0"), InterfaceKind::Other);
    assert_eq!(kind("tailscale0"), InterfaceKind::Other);
    assert_eq!(kind("lo"), InterfaceKind::Other);
}

#[test]
fn interfaces_include_type_and_classified_addresses() {
    let (_sysfs, net) = fake_sysfs();
    let addresses = parse_ip_addr_json(&json!([{
        "ifname": "lo",
        "addr_info": [{ "local": "::1", "prefixlen": 128 }]
    }]));
    let interfaces = read_interfaces(&net, &addresses).unwrap();
    let names: Vec<_> = interfaces
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "br0",
            "enp1s0",
            "lo",
            "tailscale0",
            "veth0",
            "wlan0",
            "wwan0"
        ]
    );
    let by_name = |name: &str| interfaces.iter().find(|i| i["name"] == name).unwrap();
    assert_eq!(by_name("lo")["type"], "other");
    assert_eq!(by_name("lo")["operstate"], "up");
    assert_eq!(by_name("lo")["addresses"][0]["family"], "ipv6");
    assert_eq!(by_name("lo")["addresses"][0]["scope"], "loopback");
    assert_eq!(by_name("wlan0")["type"], "wifi");
    assert_eq!(by_name("enp1s0")["type"], "ethernet");
    assert_eq!(by_name("veth0")["type"], "other");
}

#[test]
fn reload_dry_run_does_not_restart_service() {
    let response = Reload(DryRunRequest { dry_run: true })
        .handle(None)
        .unwrap();
    assert_eq!(response["dry_run"], true);
    assert!(response["status"].is_null());
}

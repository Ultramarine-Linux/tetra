use crate::prelude::*;

use super::SelinuxOptions;

#[derive(Debug, Deserialize)]
pub struct NetworkInterfaceRequest {
    pub interface: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct NetworkConfigRequest {
    pub path: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct NetworkWriteConfigRequest {
    pub path: PathBuf,
    pub contents: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub selinux: Option<SelinuxOptions>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfigureRequest {
    pub interface: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ipv4: Ipv4Config,
    #[serde(default)]
    pub ipv6: Ipv6Config,
    #[serde(default)]
    pub wired_8021x: Option<Box<Wired8021x>>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wired8021x {
    pub eap: EapMethod,
    pub identity: String,
    #[serde(default)]
    pub anonymous_identity: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub ca_cert: Option<String>,
    #[serde(default)]
    pub client_cert: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub private_key_password: Option<String>,
    #[serde(default)]
    pub domain_suffix_match: Option<String>,
    #[serde(default)]
    pub phase2: Option<Phase2Method>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EapMethod {
    Tls,
    Peap,
    Ttls,
    Pwd,
    Md5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase2Method {
    Mschapv2,
    Mschap,
    Pap,
    Chap,
    Gtc,
    Md5,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv4Method {
    #[default]
    Auto,
    Manual,
    Disabled,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv6Method {
    #[default]
    Auto,
    Dhcp,
    Manual,
    LinkLocal,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpAddressConfig<A> {
    pub address: A,
    pub prefix_length: u8,
}

// using the family's own address type means a wrong-family value (an IPv6 DNS
// server under `ipv4`, say) fails to deserialize
#[derive(Debug, Clone, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "M: Deserialize<'de> + Default, A: Deserialize<'de>")
)]
pub struct IpConfig<M, A> {
    #[serde(default)]
    pub method: M,
    #[serde(default = "Vec::new")]
    pub addresses: Vec<IpAddressConfig<A>>,
    #[serde(default = "Option::default")]
    pub gateway: Option<A>,
    #[serde(default = "Vec::new")]
    pub dns: Vec<A>,
}

pub type Ipv4Config = IpConfig<Ipv4Method, std::net::Ipv4Addr>;
pub type Ipv6Config = IpConfig<Ipv6Method, std::net::Ipv6Addr>;

#[derive(Debug, Deserialize)]
pub struct NetworkConfirmRequest {
    pub token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkScanWifiRequest {
    pub interface: String,
    // `None` leaves it to NetworkManager, which rescans when its last scan is older than 30s
    #[serde(default)]
    pub rescan: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConnectWifiRequest {
    pub interface: String,
    pub ssid: String,
    // networks the last scan didn't see get treated as hidden anyway
    #[serde(default)]
    pub hidden: bool,
    pub security: WifiSecurity,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WifiSecurity {
    // a struct variant so stray fields get refused
    #[allow(clippy::empty_enum_variants_with_brackets)]
    Open {},
    WpaPersonal {
        password: String,
    },
    WpaEnterprise(Box<Wired8021x>),
}

impl NetworkInterfaceRequest {
    #[must_use]
    pub fn ip_args(&self) -> Vec<String> {
        let mut args = vec!["-json".into(), "addr".into(), "show".into()];
        if let Some(interface) = &self.interface {
            args.extend(["dev".into(), interface.clone()]);
        }
        args
    }
}

impl std::fmt::Debug for Wired8021x {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // PEM contents aren't shown, only paths
        let shown = |value: &Option<String>| {
            value
                .as_deref()
                .map(|value| if is_pem(value) { "<pem>" } else { value }.to_owned())
        };
        // the private key could be in any encoding (a BOM before the PEM, base64 DER, ...),
        // so only a plain absolute path gets shown
        let private_key = self.private_key.as_deref().map(|value| {
            if Path::new(value).is_absolute() && !value.chars().any(char::is_control) {
                value
            } else {
                "<redacted>"
            }
        });
        f.debug_struct("Wired8021x")
            .field("eap", &self.eap)
            .field("identity", &self.identity)
            .field("ca_cert", &shown(&self.ca_cert))
            .field("client_cert", &shown(&self.client_cert))
            .field("private_key", &private_key)
            .field("domain_suffix_match", &self.domain_suffix_match)
            .field("phase2", &self.phase2)
            .finish_non_exhaustive()
    }
}

#[must_use]
pub fn is_pem(value: &str) -> bool {
    value.trim_start().starts_with("-----BEGIN ")
}

impl<M: Default, A> Default for IpConfig<M, A> {
    fn default() -> Self {
        Self {
            method: M::default(),
            addresses: Vec::new(),
            gateway: None,
            dns: Vec::new(),
        }
    }
}

impl std::fmt::Debug for WifiSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open {} => f.write_str("Open"),
            Self::WpaPersonal { .. } => f.debug_struct("WpaPersonal").finish_non_exhaustive(),
            Self::WpaEnterprise(settings) => {
                f.debug_tuple("WpaEnterprise").field(settings).finish()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wired_8021x_debug_shows_only_a_private_key_path() {
        let debug = |private_key: &str| {
            let settings: Wired8021x = serde_json::from_value(json!({
                "eap": "tls",
                "identity": "host",
                "private_key": private_key,
            }))
            .unwrap();
            format!("{settings:?}")
        };
        assert!(debug("/etc/pki/tls/private/host.key").contains("/etc/pki/tls/private/host.key"));
        for secret in [
            "-----BEGIN PRIVATE KEY-----\nS3CRET\n-----END PRIVATE KEY-----\n",
            "\u{feff}-----BEGIN PRIVATE KEY-----\nS3CRET\n-----END PRIVATE KEY-----\n",
            "MIIEvS3CRETbase64DER",
            "/S3CRET\nline",
        ] {
            let shown = debug(secret);
            assert!(!shown.contains("S3CRET"), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
        }
    }

    #[test]
    fn network_interface_request_builds_optional_device_arguments() {
        assert_eq!(
            NetworkInterfaceRequest { interface: None }.ip_args(),
            ["-json", "addr", "show"]
        );
        assert_eq!(
            NetworkInterfaceRequest {
                interface: Some("eno1".into())
            }
            .ip_args(),
            ["-json", "addr", "show", "dev", "eno1"]
        );
    }
}

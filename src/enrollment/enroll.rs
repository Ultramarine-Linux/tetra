//! Enrolling with the control plane and leaving it again.

use super::store::{ControllerRecord, Credentials, Enrollment};
use super::{
    Approval, CreateRequest, CreateResponse, ENROLLMENT_VERSION, Inputs, Options, PollStatus,
    UnenrollOptions,
};
use crate::agent::config::RuntimeConfig;
use anyhow::{Context, Result, bail, ensure};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PublicKeyData,
};
use reqwest::Client;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject as _};
use std::{io::Write, path::Path, process::Command, time::Duration};
use tokio::time::sleep;

/// Enroll this host for outbound remote control.
///
/// Refuses to run while `remote.enabled` is off or while an enrollment (even a
/// partial one) is already stored.
pub async fn run(mut options: Options) -> Result<()> {
    let inputs = resolve_inputs(&mut options)?;

    let key_pair = KeyPair::generate().context("failed to generate client key pair")?;
    let csr = certificate_signing_request(&key_pair, &inputs.hostname)?;

    let client = http_client(options.insecure)?;
    let device =
        create_device_request(&client, &inputs, &csr, options.approval_file.as_deref()).await?;
    let approval = poll_until_approved(&client, &inputs.dashboard_url, &device).await?;
    persist_and_restart(&options, inputs.dashboard_url, &approval, &key_pair)
}

/// Check that enrolling is allowed, then fill in the controller URL and the
/// host's names from `options`, prompting for what is missing.
fn resolve_inputs(options: &mut Options) -> Result<Inputs> {
    let runtime = RuntimeConfig::load(&options.runtime_config)?;
    ensure!(
        runtime.remote.enabled,
        "remote control is disabled; set remote.enabled to true in `{}` before enrolling",
        options.runtime_config.display()
    );
    ensure!(
        !Enrollment::exists(&options.enrollment_dir),
        "this host is already enrolled (`{}`); run `tetra unenroll` first",
        options.enrollment_dir.display()
    );

    let dashboard_url = options
        .dashboard_url
        .take()
        .unwrap_or_else(|| prompt("Controller URL", ""));
    let dashboard_url = dashboard_url.trim().trim_end_matches('/').to_owned();
    ensure!(!dashboard_url.is_empty(), "controller URL cannot be empty");
    // The server CA arrives over this channel, so it must be authenticated.
    if !dashboard_url.starts_with("https://") && !options.insecure {
        bail!("controller URL must use https://; pass --insecure only for local development");
    }
    let verification_url = options
        .verification_url
        .take()
        .unwrap_or_else(|| dashboard_url.clone())
        .trim_end_matches('/')
        .to_owned();

    let hostname = options
        .hostname
        .take()
        .or_else(crate::agent::host::hostname)
        .unwrap_or_else(|| "tetra-host".into());
    let display_name = options
        .display_name
        .take()
        .unwrap_or_else(|| prompt("Host display name", &hostname));
    Ok(Inputs {
        dashboard_url,
        verification_url,
        hostname,
        display_name,
    })
}

fn http_client(insecure: bool) -> Result<Client> {
    // reqwest uses the process-wide provider; `main` installs it, library
    // callers may not have.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    Client::builder()
        .danger_accept_invalid_certs(insecure)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .context("failed to create controller HTTP client")
}

/// Send the CSR to the controller and tell the administrator where to
/// approve it, also in `approval_file` when one is given.
async fn create_device_request(
    client: &Client,
    inputs: &Inputs,
    csr: &str,
    approval_file: Option<&Path>,
) -> Result<CreateResponse> {
    let response = client
        .post(format!("{}/api/tetra/device", inputs.dashboard_url))
        .json(&CreateRequest {
            enrollment_version: ENROLLMENT_VERSION,
            display_name: &inputs.display_name,
            hostname: &inputs.hostname,
            csr,
        })
        .send()
        .await
        .context("failed to create enrollment request")?;
    let response = check_response(response).await?;
    let device: CreateResponse = response
        .json()
        .await
        .context("invalid enrollment response")?;
    let verification_url = &inputs.verification_url;
    if let Some(path) = approval_file {
        // Atomic, so whatever watches the file never reads half of it.
        let approval = serde_json::to_vec_pretty(&serde_json::json!({
            "verification_uri": format!("{verification_url}/tetra/device"),
            "user_code": device.user_code,
            "expires_in": device.expires_in
        }))?;
        crate::auth::store::replace(path, &approval, 0o644)?;
    }

    println!(
        "Open {verification_url}/tetra/device?code={}",
        device.user_code
    );
    println!("Enter enrollment code: {}", device.user_code);
    println!("Waiting for approval...");
    Ok(device)
}

/// Poll the controller until the request is approved, denied or expired.
async fn poll_until_approved(
    client: &Client,
    dashboard_url: &str,
    device: &CreateResponse,
) -> Result<Approval> {
    let deadline = std::time::Instant::now()
        .checked_add(Duration::from_secs(device.expires_in))
        .context("enrollment expiry is outside the supported time range")?;
    let poll_every = Duration::from_secs(device.interval.clamp(1, 60));
    loop {
        // A transient network error must not throw away the generated key
        // (and with it an approval the admin may be about to give).
        let response = match client
            .put(format!("{dashboard_url}/api/tetra/device"))
            .json(&serde_json::json!({ "device_code": device.device_code }))
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) if std::time::Instant::now() < deadline => {
                eprintln!("failed to poll enrollment, retrying: {error}");
                sleep(poll_every).await;
                continue;
            }
            Err(error) => return Err(error).context("failed to poll enrollment"),
        };
        let status: PollStatus = check_response(response)
            .await?
            .json()
            .await
            .context("invalid enrollment status response")?;
        match status {
            PollStatus::AuthorizationPending => {
                if std::time::Instant::now() >= deadline {
                    bail!("enrollment expired");
                }
                sleep(poll_every).await;
            }
            PollStatus::Approved(approval) => return Ok(approval),
            PollStatus::AccessDenied => bail!("the enrollment request was denied"),
            PollStatus::ExpiredToken => bail!("enrollment expired"),
            PollStatus::Unknown => bail!("controller returned an unknown enrollment status"),
        }
    }
}

/// Check the approval, save it with our key, and restart the agent so it
/// connects out.
fn persist_and_restart(
    options: &Options,
    dashboard_url: String,
    approval: &Approval,
    key_pair: &KeyPair,
) -> Result<()> {
    check_approval(approval, key_pair)?;
    let enrollment = Enrollment::save(
        &options.enrollment_dir,
        ControllerRecord {
            host_id: approval.host_id.clone(),
            control_plane_url: approval.control_plane_url.clone(),
            dashboard_url,
        },
        Credentials {
            client_key: &key_pair.serialize_pem(),
            client_certificate: &approval.client_certificate,
            server_ca: &approval.server_ca_certificate,
        },
    )?;
    println!(
        "Enrollment approved as host `{}`. Client certificate: {}",
        enrollment.controller.host_id,
        enrollment.client_certificate_path().display()
    );

    if !options.skip_service {
        systemctl(&["enable", "tetra.service"])?;
        systemctl(&["reload-or-restart", "tetra.service"])?;
        println!("tetra.service reloaded; it will connect out while remote.enabled is true.");
    }
    Ok(())
}

/// Remove the stored client certificate, key and controller record.
///
/// Works whether or not remote control is enabled, and succeeds when the host
/// is not enrolled.
pub fn unenroll(options: &UnenrollOptions) -> Result<()> {
    if !Enrollment::remove(&options.enrollment_dir)? {
        println!("This host is not enrolled.");
        return Ok(());
    }
    println!(
        "Removed the enrollment in {}.",
        options.enrollment_dir.display()
    );
    if !options.skip_service {
        // Reloading makes a running agent drop its remote session.
        systemctl(&["try-reload-or-restart", "tetra.service"])?;
    }
    Ok(())
}

/// PEM CSR for `key_pair`, requesting a `clientAuth`-only certificate.
pub(super) fn certificate_signing_request(key_pair: &KeyPair, hostname: &str) -> Result<String> {
    let mut params = CertificateParams::default();
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, hostname);
    params.distinguished_name = subject;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
        .serialize_request(key_pair)
        .context("failed to create certificate signing request")?
        .pem()
        .context("failed to encode certificate signing request")
}

/// Check that the approval carries a usable outbound identity: a currently
/// valid `clientAuth` certificate for our key and a server CA that loads.
pub(super) fn check_approval(approval: &Approval, key_pair: &KeyPair) -> Result<()> {
    ensure!(
        !approval.host_id.trim().is_empty() && !approval.host_id.contains(char::is_control),
        "controller returned an invalid host id"
    );
    ensure!(
        approval.control_plane_url.starts_with("wss://"),
        "controller returned a control-plane URL that is not wss://"
    );

    check_client_certificate(&approval.client_certificate, key_pair)?;

    crate::agent::transport::root_store(approval.server_ca_certificate.as_bytes(), "server CA")?;
    Ok(())
}

/// Check that `pem` holds a currently valid `clientAuth` certificate for
/// `key_pair` that can be used for mTLS.
pub(super) fn check_client_certificate(pem: &str, key_pair: &KeyPair) -> Result<()> {
    let chain = pem_certificates(pem, "client certificate")?;
    let leaf = chain.first().context("client certificate is empty")?;
    let (_, certificate) = x509_parser::parse_x509_certificate(leaf)
        .map_err(|error| anyhow::anyhow!("failed to parse client certificate: {error}"))?;
    ensure!(
        certificate.public_key().raw == key_pair.subject_public_key_info().as_slice(),
        "client certificate is not for the key generated by this host"
    );
    let client_auth = certificate
        .extended_key_usage()
        .context("failed to parse client certificate extended key usage")?
        .is_some_and(|usage| usage.value.client_auth);
    ensure!(client_auth, "client certificate does not allow clientAuth");
    ensure!(
        certificate.validity().is_valid(),
        "client certificate is not currently valid"
    );

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    // Explicit provider: library callers may not have installed a default.
    rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .context("failed to configure TLS")?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_client_auth_cert(chain, key)
    .context("client certificate and key cannot be used for mTLS")?;
    Ok(())
}

fn pem_certificates(pem: &str, what: &str) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("failed to parse {what} PEM"))
}

async fn check_response(response: reqwest::Response) -> Result<reqwest::Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await.unwrap_or_default();
    bail!("controller request failed with HTTP {status}: {body}")
}

fn prompt(label: &str, default: &str) -> String {
    if default.is_empty() {
        print!("{label}: ");
    } else {
        print!("{label} [{default}]: ");
    }
    drop(std::io::stdout().flush());
    let mut value = String::new();
    if std::io::stdin().read_line(&mut value).is_err() {
        return default.to_owned();
    }
    let value = value.trim();
    if value.is_empty() {
        default.to_owned()
    } else {
        value.to_owned()
    }
}

fn systemctl(args: &[&str]) -> Result<()> {
    let status = Command::new("systemctl")
        .args(args)
        .status()
        .context("failed to run systemctl; is systemd installed?")?;
    ensure!(status.success(), "`systemctl {}` failed", args.join(" "));
    Ok(())
}

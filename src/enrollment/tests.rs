use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::pem::PemObject as _;
use x509_parser::prelude::FromDer;

use super::enroll::check_approval;
use super::*;

fn approval_for(key_pair: &KeyPair, usage: ExtendedKeyUsagePurpose) -> Approval {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let mut params = CertificateParams::default();
    params.extended_key_usages = vec![usage];
    let certificate = params.signed_by(key_pair, &issuer).unwrap();
    Approval {
        host_id: "host-01".into(),
        control_plane_url: "wss://control.example.test/tetra/agent".into(),
        client_certificate: certificate.pem(),
        server_ca_certificate: ca.pem(),
    }
}

#[test]
fn csr_requests_client_auth() {
    let key_pair = KeyPair::generate().unwrap();
    let csr = certificate_signing_request(&key_pair, "host.example.test").unwrap();
    let der =
        rustls::pki_types::CertificateSigningRequestDer::from_pem_slice(csr.as_bytes()).unwrap();
    let (_, request) =
        x509_parser::certification_request::X509CertificationRequest::from_der(der.as_ref())
            .unwrap();
    let client_auth = request.requested_extensions().unwrap().any(|extension| {
        matches!(
            extension,
            x509_parser::extensions::ParsedExtension::ExtendedKeyUsage(usage)
                if usage.client_auth && !usage.server_auth
        )
    });
    assert!(client_auth);
}

#[test]
fn accepts_client_auth_certificate_for_our_key() {
    let key_pair = KeyPair::generate().unwrap();
    let approval = approval_for(&key_pair, ExtendedKeyUsagePurpose::ClientAuth);
    check_approval(&approval, &key_pair).unwrap();
}

#[test]
fn rejects_server_certificate() {
    let key_pair = KeyPair::generate().unwrap();
    let approval = approval_for(&key_pair, ExtendedKeyUsagePurpose::ServerAuth);
    let error = check_approval(&approval, &key_pair).unwrap_err();
    assert!(error.to_string().contains("clientAuth"), "{error:#}");
}

#[test]
fn rejects_certificate_for_another_key() {
    let key_pair = KeyPair::generate().unwrap();
    let other = KeyPair::generate().unwrap();
    let approval = approval_for(&other, ExtendedKeyUsagePurpose::ClientAuth);
    let error = check_approval(&approval, &key_pair).unwrap_err();
    assert!(error.to_string().contains("not for the key"), "{error:#}");
}

#[test]
fn rejects_plaintext_control_plane() {
    let key_pair = KeyPair::generate().unwrap();
    let mut approval = approval_for(&key_pair, ExtendedKeyUsagePurpose::ClientAuth);
    approval.control_plane_url = "ws://control.example.test/tetra/agent".into();
    check_approval(&approval, &key_pair).unwrap_err();
}

#[test]
fn poll_statuses_parse_from_the_wire() {
    let parse = |json: &str| serde_json::from_str::<PollStatus>(json).unwrap();
    assert!(matches!(
        parse(r#"{ "status": "authorization_pending" }"#),
        PollStatus::AuthorizationPending
    ));
    assert!(matches!(
        parse(r#"{ "status": "access_denied" }"#),
        PollStatus::AccessDenied
    ));
    assert!(matches!(
        parse(r#"{ "status": "expired_token" }"#),
        PollStatus::ExpiredToken
    ));
    assert!(matches!(
        parse(r#"{ "status": "slow_down", "interval": 10 }"#),
        PollStatus::Unknown
    ));

    let approved = parse(
        r#"{
            "status": "approved",
            "host_id": "host-01",
            "control_plane_url": "wss://control.example.test/tetra/agent",
            "client_certificate": "cert",
            "server_ca_certificate": "ca",
            "extra": true
        }"#,
    );
    let PollStatus::Approved(approval) = approved else {
        panic!("{approved:?}");
    };
    assert_eq!(approval.host_id, "host-01");
    assert_eq!(
        approval.control_plane_url,
        "wss://control.example.test/tetra/agent"
    );
    assert_eq!(approval.client_certificate, "cert");
    assert_eq!(approval.server_ca_certificate, "ca");
}

#[test]
fn poll_status_rejects_an_incomplete_approval_or_no_status() {
    for json in [
        r#"{ "status": "approved", "host_id": "host-01" }"#,
        r#"{ "host_id": "host-01" }"#,
    ] {
        serde_json::from_str::<PollStatus>(json).unwrap_err();
    }
}

//! Shared helpers for the auth integration tests.
#![allow(dead_code, clippy::missing_panics_doc)]

use std::{
    ops::{Deref, DerefMut},
    path::Path,
};

use serde_json::{Value, json};
use tempfile::TempDir;
use tetra::{
    agent::{
        Dispatcher,
        module_support::{ModuleInfo, ModuleStatus},
        modules::Mod,
    },
    auth::{
        AuthService,
        api::{ErrorCode, Request, Response},
        sessions::ClientKind,
        testing::TestHost,
    },
};

pub(crate) use tetra::auth::sessions::ClientKind::{Dashboard, Oobe};

pub(crate) async fn call(
    service: &AuthService,
    client: ClientKind,
    token: Option<&str>,
    op: &str,
    params: Value,
) -> Response {
    service
        .handle(
            client,
            Request {
                id: format!("test-{op}"),
                token: token.map(str::to_owned),
                op: op.into(),
                params,
            },
        )
        .await
}

/// `module.dispatch` of `module.action` with `payload`.
pub(crate) async fn dispatch(
    service: &AuthService,
    client: ClientKind,
    token: &str,
    module: &str,
    action: &str,
    payload: Value,
) -> Response {
    call(
        service,
        client,
        Some(token),
        "module.dispatch",
        json!({"module": module, "action": action, "payload": payload}),
    )
    .await
}

/// Call and expect success, returning the result.
pub(crate) async fn ok(
    service: &AuthService,
    client: ClientKind,
    token: Option<&str>,
    op: &str,
    params: Value,
) -> Value {
    let response = call(service, client, token, op, params).await;
    assert!(response.ok, "{op} failed: {:?}", response.error);
    response.result.unwrap()
}

/// Call and expect failure with `code`.
pub(crate) async fn fails(
    service: &AuthService,
    client: ClientKind,
    token: Option<&str>,
    op: &str,
    params: Value,
    code: ErrorCode,
) {
    let response = call(service, client, token, op, params).await;
    assert!(
        !response.ok,
        "{op} unexpectedly succeeded: {:?}",
        response.result
    );
    assert_eq!(response.error.unwrap().code, code, "{op}");
}

/// A [`TestHost`] in a temporary directory that lives as long as it does.
pub(crate) struct Host {
    test_host: TestHost,
    dir: TempDir,
}

impl Host {
    /// The temporary directory the host's state lives under.
    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Deref for Host {
    type Target = TestHost;

    fn deref(&self) -> &TestHost {
        &self.test_host
    }
}

impl DerefMut for Host {
    fn deref_mut(&mut self) -> &mut TestHost {
        &mut self.test_host
    }
}

/// A fresh host with no accounts and no administrator yet.
pub(crate) fn fresh() -> Host {
    fresh_with_dispatcher(|dispatcher| dispatcher)
}

/// [`fresh`] with `customize` applied to the dispatcher behind
/// `module.dispatch`.
pub(crate) fn fresh_with_dispatcher<F>(customize: F) -> Host
where
    F: FnOnce(Dispatcher) -> Dispatcher,
{
    let dir = tempfile::tempdir().unwrap();
    let test_host = TestHost::with_dispatcher(dir.path(), customize).unwrap();
    Host { test_host, dir }
}

/// A host with `alice` (regular user) and `root-admin` (`admin`, in wheel),
/// both with password `hunter2`.
pub(crate) fn host() -> Host {
    host_with_dispatcher(|dispatcher| dispatcher)
}

/// [`host`] with `customize` applied to the dispatcher behind
/// `module.dispatch`.
pub(crate) fn host_with_dispatcher<F>(customize: F) -> Host
where
    F: FnOnce(Dispatcher) -> Dispatcher,
{
    let host = fresh_with_dispatcher(customize);
    host.accounts.add("alice", 1000, &[]);
    host.accounts.add("admin", 1001, &["wheel"]);
    host.passwords.set("alice", "hunter2");
    host.passwords.set("admin", "hunter2");
    host
}

/// A `users` module that succeeds without touching the system, unless
/// `fails` says the call should fail.
pub(crate) struct StubUsers {
    fails: fn(&str, &Value) -> bool,
}

impl StubUsers {
    pub(crate) fn failing_when(fails: fn(action: &str, payload: &Value) -> bool) -> Self {
        Self { fails }
    }
}

impl Mod for StubUsers {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "users",
            feature: "users",
            description: "Stub users module",
            status: ModuleStatus::Available,
            actions: &["create", "set_password", "delete"],
            privileged_actions: &[],
        }
    }

    fn handle(&self, action: &str, payload: Value, _user: Option<&str>) -> anyhow::Result<Value> {
        anyhow::ensure!(!(self.fails)(action, &payload), "stub {action} failed");
        Ok(json!({ "action": action }))
    }
}

/// Log in with a password (no second factor) and return the token.
pub(crate) async fn login(service: &AuthService, username: &str) -> String {
    let result = ok(
        service,
        Dashboard,
        None,
        "auth.password",
        json!({"username": username, "password": "hunter2"}),
    )
    .await;
    assert_eq!(result["status"], "authenticated", "{result}");
    result["token"].as_str().unwrap().to_owned()
}

/// Redeem the setup code from `192.0.2.50`, returning a setup session's
/// token and public ID.
pub(crate) async fn setup_session(host: &TestHost) -> (String, String) {
    let code = host.service.publish_setup_code().unwrap().unwrap();
    let session = ok(
        &host.service,
        Oobe,
        None,
        "setup.redeem",
        json!({"code": code, "remote_addr": "192.0.2.50"}),
    )
    .await;
    (
        session["token"].as_str().unwrap().to_owned(),
        session["session"]["id"].as_str().unwrap().to_owned(),
    )
}

/// A setup session's token.
pub(crate) async fn setup_token(host: &TestHost) -> String {
    setup_session(host).await.0
}

/// `access.set` from the OOBE with `token`.
pub(crate) async fn access_set(host: &TestHost, token: &str, params: Value) -> Response {
    call(&host.service, Oobe, Some(token), "access.set", params).await
}

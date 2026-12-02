use super::connection::reconnect_delay;
use super::*;
use crate::auth::audit::Origin;
use serde_json::Value;

#[test]
fn reconnect_delay_is_capped() {
    assert!(reconnect_delay(10) <= MAX_RECONNECT_DELAY + Duration::from_secs(1));
}

#[tokio::test]
async fn remote_commands_are_recorded_as_remote_actions() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Remote {
        host_id: "host-01".into(),
        audit: AuditLog::new(dir.path().to_path_buf()),
    };
    let queue = DispatchQueue::spawn(
        crate::agent::Dispatcher::full(),
        crate::agent::queue::DEFAULT_QUEUE_CAPACITY,
    );
    let frame = TransportFrame::Command {
        command: AgentCommand {
            id: "cmd-remote".into(),
            module: "settings".into(),
            action: "get_system".into(),
            ..Default::default()
        },
    };
    frame
        .handle(&mut futures_util::sink::drain(), &queue, &remote)
        .await
        .unwrap();
    let logged = remote.audit.recent(10, Some(Origin::Remote)).unwrap();
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].command_id, "cmd-remote");
    assert_eq!(logged[0].host_id.as_deref(), Some("host-01"));
    assert!(logged[0].ok);
}

#[test]
fn renewal_frames_round_trip() {
    let value = serde_json::to_value(TransportFrame::Renew { csr: "csr".into() }).unwrap();
    assert_eq!(value, serde_json::json!({ "type": "renew", "csr": "csr" }));

    let frame: TransportFrame = serde_json::from_value(
        serde_json::json!({ "type": "renewed", "client_certificate": "pem" }),
    )
    .unwrap();
    assert!(matches!(
        frame,
        TransportFrame::Renewed { client_certificate } if client_certificate == "pem"
    ));
    let frame: TransportFrame =
        serde_json::from_value(serde_json::json!({ "type": "renew_failed", "error": "no" }))
            .unwrap();
    assert!(matches!(frame, TransportFrame::RenewFailed { error } if error == "no"));
}

#[test]
fn command_frame_round_trips() {
    let frame = TransportFrame::Command {
        command: AgentCommand {
            id: "cmd-1".into(),
            module: "settings".into(),
            action: "get_system".into(),
            ..Default::default()
        },
    };

    let value: Value = serde_json::from_str(&serde_json::to_string(&frame).unwrap()).unwrap();
    assert_eq!(value["type"], "command");
    assert_eq!(value["command"]["id"], "cmd-1");
}

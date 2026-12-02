use serde_json::json;

use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::agent::selinux::relabel_written;
use crate::agent::tree::{read_text, write_text};
use crate::{actions, module_impl};

use crate::types::{FileReadRequest, FileWriteRequest};

#[derive(Clone, Copy, Debug)]
pub struct FilesModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "files",
    feature: "files",
    description: "Read and write host files for managed configuration.",
    status: ModuleStatus::Available,
    actions: &["capabilities", "read", "write"],
    privileged_actions: &["write"],
};

module_impl!(FilesModule, INFO, Action);

actions!(Action [payload user] => {
    Read: FileReadRequest => {
        Ok(json!({ "path": payload.path, "contents": read_text(&payload.path)? }))
    },
    Write: FileWriteRequest => {
        write_text(&payload.path, &payload.contents, payload.dry_run)?;
        relabel_written(&payload.path, payload.selinux.as_ref(), payload.dry_run)
    }
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::modules::Act;
    use crate::prelude::fs;
    use crate::types::SelinuxOptions;

    #[test]
    fn dry_run_write_does_not_create_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("managed.conf");
        let response = Write(FileWriteRequest {
            path,
            contents: "enabled=true\n".into(),
            dry_run: true,
            selinux: None,
        })
        .handle(None)
        .unwrap();

        assert_eq!(response["written"], false);
        assert_eq!(response["dry_run"], true);
        assert!(!dir.path().join("managed.conf").exists());
    }

    #[test]
    fn only_regular_files_are_read_or_written() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        Read(FileReadRequest { path: fifo.clone() })
            .handle(None)
            .unwrap_err();
        Write(FileWriteRequest {
            path: fifo,
            contents: "x".into(),
            dry_run: false,
            selinux: None,
        })
        .handle(None)
        .unwrap_err();
        Read(FileReadRequest {
            path: "/dev/zero".into(),
        })
        .handle(None)
        .unwrap_err();
        Read(FileReadRequest {
            path: dir.path().into(),
        })
        .handle(None)
        .unwrap_err();

        let path = dir.path().join("managed.conf");
        fs::write(&path, "a much longer old value\n").unwrap();
        Write(FileWriteRequest {
            path: path.clone(),
            contents: "new\n".into(),
            dry_run: false,
            selinux: None,
        })
        .handle(None)
        .unwrap();
        let response = Read(FileReadRequest { path }).handle(None).unwrap();
        assert_eq!(response["contents"], "new\n");
    }

    #[test]
    fn write_can_apply_selinux_context() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("managed.conf");
        let response = Write(FileWriteRequest {
            path,
            contents: "enabled=true\n".to_owned(),
            dry_run: true,
            selinux: Some(SelinuxOptions {
                context_type: Some("container_file_t".to_owned()),
                ..SelinuxOptions::default()
            }),
        })
        .handle(None)
        .unwrap();

        assert_eq!(response["selinux"].as_array().unwrap().len(), 2);
        assert!(
            response["selinux"][0]["command"]
                .as_str()
                .unwrap()
                .contains("semanage fcontext -a -t container_file_t")
        );
        assert!(
            response["selinux"][1]["command"]
                .as_str()
                .unwrap()
                .contains("restorecon -v")
        );
    }
}

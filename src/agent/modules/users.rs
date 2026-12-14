use std::{
    io::Write as _,
    os::fd::{AsFd, OwnedFd},
};

use nix::{
    errno::Errno,
    fcntl::{AT_FDCWD, OFlag, openat, renameat},
    sys::stat::{Mode, fchmod, mkdirat},
    unistd::{Gid, Uid, UnlinkatFlags, fchown, fsync, unlinkat},
};
use serde_json::json;

use crate::agent::host_command::{HostCommand, option_arg};
use crate::agent::module_support::{ModuleInfo, ModuleStatus};
use crate::prelude::*;
use crate::{actions, module_impl};

pub const ADMIN_GROUP: &str = "ultramarine-admin";
const MAX_KEYS: usize = 100;
const MAX_KEY_LEN: usize = 16 * 1024;
const AUTHORIZED_KEYS: &str = "authorized_keys";
const MAX_NAME_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String")]
struct AccountName(String);

#[derive(Clone, Copy, Debug)]
pub struct UsersModule;

const INFO: ModuleInfo = ModuleInfo {
    name: "users",
    feature: "users",
    description: "Inspect and manage local users, groups, and account-related configuration.",
    status: ModuleStatus::Available,
    actions: &[
        "capabilities",
        "plan",
        "list",
        "status",
        "create",
        "update",
        "delete",
        "set_password",
        "set_authorized_keys",
        "add_admin",
        "groups",
    ],
    privileged_actions: &[
        "create",
        "update",
        "delete",
        "set_password",
        "set_authorized_keys",
        "add_admin",
    ],
};

actions!(Action [payload user action] => {
    List => Ok(json!({ "users": parse_passwd(&read_file("/etc/passwd")?) })),
    Groups => Ok(json!({ "groups": parse_group(&read_file("/etc/group")?) })),
    Status { name: AccountName } => {
        Ok(HostCommand::new("id")
            .args([&payload.name])
            .for_action(&INFO, action, user)
            .run()?
            .into_json())
    },
    Create {
        name: AccountName,
        shell: Option<String>,
        home: Option<String>,
        #[serde(default)]
        system: bool,
        #[serde(default)]
        dry_run: bool,
    } => {
        let mut args = Vec::new();
        // useradd spells it `--home-dir`, usermod spells it `--home`. thanks shadow-utils
        if payload.system {
            args.push("--system".to_owned());
        }
        option_arg(&mut args, "--shell", payload.shell);
        option_arg(&mut args, "--home-dir", payload.home);
        args.push(payload.name.into());
        Ok(HostCommand::new("useradd")
            .args(&args)
            .for_action(&INFO, action, user)
            .dry_run(payload.dry_run)
            .run()?
            .into_json())
    },
    Update {
        name: AccountName,
        shell: Option<String>,
        home: Option<String>,
        groups: Option<Vec<AccountName>>,
        #[serde(default)]
        dry_run: bool,
    } => {
        let mut args = Vec::new();
        option_arg(&mut args, "--shell", payload.shell);
        option_arg(&mut args, "--home", payload.home);
        if let Some(groups) = payload.groups {
            let groups: Vec<&str> = groups.iter().map(AsRef::as_ref).collect();
            args.extend(["--groups".into(), groups.join(",")]);
        }
        args.push(payload.name.into());
        Ok(HostCommand::new("usermod")
            .args(&args)
            .for_action(&INFO, action, user)
            .dry_run(payload.dry_run)
            .run()?
            .into_json())
    },
    Delete {
        name: AccountName,
        #[serde(default)]
        dry_run: bool,
    } => {
        Ok(HostCommand::new("userdel")
            .args([&payload.name])
            .for_action(&INFO, action, user)
            .dry_run(payload.dry_run)
            .run()?
            .into_json())
    },
    SetPassword {
        name: AccountName,
        password_hash: String,
        #[serde(default)]
        dry_run: bool,
    } => {
        validate_password_hash(&payload.password_hash)?;
        // hash goes over stdin, never argv where any local user could read it
        let line = format!("{}:{}\n", payload.name, payload.password_hash);
        let display = format!("chpasswd --encrypted <<< '{}:<password hash>'", payload.name);
        let result = HostCommand::new("chpasswd")
            .args(["--encrypted"])
            .stdin(line.as_bytes(), display)
            .dry_run(payload.dry_run)
            .run()?;
        Ok(json!(result))
    },
    SetAuthorizedKeys {
        name: AccountName,
        keys: Vec<String>,
        #[serde(default)]
        dry_run: bool,
    } => {
        let contents = authorized_keys(&payload.keys)?;
        let account = nix::unistd::User::from_name(payload.name.as_ref())
            .with_context(|| format!("failed to look up `{}`", payload.name))?
            .with_context(|| format!("no account named `{}`", payload.name))?;
        let path = account.dir.join(".ssh").join(AUTHORIZED_KEYS);
        if !payload.dry_run {
            write_authorized_keys(&account.dir, account.uid, account.gid, contents.as_bytes())?;
        }
        // default labels (ssh_home_t) so sshd can read it
        let selinux = crate::agent::selinux::restorecon(
            &account.dir.join(".ssh"),
            &["-R"],
            payload.dry_run,
        )?;
        Ok(json!({
            "name": payload.name, "path": path,
            "keys": payload.keys.len(),
            "written": !payload.dry_run,
            "dry_run": payload.dry_run, "selinux": selinux,
        }))
    },
    AddAdmin {
        name: AccountName,
        #[serde(default)]
        dry_run: bool,
    } => {
        Ok(HostCommand::new("usermod")
            .args(["--append", "--groups", ADMIN_GROUP, payload.name.as_ref()])
            .for_action(&INFO, action, user)
            .dry_run(payload.dry_run)
            .run()?
            .into_json())
    },
});

module_impl!(UsersModule, INFO, Action);

impl TryFrom<String> for AccountName {
    type Error = anyhow::Error;

    fn try_from(name: String) -> Result<Self> {
        validate_name(&name)?;
        Ok(Self(name))
    }
}

impl From<AccountName> for String {
    fn from(name: AccountName) -> Self {
        name.0
    }
}

impl AsRef<str> for AccountName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for AccountName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_name(name: &str) -> Result<()> {
    let base = name.strip_suffix('$').unwrap_or(name);
    ensure!(
        (1..=MAX_NAME_LEN).contains(&name.len())
            && !base.starts_with(['-', '.'])
            && !base.bytes().all(|byte| byte.is_ascii_digit())
            && base
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')),
        "`{name}` is not a valid account or group name: use 1 to {MAX_NAME_LEN} letters, \
         digits, `_`, `.` and `-`, not starting with `-` or `.` and not only digits"
    );
    Ok(())
}

fn validate_password_hash(hash: &str) -> Result<()> {
    ensure!(
        !hash.is_empty()
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b':'),
        "password_hash must be a crypt(3) hash: printable ASCII without spaces or `:`"
    );
    Ok(())
}

fn authorized_keys(keys: &[String]) -> Result<String> {
    ensure!(
        keys.len() <= MAX_KEYS,
        "at most {MAX_KEYS} keys are accepted"
    );
    let mut contents = String::new();
    for key in keys {
        let key = key.trim();
        ensure!(
            !key.is_empty() && key.len() <= MAX_KEY_LEN,
            "keys must be 1 to {MAX_KEY_LEN} characters"
        );
        // a newline would sneak in a second, unvalidated key
        ensure!(
            !key.chars().any(char::is_control),
            "keys must be single lines without control characters"
        );
        ensure!(
            key.split_whitespace().any(|field| {
                ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-sha2-"]
                    .iter()
                    .any(|prefix| field.starts_with(prefix))
            }),
            "`{}` is not an OpenSSH public key",
            key.chars().take(32).collect::<String>()
        );
        contents.push_str(key);
        contents.push('\n');
    }
    Ok(contents)
}

fn write_authorized_keys(home: &Path, uid: Uid, gid: Gid, contents: &[u8]) -> Result<PathBuf> {
    let directory = OFlag::O_DIRECTORY | OFlag::O_RDONLY | OFlag::O_CLOEXEC;
    let home_fd = openat(AT_FDCWD, home, directory, Mode::empty())
        .with_context(|| format!("failed to open `{}`", home.display()))?;
    match mkdirat(&home_fd, ".ssh", Mode::from_bits_truncate(0o700)) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(error) => return Err(error).context("failed to create `.ssh`"),
    }
    let ssh_fd = openat(
        &home_fd,
        ".ssh",
        directory | OFlag::O_NOFOLLOW,
        Mode::empty(),
    )
    .with_context(|| format!("`{}/.ssh` is not a directory", home.display()))?;
    fchown(&ssh_fd, Some(uid), Some(gid)).context("failed to chown `.ssh`")?;
    fchmod(&ssh_fd, Mode::from_bits_truncate(0o700)).context("failed to chmod `.ssh`")?;

    let temporary = format!(
        ".{AUTHORIZED_KEYS}.tetra-{}-{:08x}",
        std::process::id(),
        rand::random::<u32>()
    );
    let result = write_new_file(&ssh_fd, &temporary, uid, gid, contents)
        .and_then(|()| {
            renameat(&ssh_fd, temporary.as_str(), &ssh_fd, AUTHORIZED_KEYS)
                .context("failed to install `authorized_keys`")
        })
        .and_then(|()| fsync(&ssh_fd).context("failed to sync `.ssh`"));
    if result.is_err() {
        unlinkat(&ssh_fd, temporary.as_str(), UnlinkatFlags::NoRemoveDir).ok();
    }
    result.map(|()| home.join(".ssh").join(AUTHORIZED_KEYS))
}

fn write_new_file(dir: &OwnedFd, name: &str, uid: Uid, gid: Gid, contents: &[u8]) -> Result<()> {
    let fd = openat(
        dir.as_fd(),
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .context("failed to create the new `authorized_keys`")?;
    fchown(&fd, Some(uid), Some(gid)).context("failed to chown `authorized_keys`")?;
    // the umask might've narrowed the mode
    fchmod(&fd, Mode::from_bits_truncate(0o600)).context("failed to chmod `authorized_keys`")?;
    let mut file = fs::File::from(fd);
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

fn read_file(path: &str) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("failed to read `{path}`"))
}

fn parse_passwd(contents: &str) -> Vec<Value> {
    contents
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            (fields.len() >= 7).then(|| {
                json!({
                    "name": fields[0],
                    "uid": fields[2],
                    "gid": fields[3],
                    "gecos": fields[4],
                    "home": fields[5],
                    "shell": fields[6],
                })
            })
        })
        .collect()
}

fn parse_group(contents: &str) -> Vec<Value> {
    contents
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            (fields.len() >= 4).then(|| {
                json!({
                    "name": fields[0],
                    "gid": fields[2],
                    "members": fields[3].split(',').filter(|member| !member.is_empty()).collect::<Vec<_>>(),
                })
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::modules::Act;
    use crate::agent::modules::Mod;

    #[test]
    fn parses_passwd_entries() {
        let users = parse_passwd("root:x:0:0:root:/root:/bin/bash\n");
        assert_eq!(users[0]["name"], "root");
        assert_eq!(users[0]["home"], "/root");
    }

    #[test]
    fn parses_group_entries() {
        let groups = parse_group("wheel:x:10:root,admin\n");
        assert_eq!(groups[0]["name"], "wheel");
        assert_eq!(groups[0]["members"][0], "root");
    }

    #[test]
    fn dry_run_create_does_not_call_useradd() {
        let response = Create {
            name: account("testuser"),
            shell: None,
            home: None,
            system: false,
            dry_run: true,
        }
        .handle(None)
        .unwrap();

        assert_eq!(response["command"], "useradd testuser");
        assert_eq!(response["dry_run"], true);
        assert!(response["status"].is_null());
    }

    #[test]
    fn set_password_keeps_the_hash_out_of_the_command() {
        let hash = "$y$j9T$salt$hash";
        let response = SetPassword {
            name: account("alice"),
            password_hash: hash.into(),
            dry_run: true,
        }
        .handle(None)
        .unwrap();
        assert_eq!(
            response["command"],
            "chpasswd --encrypted <<< 'alice:<password hash>'"
        );
        assert_eq!(response["dry_run"], true);
        assert!(!response.to_string().contains(hash));

        for bad in ["", "$y$x:0", "$y$x\nroot:$y$y", "$y$ x", "$y$\tx"] {
            let error = SetPassword {
                name: account("alice"),
                password_hash: bad.into(),
                dry_run: true,
            }
            .handle(None)
            .unwrap_err();
            assert!(
                error.to_string().contains("password_hash"),
                "{bad:?}: {error}"
            );
        }
        validate_password_hash("!$6$rounds=5000$salt$hash").unwrap();
    }

    #[test]
    fn add_admin_appends_the_admin_group() {
        let response = AddAdmin {
            name: account("alice"),
            dry_run: true,
        }
        .handle(None)
        .unwrap();
        assert_eq!(
            response["command"],
            "usermod --append --groups ultramarine-admin alice"
        );
        assert!(INFO.is_privileged("add_admin"));
    }

    fn account(name: &str) -> AccountName {
        AccountName::try_from(name.to_owned()).unwrap()
    }

    #[test]
    fn names_are_validated() {
        for good in ["alice", "Bob_2", "svc-web.01", "_apt", "host1$", "a"] {
            validate_name(good).unwrap();
        }
        for bad in [
            "",
            "--help",
            "-x",
            ".hidden",
            "1000",
            "$",
            "al ice",
            "alice,wheel",
            "a:b",
            "a/b",
            "élise",
            &"a".repeat(MAX_NAME_LEN + 1),
        ] {
            validate_name(bad).unwrap_err();
        }
    }

    #[test]
    fn every_action_taking_a_name_refuses_an_option() {
        for action in [
            "status",
            "create",
            "update",
            "delete",
            "set_authorized_keys",
            "add_admin",
        ] {
            let error = UsersModule
                .handle(
                    action,
                    json!({"name": "--help", "keys": [], "dry_run": true}),
                    None,
                )
                .unwrap_err();
            assert!(
                error.to_string().contains("not a valid"),
                "{action}: {error}"
            );
        }
        let set_password = json!({
            "name": "--help", "password_hash": "$y$x", "dry_run": true
        });
        UsersModule
            .handle("set_password", set_password, None)
            .unwrap_err();
        let groups = json!({
            "name": "alice", "groups": ["wheel,root"], "dry_run": true
        });
        UsersModule.handle("update", groups, None).unwrap_err();
    }

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq1 alice@laptop";

    #[test]
    fn authorized_keys_are_validated_one_per_line() {
        assert_eq!(
            authorized_keys(&[KEY.into(), format!("  {KEY}  ")]).unwrap(),
            format!("{KEY}\n{KEY}\n")
        );
        assert_eq!(authorized_keys(&[]).unwrap(), "");
        authorized_keys(&[
            r#"from="10.0.0.0/8",no-pty sk-ssh-ed25519@openssh.com AAAA key"#.into(),
        ])
        .unwrap();
        for bad in [
            format!("{KEY}\nssh-rsa AAAA injected"),
            "not a key".to_owned(),
            String::new(),
            format!("{KEY}\0"),
        ] {
            authorized_keys(&[bad]).unwrap_err();
        }
        authorized_keys(&vec![KEY.to_owned(); MAX_KEYS + 1]).unwrap_err();
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn writes_authorized_keys_private_and_owned_by_the_user() {
        let home = tempfile::tempdir().unwrap();
        let (uid, gid) = (Uid::current(), Gid::current());
        let path = write_authorized_keys(home.path(), uid, gid, b"one\n").unwrap();
        assert_eq!(path, home.path().join(".ssh/authorized_keys"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "one\n");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&home.path().join(".ssh")), 0o700);

        fs::set_permissions(
            home.path().join(".ssh"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        write_authorized_keys(home.path(), uid, gid, b"two\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "two\n");
        assert_eq!(mode(&home.path().join(".ssh")), 0o700);
        assert_eq!(fs::read_dir(home.path().join(".ssh")).unwrap().count(), 1);
    }

    #[test]
    fn symlinks_in_the_home_directory_are_not_followed() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (uid, gid) = (Uid::current(), Gid::current());

        std::os::unix::fs::symlink(outside.path(), home.path().join(".ssh")).unwrap();
        write_authorized_keys(home.path(), uid, gid, b"key\n").unwrap_err();
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
        fs::remove_file(home.path().join(".ssh")).unwrap();

        let target = outside.path().join("victim");
        fs::write(&target, "untouched").unwrap();
        fs::create_dir_all(home.path().join(".ssh")).unwrap();
        std::os::unix::fs::symlink(&target, home.path().join(".ssh/authorized_keys")).unwrap();
        let path = write_authorized_keys(home.path(), uid, gid, b"key\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
        assert!(
            !fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "key\n");
    }

    #[test]
    fn set_authorized_keys_dry_run_does_not_write() {
        let name = nix::unistd::User::from_uid(Uid::current())
            .unwrap()
            .unwrap()
            .name;
        let response = SetAuthorizedKeys {
            name: account(&name),
            keys: vec![KEY.into()],
            dry_run: true,
        }
        .handle(None)
        .unwrap();
        assert_eq!(response["written"], false);
        assert_eq!(response["keys"], 1);
        assert!(
            response["path"]
                .as_str()
                .unwrap()
                .ends_with("/.ssh/authorized_keys")
        );
        SetAuthorizedKeys {
            name: account("no-such-user-tetra-test"),
            keys: vec![],
            dry_run: true,
        }
        .handle(None)
        .unwrap_err();
    }
}

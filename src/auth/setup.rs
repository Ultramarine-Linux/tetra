use subtle::ConstantTimeEq;

use crate::prelude::*;

use super::{
    seal::{Sealed, StoreKey},
    store::{self, Extra, Header, Record, StoreLock},
    throttle::doubling_backoff,
};

const MARKER_FILE: &str = "setup-complete";
const CODE_FILE: &str = "setup-code.json";
const RUN_CODE_FILE: &str = "setup-code";
const ISSUE_FILE: &str = "50-tetra-setup.issue";
const CODE_PURPOSE: &str = "setup-code";
const CODE_CHARS: usize = 8;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const FREE_ATTEMPTS: u32 = 3;
// this global counter is what stops guessing from many addresses.
// AddressThrottle only slows down one noisy address way sooner. the count is
// stored, so restarting Tetra doesn't reset it
const ROTATE_AFTER: u32 = 20;
const MAX_BACKOFF: i64 = 300;

#[derive(Debug, Clone)]
pub struct SetupPaths {
    pub state_dir: PathBuf,
    pub auth_dir: PathBuf,
    pub run_dir: PathBuf,
    pub issue_dir: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
struct CodeFile {
    #[serde(flatten)]
    header: Header,
    code: Sealed,
    created_at: i64,
    #[serde(default)]
    failures: u32,
    #[serde(default)]
    retry_at: i64,
    #[serde(flatten)]
    extra: Extra,
}

#[derive(Debug, Serialize, Deserialize)]
struct MarkerFile {
    #[serde(flatten)]
    header: Header,
    completed_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completed_by: Option<String>,
    #[serde(flatten)]
    extra: Extra,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemError {
    Complete,
    RateLimited { retry_after: i64 },
    Invalid,
}

#[derive(Debug, Clone)]
pub struct Setup {
    paths: SetupPaths,
}

impl Record for CodeFile {
    fn header(&self) -> &Header {
        &self.header
    }
    fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }
}

impl Record for MarkerFile {
    fn header(&self) -> &Header {
        &self.header
    }
    fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }
}

impl Setup {
    #[must_use]
    pub const fn new(paths: SetupPaths) -> Self {
        Self { paths }
    }

    fn code_path(&self) -> PathBuf {
        self.paths.auth_dir.join(CODE_FILE)
    }

    fn marker_path(&self) -> PathBuf {
        self.paths.state_dir.join(MARKER_FILE)
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        // fail closed, a marker we can't check must not reopen setup. never cached
        // either
        self.marker_path().try_exists().unwrap_or_else(|error| {
            eprintln!("cannot check the setup marker, treating setup as complete: {error}");
            true
        })
    }

    pub fn ensure_code(&self, key: &StoreKey, now: i64) -> Result<Option<String>> {
        let _lock = StoreLock::acquire(&self.paths.auth_dir)?;
        if self.is_complete() {
            return Ok(None);
        }
        self.load_or_create(key, now).map(|(code, _)| Some(code))
    }

    fn load_or_create(&self, key: &StoreKey, now: i64) -> Result<(String, CodeFile)> {
        if let Some(file) = store::read::<CodeFile>(&self.code_path())? {
            let code = key.decrypt(CODE_PURPOSE, &file.code)?;
            return Ok((String::from_utf8(code)?, file));
        }
        self.create(key, now, 0)
    }

    fn create(&self, key: &StoreKey, now: i64, retry_at: i64) -> Result<(String, CodeFile)> {
        let code = generate_code();
        let mut file = CodeFile {
            header: Header::default(),
            code: key.encrypt(CODE_PURPOSE, code.as_bytes())?,
            created_at: now,
            failures: 0,
            retry_at,
            extra: Extra::new(),
        };
        store::write(&self.code_path(), &mut file)?;
        Ok((code, file))
    }

    pub fn publish(&self, code: &str) -> Result<()> {
        // /run/tetra also holds the OOBE's socket so it has to stay traversable, only
        // the code file is private
        fs::create_dir_all(&self.paths.run_dir)
            .with_context(|| format!("failed to create `{}`", self.paths.run_dir.display()))?;
        store::replace(
            &self.paths.run_dir.join(RUN_CODE_FILE),
            format!("{code}\n").as_bytes(),
            0o600,
        )?;
        fs::create_dir_all(&self.paths.issue_dir)
            .with_context(|| format!("failed to create `{}`", self.paths.issue_dir.display()))?;
        let banner = format!(
            "Ultramarine Server setup code: {code}\n\
             Open one of these addresses in a web browser to finish setup:\n\
             IPv4: https://\\4:6623\n\
             IPv6: https://[\\6]:6623\n\
             Use the address available on your network and enter the code above.\n\n"
        );
        // root only like the code file. agetty reads it as root and any local user who
        // could read it could redeem the code
        let issue = self.paths.issue_dir.join(ISSUE_FILE);
        store::replace(&issue, banner.as_bytes(), 0o600)
    }

    pub fn unpublish(&self) -> Result<()> {
        store::remove(&self.paths.run_dir.join(RUN_CODE_FILE))?;
        store::remove(&self.paths.issue_dir.join(ISSUE_FILE))
    }

    pub fn redeem(&self, key: &StoreKey, input: &str, now: i64) -> Result<Result<(), RedeemError>> {
        let _lock = StoreLock::acquire(&self.paths.auth_dir)?;
        if self.is_complete() {
            return Ok(Err(RedeemError::Complete));
        }
        let (code, mut file) = self.load_or_create(key, now)?;
        if now < file.retry_at {
            return Ok(Err(RedeemError::RateLimited {
                retry_after: file.retry_at.saturating_sub(now),
            }));
        }
        let matches: bool = normalize(input)
            .as_bytes()
            .ct_eq(normalize(&code).as_bytes())
            .into();
        if matches {
            if file.failures > 0 {
                file.failures = 0;
                file.retry_at = 0;
                store::write(&self.code_path(), &mut file)?;
            }
            return Ok(Ok(()));
        }

        file.failures = file.failures.saturating_add(1);
        if file.failures >= ROTATE_AFTER {
            eprintln!("setup code: {ROTATE_AFTER} wrong codes, rotating the code");
            let (code, _) = self.create(key, now, now.saturating_add(MAX_BACKOFF))?;
            if let Err(error) = self.publish(&code) {
                eprintln!("failed to publish the rotated setup code: {error:#}");
            }
        } else {
            if let Some(excess) = file.failures.checked_sub(FREE_ATTEMPTS) {
                file.retry_at = now.saturating_add(doubling_backoff(excess, 1, MAX_BACKOFF));
            }
            store::write(&self.code_path(), &mut file)?;
        }
        Ok(Err(RedeemError::Invalid))
    }

    pub fn complete(&self, completed_by: Option<&str>, now: i64) -> Result<bool> {
        let _lock = StoreLock::acquire(&self.paths.auth_dir)?;
        if self.is_complete() {
            return Ok(false);
        }
        store::write(
            &self.marker_path(),
            &mut MarkerFile {
                header: Header::default(),
                completed_at: now,
                completed_by: completed_by.map(str::to_owned),
                extra: Extra::new(),
            },
        )?;
        store::remove(&self.code_path())?;
        self.unpublish()?;
        Ok(true)
    }
}

fn generate_code() -> String {
    let mut bytes = [0_u8; CODE_CHARS];
    rand::fill(&mut bytes);
    let raw: String = bytes
        .iter()
        .map(|byte| char::from(ALPHABET[usize::from(byte % 32)]))
        .collect();
    format!("{}-{}", &raw[..4], &raw[4..])
}

fn normalize(input: &str) -> String {
    input
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| match ch.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::testing::FakeSealer;
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        _dir: tempfile::TempDir,
        setup: Setup,
        key: StoreKey,
        paths: SetupPaths,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let paths = SetupPaths {
            state_dir: dir.path().join("lib"),
            auth_dir: dir.path().join("lib/auth"),
            run_dir: dir.path().join("run/tetra"),
            issue_dir: dir.path().join("run/issue.d"),
        };
        let key = StoreKey::load_or_create(&paths.auth_dir.join("key"), &FakeSealer).unwrap();
        Fixture {
            _dir: dir,
            setup: Setup::new(paths.clone()),
            key,
            paths,
        }
    }

    #[test]
    fn the_code_is_persistent_until_setup_completes() {
        let f = fixture();
        let code = f.setup.ensure_code(&f.key, 0).unwrap().unwrap();
        assert_eq!(code.len(), 9);
        assert_eq!(f.setup.ensure_code(&f.key, 100).unwrap().unwrap(), code);
        let stored = fs::read_to_string(f.paths.auth_dir.join(CODE_FILE)).unwrap();
        assert!(!stored.contains(&code));

        f.setup
            .redeem(&f.key, &code.to_lowercase(), 1)
            .unwrap()
            .unwrap();
        f.setup.complete(Some("alice"), 2).unwrap();
        assert!(f.setup.is_complete());
        assert_eq!(f.setup.ensure_code(&f.key, 3).unwrap(), None);
        assert_eq!(
            f.setup.redeem(&f.key, &code, 4).unwrap(),
            Err(RedeemError::Complete)
        );
        assert!(!f.paths.auth_dir.join(CODE_FILE).exists());
    }

    #[test]
    fn publishes_to_the_console_and_unpublishes_on_completion() {
        let f = fixture();
        let code = f.setup.ensure_code(&f.key, 0).unwrap().unwrap();
        fs::create_dir_all(&f.paths.run_dir).unwrap();
        fs::set_permissions(&f.paths.run_dir, fs::Permissions::from_mode(0o755)).unwrap();
        f.setup.publish(&code).unwrap();
        assert_eq!(
            fs::metadata(&f.paths.run_dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let banner = fs::read_to_string(f.paths.issue_dir.join(ISSUE_FILE)).unwrap();
        assert!(banner.contains(&code));
        assert!(banner.contains(r"https://\4:6623"));
        assert!(banner.contains(r"https://[\6]:6623"));
        let run = f.paths.run_dir.join(RUN_CODE_FILE);
        assert_eq!(fs::read_to_string(&run).unwrap().trim(), code);
        assert_eq!(
            fs::metadata(&run).unwrap().permissions().mode() & 0o777,
            0o600
        );

        f.setup.complete(None, 1).unwrap();
        assert!(!run.exists());
        assert!(!f.paths.issue_dir.join(ISSUE_FILE).exists());
    }

    #[test]
    fn wrong_codes_back_off_then_rotate() {
        let f = fixture();
        let code = f.setup.ensure_code(&f.key, 0).unwrap().unwrap();
        let mut now = 0;
        for _ in 0..FREE_ATTEMPTS {
            assert_eq!(
                f.setup.redeem(&f.key, "WRONG-CODE", now).unwrap(),
                Err(RedeemError::Invalid)
            );
        }
        assert_eq!(
            f.setup.redeem(&f.key, &code, now).unwrap(),
            Err(RedeemError::RateLimited { retry_after: 1 })
        );
        let mut rotated = false;
        for _ in 0..ROTATE_AFTER {
            now += MAX_BACKOFF;
            f.setup
                .redeem(&f.key, "WRONG-CODE", now)
                .unwrap()
                .unwrap_err();
            if f.setup.ensure_code(&f.key, now).unwrap().unwrap() != code {
                rotated = true;
                break;
            }
        }
        assert!(rotated, "code was not rotated");
        now += MAX_BACKOFF;
        assert_eq!(
            f.setup.redeem(&f.key, &code, now).unwrap(),
            Err(RedeemError::Invalid)
        );
        let fresh = f.setup.ensure_code(&f.key, now).unwrap().unwrap();
        let banner = fs::read_to_string(f.paths.issue_dir.join(ISSUE_FILE)).unwrap();
        assert!(banner.contains(&fresh));
        now += MAX_BACKOFF;
        f.setup.redeem(&f.key, &fresh, now).unwrap().unwrap();
    }
}

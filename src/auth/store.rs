//! Versioned, root-only JSON files under `/var/lib/tetra`.
//!
//! Every file Tetra stores for login and authorization goes through this
//! module so the rollback rules live in one place (expand/contract, so a
//! bootc rollback to the previous release keeps working):
//!
//! - Each file carries a [`Header`]: `schema` is the version of the build that
//!   wrote it, and `compat` is the oldest schema that can safely read it. A
//!   reader refuses a file whose `compat` is newer than its own [`SCHEMA`].
//! - New fields are added with `#[serde(default)]`, never removed or
//!   repurposed in the same release, and stored records never use
//!   `deny_unknown_fields`.
//! - Records keep fields they do not know in an `extra` map (`#[serde(flatten)]`),
//!   so an older build that rewrites a file does not drop data a newer build
//!   added.
//! - Enums stored on disk are read through [`Tolerant`]: a variant this build
//!   does not know (a new page, mode or kind) is kept as opaque JSON that
//!   grants nothing and is written back unchanged, instead of making the
//!   whole file unreadable.
//!
//! Writes are atomic (temporary file, `fsync`, `rename`), files are created
//! `0600` and directories `0700`. [`StoreLock`] serializes read-modify-write
//! cycles between the daemon and the root-only CLI. [`Cached`] keeps what a
//! file was parsed into until the file changes.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{File, OpenOptions, Permissions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use nix::fcntl::{Flock, FlockArg};
use serde::de::DeserializeOwned;
use serde_json::Map;

use crate::prelude::*;

/// Schema version written by this build.
pub const SCHEMA: u32 = 1;
const FILE_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;
const LOCK_FILE: &str = ".lock";

/// Unknown fields preserved across a read-modify-write cycle.
pub type Extra = Map<String, Value>;

/// A stored value that may come from a newer build: [`Tolerant::Known`] when
/// this build understands it, the raw JSON otherwise. Serializes back to
/// exactly what was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Tolerant<T> {
    Known(T),
    Unknown(Value),
}

/// Version header present at the top level of every stored file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// Schema of the build that last wrote the file.
    pub schema: u32,
    /// Oldest schema that can safely read the file.
    pub compat: u32,
}

/// A top-level stored file.
pub trait Record: Serialize + DeserializeOwned {
    /// Oldest schema that can read what this build writes. Raise it only in
    /// the "contract" release, after a release that already understood the
    /// new shape.
    const COMPAT: u32 = 1;

    fn header(&self) -> &Header;
    fn header_mut(&mut self) -> &mut Header;
}

/// Exclusive advisory lock on a store directory, held for one
/// read-modify-write cycle. Released on drop.
pub struct StoreLock {
    _lock: Flock<File>,
}

/// `(inode, size, mtime, mtime_nsec)` of a file, `None` while it is missing.
/// Every write renames a new file into place, so it changes the inode.
type FileStamp = Option<(u64, u64, i64, i64)>;

/// What store files were parsed into, one per key `K`, kept until their
/// file changes.
///
/// A change is seen in the file's inode, size and mtime. Writers in this process
/// also [`invalidate`](Self::invalidate) the key once they wrote, so a read
/// never returns what a finished write replaced. Clones share the cache.
/// Read-modify-write cycles read the file itself, under the [`StoreLock`].
pub struct Cached<T: ?Sized, K = ()> {
    state: Arc<Mutex<CacheState<T, K>>>,
}

struct CacheState<T: ?Sized, K> {
    /// Counts invalidations, so a value read before one is not kept.
    generation: u64,
    entries: BTreeMap<K, (FileStamp, Arc<T>)>,
}

impl<T> Tolerant<T> {
    /// The value, if this build understands it.
    #[must_use]
    pub const fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown(_) => None,
        }
    }
}

impl<T: Default> Default for Tolerant<T> {
    fn default() -> Self {
        Self::Known(T::default())
    }
}

impl<T> From<T> for Tolerant<T> {
    fn from(value: T) -> Self {
        Self::Known(value)
    }
}

impl Default for Header {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            compat: 1,
        }
    }
}

/// Read `path`, returning `None` when it does not exist.
///
/// # Errors
/// Fails when the file cannot be read or parsed, or was written by a build
/// that requires a newer reader.
pub fn read<T: Record>(path: &Path) -> Result<Option<T>> {
    let Some(bytes) = read_optional(path)? else {
        return Ok(None);
    };
    let record: T = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse `{}`", path.display()))?;
    ensure_readable(path, *record.header())?;
    Ok(Some(record))
}

/// Read `path` as JSON with a readable [`Header`], for records that must
/// look at the value before choosing how to parse it. `None` when it does
/// not exist.
///
/// # Errors
/// Fails as [`read`] does.
pub fn read_value(path: &Path) -> Result<Option<Value>> {
    let Some(bytes) = read_optional(path)? else {
        return Ok(None);
    };
    let value: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse `{}`", path.display()))?;
    let header = Header::deserialize(&value)
        .with_context(|| format!("failed to parse `{}`", path.display()))?;
    ensure_readable(path, header)?;
    Ok(Some(value))
}

fn ensure_readable(path: &Path, header: Header) -> Result<()> {
    ensure!(
        header.compat <= SCHEMA,
        "`{}` needs schema {} or newer, this Tetra reads schema {SCHEMA}",
        path.display(),
        header.compat
    );
    Ok(())
}

/// Read `path`, or `None` when it does not exist.
///
/// # Errors
/// Fails when the file exists but cannot be read.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read `{}`", path.display())),
    }
}

/// Atomically write `record` to `path` with mode `0600`, stamping the header
/// with this build's schema.
///
/// # Errors
/// Fails when the parent directory cannot be created or the file cannot be
/// written or renamed into place.
pub fn write<T: Record>(path: &Path, record: &mut T) -> Result<()> {
    *record.header_mut() = Header {
        schema: SCHEMA,
        compat: T::COMPAT,
    };
    let mut bytes = serde_json::to_vec_pretty(record)?;
    bytes.push(b'\n');
    write_bytes(path, &bytes, FILE_MODE)
}

/// Atomically replace `path` with `bytes`, created with `mode`, in a private
/// (`0700`) parent directory.
///
/// # Errors
/// Fails when the file cannot be written or renamed into place.
pub fn write_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    private_dir(parent_of(path)?)?;
    replace(path, bytes, mode)
}

/// Atomically replace `path` with `bytes`, created with `mode`. The parent
/// directory must exist; its mode is left alone, so this is for files in
/// shared directories such as `/run/tetra`.
///
/// # Errors
/// Fails when the file cannot be written or renamed into place.
pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = parent_of(path)?;
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .with_context(|| format!("`{}` has no file name", path.display()))?;
    let temporary = parent.join(format!(
        ".{name}.tmp-{}-{:08x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary)
            .with_context(|| format!("failed to create `{}`", temporary.display()))?;
        // The umask may have narrowed the mode; set it explicitly.
        file.set_permissions(Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
            .with_context(|| format!("failed to install `{}`", path.display()))?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        fs::remove_file(&temporary).ok();
    }
    result
}

fn parent_of(path: &Path) -> Result<&Path> {
    path.parent()
        .with_context(|| format!("`{}` has no parent directory", path.display()))
}

/// Remove `path`, treating a missing file as success.
///
/// # Errors
/// Fails when the file exists but cannot be removed.
pub fn remove(path: &Path) -> Result<()> {
    remove_if_exists(path).map(drop)
}

/// Atomically replace `path` with `contents` unless it already holds them.
///
/// For files outside the store, such as Caddy sites and unit drop-ins: the
/// file is created with `mode`, and missing parent directories with the
/// default mode. Returns whether the file changed.
///
/// # Errors
/// Fails when a directory cannot be created or the file cannot be written.
pub fn replace_if_changed(path: &Path, contents: &[u8], mode: u32) -> Result<bool> {
    // Also rewrite when only the mode drifted (say a secrets file made 0644).
    let unchanged = fs::metadata(path)
        .is_ok_and(|metadata| metadata.permissions().mode() & 0o777 == mode)
        && fs::read(path).is_ok_and(|existing| existing == contents);
    if unchanged {
        return Ok(false);
    }
    let parent = parent_of(path)?;
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create `{}`", parent.display()))?;
    replace(path, contents, mode)?;
    Ok(true)
}

/// Remove `path`. Returns whether it existed.
///
/// # Errors
/// Fails when the file exists but cannot be removed.
pub fn remove_if_exists(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("failed to remove `{}`", path.display())),
    }
}

/// Create `path` (and parents) if needed and restrict it to `0700`.
///
/// # Errors
/// Fails when the directory cannot be created or its mode cannot be set.
pub fn private_dir(path: &Path) -> Result<()> {
    // Parents get the default mode; the leaf is `0700` from the start rather
    // than briefly umask-wide.
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create `{}`", parent.display()))?;
    }
    match fs::DirBuilder::new().mode(DIR_MODE).create(path) {
        Err(error) if error.kind() != ErrorKind::AlreadyExists => {
            return Err(error).with_context(|| format!("failed to create `{}`", path.display()));
        }
        // Not `is_dir()`: a symlink planted at the leaf must not be followed
        // (and then chmod'ed).
        _ => ensure!(
            fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()),
            "`{}` is not a directory",
            path.display()
        ),
    }
    fs::set_permissions(path, Permissions::from_mode(DIR_MODE))
        .with_context(|| format!("failed to restrict `{}`", path.display()))
}

impl StoreLock {
    /// Block until the lock for `dir` is held.
    ///
    /// # Errors
    /// Fails when the lock file cannot be opened or locked.
    pub fn acquire(dir: &Path) -> Result<Self> {
        private_dir(dir)?;
        let path = dir.join(LOCK_FILE);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(FILE_MODE)
            .open(&path)
            .with_context(|| format!("failed to open `{}`", path.display()))?;
        let lock = Flock::lock(file, FlockArg::LockExclusive)
            .map_err(|(_, errno)| errno)
            .with_context(|| format!("failed to lock `{}`", path.display()))?;
        Ok(Self { _lock: lock })
    }
}

fn stamp(path: &Path) -> Result<FileStamp> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some((
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        ))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read `{}`", path.display())),
    }
}

impl<T: ?Sized, K: Ord> Cached<T, K> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(CacheState {
                generation: 0,
                entries: BTreeMap::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, CacheState<T, K>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The value for `key`, whose file is `path`: the cached one while the
    /// file is unchanged, otherwise `load()`'s.
    ///
    /// # Errors
    /// Fails when `path` cannot be examined or `load` fails; failures are
    /// not cached.
    pub fn get<F, V>(&self, key: K, path: &Path, load: F) -> Result<Arc<T>>
    where
        F: FnOnce() -> Result<V>,
        V: Into<Arc<T>>,
    {
        let generation = self.lock().generation;
        let stamp = stamp(path)?;
        if let Some((cached, value)) = self.lock().entries.get(&key)
            && *cached == stamp
        {
            return Ok(Arc::clone(value));
        }
        let value: Arc<T> = load()?.into();
        let mut state = self.lock();
        if state.generation == generation {
            state.entries.insert(key, (stamp, Arc::clone(&value)));
        }
        drop(state);
        Ok(value)
    }

    /// Forget `key`'s value, after writing its file.
    pub(crate) fn invalidate(&self, key: &K) {
        let mut state = self.lock();
        state.generation = state.generation.wrapping_add(1);
        state.entries.remove(key);
    }

    /// Run `write` (which writes `key`'s file), then forget `key`'s value
    /// whether or not the write succeeded.
    ///
    /// # Errors
    /// Returns `write`'s error.
    pub fn write_through<F, R>(&self, key: &K, write: F) -> Result<R>
    where
        F: FnOnce() -> Result<R>,
    {
        let written = write();
        self.invalidate(key);
        written
    }
}

impl<T: ?Sized, K: Ord> Default for Cached<T, K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: ?Sized, K> Clone for Cached<T, K> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<T: ?Sized, K> std::fmt::Debug for Cached<T, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cached").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cached_values_follow_writes_and_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("value.json");
        let cache: Cached<Option<Example>> = Cached::new();
        let loads = std::cell::Cell::new(0);
        let get = || {
            cache
                .get((), &path, || {
                    loads.set(loads.get() + 1);
                    read::<Example>(&path)
                })
                .unwrap()
                .as_ref()
                .as_ref()
                .map(|example| example.value)
        };
        // A missing file is cached as missing until it appears.
        assert_eq!(get(), None);
        assert_eq!(get(), None);
        assert_eq!(loads.get(), 1);
        write(
            &path,
            &mut Example {
                value: 1,
                ..Example::default()
            },
        )
        .unwrap();
        assert_eq!(get(), Some(1));
        assert_eq!(get(), Some(1));
        assert_eq!(loads.get(), 2);
        // Another writer's file has a new inode.
        write(
            &path,
            &mut Example {
                value: 2,
                ..Example::default()
            },
        )
        .unwrap();
        assert_eq!(get(), Some(2));
        assert_eq!(loads.get(), 3);
        cache.invalidate(&());
        assert_eq!(get(), Some(2));
        assert_eq!(loads.get(), 4);
        // A read that started before an invalidation is not kept.
        cache.invalidate(&());
        cache
            .get((), &path, || {
                cache.invalidate(&());
                read::<Example>(&path)
            })
            .unwrap();
        assert_eq!(get(), Some(2));
        assert_eq!(loads.get(), 5);
    }

    #[derive(Debug, Default, Serialize, Deserialize)]
    struct Example {
        #[serde(flatten)]
        header: Header,
        #[serde(default)]
        value: u32,
        #[serde(flatten)]
        extra: Extra,
    }

    impl Record for Example {
        fn header(&self) -> &Header {
            &self.header
        }
        fn header_mut(&mut self) -> &mut Header {
            &mut self.header
        }
    }

    #[test]
    fn missing_file_reads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            read::<Example>(&dir.path().join("none.json"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn writes_private_files_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/example.json");
        write(&path, &mut Example::default()).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), FILE_MODE);
        assert_eq!(mode(path.parent().unwrap()), DIR_MODE);
        // No temporary files are left behind.
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn rewrite_keeps_fields_from_a_newer_schema() {
        // A file written by a future build that added `newer` and still
        // declares that schema 1 can read it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("example.json");
        let future = json!({"schema": 2, "compat": 1, "value": 1, "newer": {"kept": true}});
        fs::write(&path, future.to_string()).unwrap();

        let mut record = read::<Example>(&path).unwrap().unwrap();
        assert_eq!(record.value, 1);
        record.value = 2;
        write(&path, &mut record).unwrap();

        let rewritten: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rewritten["newer"], json!({"kept": true}));
        assert_eq!(rewritten["value"], 2);
        assert_eq!(rewritten["schema"], SCHEMA);
        assert_eq!(rewritten["compat"], 1);
    }

    #[test]
    fn refuses_files_that_need_a_newer_reader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("example.json");
        let future = json!({"schema": SCHEMA + 1, "compat": SCHEMA + 1});
        fs::write(&path, future.to_string()).unwrap();
        read::<Example>(&path).unwrap_err();
    }

    #[test]
    fn tolerant_values_round_trip_unknown_variants() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Mode {
            Old,
        }
        let known: Tolerant<Mode> = serde_json::from_value(json!("old")).unwrap();
        assert_eq!(known.known(), Some(&Mode::Old));
        let unknown: Tolerant<Mode> =
            serde_json::from_value(json!({"kind": "new", "x": 1})).unwrap();
        assert_eq!(unknown.known(), None);
        assert_eq!(
            serde_json::to_value(&unknown).unwrap(),
            json!({"kind": "new", "x": 1})
        );
    }

    #[test]
    fn replaces_only_changed_files_and_removes_missing_ones_quietly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/site.caddyfile");
        assert!(replace_if_changed(&path, b"a", 0o644).unwrap());
        assert!(!replace_if_changed(&path, b"a", 0o644).unwrap());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(replace_if_changed(&path, b"b", 0o644).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"b");
        assert!(remove_if_exists(&path).unwrap());
        assert!(!remove_if_exists(&path).unwrap());
    }

    #[test]
    fn lock_can_be_reacquired_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        drop(StoreLock::acquire(dir.path()).unwrap());
        drop(StoreLock::acquire(dir.path()).unwrap());
    }
}

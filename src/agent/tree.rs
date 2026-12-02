/* the apps home belongs to an account that runs third-party containers, so
 * anything under it can change between a check by path and a use by path.
 * tetra works there as root, so it never uses a path below the home. every
 * directory gets opened with openat2 relative to its parent's fd
 * (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS), files get
 * written to an O_TMPFILE that's linked and renameat'd over the target, and
 * removal is unlinkat on the parent's fd. a symlink anywhere on the way fails
 * with ELOOP instead of getting followed.
 *
 * no RESOLVE_NO_XDEV on purpose. the account can't mount anything in the
 * host's namespace, so a mount point below the home is the admin's (like a
 * separate disk for app data) and should keep working.
 *
 * openat2 needs Linux 5.6+. all of this is blocking io, so it only ever runs
 * on the blocking pool
 */

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{Read as _, Write as _},
    os::{
        fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd},
        unix::ffi::OsStringExt as _,
    },
    path::Component,
};

use anyhow::anyhow;
use rustix::{
    fs::{self as rfs, AtFlags, FileType, Mode, OFlags, ResolveFlags},
    io::Errno,
};

use crate::agent::apps_account::{APPS_USER, Owner, check_home};
use crate::prelude::*;

const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

// with O_NOFOLLOW too, O_DIRECTORY would turn a symlink's ELOOP into ENOTDIR
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

const HOME_MODE: u32 = 0o700;
const DIR_MODE: u32 = 0o755;

// also the biggest websocket message a client may send, since a response has
// to fit in one
pub const MAX_READ: u64 = 16 << 20;

#[derive(Debug, Clone)]
pub struct Tree {
    anchor: PathBuf,
    home: bool,
    owner: Option<Owner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

impl Kind {
    const fn of(file_type: FileType) -> Self {
        match file_type {
            FileType::RegularFile => Self::File,
            FileType::Directory => Self::Dir,
            FileType::Symlink => Self::Symlink,
            _ => Self::Other,
        }
    }
}

impl Tree {
    #[must_use]
    pub fn new(dir: &Path, home: Option<&Path>, owner: Option<Owner>) -> Self {
        match home {
            Some(home) if dir.starts_with(home) => Self {
                anchor: home.to_path_buf(),
                home: true,
                owner,
            },
            // files only get handed to the account inside its home. anywhere else (an
            // admin's override) root keeps them
            _ => Self::trusted(dir),
        }
    }

    #[must_use]
    pub fn trusted(dir: &Path) -> Self {
        Self {
            anchor: dir.to_path_buf(),
            home: false,
            owner: None,
        }
    }

    pub fn create_dir(&self, dir: &Path) -> Result<()> {
        let relative = self.relative(dir)?;
        self.open_dir(relative, true).map(drop)
    }

    pub fn write(&self, path: &Path, contents: &[u8], mode: u32) -> Result<()> {
        let (parent, name) = self.split(path)?;
        let dir = self
            .open_dir(parent, true)?
            .context("directory missing after creation")?;
        write_at(&dir, name, contents, mode, self.owner.as_ref(), path)
            .with_context(|| format!("failed to write `{}`", path.display()))
    }

    pub fn read(&self, path: &Path) -> Result<Vec<u8>> {
        let relative = self.relative(path)?;
        let missing = || Err(io_err(io::ErrorKind::NotFound, "read", path));
        let Some(anchor) = self.open_anchor(false)? else {
            return missing();
        };
        let flags = OFlags::RDONLY
            .union(OFlags::CLOEXEC)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::NONBLOCK)
            .union(OFlags::NOCTTY);
        let fd = match rfs::openat2(&anchor, relative, flags, Mode::empty(), RESOLVE) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return missing(),
            Err(errno) => return Err(self.refused(errno, path)),
        };
        let stat = rfs::fstat(&fd)?;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
            "`{}` is not a regular file",
            path.display()
        );
        ensure!(
            !self.home || stat.st_nlink == 1,
            "`{}` has other hard links; refusing to read it",
            path.display()
        );
        // a planted multi-gigabyte file in the apps home can't be allowed to eat all
        // our memory
        read_bounded(File::from(fd), path)
    }

    pub fn read_to_string(&self, path: &Path) -> Result<String> {
        String::from_utf8(self.read(path)?)
            .with_context(|| format!("`{}` is not valid UTF-8", path.display()))
    }

    pub fn exists(&self, path: &Path) -> Result<bool> {
        if self.relative(path)?.as_os_str().is_empty() {
            return Ok(self.open_anchor(false)?.is_some());
        }
        let (parent, name) = self.split(path)?;
        let Some(dir) = self.open_dir(parent, false)? else {
            return Ok(false);
        };
        match rfs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(io_err(errno, "inspect", path)),
        }
    }

    pub fn remove_file(&self, path: &Path) -> Result<bool> {
        let (parent, name) = self.split(path)?;
        let Some(dir) = self.open_dir(parent, false)? else {
            return Ok(false);
        };
        match rfs::unlinkat(&dir, name, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(io_err(errno, "remove", path)),
        }
    }

    pub fn remove_dir_all(&self, dir: &Path) -> Result<()> {
        let (parent, name) = self.split(dir)?;
        let parent = self
            .open_dir(parent, false)?
            .ok_or_else(|| io_err(io::ErrorKind::NotFound, "remove", dir))?;
        let target = rfs::openat2(&parent, name, DIRECTORY, Mode::empty(), RESOLVE)
            .map_err(|errno| self.refused(errno, dir))?;
        empty_dir(&target, dir)?;
        rfs::unlinkat(&parent, name, AtFlags::REMOVEDIR)
            .map_err(|errno| io_err(errno, "remove", dir))
    }

    pub fn read_dir(&self, dir: &Path) -> Result<Option<Vec<(OsString, Kind)>>> {
        let relative = self.relative(dir)?;
        let Some(fd) = self.open_dir(relative, false)? else {
            return Ok(None);
        };
        entries(&fd, dir).map(Some)
    }

    pub fn files_below(&self, dir: &Path) -> Result<Vec<PathBuf>> {
        let relative = self.relative(dir)?;
        let Some(fd) = self.open_dir(relative, false)? else {
            return Ok(Vec::new());
        };
        let mut files = Vec::new();
        collect_files(&fd, dir, Path::new(""), &mut files)?;
        Ok(files)
    }

    fn relative<'a>(&self, path: &'a Path) -> Result<&'a Path> {
        let relative = path.strip_prefix(&self.anchor).with_context(|| {
            format!(
                "`{}` is outside `{}`",
                path.display(),
                self.anchor.display()
            )
        })?;
        ensure!(
            relative
                .components()
                .all(|component| matches!(component, Component::Normal(_) | Component::CurDir)),
            "`{}` is not a plain path below `{}`",
            path.display(),
            self.anchor.display()
        );
        Ok(relative)
    }

    fn split<'a>(&self, path: &'a Path) -> Result<(&'a Path, &'a OsStr)> {
        let relative = self.relative(path)?;
        let name = relative
            .file_name()
            .with_context(|| format!("`{}` has no file name", path.display()))?;
        Ok((relative.parent().unwrap_or_else(|| Path::new("")), name))
    }

    fn open_anchor(&self, create: bool) -> Result<Option<OwnedFd>> {
        if self.home {
            return self.open_home(create);
        }
        let anchor = &self.anchor;
        let open = || rfs::open(anchor, DIRECTORY, Mode::empty());
        match open() {
            Ok(fd) => Ok(Some(fd)),
            Err(Errno::NOENT) if !create => Ok(None),
            Err(Errno::NOENT) => {
                fs::create_dir_all(anchor).map_err(|error| io_err(error, "create", anchor))?;
                open()
                    .map(Some)
                    .map_err(|errno| io_err(errno, "open", anchor))
            }
            Err(errno) => Err(io_err(errno, "open", anchor)),
        }
    }

    // with create, the parent has to be tetra's and writable by nobody else so
    // the home's entry can't get swapped out from under us
    fn open_home(&self, create: bool) -> Result<Option<OwnedFd>> {
        let home = &self.anchor;
        check_home(home)?;
        let (Some(parent_path), Some(name)) = (home.parent(), home.file_name()) else {
            bail!("`{}` has no parent directory", home.display());
        };
        let parent = match rfs::open(parent_path, DIRECTORY, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(errno) => return Err(io_err(errno, "open", parent_path)),
        };
        let owner = self.owner.as_ref().filter(|_| create);
        if owner.is_some() {
            let stat = rfs::fstat(&parent)?;
            let me = nix::unistd::geteuid().as_raw();
            ensure!(
                (stat.st_uid == 0 || stat.st_uid == me) && stat.st_mode & 0o022 == 0,
                "`{}`, the parent of `{}`, belongs to UID {} or is writable by others; \
                 refusing to hand the home to `{APPS_USER}`",
                parent_path.display(),
                home.display(),
                stat.st_uid
            );
        }
        // O_DIRECTORY | O_NOFOLLOW refuses a symlink (as ENOTDIR)
        let flags = DIRECTORY.union(OFlags::NOFOLLOW);
        let open = || rfs::openat(&parent, name, flags, Mode::empty());
        let refused = |errno: Errno| match errno {
            Errno::LOOP | Errno::NOTDIR => anyhow!(
                "`{}` is a symlink or not a directory; refusing to follow it",
                home.display()
            ),
            errno => io_err(errno, "open", home),
        };
        let mut created = false;
        let fd = match open() {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(Errno::NOENT) => {
                match rfs::mkdirat(&parent, name, Mode::from_raw_mode(HOME_MODE)) {
                    Ok(()) => created = true,
                    Err(Errno::EXIST) => {}
                    Err(errno) => return Err(io_err(errno, "create", home)),
                }
                open().map_err(refused)?
            }
            Err(errno) => return Err(refused(errno)),
        };
        if created {
            // the umask may have narrowed the mode
            rfs::fchmod(&fd, Mode::from_raw_mode(HOME_MODE))?;
        }
        if let Some(owner) = owner {
            let uid = rfs::fstat(&fd)?.st_uid;
            ensure!(
                owner.may_own_home(uid, created),
                "`{}` belongs to UID {uid}, not to `{APPS_USER}`, and Tetra did not just \
                 create it; refusing to write to it (give it to `{APPS_USER}`, or remove it \
                 to have Tetra create it)",
                home.display()
            );
            owner.claim(fd.as_fd(), home)?;
        }
        Ok(Some(fd))
    }

    fn open_dir(&self, relative: &Path, create: bool) -> Result<Option<OwnedFd>> {
        let Some(mut fd) = self.open_anchor(create)? else {
            return Ok(None);
        };
        if relative.as_os_str().is_empty() {
            return Ok(Some(fd));
        }
        if !create {
            return match rfs::openat2(&fd, relative, DIRECTORY, Mode::empty(), RESOLVE) {
                Ok(fd) => Ok(Some(fd)),
                Err(Errno::NOENT) => Ok(None),
                Err(errno) => Err(self.refused(errno, &self.anchor.join(relative))),
            };
        }
        let mut current = self.anchor.clone();
        for component in relative.components() {
            current.push(component);
            let next = self.open_or_create(&fd, component.as_os_str(), &current)?;
            if let Some(owner) = &self.owner {
                owner.claim(next.as_fd(), &current)?;
            }
            fd = next;
        }
        Ok(Some(fd))
    }

    fn open_or_create(&self, parent: &OwnedFd, name: &OsStr, path: &Path) -> Result<OwnedFd> {
        let open = || rfs::openat2(parent, name, DIRECTORY, Mode::empty(), RESOLVE);
        match open() {
            Ok(fd) => return Ok(fd),
            Err(Errno::NOENT) => {}
            Err(errno) => return Err(self.refused(errno, path)),
        }
        let created = match rfs::mkdirat(parent, name, Mode::from_raw_mode(DIR_MODE)) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(errno) => return Err(io_err(errno, "create", path)),
        };
        let fd = open().map_err(|errno| self.refused(errno, path))?;
        if created {
            // the umask may have narrowed the mode
            rfs::fchmod(&fd, Mode::from_raw_mode(DIR_MODE))?;
        }
        Ok(fd)
    }

    fn refused(&self, errno: Errno, path: &Path) -> anyhow::Error {
        match errno {
            Errno::LOOP => anyhow!(
                "`{}` contains a symlink; refusing to follow it",
                path.display()
            ),
            Errno::XDEV => anyhow!(
                "`{}` leaves `{}`; refusing to follow it",
                path.display(),
                self.anchor.display()
            ),
            Errno::NOTDIR => anyhow!("`{}` is not a directory", path.display()),
            errno => io_err(errno, "open", path),
        }
    }
}

fn io_err(errno: impl Into<io::Error>, verb: &str, path: &Path) -> anyhow::Error {
    anyhow::Error::from(errno.into()).context(format!("failed to {verb} `{}`", path.display()))
}

fn write_at(
    dir: &OwnedFd,
    name: &OsStr,
    contents: &[u8],
    mode: u32,
    owner: Option<&Owner>,
    path: &Path,
) -> Result<()> {
    let write = OFlags::WRONLY.union(OFlags::CLOEXEC);
    let anonymous = rfs::openat(
        dir,
        ".",
        write.union(OFlags::TMPFILE),
        Mode::from_raw_mode(0o600),
    );
    write_through(dir, name, contents, mode, owner, path, anonymous)
}

#[cfg(test)]
fn write_at_without_tmpfile(
    dir: &OwnedFd,
    name: &OsStr,
    contents: &[u8],
    mode: u32,
    owner: Option<&Owner>,
    path: &Path,
) -> Result<()> {
    write_through(
        dir,
        name,
        contents,
        mode,
        owner,
        path,
        Err(Errno::OPNOTSUPP),
    )
}

fn write_through(
    dir: &OwnedFd,
    name: &OsStr,
    contents: &[u8],
    mode: u32,
    owner: Option<&Owner>,
    path: &Path,
    anonymous: rustix::io::Result<OwnedFd>,
) -> Result<()> {
    let mut temporary = OsString::from(".");
    temporary.push(name);
    temporary.push(format!(
        ".tmp-{}-{:08x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let private = Mode::from_raw_mode(0o600);
    let write = OFlags::WRONLY.union(OFlags::CLOEXEC);
    let (fd, mut has_temporary_name) = match anonymous {
        Ok(fd) => (fd, false),
        // no O_TMPFILE on this filesystem (EISDIR before Linux 3.11)
        Err(Errno::OPNOTSUPP | Errno::ISDIR | Errno::INVAL) => {
            let exclusive = write
                .union(OFlags::CREATE)
                .union(OFlags::EXCL)
                .union(OFlags::NOFOLLOW);
            (rfs::openat(dir, &temporary, exclusive, private)?, true)
        }
        Err(errno) => return Err(errno.into()),
    };
    let mut file = File::from(fd);
    let result = (|| {
        if let Some(owner) = owner {
            owner.claim(file.as_fd(), path)?;
        }
        rfs::fchmod(&file, Mode::from_raw_mode(mode))?;
        file.write_all(contents)?;
        file.sync_all()?;
        if !has_temporary_name {
            link_tmpfile(file.as_fd(), dir, &temporary)?;
            has_temporary_name = true;
        }
        rfs::renameat(dir, &temporary, dir, name)?;
        has_temporary_name = false;
        rfs::fsync(dir)?;
        Ok(())
    })();
    if has_temporary_name {
        rfs::unlinkat(dir, &temporary, AtFlags::empty()).ok();
    }
    result
}

fn link_tmpfile(file: BorrowedFd<'_>, dir: &OwnedFd, name: &OsString) -> io::Result<()> {
    let proc = format!("/proc/self/fd/{}", file.as_raw_fd());
    rfs::linkat(rfs::CWD, proc.as_str(), dir, name, AtFlags::SYMLINK_FOLLOW).or_else(|error| {
        // no /proc, needs CAP_DAC_READ_SEARCH
        rfs::linkat(file, "", dir, name, AtFlags::EMPTY_PATH).map_err(|_| io::Error::from(error))
    })
}

fn entries(fd: &OwnedFd, path: &Path) -> Result<Vec<(OsString, Kind)>> {
    let context = || format!("failed to read `{}`", path.display());
    let mut entries = Vec::new();
    for entry in rfs::Dir::read_from(fd).with_context(context)? {
        let entry = entry.map_err(|errno| io_err(errno, "read", path))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let name = OsString::from_vec(name.to_vec());
        let kind = match entry.file_type() {
            FileType::Unknown => match rfs::statat(fd, &name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => Kind::of(FileType::from_raw_mode(stat.st_mode)),
                // removed in the meantime
                Err(Errno::NOENT) => continue,
                Err(errno) => return Err(io_err(errno, "read", path)),
            },
            file_type => Kind::of(file_type),
        };
        entries.push((name, kind));
    }
    Ok(entries)
}

fn open_subdir(fd: &OwnedFd, name: &OsStr, path: &Path) -> Result<OwnedFd> {
    rfs::openat2(fd, name, DIRECTORY, Mode::empty(), RESOLVE)
        .map_err(|errno| io_err(errno, "open", path))
}

fn empty_dir(fd: &OwnedFd, path: &Path) -> Result<()> {
    for (name, kind) in entries(fd, path)? {
        let child = path.join(&name);
        if kind == Kind::Dir {
            let dir = open_subdir(fd, &name, &child)?;
            empty_dir(&dir, &child)?;
        }
        let flags = if kind == Kind::Dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        match rfs::unlinkat(fd, &name, flags) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(errno) => return Err(io_err(errno, "remove", &child)),
        }
    }
    Ok(())
}

fn collect_files(
    fd: &OwnedFd,
    path: &Path,
    relative: &Path,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    for (name, kind) in entries(fd, path)? {
        match kind {
            Kind::File => files.push(relative.join(&name)),
            Kind::Dir => {
                let child = path.join(&name);
                let dir = open_subdir(fd, &name, &child)?;
                collect_files(&dir, &child, &relative.join(&name), files)?;
            }
            Kind::Symlink | Kind::Other => {}
        }
    }
    Ok(())
}

pub(crate) fn read_bounded<R: io::Read>(reader: R, path: &Path) -> Result<Vec<u8>> {
    // one byte past the cap tells "at the cap" from "over it"
    let mut contents = Vec::new();
    reader
        .take(MAX_READ.saturating_add(1))
        .read_to_end(&mut contents)
        .with_context(|| format!("failed to read `{}`", path.display()))?;
    ensure!(
        u64::try_from(contents.len()).is_ok_and(|len| len <= MAX_READ),
        "`{}` is larger than {MAX_READ} bytes",
        path.display()
    );
    Ok(contents)
}

pub(crate) fn read_text(path: &Path) -> Result<String> {
    let file = open_regular(path, fs::OpenOptions::new().read(true))?;
    String::from_utf8(read_bounded(file, path)?)
        .with_context(|| format!("`{}` is not valid UTF-8", path.display()))
}

// writes in place so the file keeps its owner, mode and SELinux label
pub(crate) fn write_text(path: &Path, contents: &str, dry_run: bool) -> Result<()> {
    if !dry_run {
        let mut file = open_regular(path, fs::OpenOptions::new().write(true).create(true))?;
        file.set_len(0)
            .and_then(|()| file.write_all(contents.as_bytes()))
            .with_context(|| format!("failed to write `{}`", path.display()))?;
    }
    Ok(())
}

// O_NONBLOCK so a FIFO fails instead of blocking the one-at-a-time dispatch
// queue forever. a device like /dev/zero gets refused before it fills memory
fn open_regular(path: &Path, options: &mut fs::OpenOptions) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = options
        .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
        .open(path)
        .with_context(|| format!("failed to open `{}`", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "`{}` is not a regular file",
        path.display()
    );
    Ok(file)
}

pub fn safe_join(base: &Path, name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    if path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::Prefix(_)))
    {
        bail!("path `{name}` must be relative and stay within the base directory");
    }

    Ok(base.join(path))
}

pub fn write_under(
    base: &Path,
    relative: &str,
    contents: &[u8],
    mode: u32,
    dry_run: bool,
) -> Result<PathBuf> {
    let path = safe_join(base, relative)?;
    if !dry_run {
        Tree::trusted(base).write(&path, contents, mode)?;
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink},
        sync::{Arc, Mutex},
    };

    use super::*;

    #[test]
    fn safe_join_rejects_paths_that_escape_base() {
        let base = Path::new("/tmp/base");
        assert_eq!(
            safe_join(base, "unit.container").unwrap(),
            base.join("unit.container")
        );
        safe_join(base, "../unit.container").unwrap_err();
        safe_join(base, "/tmp/unit.container").unwrap_err();
    }

    #[test]
    fn text_writes_honor_dry_run() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("managed.conf");
        write_text(&path, "dry run", true).unwrap();
        assert!(!path.exists());
        write_text(&path, "written", false).unwrap();
        assert_eq!(read_text(&path).unwrap(), "written");
    }

    #[test]
    fn reads_are_capped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_READ.saturating_add(1)).unwrap();
        let tree = Tree::trusted(dir.path());
        let error = tree.read(&path).unwrap_err();
        assert!(error.to_string().contains("larger than"), "{error:#}");
        File::create(&path).unwrap().set_len(MAX_READ).unwrap();
        assert_eq!(
            tree.read(&path).unwrap().len(),
            usize::try_from(MAX_READ).unwrap()
        );
    }
    use crate::agent::apps_account::AppsAccount;

    type Chowned = Arc<Mutex<Vec<(String, u64)>>>;

    fn home_tree(home: &Path, dir: &Path) -> (Tree, Chowned) {
        let chowned: Chowned = Arc::default();
        let record = Arc::clone(&chowned);
        let base = home.to_path_buf();
        let account = AppsAccount {
            // never the test's own ids, so every entry gets recorded
            uid: u32::MAX - 1,
            gid: u32::MAX - 1,
            home: home.to_path_buf(),
        };
        let owner = Owner::with_chown(&account, move |fd, path, uid, gid| {
            assert_eq!((uid, gid), (u32::MAX - 1, u32::MAX - 1));
            let inode = rfs::fstat(fd).unwrap().st_ino;
            let relative = path.strip_prefix(&base).unwrap_or(path);
            record
                .lock()
                .unwrap()
                .push((relative.to_string_lossy().into_owned(), inode));
            Ok(())
        })
        .adopting_existing_homes();
        (Tree::new(dir, Some(home), Some(owner)), chowned)
    }

    fn paths(chowned: &Chowned) -> Vec<String> {
        chowned
            .lock()
            .unwrap()
            .iter()
            .map(|(path, _)| path.clone())
            .collect()
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn creates_and_hands_over_the_tree_below_the_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let quadlets = home.join(".config/containers/systemd");
        let (tree, chowned) = home_tree(&home, &quadlets);
        tree.create_dir(&quadlets).unwrap();
        assert!(quadlets.is_dir());
        assert_eq!(
            paths(&chowned),
            [
                "",
                ".config",
                ".config/containers",
                ".config/containers/systemd"
            ]
        );
        assert_eq!(mode(&home), 0o700);
        assert_eq!(mode(&quadlets), 0o755);

        // handed over through its fd: the inode the fake chown saw is the one that
        // ends up at the path
        chowned.lock().unwrap().clear();
        let unit = quadlets.join("app.container");
        tree.write(&unit, b"[Container]\n", 0o600).unwrap();
        assert_eq!(fs::read(&unit).unwrap(), b"[Container]\n");
        assert_eq!(mode(&unit), 0o600);
        let (path, inode) = chowned.lock().unwrap().last().unwrap().clone();
        assert_eq!(path, ".config/containers/systemd/app.container");
        assert_eq!(inode, fs::metadata(&unit).unwrap().ino());

        fs::set_permissions(&unit, fs::Permissions::from_mode(0o666)).unwrap();
        tree.write(&unit, b"[Container]\nImage=x\n", 0o644).unwrap();
        assert_eq!(mode(&unit), 0o644);
        assert_eq!(
            tree.read_to_string(&unit).unwrap(),
            "[Container]\nImage=x\n"
        );
        let names: Vec<_> = fs::read_dir(&quadlets)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["app.container"]);
    }

    #[test]
    fn writes_through_a_named_temporary_without_o_tmpfile() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (tree, chowned) = home_tree(&home, &home);
        tree.create_dir(&home).unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "keep").unwrap();
        symlink(&target, home.join("app.json")).unwrap();
        let fd = rfs::open(&home, DIRECTORY, Mode::empty()).unwrap();
        let path = home.join("app.json");
        write_at_without_tmpfile(
            &fd,
            "app.json".as_ref(),
            b"{}",
            0o600,
            tree.owner.as_ref(),
            &path,
        )
        .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"{}");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        let (_, inode) = chowned.lock().unwrap().last().unwrap().clone();
        assert_eq!(inode, fs::metadata(&path).unwrap().ino());
        let names: Vec<_> = fs::read_dir(&home)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["app.json"]);
    }

    #[test]
    fn nothing_is_given_away_without_an_owner() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("system");
        let tree = Tree::trusted(&base);
        tree.write(&base.join("a/b.container"), b"x", 0o600)
            .unwrap();
        assert_eq!(fs::read(base.join("a/b.container")).unwrap(), b"x");
        assert_eq!(mode(&base.join("a/b.container")), 0o600);
    }

    #[test]
    fn refuses_a_symlink_at_a_directory_component() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let elsewhere = dir.path().join("etc");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("passwd"), "root").unwrap();
        symlink(&elsewhere, home.join(".config")).unwrap();
        let quadlets = home.join(".config/containers/systemd");
        let (tree, chowned) = home_tree(&home, &quadlets);

        let error = tree.create_dir(&quadlets).unwrap_err().to_string();
        assert!(error.contains("contains a symlink"), "{error}");
        let error = tree
            .write(&quadlets.join("app.container"), b"x", 0o600)
            .unwrap_err()
            .to_string();
        assert!(error.contains("contains a symlink"), "{error}");
        let error = tree
            .read(&home.join(".config/passwd"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("contains a symlink"), "{error}");
        tree.remove_file(&home.join(".config/passwd")).unwrap_err();
        tree.remove_dir_all(&home.join(".config/x")).unwrap_err();
        tree.files_below(&home.join(".config")).unwrap_err();
        tree.read_dir(&home.join(".config")).unwrap_err();
        assert!(!elsewhere.join("containers").exists());
        assert_eq!(
            fs::read_to_string(elsewhere.join("passwd")).unwrap(),
            "root"
        );
        assert_eq!(paths(&chowned), ["", ""]);

        let linked = dir.path().join("linked-home");
        symlink(&home, &linked).unwrap();
        let (tree, _) = home_tree(&linked, &linked.join("x"));
        let error = tree.create_dir(&linked.join("x")).unwrap_err().to_string();
        assert!(error.contains("symlink"), "{error}");
    }

    #[test]
    fn replaces_a_symlink_at_the_file_name_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let target = dir.path().join("shadow");
        fs::write(&target, "secret").unwrap();
        let (tree, chowned) = home_tree(&home, &home);
        tree.create_dir(&home.join("bundle")).unwrap();
        let manifest = home.join("bundle/app.json");
        symlink(&target, &manifest).unwrap();

        let error = tree.read(&manifest).unwrap_err().to_string();
        assert!(error.contains("contains a symlink"), "{error}");
        assert!(tree.exists(&manifest).unwrap());

        tree.write(&manifest, b"{}", 0o600).unwrap();
        assert!(!fs::symlink_metadata(&manifest).unwrap().is_symlink());
        assert_eq!(fs::read(&manifest).unwrap(), b"{}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "secret");
        assert_ne!(mode(&target), 0o600, "the target's mode was changed");
        let target_inode = fs::metadata(&target).unwrap().ino();
        assert!(
            chowned
                .lock()
                .unwrap()
                .iter()
                .all(|(_, inode)| *inode != target_inode),
            "the target was handed over"
        );
    }

    #[test]
    fn reads_only_regular_files_with_one_link() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let (tree, _) = home_tree(&home, &home);
        // a FIFO would block a plain open forever
        nix::unistd::mkfifo(&home.join("fifo"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let error = tree.read(&home.join("fifo")).unwrap_err().to_string();
        assert!(error.contains("not a regular file"), "{error}");
        let outside = dir.path().join("outside");
        fs::write(&outside, "secret").unwrap();
        fs::hard_link(&outside, home.join("app.json")).unwrap();
        let error = tree.read(&home.join("app.json")).unwrap_err().to_string();
        assert!(error.contains("hard links"), "{error}");
        let error = format!("{:#}", tree.read(&home.join("missing")).unwrap_err());
        assert!(error.contains("failed to read"), "{error}");
        tree.read(&outside).unwrap_err();
        tree.read(&home.join("../outside")).unwrap_err();
    }

    #[test]
    fn removal_does_not_follow_links() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("keep"), "keep").unwrap();
        let (tree, _) = home_tree(&home, &home);
        let bundle = home.join("bundle");
        tree.write(&bundle.join("site/index.html"), b"hi", 0o644)
            .unwrap();
        symlink(&elsewhere, bundle.join("site/link")).unwrap();
        symlink(elsewhere.join("keep"), bundle.join("unit.container")).unwrap();

        assert!(tree.remove_file(&bundle.join("unit.container")).unwrap());
        assert!(!tree.remove_file(&bundle.join("unit.container")).unwrap());
        assert!(elsewhere.join("keep").exists());
        assert_eq!(
            tree.files_below(&bundle).unwrap(),
            [Path::new("site/index.html")]
        );
        tree.remove_dir_all(&bundle).unwrap();
        assert!(!bundle.exists());
        assert_eq!(fs::read_to_string(elsewhere.join("keep")).unwrap(), "keep");
        symlink(&elsewhere, home.join("linked")).unwrap();
        tree.remove_dir_all(&home.join("linked")).unwrap_err();
        assert!(elsewhere.join("keep").exists());
        assert_eq!(
            tree.read_dir(&home).unwrap().unwrap(),
            [(OsString::from("linked"), Kind::Symlink)]
        );
        assert_eq!(tree.read_dir(&home.join("missing")).unwrap(), None);
    }

    #[test]
    fn only_a_home_tetra_just_made_is_taken_over() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let account = AppsAccount {
            uid: u32::MAX - 1,
            gid: u32::MAX - 1,
            home: home.clone(),
        };
        let owner = Owner::with_chown(&account, |_, _, _, _| Ok(()));
        let tree = Tree::new(&home, Some(&home), Some(owner.clone()));
        tree.write(&home.join("a"), b"x", 0o600).unwrap();
        assert_eq!(fs::read(home.join("a")).unwrap(), b"x");
        let error = tree.write(&home.join("b"), b"x", 0o600).unwrap_err();
        assert!(
            error.to_string().contains("did not just create"),
            "{error:#}"
        );
        assert!(!home.join("b").exists());
        assert_eq!(tree.read(&home.join("a")).unwrap(), b"x");

        let open = dir.path().join("open");
        fs::create_dir_all(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let home = open.join("home");
        let tree = Tree::new(&home, Some(&home), Some(owner.adopting_existing_homes()));
        let error = tree.create_dir(&home).unwrap_err();
        assert!(
            error.to_string().contains("writable by others"),
            "{error:#}"
        );
        assert!(!home.exists());

        for home in ["/", "/var/lib", "/etc"] {
            let tree = Tree::new(Path::new("/etc/x"), Some(Path::new(home)), None);
            tree.read(Path::new("/etc/x")).unwrap_err();
        }
    }

    #[test]
    fn directories_outside_the_home_are_their_own_anchor() {
        let tree = Tree::new(
            Path::new("/etc/containers/systemd"),
            Some(Path::new("/var/lib/ultramarine-apps")),
            None,
        );
        assert_eq!(tree.anchor, Path::new("/etc/containers/systemd"));
        assert!(!tree.home);
        let tree = Tree::new(
            Path::new("/var/lib/ultramarine-apps/.config/containers/systemd"),
            Some(Path::new("/var/lib/ultramarine-apps")),
            None,
        );
        assert_eq!(tree.anchor, Path::new("/var/lib/ultramarine-apps"));
        assert!(tree.home);
        let tree = Tree::new(
            Path::new("/var/lib/ultramarine-apps2/x"),
            Some(Path::new("/var/lib/ultramarine-apps")),
            None,
        );
        assert!(!tree.home);
    }

    #[test]
    #[cfg(feature = "quadlets")]
    fn nothing_outside_the_home_is_given_away() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("apps");
        let (owner, chowned) = crate::agent::apps_account::tests::recording_owner(&home);
        let elsewhere = dir.path().join("override");
        let tree = Tree::new(&elsewhere, Some(&home), Some(owner));
        assert!(!tree.home);
        tree.create_dir(&elsewhere).unwrap();
        tree.write(&elsewhere.join("x.container"), b"[Container]\n", 0o600)
            .unwrap();
        assert!(chowned.lock().unwrap().is_empty());
    }
}

//! Unix-specific safe filesystem primitives backed by `libc` (`statvfs`,
//! non-blocking `flock`, and `O_NOFOLLOW` / `openat` / `unlinkat` traversal).

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

use sweeprs_core::LockGuard;

use crate::{PlatformError, Result};

/// RAII wrapper around an open Unix file descriptor for a directory opened with
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
#[derive(Debug)]
pub struct DirFd {
    fd: RawFd,
}

impl DirFd {
    /// Returns the underlying raw file descriptor.
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl AsRawFd for DirFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for DirFd {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is an owned file descriptor opened by `DirFd` and
        // has not been closed previously.
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// RAII wrapper around an open Unix `DIR*` stream from `fdopendir`.
struct DirStream {
    ptr: *mut libc::DIR,
}

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is a non-null `DIR*` returned by `libc::fdopendir`
        // and has not been closed previously.
        unsafe {
            libc::closedir(self.ptr);
        }
    }
}

/// Exclusive non-blocking advisory lock held on a Unix file via `flock(2)`.
#[derive(Debug)]
pub struct UnixFileLock {
    fd: RawFd,
    path: PathBuf,
}

impl UnixFileLock {
    /// Opens or creates `lock_path` without following a trailing symlink and
    /// acquires a non-blocking exclusive `flock(LOCK_EX | LOCK_NB)`.
    pub fn acquire(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let c_path = path_to_cstring(lock_path)?;
        let flags = libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        let mode: libc::c_uint = 0o600;

        // SAFETY: `c_path` is a valid NUL-terminated C string; `flags` includes
        // `O_CREAT`, so passing `mode` matches the variadic `open(2)` contract.
        let fd = unsafe { libc::open(c_path.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(PlatformError::Io(io::Error::last_os_error()));
        }

        // Wrap `fd` immediately so any error path releases the descriptor on drop.
        let lock = Self {
            fd,
            path: lock_path.to_path_buf(),
        };

        // SAFETY: `lock.fd` is a valid open file descriptor owned by `lock`.
        let rc = unsafe { libc::flock(lock.fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc < 0 {
            return Err(PlatformError::Io(io::Error::last_os_error()));
        }

        Ok(lock)
    }

    /// Returns the filesystem path of the lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for UnixFileLock {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is a valid open file descriptor owned exclusively by
        // this `UnixFileLock`; best-effort unlock and close in `Drop`.
        unsafe {
            libc::flock(self.fd, libc::LOCK_UN);
            libc::close(self.fd);
        }
    }
}

/// Acquires an exclusive non-blocking Unix file lock at `lock_path`, returning an
/// opaque [`LockGuard`] that releases and closes the lock on drop.
pub fn acquire_lock(lock_path: &Path) -> Result<LockGuard> {
    let lock = UnixFileLock::acquire(lock_path)?;
    Ok(LockGuard::new(lock))
}

/// Returns available free space in bytes (`f_bavail * f_frsize`) for the
/// filesystem containing `path` using `statvfs(2)`.
pub fn available_space(path: &Path) -> Result<Option<u64>> {
    let c_path = path_to_cstring(path)?;
    let mut stat = MaybeUninit::<libc::statvfs>::zeroed();

    // SAFETY: `c_path` is a valid NUL-terminated C string and `stat.as_mut_ptr()`
    // points to properly aligned, writable `libc::statvfs` storage.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }

    // SAFETY: `statvfs` returned 0, so `stat` was initialized by the kernel.
    let stat = unsafe { stat.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    let bytes = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    Ok(Some(bytes))
}

/// Opens `path` as a directory without following symbolic links (`O_NOFOLLOW`),
/// returning `ELOOP` from the kernel if `path` is a symlink.
pub fn open_dir_nofollow(path: &Path) -> Result<DirFd> {
    let c_path = path_to_cstring(path)?;
    // Omit `O_DIRECTORY` here because Linux returns `ENOTDIR` instead of `ELOOP`
    // when `O_DIRECTORY | O_NOFOLLOW` is passed on a symlink; verify directory
    // type via `fstat` immediately after `O_NOFOLLOW` succeeds.
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

    // SAFETY: `c_path` is a valid NUL-terminated C string and `flags` does not
    // include `O_CREAT`.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }

    ensure_dir_fd(DirFd { fd })
}

/// Opens a direct child directory `name` relative to `dir_fd` using `openat(2)`
/// with `O_NOFOLLOW | O_CLOEXEC`, returning `ELOOP` if `name` is a symlink.
pub fn open_child_dir_nofollow(dir_fd: &DirFd, name: impl AsRef<OsStr>) -> Result<DirFd> {
    let c_name = child_name_to_cstring(name.as_ref())?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

    // SAFETY: `dir_fd.as_raw_fd()` is an open directory fd and `c_name` is a
    // valid single-component NUL-terminated C string.
    let fd = unsafe { libc::openat(dir_fd.as_raw_fd(), c_name.as_ptr(), flags) };
    if fd < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }

    ensure_dir_fd(DirFd { fd })
}

fn ensure_dir_fd(dir_fd: DirFd) -> Result<DirFd> {
    let st = fstat_fd(&dir_fd)?;
    if !is_dir_mode(st.st_mode) {
        return Err(PlatformError::Io(io::Error::from_raw_os_error(
            libc::ENOTDIR,
        )));
    }
    Ok(dir_fd)
}

/// Unlinks a direct child entry `name` relative to `dir_fd` using `unlinkat(2)`,
/// refusing symbolic links (`ELOOP`) and passing `AT_REMOVEDIR` when `is_dir`
/// is `true`.
pub fn unlink_child_nofollow(dir_fd: &DirFd, name: impl AsRef<OsStr>, is_dir: bool) -> Result<()> {
    let c_name = child_name_to_cstring(name.as_ref())?;
    let st = fstatat_nofollow(dir_fd, &c_name)?;
    if is_symlink_mode(st.st_mode) {
        return Err(PlatformError::Io(io::Error::from_raw_os_error(libc::ELOOP)));
    }

    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };

    // SAFETY: `dir_fd.as_raw_fd()` is a valid open directory fd, `c_name` is a
    // single-component NUL-terminated C string, and `flags` is 0 or `AT_REMOVEDIR`.
    let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), flags) };
    if rc < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }

    Ok(())
}

/// Deletes a single non-directory file `path` via `open_dir_nofollow` on its
/// parent directory and `unlinkat(2)`, refusing symlinks (`ELOOP`).
pub fn delete_file_nofollow(path: &Path) -> Result<u64> {
    let Some(parent) = path.parent() else {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing to unlink path without parent: {}",
            path.display()
        )));
    };
    let Some(file_name) = path.file_name() else {
        return Err(PlatformError::InvalidPath(format!(
            "missing filename for {}",
            path.display()
        )));
    };

    let parent_fd = open_dir_nofollow(parent)?;
    let c_name = child_name_to_cstring(file_name)?;
    let st = fstatat_nofollow(&parent_fd, &c_name)?;

    if is_symlink_mode(st.st_mode) {
        return Err(PlatformError::SymlinkOrReparsePoint(
            path.display().to_string(),
        ));
    }
    if is_dir_mode(st.st_mode) {
        return Err(PlatformError::InvalidPath(format!(
            "expected non-directory file at {}",
            path.display()
        )));
    }

    #[allow(clippy::unnecessary_cast)]
    let len = if is_regular_file_mode(st.st_mode) {
        u64::try_from(st.st_size).unwrap_or(0)
    } else {
        0
    };
    unlink_child_nofollow(&parent_fd, file_name, false)?;
    Ok(len)
}

/// Recursively deletes `dir` and all of its contents using kernel-level
/// `O_NOFOLLOW` / `openat` / `unlinkat` without ever following symlinks or
/// crossing filesystem mount boundaries. Returns total file bytes unlinked.
pub fn delete_dir_nofollow(dir: &Path, expected_dev: Option<u64>) -> Result<u64> {
    let dir_fd = open_dir_nofollow(dir)?;
    let root_stat = fstat_fd(&dir_fd)?;
    #[allow(clippy::unnecessary_cast)]
    let root_dev = expected_dev.unwrap_or(root_stat.st_dev as u64);
    #[allow(clippy::unnecessary_cast)]
    if (root_stat.st_dev as u64) != root_dev {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing cross-mount deletion at {}",
            dir.display()
        )));
    }

    let reclaimed = delete_dir_fd_contents(&dir_fd, dir, root_dev)?;
    drop(dir_fd);

    remove_empty_dir_by_parent(dir)?;
    Ok(reclaimed)
}

/// Deletes filtered files under `root` via `O_NOFOLLOW` / `openat` traversal and
/// `unlinkat`, pruning empty touched subdirectories without following symlinks.
pub fn delete_filtered_files_nofollow(
    root: &Path,
    matched_files: &[PathBuf],
    expected_dev: Option<u64>,
) -> Result<u64> {
    let root_fd = open_dir_nofollow(root)?;
    let root_stat = fstat_fd(&root_fd)?;
    #[allow(clippy::unnecessary_cast)]
    let root_dev = expected_dev.unwrap_or(root_stat.st_dev as u64);
    #[allow(clippy::unnecessary_cast)]
    if (root_stat.st_dev as u64) != root_dev {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing cross-mount deletion at {}",
            root.display()
        )));
    }

    let mut reclaimed = 0u64;
    let mut touched_rel_dirs: Vec<PathBuf> = Vec::new();

    for file_path in matched_files {
        let rel = file_path
            .strip_prefix(root)
            .map_err(|e| PlatformError::InvalidPath(e.to_string()))?;
        let mut components: Vec<&OsStr> = rel.iter().collect();
        let Some(file_name) = components.pop() else {
            continue;
        };

        let mut cur_dir: Option<DirFd> = None;
        for comp in &components {
            let parent_ref = cur_dir.as_ref().unwrap_or(&root_fd);
            cur_dir = Some(open_child_dir_nofollow(parent_ref, comp)?);
        }

        let parent_ref = cur_dir.as_ref().unwrap_or(&root_fd);
        let c_name = child_name_to_cstring(file_name)?;
        let st = match fstatat_nofollow(parent_ref, &c_name) {
            Ok(st) => st,
            Err(PlatformError::Io(err)) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };

        if is_symlink_mode(st.st_mode) {
            return Err(PlatformError::SymlinkOrReparsePoint(
                file_path.display().to_string(),
            ));
        }
        if !is_regular_file_mode(st.st_mode) {
            continue;
        }
        #[allow(clippy::unnecessary_cast)]
        if (st.st_dev as u64) != root_dev {
            return Err(PlatformError::BoundaryViolation(format!(
                "refusing cross-mount deletion at {}",
                file_path.display()
            )));
        }

        #[allow(clippy::unnecessary_cast)]
        let len = u64::try_from(st.st_size).unwrap_or(0);
        unlink_child_nofollow(parent_ref, file_name, false)?;
        reclaimed = reclaimed.saturating_add(len);

        if !components.is_empty() {
            let mut rel_dir = PathBuf::new();
            for comp in &components {
                rel_dir.push(comp);
            }
            touched_rel_dirs.push(rel_dir);
        }
    }

    prune_empty_rel_dirs_nofollow(&root_fd, touched_rel_dirs);
    Ok(reclaimed)
}

fn delete_dir_fd_contents(dir_fd: &DirFd, dir_path: &Path, root_dev: u64) -> Result<u64> {
    let entries = read_dir_fd_names(dir_fd)?;
    let mut reclaimed = 0u64;

    for name in entries {
        let child_path = dir_path.join(&name);
        let c_name = child_name_to_cstring(&name)?;
        let st = fstatat_nofollow(dir_fd, &c_name)?;

        if is_symlink_mode(st.st_mode) {
            return Err(PlatformError::SymlinkOrReparsePoint(
                child_path.display().to_string(),
            ));
        }
        #[allow(clippy::unnecessary_cast)]
        if (st.st_dev as u64) != root_dev {
            return Err(PlatformError::BoundaryViolation(format!(
                "refusing cross-mount deletion at {}",
                child_path.display()
            )));
        }

        if is_dir_mode(st.st_mode) {
            let child_fd = open_child_dir_nofollow(dir_fd, &name)?;
            reclaimed =
                reclaimed.saturating_add(delete_dir_fd_contents(&child_fd, &child_path, root_dev)?);
            drop(child_fd);
            unlink_child_nofollow(dir_fd, &name, true)?;
        } else {
            if is_regular_file_mode(st.st_mode) {
                #[allow(clippy::unnecessary_cast)]
                let len = u64::try_from(st.st_size).unwrap_or(0);
                reclaimed = reclaimed.saturating_add(len);
            }
            unlink_child_nofollow(dir_fd, &name, false)?;
        }
    }

    Ok(reclaimed)
}

fn remove_empty_dir_by_parent(dir: &Path) -> Result<()> {
    let Some(parent) = dir.parent() else {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing to unlink directory without parent: {}",
            dir.display()
        )));
    };
    let Some(name) = dir.file_name() else {
        return Err(PlatformError::InvalidPath(format!(
            "missing directory filename for {}",
            dir.display()
        )));
    };

    let parent_fd = open_dir_nofollow(parent)?;
    unlink_child_nofollow(&parent_fd, name, true)
}

fn prune_empty_rel_dirs_nofollow(root_fd: &DirFd, mut rel_dirs: Vec<PathBuf>) {
    rel_dirs.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| b.cmp(a))
    });
    rel_dirs.dedup();

    for start in rel_dirs {
        let mut cur = start;
        while !cur.as_os_str().is_empty() {
            let mut comps: Vec<&OsStr> = cur.iter().collect();
            let Some(leaf) = comps.pop() else {
                break;
            };
            let mut walk_fd: Option<DirFd> = None;
            let mut ok = true;
            for comp in comps {
                let parent_ref = walk_fd.as_ref().unwrap_or(root_fd);
                match open_child_dir_nofollow(parent_ref, comp) {
                    Ok(fd) => walk_fd = Some(fd),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
            let parent_ref = walk_fd.as_ref().unwrap_or(root_fd);
            if unlink_child_nofollow(parent_ref, leaf, true).is_err() {
                break;
            }
            let Some(parent) = cur.parent() else {
                break;
            };
            cur = parent.to_path_buf();
        }
    }
}

fn read_dir_fd_names(dir_fd: &DirFd) -> Result<Vec<OsString>> {
    // SAFETY: `dir_fd.as_raw_fd()` is an open directory descriptor; duplicating
    // it with `F_DUPFD_CLOEXEC` creates an independent fd for `fdopendir`.
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }

    // SAFETY: `dup_fd` is a valid, freshly duplicated open directory fd; on
    // success `fdopendir` takes ownership of `dup_fd`.
    let ptr = unsafe { libc::fdopendir(dup_fd) };
    if ptr.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed so `dup_fd` was not consumed and must be closed.
        unsafe {
            libc::close(dup_fd);
        }
        return Err(PlatformError::Io(err));
    }

    let stream = DirStream { ptr };
    let mut names = Vec::new();

    loop {
        // SAFETY: `stream.ptr` is a valid open `DIR*` stream.
        let entry = unsafe { libc::readdir(stream.ptr) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `entry` is non-null and `d_name` is a NUL-terminated C string
        // within the returned `dirent` struct.
        let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = c_name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsString::from_vec(bytes.to_vec()));
    }

    drop(stream);
    names.sort();
    Ok(names)
}

fn fstat_fd(dir_fd: &DirFd) -> Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir_fd.as_raw_fd()` is a valid open fd and `st.as_mut_ptr()`
    // points to properly aligned writable `libc::stat` storage.
    let rc = unsafe { libc::fstat(dir_fd.as_raw_fd(), st.as_mut_ptr()) };
    if rc < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `fstat` returned 0, so `st` is initialized.
    Ok(unsafe { st.assume_init() })
}

fn fstatat_nofollow(dir_fd: &DirFd, c_name: &CStr) -> Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir_fd.as_raw_fd()` is a valid open directory fd, `c_name` is a
    // valid NUL-terminated C string, and `st.as_mut_ptr()` is aligned and writable.
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        return Err(PlatformError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `fstatat` returned 0, so `st` is initialized.
    Ok(unsafe { st.assume_init() })
}

#[allow(clippy::unnecessary_cast)]
fn is_symlink_mode(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFLNK
}

#[allow(clippy::unnecessary_cast)]
fn is_dir_mode(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFDIR
}

#[allow(clippy::unnecessary_cast)]
fn is_regular_file_mode(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFREG
}

fn path_to_cstring(path: &Path) -> Result<CString> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(PlatformError::InvalidPath("empty path".to_string()));
    }
    CString::new(bytes).map_err(|_| {
        PlatformError::InvalidPath(format!(
            "path contains interior NUL byte: {}",
            path.display()
        ))
    })
}

fn child_name_to_cstring(name: &OsStr) -> Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(PlatformError::InvalidPath(format!(
            "invalid child entry name: {:?}",
            name
        )));
    }
    CString::new(bytes).map_err(|_| {
        PlatformError::InvalidPath(format!("child name contains NUL byte: {:?}", name))
    })
}

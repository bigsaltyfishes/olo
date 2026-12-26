//! Akarin/Ruruka filesystem primitives: `statvfs`, `O_PATH` + `*at()` `PinnedPath`,
//! `renameat2`, `flock`, `user.*` xattrs, POSIX `shm_open`, and `memfd_create`.

use std::{
    ffi::{CString, OsStr},
    fs::{File, OpenOptions},
    io::{self, Write as _},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use olo_pal_core_api::{
    PalError, PalResult,
    fs::{
        AtomicFsOps as AtomicFsOpsTrait, ExtendedAttrs as ExtendedAttrsTrait, FileIdentity,
        FileLease as FileLeaseTrait, FileLock as FileLockTrait, FsSpaceInfo, LockMode, MountEntry,
        MountKind, MountTableProvider as MountTableProviderTrait, MountWatcher as MountWatcherTrait,
        OpenBeneathFlags, PinnedPath as PinnedPathTrait, RenameMode,
        SealedMemFile as SealedMemFileTrait,
    },
};

use crate::last_os_err;

fn path_to_cstring(path: &Path) -> PalResult<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| PalError::InvalidInput("NUL byte in path".into()))
}

fn osstr_to_cstring(s: &OsStr) -> PalResult<CString> {
    CString::new(s.as_bytes()).map_err(|_| PalError::InvalidInput("NUL byte in name".into()))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MountTableProvider;

impl MountTableProviderTrait for MountTableProvider {
    fn list_mounts() -> PalResult<Vec<MountEntry>> {
        if let Some(cptr) = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_VFS_CPTR)
            && let Some(proxy) = crate::ooipc::borrow_proxy::<
                vfs_sdk::contract::VfsNamespace,
                _,
            >(cptr, vfs_sdk::contract::VfsNamespaceProxy::new)
            && let Ok(Ok(mounts)) = proxy.list_mounts()
            && !mounts.is_empty()
        {
            let mut out = Vec::with_capacity(mounts.len());
            for m in mounts.iter() {
                let fs_type = m.fs_type.as_str().to_owned();
                let kind = match fs_type.as_str() {
                    "tmpfs" | "devfs" | "procfs" | "sysfs" | "initramfs" | "ramfs" => {
                        MountKind::Virtual
                    }
                    "nfs" | "nfs4" | "cifs" | "smb" | "smb3" | "fuse.sshfs" => MountKind::Remote,
                    _ => MountKind::Local,
                };
                out.push(MountEntry {
                    mount_point: PathBuf::from(m.mount_point.as_str()),
                    mount_root: PathBuf::from("/"),
                    source: m.source.as_str().to_owned(),
                    fs_type,
                    kind,
                    read_only: (m.flags & vfs_sdk::contract::VFS_MOUNT_READONLY) != 0,
                    device_id: None,
                });
            }
            return Ok(out);
        }
        // Fallback root mount entry when vfsd capability is not present.
        Ok(vec![MountEntry {
            mount_point: PathBuf::from("/"),
            mount_root: PathBuf::from("/"),
            source: "akarinfs".into(),
            fs_type: "akarinfs".into(),
            kind: MountKind::Local,
            read_only: false,
            device_id: None,
        }])
    }

    fn space_info(path: &Path) -> PalResult<FsSpaceInfo> {
        let c = path_to_cstring(path)?;
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: statvfs reads a NUL-terminated path and initializes st.
        if unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
            return Err(last_os_err());
        }
        let st = unsafe { st.assume_init() };
        let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
        Ok(FsSpaceInfo {
            total_bytes: (st.f_blocks as u64).saturating_mul(frsize),
            free_bytes: (st.f_bfree as u64).saturating_mul(frsize),
            available_bytes: (st.f_bavail as u64).saturating_mul(frsize),
            total_inodes: st.f_files as u64,
            free_inodes: st.f_ffree as u64,
            block_size: frsize,
        })
    }

    fn volume_labels() -> PalResult<Vec<(PathBuf, String)>> {
        Ok(Vec::new())
    }

    fn is_loop_source(_source: &str) -> bool {
        false
    }
}

#[derive(Debug)]
pub struct MountWatcher(());

impl MountWatcherTrait for MountWatcher {
    fn open() -> PalResult<Self> {
        Err(PalError::Unsupported("fs::MountWatcher::open"))
    }

    fn wait_change(&self, _timeout: Option<Duration>) -> PalResult<bool> {
        Err(PalError::Unsupported("fs::MountWatcher::wait_change"))
    }
}

#[derive(Debug)]
pub struct PinnedPath {
    fd: OwnedFd,
    path_hint: Option<PathBuf>,
}

impl PinnedPath {
    #[inline]
    pub(crate) fn path_hint(&self) -> Option<&Path> {
        self.path_hint.as_deref()
    }
}

impl PinnedPathTrait for PinnedPath {
    fn open_dir(path: &Path) -> PalResult<Self> {
        let c = path_to_cstring(path)?;
        // SAFETY: open(2) with O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
        let raw = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(last_os_err());
        }
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(raw) }, path_hint: Some(path.to_owned()) })
    }

    fn open_entry(path: &Path) -> PalResult<Self> {
        let c = path_to_cstring(path)?;
        // SAFETY: open(2) with O_PATH | O_NOFOLLOW | O_CLOEXEC.
        let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(last_os_err());
        }
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(raw) }, path_hint: Some(path.to_owned()) })
    }

    fn open_following(path: &Path) -> PalResult<Self> {
        let c = path_to_cstring(path)?;
        // SAFETY: open(2) with O_PATH | O_CLOEXEC.
        let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(last_os_err());
        }
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(raw) }, path_hint: Some(path.to_owned()) })
    }

    fn open_child(&self, name: &OsStr) -> PalResult<Self> {
        let c = osstr_to_cstring(name)?;
        // SAFETY: openat(2) relative to owned directory fd.
        let raw = unsafe {
            libc::openat(self.fd.as_raw_fd(), c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        };
        if raw < 0 {
            return Err(last_os_err());
        }
        let path_hint = self.path_hint.as_ref().map(|p| p.join(name));
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(raw) }, path_hint })
    }

    fn is_regular_file(&self) -> PalResult<bool> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat(2) on owned fd.
        if unsafe { libc::fstat(self.fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(last_os_err());
        }
        let st = unsafe { st.assume_init() };
        Ok((st.st_mode & libc::S_IFMT) == libc::S_IFREG)
    }

    fn set_mode(&self, mode: u32) -> PalResult<()> {
        // SAFETY: fchmod on owned fd, falling back to fchmodat via hint if O_PATH rejects fchmod.
        if unsafe { libc::fchmod(self.fd.as_raw_fd(), mode as libc::mode_t) } == 0 {
            return Ok(());
        }
        if let Some(p) = &self.path_hint {
            let c = path_to_cstring(p)?;
            if unsafe { libc::fchmodat(libc::AT_FDCWD, c.as_ptr(), mode as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
                return Ok(());
            }
        }
        Err(last_os_err())
    }

    fn reopen_read(&self, nonblock: bool) -> PalResult<File> {
        let Some(p) = &self.path_hint else {
            return Err(PalError::Unsupported("fs::PinnedPath::reopen_read"));
        };
        let mut opts = OpenOptions::new();
        opts.read(true);
        let mut flags = libc::O_CLOEXEC;
        if nonblock {
            flags |= libc::O_NONBLOCK;
        }
        opts.custom_flags(flags);
        opts.open(p).map_err(PalError::from_io)
    }

    fn reopen_write(&self, truncate: bool) -> PalResult<File> {
        let Some(p) = &self.path_hint else {
            return Err(PalError::Unsupported("fs::PinnedPath::reopen_write"));
        };
        let mut opts = OpenOptions::new();
        opts.write(true).truncate(truncate);
        opts.custom_flags(libc::O_CLOEXEC);
        opts.open(p).map_err(PalError::from_io)
    }

    fn open_file_read(&self, name: &OsStr, nonblock: bool) -> PalResult<File> {
        let c = osstr_to_cstring(name)?;
        let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if nonblock {
            flags |= libc::O_NONBLOCK;
        }
        // SAFETY: openat(2) relative to owned directory fd.
        let raw = unsafe { libc::openat(self.fd.as_raw_fd(), c.as_ptr(), flags) };
        if raw < 0 {
            return Err(last_os_err());
        }
        Ok(unsafe { File::from_raw_fd(raw) })
    }

    fn create_file_new(&self, name: &OsStr, mode: u32) -> PalResult<File> {
        let c = osstr_to_cstring(name)?;
        // SAFETY: openat(2) with O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC.
        let raw = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(last_os_err());
        }
        Ok(unsafe { File::from_raw_fd(raw) })
    }

    fn create_dir(&self, name: &OsStr, mode: u32) -> PalResult<()> {
        let c = osstr_to_cstring(name)?;
        // SAFETY: mkdirat(2) relative to owned directory fd.
        if unsafe { libc::mkdirat(self.fd.as_raw_fd(), c.as_ptr(), mode as libc::mode_t) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn unlink(&self, name: &OsStr, is_dir: bool) -> PalResult<()> {
        let c = osstr_to_cstring(name)?;
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: unlinkat(2) relative to owned directory fd.
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), c.as_ptr(), flags) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn read_dir_names(&self) -> PalResult<Vec<std::ffi::OsString>> {
        let Some(p) = &self.path_hint else {
            return Err(PalError::Unsupported("fs::PinnedPath::read_dir_names"));
        };
        let mut out = Vec::new();
        for entry in std::fs::read_dir(p).map_err(PalError::from_io)? {
            if let Ok(e) = entry {
                out.push(e.file_name());
            }
        }
        Ok(out)
    }

    fn bind_unix_listener(&self, name: &OsStr) -> PalResult<std::os::unix::net::UnixListener> {
        let Some(p) = &self.path_hint else {
            return Err(PalError::Unsupported("fs::PinnedPath::bind_unix_listener"));
        };
        std::os::unix::net::UnixListener::bind(p.join(name)).map_err(PalError::from_io)
    }

    fn connect_unix_stream(&self, name: &OsStr) -> PalResult<std::os::unix::net::UnixStream> {
        let Some(p) = &self.path_hint else {
            return Err(PalError::Unsupported("fs::PinnedPath::connect_unix_stream"));
        };
        std::os::unix::net::UnixStream::connect(p.join(name)).map_err(PalError::from_io)
    }

    fn read_link_child(&self, name: &OsStr) -> PalResult<PathBuf> {
        let c = osstr_to_cstring(name)?;
        let mut buf = vec![0u8; 4096];
        // SAFETY: readlinkat(2) relative to owned directory fd.
        let n = unsafe {
            libc::readlinkat(self.fd.as_raw_fd(), c.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
        };
        if n < 0 {
            return Err(last_os_err());
        }
        buf.truncate(n as usize);
        use std::os::unix::ffi::OsStringExt as _;
        Ok(PathBuf::from(std::ffi::OsString::from_vec(buf)))
    }

    fn identity(&self) -> PalResult<FileIdentity> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat(2) on owned fd.
        if unsafe { libc::fstat(self.fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(last_os_err());
        }
        let st = unsafe { st.assume_init() };
        Ok(FileIdentity { device: st.st_dev as u64, inode: st.st_ino as u64 })
    }

    fn debug_path(&self) -> Option<PathBuf> {
        self.path_hint.clone()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AtomicFsOps;

impl AtomicFsOpsTrait for AtomicFsOps {
    fn rename_atomic(from: &Path, to: &Path, mode: RenameMode) -> PalResult<()> {
        let c_from = path_to_cstring(from)?;
        let c_to = path_to_cstring(to)?;
        let flags = match mode {
            RenameMode::NoReplace => libc::RENAME_NOREPLACE,
            RenameMode::Exchange => libc::RENAME_EXCHANGE,
        };
        // SAFETY: renameat2 with valid NUL-terminated paths.
        if unsafe { libc::renameat2(libc::AT_FDCWD, c_from.as_ptr(), libc::AT_FDCWD, c_to.as_ptr(), flags) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn identity(path: &Path, follow_symlinks: bool) -> PalResult<FileIdentity> {
        let c = path_to_cstring(path)?;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        let flags = if follow_symlinks { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
        // SAFETY: fstatat(2) with AT_FDCWD.
        if unsafe { libc::fstatat(libc::AT_FDCWD, c.as_ptr(), st.as_mut_ptr(), flags) } != 0 {
            return Err(last_os_err());
        }
        let st = unsafe { st.assume_init() };
        Ok(FileIdentity { device: st.st_dev as u64, inode: st.st_ino as u64 })
    }

    fn set_permissions_nofollow(path: &Path, mode: u32) -> PalResult<()> {
        let c = path_to_cstring(path)?;
        // SAFETY: fchmodat with AT_SYMLINK_NOFOLLOW.
        if unsafe { libc::fchmodat(libc::AT_FDCWD, c.as_ptr(), mode as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn sync_dir(path: &Path) -> PalResult<()> {
        let f = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC).open(path).map_err(PalError::from_io)?;
        f.sync_all().map_err(PalError::from_io)
    }

    fn reopen_file_readonly(file: &File) -> PalResult<File> {
        file.try_clone().map_err(PalError::from_io)
    }

    fn reopen_file_readwrite(file: &File) -> PalResult<File> {
        file.try_clone().map_err(PalError::from_io)
    }

    fn link_file_at(file: &File, dest: &Path) -> PalResult<()> {
        let dst = path_to_cstring(dest)?;
        let empty = CString::new("").unwrap();
        // SAFETY: linkat with AT_EMPTY_PATH links an open file descriptor directly at `dest`.
        if unsafe {
            libc::linkat(
                file.as_raw_fd(),
                empty.as_ptr(),
                libc::AT_FDCWD,
                dst.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        } == 0
        {
            return Ok(());
        }
        // Fallback via /dev/fd/{fd} with AT_SYMLINK_FOLLOW.
        let src = CString::new(format!("/dev/fd/{}", file.as_raw_fd())).unwrap();
        if unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                src.as_ptr(),
                libc::AT_FDCWD,
                dst.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        } == 0
        {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn command_for_open_file(file: &File) -> PalResult<std::process::Command> {
        Ok(std::process::Command::new(format!("/dev/fd/{}", file.as_raw_fd())))
    }

    fn fd_path_for_tool(raw_fd: i32) -> PalResult<PathBuf> {
        Ok(PathBuf::from(format!("/dev/fd/{raw_fd}")))
    }

    fn open_shared_memory_readonly(name: &str) -> PalResult<File> {
        let trimmed = name.trim_start_matches('/');
        if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\0') {
            return Err(PalError::InvalidInput("invalid shared memory name".into()));
        }
        let cname = CString::new(format!("/{trimmed}"))
            .map_err(|_| PalError::InvalidInput("NUL in shared memory name".into()))?;
        // SAFETY: shm_open with valid NUL-terminated name.
        let fd = unsafe { libc::shm_open(cname.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC, 0) };
        if fd < 0 {
            return Err(last_os_err());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn unlink_shared_memory(name: &str) -> PalResult<()> {
        let trimmed = name.trim_start_matches('/');
        if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\0') {
            return Err(PalError::InvalidInput("invalid shared memory name".into()));
        }
        let cname = CString::new(format!("/{trimmed}"))
            .map_err(|_| PalError::InvalidInput("NUL in shared memory name".into()))?;
        // SAFETY: shm_unlink with valid NUL-terminated name.
        if unsafe { libc::shm_unlink(cname.as_ptr()) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn open_beneath_nofollow(parent: &File, relative: &Path, flags: OpenBeneathFlags) -> PalResult<File> {
        use std::os::unix::fs::MetadataExt as _;
        use std::path::Component;
        let base_dev = parent.metadata().map_err(PalError::from_io)?.dev();
        let mut segments = Vec::new();
        for comp in relative.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => segments.push(seg),
                _ => return Err(PalError::InvalidInput("path escapes parent directory".into())),
            }
        }
        if segments.is_empty() {
            return parent.try_clone().map_err(PalError::from_io);
        }
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mut leaf_flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if flags.read {
            leaf_flags |= libc::O_RDONLY;
        }
        if flags.directory {
            leaf_flags |= libc::O_DIRECTORY;
        }
        if flags.nonblock {
            leaf_flags |= libc::O_NONBLOCK;
        }
        let mut current: Option<File> = None;
        let last_idx = segments.len() - 1;
        for (idx, seg) in segments.into_iter().enumerate() {
            let dir_fd = current.as_ref().unwrap_or(parent).as_raw_fd();
            let c_seg = osstr_to_cstring(seg)?;
            let oflags = if idx == last_idx { leaf_flags } else { dir_flags };
            let fd = unsafe { libc::openat(dir_fd, c_seg.as_ptr(), oflags) };
            if fd < 0 {
                return Err(last_os_err());
            }
            let next = unsafe { File::from_raw_fd(fd) };
            if flags.no_xdev && next.metadata().map_err(PalError::from_io)?.dev() != base_dev {
                return Err(PalError::InvalidInput("path crosses filesystem boundary".into()));
            }
            current = Some(next);
        }
        current.ok_or_else(|| PalError::InvalidInput("empty relative path".into()))
    }

    fn reflink_file(_src: &File, _dst: &File) -> PalResult<bool> {
        Ok(false)
    }

    fn is_mount_root_fd(_raw_fd: i32) -> bool {
        false
    }

    fn birthtime_fd(_raw_fd: i32) -> Option<(i64, i64)> {
        None
    }

    fn chmod_fd_nofollow(raw_fd: i32, mode: u32) -> PalResult<()> {
        if unsafe { libc::fchmod(raw_fd, mode as libc::mode_t) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn check_fd_access(_raw_fd: i32, _mode: u32) -> PalResult<bool> {
        Err(PalError::Unsupported("fs::check_fd_access"))
    }

    fn shared_library_name(base: &str, soversion: Option<&str>) -> String {
        match soversion {
            Some(ver) if !ver.is_empty() => format!("lib{base}.{ver}.dylib"),
            _ => format!("lib{base}.dylib"),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct FileLease;

impl FileLeaseTrait for FileLease {
    fn acquire_read(_raw_fd: i32) -> PalResult<()> {
        Err(PalError::Unsupported("fs::FileLease::acquire_read"))
    }

    fn acquire_write(_raw_fd: i32) -> PalResult<()> {
        Err(PalError::Unsupported("fs::FileLease::acquire_write"))
    }

    fn is_read_held(_raw_fd: i32) -> bool {
        true
    }

    fn is_held_and_release(_raw_fd: i32) -> bool {
        false
    }

    fn release(_raw_fd: i32) -> PalResult<()> {
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct FileLock;

impl FileLockTrait for FileLock {
    fn lock(file: &File, mode: LockMode, nonblocking: bool) -> PalResult<()> {
        let mut op = match mode {
            LockMode::Shared => libc::LOCK_SH,
            LockMode::Exclusive => libc::LOCK_EX,
        };
        if nonblocking {
            op |= libc::LOCK_NB;
        }
        // SAFETY: flock on open File descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn unlock(file: &File) -> PalResult<()> {
        // SAFETY: flock LOCK_UN on open File descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }
}

fn user_xattr_key(key: &str) -> PalResult<CString> {
    if key.is_empty() || key.contains('\0') {
        return Err(PalError::InvalidInput("invalid xattr key".into()));
    }
    let full = if key.starts_with("user.") { key.to_owned() } else { format!("user.{key}") };
    CString::new(full).map_err(|_| PalError::InvalidInput("NUL in xattr key".into()))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ExtendedAttrs;

impl ExtendedAttrsTrait for ExtendedAttrs {
    fn get(path: &Path, key: &str) -> PalResult<Option<Vec<u8>>> {
        let c_path = path_to_cstring(path)?;
        let c_key = user_xattr_key(key)?;
        let len = unsafe { libc::getxattr(c_path.as_ptr(), c_key.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENODATA) => Ok(None),
                Some(libc::EOPNOTSUPP) => Err(PalError::Unsupported("xattr")),
                _ => Err(PalError::from_io(err)),
            };
        }
        let mut buf = vec![0u8; len as usize];
        let n = unsafe { libc::getxattr(c_path.as_ptr(), c_key.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(libc::ENODATA) { Ok(None) } else { Err(PalError::from_io(err)) };
        }
        buf.truncate(n as usize);
        Ok(Some(buf))
    }

    fn set(path: &Path, key: &str, value: &[u8]) -> PalResult<()> {
        let c_path = path_to_cstring(path)?;
        let c_key = user_xattr_key(key)?;
        let rc = unsafe { libc::setxattr(c_path.as_ptr(), c_key.as_ptr(), value.as_ptr().cast(), value.len(), 0) };
        if rc == 0 { Ok(()) } else { Err(last_os_err()) }
    }

    fn remove(path: &Path, key: &str) -> PalResult<()> {
        let c_path = path_to_cstring(path)?;
        let c_key = user_xattr_key(key)?;
        let rc = unsafe { libc::removexattr(c_path.as_ptr(), c_key.as_ptr()) };
        if rc == 0 {
            Ok(())
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENODATA) { Ok(()) } else { Err(PalError::from_io(err)) }
        }
    }

    fn list(path: &Path) -> PalResult<Vec<String>> {
        let c_path = path_to_cstring(path)?;
        let len = unsafe { libc::listxattr(c_path.as_ptr(), std::ptr::null_mut(), 0) };
        if len <= 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; len as usize];
        let n = unsafe { libc::listxattr(c_path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return Ok(Vec::new());
        }
        Ok(buf[..n as usize]
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| std::str::from_utf8(s).ok())
            .filter_map(|s| s.strip_prefix("user.").map(str::to_owned))
            .collect())
    }

    fn get_file(file: &File, key: &str) -> PalResult<Option<Vec<u8>>> {
        let c_key = user_xattr_key(key)?;
        let len = unsafe { libc::fgetxattr(file.as_raw_fd(), c_key.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENODATA) => Ok(None),
                Some(libc::EOPNOTSUPP) => Err(PalError::Unsupported("xattr")),
                _ => Err(PalError::from_io(err)),
            };
        }
        let mut buf = vec![0u8; len as usize];
        let n = unsafe { libc::fgetxattr(file.as_raw_fd(), c_key.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(libc::ENODATA) { Ok(None) } else { Err(PalError::from_io(err)) };
        }
        buf.truncate(n as usize);
        Ok(Some(buf))
    }

    fn set_file(file: &File, key: &str, value: &[u8]) -> PalResult<()> {
        let c_key = user_xattr_key(key)?;
        let rc = unsafe { libc::fsetxattr(file.as_raw_fd(), c_key.as_ptr(), value.as_ptr().cast(), value.len(), 0) };
        if rc == 0 { Ok(()) } else { Err(last_os_err()) }
    }

    fn remove_file(file: &File, key: &str) -> PalResult<()> {
        let c_key = user_xattr_key(key)?;
        let rc = unsafe { libc::fremovexattr(file.as_raw_fd(), c_key.as_ptr()) };
        if rc == 0 {
            Ok(())
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENODATA) { Ok(()) } else { Err(PalError::from_io(err)) }
        }
    }

    fn list_file(file: &File) -> PalResult<Vec<String>> {
        let len = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
        if len <= 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; len as usize];
        let n = unsafe { libc::flistxattr(file.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return Ok(Vec::new());
        }
        Ok(buf[..n as usize]
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| std::str::from_utf8(s).ok())
            .filter_map(|s| s.strip_prefix("user.").map(str::to_owned))
            .collect())
    }
}

#[derive(Debug)]
pub struct SealedMemFile {
    file: File,
}

impl SealedMemFileTrait for SealedMemFile {
    fn create(name: &str, size: usize) -> PalResult<Self> {
        let c = CString::new(name).map_err(|_| PalError::InvalidInput("NUL in memfd name".into()))?;
        // SAFETY: memfd_create with MFD_CLOEXEC | MFD_ALLOW_SEALING.
        let raw = unsafe { libc::memfd_create(c.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
        if raw < 0 {
            return Err(last_os_err());
        }
        let file = unsafe { File::from_raw_fd(raw) };
        if size > 0 {
            file.set_len(size as u64).map_err(PalError::from_io)?;
        }
        Ok(Self { file })
    }

    fn write_all(&mut self, data: &[u8]) -> PalResult<()> {
        self.file.write_all(data).map_err(PalError::from_io)
    }

    fn seal_readonly(&mut self) -> PalResult<()> {
        let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        // SAFETY: fcntl(F_ADD_SEALS) on owned memfd.
        if unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_ADD_SEALS, seals) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn into_file(self) -> File {
        self.file
    }
}

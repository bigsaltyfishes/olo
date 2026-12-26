//! Akarin IPC primitives: `SO_PEERCRED`, XDG runtime paths, and FIFOs.

use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use olo_pal_core_api::{
    PalError, PalResult,
    ipc::{
        AbstractUnixSocket as AbstractUnixSocketTrait, LocalSocketCreds as LocalSocketCredsTrait,
        LocalSocketRef, NamedPipe as NamedPipeTrait, PeerCredentials,
        RuntimePaths as RuntimePathsTrait,
    },
    process::{Gid, Pid, Uid},
};

use crate::last_os_err;

fn absolute_env(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from).filter(|p| p.is_absolute())
}

#[derive(Debug, Default, Clone, Copy)]
pub struct LocalSocketCreds;

impl LocalSocketCredsTrait for LocalSocketCreds {
    fn peer_credentials<S: LocalSocketRef>(stream: &S) -> PalResult<PeerCredentials> {
        let fd = stream.raw_handle() as libc::c_int;
        let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, cred.as_mut_ptr().cast(), &mut len)
        };
        if rc != 0 {
            return Err(last_os_err());
        }
        let cred = unsafe { cred.assume_init() };
        Ok(PeerCredentials {
            uid: Uid(cred.uid),
            gid: Gid(cred.gid),
            pid: (cred.pid > 0).then_some(Pid(cred.pid as u32)),
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimePaths;

impl RuntimePathsTrait for RuntimePaths {
    fn runtime_dir() -> PathBuf {
        if let Some(p) = absolute_env("XDG_RUNTIME_DIR") {
            return p;
        }
        let uid = unsafe { libc::getuid() };
        let standard = PathBuf::from(format!("/run/user/{uid}"));
        if standard.metadata().is_ok_and(|m| m.is_dir() && m.uid() == uid) {
            standard
        } else {
            absolute_env("TMPDIR").unwrap_or_else(|| PathBuf::from("/tmp"))
        }
    }

    fn state_dir() -> PathBuf {
        absolute_env("XDG_STATE_HOME")
            .or_else(|| absolute_env("HOME").map(|h| h.join(".local/state")))
            .unwrap_or_else(|| PathBuf::from("/tmp"))
    }

    fn config_dir() -> PathBuf {
        absolute_env("XDG_CONFIG_HOME")
            .or_else(|| absolute_env("HOME").map(|h| h.join(".config")))
            .unwrap_or_else(|| PathBuf::from("/tmp"))
    }

    fn cache_dir() -> PathBuf {
        absolute_env("XDG_CACHE_HOME")
            .or_else(|| absolute_env("HOME").map(|h| h.join(".cache")))
            .unwrap_or_else(|| PathBuf::from("/tmp"))
    }

    fn data_dir() -> PathBuf {
        absolute_env("XDG_DATA_HOME")
            .or_else(|| absolute_env("HOME").map(|h| h.join(".local/share")))
            .unwrap_or_else(|| PathBuf::from("/tmp"))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NamedPipe;

impl NamedPipeTrait for NamedPipe {
    fn create_fifo(path: &Path, mode: u32) -> PalResult<()> {
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| PalError::InvalidInput("NUL in fifo path".into()))?;
        if unsafe { libc::mkfifo(c.as_ptr(), mode as libc::mode_t) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn open_read_nonblock(path: &Path) -> PalResult<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .map_err(PalError::from_io)
    }

    fn open_write_nonblock(path: &Path) -> PalResult<File> {
        OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .map_err(PalError::from_io)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AbstractUnixSocket;

impl AbstractUnixSocketTrait for AbstractUnixSocket {
    fn connect(_name: &[u8]) -> PalResult<std::os::unix::net::UnixStream> {
        Err(PalError::Unsupported("ipc::AbstractUnixSocket::connect"))
    }

    fn bind(_name: &[u8]) -> PalResult<std::os::unix::net::UnixListener> {
        Err(PalError::Unsupported("ipc::AbstractUnixSocket::bind"))
    }

    fn set_fd_async_sigio(raw_fd: i32) -> bool {
        unsafe {
            let flags = libc::fcntl(raw_fd, libc::F_GETFL);
            flags >= 0 && libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
        }
    }
}

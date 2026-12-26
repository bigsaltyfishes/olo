//! Akarin crash context and log sink.

use std::path::{Path, PathBuf};

use olo_pal_core_api::{
    PalResult,
    crash::{CrashContextProvider as CrashContextProviderTrait, SystemLogSink as SystemLogSinkTrait},
};

#[derive(Debug, Default, Clone, Copy)]
pub struct CrashContextProvider;

impl CrashContextProviderTrait for CrashContextProvider {
    fn load_bias() -> PalResult<u64> {
        Ok(0)
    }

    fn default_crash_dir() -> PathBuf {
        let abs = |k: &str| std::env::var_os(k).map(PathBuf::from).filter(|p| p.is_absolute());
        if let Some(state) = abs("XDG_STATE_HOME") {
            return state.join("olo/crashes");
        }
        match abs("HOME") {
            Some(home) if home != Path::new("/") => home.join(".local/state/olo/crashes"),
            _ if unsafe { libc::getuid() } == 0 => PathBuf::from("/var/lib/olo/crashes"),
            _ => PathBuf::from(format!("/var/tmp/olo-crashes-{}", unsafe { libc::getuid() })),
        }
    }

    fn is_stderr_null() -> bool {
        let mut st_err = std::mem::MaybeUninit::<libc::stat>::uninit();
        let mut st_null = std::mem::MaybeUninit::<libc::stat>::uninit();
        unsafe {
            libc::fstat(libc::STDERR_FILENO, st_err.as_mut_ptr()) == 0
                && libc::stat(c"/dev/null".as_ptr(), st_null.as_mut_ptr()) == 0
                && (*st_err.as_ptr()).st_dev == (*st_null.as_ptr()).st_dev
                && (*st_err.as_ptr()).st_ino == (*st_null.as_ptr()).st_ino
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemLogSink;

impl SystemLogSinkTrait for SystemLogSink {
    fn attach_stderr(_program_name: &str) -> PalResult<bool> {
        Ok(false)
    }
}

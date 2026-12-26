//! Akarin/Ruruka OS implementation of `olo-pal-core-api`.
//!
//! All Akarin-specific C ABI calls (`libruruka_sysinfo`, `ruruka_current_exe`,
//! `inotify`, `pidfd`, `O_PATH`, `memfd_create`, `xattr`, `openpty`) live here
//! so platform-independent crates remain OS-agnostic.

#![cfg(target_os = "akarin")]

pub mod capabilities;
pub mod crash;
pub mod fs;
pub mod hardware;
pub mod ipc;
pub mod net;
mod ooipc;
pub mod process;
pub mod pty;
pub mod sched;
mod sysinfo_ffi;
pub mod telemetry;
pub mod watch;

pub(crate) fn last_os_err() -> olo_pal_core_api::PalError {
    olo_pal_core_api::PalError::from_io(std::io::Error::last_os_error())
}

pub(crate) fn signal_to_raw(sig: olo_pal_core_api::process::Signal) -> libc::c_int {
    use olo_pal_core_api::process::Signal;
    match sig {
        Signal::Hup => libc::SIGHUP,
        Signal::Int => libc::SIGINT,
        Signal::Quit => libc::SIGQUIT,
        Signal::Kill => libc::SIGKILL,
        Signal::Term => libc::SIGTERM,
        Signal::Stop => libc::SIGSTOP,
        Signal::Cont => libc::SIGCONT,
        Signal::Usr1 => libc::SIGUSR1,
        Signal::Usr2 => libc::SIGUSR2,
        Signal::Urg => libc::SIGURG,
    }
}

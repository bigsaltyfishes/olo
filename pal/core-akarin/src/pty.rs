//! Akarin pseudo-terminal allocation (`posix_openpt` + `TIOCGPTPEER` / `openpty`).

use std::{
    fs::File,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use olo_pal_core_api::{
    PalResult,
    process::Pid,
    pty::{PtyMaster as PtyMasterTrait, PtyProvider as PtyProviderTrait, PtySize, PtySlave as PtySlaveTrait},
};

use crate::last_os_err;

#[derive(Debug)]
pub struct PtyMaster {
    fd: OwnedFd,
}

impl PtyMasterTrait for PtyMaster {
    fn resize(&self, size: PtySize) -> PalResult<()> {
        let ws = libc::winsize {
            ws_row: size.rows,
            ws_col: size.cols,
            ws_xpixel: size.pixel_width,
            ws_ypixel: size.pixel_height,
        };
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), libc::TIOCSWINSZ, &ws) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn foreground_pgrp(&self) -> PalResult<Option<Pid>> {
        let mut pgrp: libc::pid_t = 0;
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), libc::TIOCGPGRP, &mut pgrp) } == 0 {
            Ok((pgrp > 0).then_some(Pid(pgrp as u32)))
        } else {
            Err(last_os_err())
        }
    }

    fn try_clone_file(&self) -> PalResult<File> {
        let dup = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(last_os_err());
        }
        Ok(unsafe { File::from_raw_fd(dup) })
    }

    fn into_file(self) -> File {
        File::from(self.fd)
    }
}

#[derive(Debug)]
pub struct PtySlave {
    fd: OwnedFd,
}

impl PtySlaveTrait for PtySlave {
    fn into_file(self) -> File {
        File::from(self.fd)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PtyProvider;

impl PtyProviderTrait for PtyProvider {
    type Master = PtyMaster;
    type Slave = PtySlave;

    fn open(size: PtySize) -> PalResult<(Self::Master, Self::Slave)> {
        let ws = libc::winsize {
            ws_row: size.rows,
            ws_col: size.cols,
            ws_xpixel: size.pixel_width,
            ws_ypixel: size.pixel_height,
        };
        let mut master_raw: libc::c_int = -1;
        let mut slave_raw: libc::c_int = -1;
        // SAFETY: openpty initializes master_raw and slave_raw on success.
        if unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null(),
                &ws,
            )
        } != 0
        {
            return Err(last_os_err());
        }
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };
        let _ = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        let _ = unsafe { libc::fcntl(slave.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        Ok((PtyMaster { fd: master }, PtySlave { fd: slave }))
    }
}

//! Akarin/Ruruka process inspection (`libruruka_sysinfo`, `ruruka_current_exe`,
//! `pidfd_open`, `kill`, `prctl`).

use std::{
    ffi::{CStr, CString, OsString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt as _,
    },
    path::PathBuf,
    time::Duration,
};

use olo_pal_core_api::{
    PalError, PalResult,
    fs::FileIdentity,
    process::{
        BlockedSyscall, ContextSwitches, DrmClientUsage, ExecutableInfo, FileLockInfo, Gid,
        MemoryMapRegion, OpenFileInfo, Pid, ProcessCapabilities,
        ProcessControl as ProcessControlTrait, ProcessExecWatcher as ProcessExecWatcherTrait,
        ProcessHandle as ProcessHandleTrait, ProcessInspector as ProcessInspectorTrait, ProcessIo,
        ProcessLimits, ProcessMemory, ProcessState, ProcessSummary, ProcessToken, Signal,
        ThreadInfo, Tid, Uid, WaitOutcome,
    },
};

use crate::{
    last_os_err, signal_to_raw,
    sysinfo_ffi::{
        RurukaProcessInfo, cbuf_to_string, ruruka_sysinfo_get_process,
        ruruka_sysinfo_list_processes,
    },
};

fn map_state(code: u8) -> ProcessState {
    match code {
        0 => ProcessState::Running,
        1 => ProcessState::Sleeping,
        2 => ProcessState::Stopped,
        3 => ProcessState::Zombie,
        _ => ProcessState::Unknown,
    }
}

fn info_to_summary(info: &RurukaProcessInfo) -> ProcessSummary {
    let path_str = cbuf_to_string(&info.path);
    let name = PathBuf::from(&path_str)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("pid-{}", info.pid));
    let pid = Pid(info.pid as u32);
    ProcessSummary {
        token: ProcessToken { pid, start_id: 0 },
        parent: (info.ppid > 0).then_some(Pid(info.ppid as u32)),
        pgrp: pid,
        session: pid,
        uid: Uid(info.uid),
        effective_uid: Uid(info.euid),
        name,
        state: map_state(info.state),
        nice: 0,
        threads: info.threads.max(1),
        cpu_user: Duration::ZERO,
        cpu_system: Duration::ZERO,
        started_since_boot: None,
        rss_bytes: 0,
        is_kernel_thread: false,
        last_cpu: None,
        tty_nr: 0,
    }
}

fn read_current_exe_path() -> PalResult<PathBuf> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: ruruka_current_exe writes up to `buf.len()` bytes into `buf`.
    let n = unsafe { libc::ruruka_current_exe(buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return Err(last_os_err());
    }
    buf.truncate(n as usize);
    while buf.last() == Some(&0) {
        buf.pop();
    }
    use std::os::unix::ffi::OsStringExt as _;
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessInspector;

impl ProcessInspectorTrait for ProcessInspector {
    fn current_pid() -> Pid {
        Pid(unsafe { libc::getpid() } as u32)
    }

    fn parent_pid() -> Pid {
        Pid(unsafe { libc::getppid() } as u32)
    }

    fn current_uid() -> Uid {
        Uid(unsafe { libc::getuid() })
    }

    fn effective_uid() -> Uid {
        Uid(unsafe { libc::geteuid() })
    }

    fn current_gid() -> Gid {
        Gid(unsafe { libc::getgid() })
    }

    fn current_tid() -> Tid {
        Tid(unsafe { libc::gettid() } as u32)
    }

    fn is_alive(pid: Pid) -> bool {
        if unsafe { libc::kill(pid.0 as libc::pid_t, 0) } == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    fn token(pid: Pid) -> PalResult<ProcessToken> {
        if !Self::is_alive(pid) {
            return Err(PalError::NotFound);
        }
        Ok(ProcessToken { pid, start_id: 0 })
    }

    fn list_pids() -> PalResult<Vec<Pid>> {
        let mut buf: Vec<RurukaProcessInfo> = vec![unsafe { std::mem::zeroed() }; 1024];
        let n = unsafe { ruruka_sysinfo_list_processes(buf.as_mut_ptr(), buf.len() as u32) };
        if n < 0 {
            return Err(PalError::Backend("ruruka_sysinfo_list_processes failed".into()));
        }
        Ok(buf[..(n as usize).min(buf.len())].iter().map(|p| Pid(p.pid as u32)).collect())
    }

    fn name(pid: Pid) -> PalResult<String> {
        Ok(Self::summary(pid)?.name)
    }

    fn summary(pid: Pid) -> PalResult<ProcessSummary> {
        let mut info: RurukaProcessInfo = unsafe { std::mem::zeroed() };
        let rc = unsafe { ruruka_sysinfo_get_process(u64::from(pid.0), &mut info) };
        if rc != 0 {
            return Err(PalError::NotFound);
        }
        Ok(info_to_summary(&info))
    }

    fn current_executable() -> PalResult<ExecutableInfo> {
        Ok(ExecutableInfo { path: read_current_exe_path()?, deleted: false })
    }

    fn executable(pid: Pid) -> PalResult<ExecutableInfo> {
        if pid == Self::current_pid() {
            return Self::current_executable();
        }
        let mut info: RurukaProcessInfo = unsafe { std::mem::zeroed() };
        let rc = unsafe { ruruka_sysinfo_get_process(u64::from(pid.0), &mut info) };
        if rc != 0 {
            return Err(PalError::NotFound);
        }
        let p = cbuf_to_string(&info.path);
        if p.is_empty() {
            return Err(PalError::NotFound);
        }
        Ok(ExecutableInfo { path: PathBuf::from(p), deleted: false })
    }

    fn executable_identity(pid: Pid) -> PalResult<FileIdentity> {
        if let Some(cptr) = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_PROCMGR_CPTR)
            && let Some(proxy) = crate::ooipc::borrow_proxy::<
                procmgr_sdk::contract::ProcessService,
                _,
            >(cptr, procmgr_sdk::contract::ProcessServiceProxy::new)
            && let Ok(Ok(meta)) = proxy.get_process_metadata(u64::from(pid.0))
            && (meta.exe_dev != 0 || meta.exe_ino != 0)
        {
            return Ok(FileIdentity { device: meta.exe_dev, inode: meta.exe_ino });
        }
        let exe = Self::executable(pid)?;
        let md = std::fs::metadata(&exe.path).map_err(PalError::from_io)?;
        Ok(FileIdentity { device: md.dev(), inode: md.ino() })
    }

    fn current_executable_identity() -> PalResult<FileIdentity> {
        let exe = read_current_exe_path()?;
        let md = std::fs::metadata(&exe).map_err(PalError::from_io)?;
        Ok(FileIdentity { device: md.dev(), inode: md.ino() })
    }

    fn working_dir(pid: Pid) -> PalResult<PathBuf> {
        if pid == Self::current_pid() {
            return std::env::current_dir().map_err(PalError::from_io);
        }
        if let Some(cptr) = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_PROCMGR_CPTR)
            && let Some(proxy) = crate::ooipc::borrow_proxy::<
                procmgr_sdk::contract::ProcessService,
                _,
            >(cptr, procmgr_sdk::contract::ProcessServiceProxy::new)
        {
            match proxy.get_process_metadata(u64::from(pid.0)) {
                Ok(Ok(meta)) => {
                    let cwd = meta.cwd.as_str();
                    if !cwd.is_empty() {
                        return Ok(PathBuf::from(cwd));
                    }
                    return Err(PalError::NotFound);
                }
                Ok(Err(_)) => return Err(PalError::NotFound),
                Err(_) => {}
            }
        }
        Err(PalError::Unsupported("process::working_dir(other pid)"))
    }

    fn command_line(pid: Pid) -> PalResult<Vec<OsString>> {
        if let Some(cptr) = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_PROCMGR_CPTR)
            && let Some(proxy) = crate::ooipc::borrow_proxy::<
                procmgr_sdk::contract::ProcessService,
                _,
            >(cptr, procmgr_sdk::contract::ProcessServiceProxy::new)
            && let Ok(Ok(meta)) = proxy.get_process_metadata(u64::from(pid.0))
            && !meta.cmdline.is_empty()
        {
            return Ok(meta
                .cmdline
                .iter()
                .map(|arg| OsString::from(arg.as_str()))
                .collect());
        }
        let exe = Self::executable(pid)?;
        Ok(vec![exe.path.into_os_string()])
    }

    fn environment(pid: Pid) -> PalResult<Vec<(OsString, OsString)>> {
        if pid == Self::current_pid() {
            return Ok(std::env::vars_os().collect());
        }
        Err(PalError::Unsupported("process::environment(other pid)"))
    }

    fn direct_children(pid: Pid) -> PalResult<Vec<Pid>> {
        let mut buf: Vec<RurukaProcessInfo> = vec![unsafe { std::mem::zeroed() }; 1024];
        let n = unsafe { ruruka_sysinfo_list_processes(buf.as_mut_ptr(), buf.len() as u32) };
        if n < 0 {
            return Ok(Vec::new());
        }
        Ok(buf[..(n as usize).min(buf.len())]
            .iter()
            .filter(|p| p.ppid == u64::from(pid.0))
            .map(|p| Pid(p.pid as u32))
            .collect())
    }

    fn memory(_pid: Pid) -> PalResult<ProcessMemory> {
        Ok(ProcessMemory::default())
    }

    fn io(_pid: Pid) -> PalResult<ProcessIo> {
        Err(PalError::Unsupported("process::io"))
    }

    fn context_switches(_pid: Pid) -> PalResult<ContextSwitches> {
        Ok(ContextSwitches::default())
    }

    fn all_thread_context_switches(_pid: Pid) -> PalResult<ContextSwitches> {
        Ok(ContextSwitches::default())
    }

    fn process_of_thread(tid: Tid) -> PalResult<Pid> {
        Ok(Pid(tid.0))
    }

    fn current_umask() -> PalResult<u32> {
        unsafe {
            let m = libc::umask(0o022);
            libc::umask(m);
            Ok(m)
        }
    }

    fn threads(_pid: Pid) -> PalResult<Vec<ThreadInfo>> { Ok(Vec::new()) }
    fn open_files(_pid: Pid) -> PalResult<Vec<OpenFileInfo>> { Ok(Vec::new()) }
    fn open_file_count(_pid: Pid) -> PalResult<usize> { Ok(0) }
    fn service_group(_pid: Pid) -> PalResult<Option<String>> { Ok(None) }

    fn username(uid: Uid) -> Option<String> {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(uid.0, pwd.as_mut_ptr(), buf.as_mut_ptr().cast(), buf.len(), &mut result)
        };
        if rc != 0 || result.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr((*result).pw_name) };
        Some(name.to_string_lossy().into_owned())
    }

    fn limits(pid: Pid) -> PalResult<ProcessLimits> {
        let get = |res: libc::c_int| -> Option<(u64, u64)> {
            let mut rl = std::mem::MaybeUninit::<libc::rlimit>::uninit();
            let rc = unsafe { libc::prlimit(pid.0 as libc::pid_t, res, std::ptr::null(), rl.as_mut_ptr()) };
            if rc != 0 {
                return None;
            }
            let rl = unsafe { rl.assume_init() };
            Some((rl.rlim_cur, rl.rlim_max))
        };
        let mut out = ProcessLimits::default();
        if let Some((s, h)) = get(libc::RLIMIT_NOFILE) {
            out.open_files_soft = Some(s);
            out.open_files_hard = Some(h);
        }
        if let Some((s, h)) = get(libc::RLIMIT_NPROC) {
            out.max_processes_soft = Some(s);
            out.max_processes_hard = Some(h);
        }
        if let Some((s, h)) = get(libc::RLIMIT_MEMLOCK) {
            out.locked_memory_soft = Some(s);
            out.locked_memory_hard = Some(h);
        }
        if let Some((s, h)) = get(libc::RLIMIT_RTTIME) {
            out.rt_time_soft_us = Some(s);
            out.rt_time_hard_us = Some(h);
        }
        Ok(out)
    }

    fn oom_score_adj(_pid: Pid) -> PalResult<Option<i32>> { Ok(None) }
    fn no_new_privs(_pid: Pid) -> PalResult<Option<bool>> { Ok(None) }
    fn root_dir(_pid: Pid) -> PalResult<PathBuf> { Ok(PathBuf::from("/")) }

    fn open_current_executable() -> PalResult<File> {
        File::open(read_current_exe_path()?).map_err(PalError::from_io)
    }

    fn open_executable(pid: Pid) -> PalResult<File> {
        let exe = Self::executable(pid)?;
        File::open(exe.path).map_err(PalError::from_io)
    }

    fn file_locks() -> PalResult<Vec<FileLockInfo>> { Ok(Vec::new()) }
    fn capabilities(_pid: Pid) -> PalResult<ProcessCapabilities> { Ok(ProcessCapabilities::default()) }
    fn memory_maps(_pid: Pid) -> PalResult<Vec<MemoryMapRegion>> { Ok(Vec::new()) }
    fn blocked_syscall(_pid: Pid) -> PalResult<Option<BlockedSyscall>> { Ok(None) }
    fn pid_namespace_id(_pid: Pid) -> PalResult<Option<String>> { Ok(None) }
    fn in_user_namespace() -> PalResult<bool> { Ok(false) }
    fn pidfd_target(_raw_fd: i32) -> PalResult<Option<Pid>> { Ok(None) }
    fn service_group_pids(_group_path: &str) -> PalResult<Vec<Pid>> { Ok(Vec::new()) }
    fn drm_clients(_pid: Pid) -> PalResult<Vec<DrmClientUsage>> { Ok(Vec::new()) }

    fn command_for_current_executable() -> PalResult<std::process::Command> {
        Ok(std::process::Command::new(read_current_exe_path()?))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessControl;

impl ProcessControlTrait for ProcessControl {
    fn send_signal(pid: Pid, sig: Signal) -> PalResult<()> {
        if unsafe { libc::kill(pid.0 as libc::pid_t, signal_to_raw(sig)) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn send_signal_group(pgid: Pid, sig: Signal) -> PalResult<()> {
        if unsafe { libc::killpg(pgid.0 as libc::pid_t, signal_to_raw(sig)) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn set_current_thread_name(name: &str) -> PalResult<()> {
        let truncated: String = name.chars().take(15).collect();
        let c = CString::new(truncated).map_err(|_| PalError::InvalidInput("NUL in thread name".into()))?;
        if unsafe { libc::prctl(libc::PR_SET_NAME, c.as_ptr(), 0, 0, 0) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn set_oom_score_adj(_pid: Pid, _score: i32) -> PalResult<()> {
        Err(PalError::Unsupported("process::set_oom_score_adj"))
    }

    fn realtime_signal(offset: u32) -> Option<i32> {
        // Akarin <signal.h> defines SIGRTMIN = 35.
        Some(35 + offset as i32)
    }

    fn unshare_fd_table() -> PalResult<()> {
        Err(PalError::Unsupported("process::unshare_fd_table"))
    }

    fn get_process_rlimit(pid: Pid, resource: &str) -> PalResult<(u64, u64)> {
        let res = named_rlimit_resource(resource)?;
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if unsafe { libc::prlimit(pid.as_i32(), res, std::ptr::null(), &mut lim) } == 0 {
            let cur = if lim.rlim_cur == libc::RLIM_INFINITY { u64::MAX } else { lim.rlim_cur as u64 };
            let max = if lim.rlim_max == libc::RLIM_INFINITY { u64::MAX } else { lim.rlim_max as u64 };
            Ok((cur, max))
        } else {
            Err(last_os_err())
        }
    }

    fn set_process_rlimit(pid: Pid, resource: &str, soft: Option<u64>, hard: Option<u64>) -> PalResult<()> {
        let res = named_rlimit_resource(resource)?;
        let lim = libc::rlimit {
            rlim_cur: soft.filter(|&v| v != u64::MAX).map_or(libc::RLIM_INFINITY, |v| v as libc::rlim_t),
            rlim_max: hard.filter(|&v| v != u64::MAX).map_or(libc::RLIM_INFINITY, |v| v as libc::rlim_t),
        };
        if unsafe { libc::prlimit(pid.as_i32(), res, &lim, std::ptr::null_mut()) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }
}

fn named_rlimit_resource(name: &str) -> PalResult<libc::c_int> {
    Ok(match name {
        "cpu" => libc::RLIMIT_CPU,
        "fsize" => libc::RLIMIT_FSIZE,
        "data" => libc::RLIMIT_DATA,
        "stack" => libc::RLIMIT_STACK,
        "core" => libc::RLIMIT_CORE,
        "rss" => libc::RLIMIT_RSS,
        "nproc" => libc::RLIMIT_NPROC,
        "nofile" => libc::RLIMIT_NOFILE,
        "memlock" => libc::RLIMIT_MEMLOCK,
        "as" => libc::RLIMIT_AS,
        "locks" => libc::RLIMIT_LOCKS,
        "sigpending" => libc::RLIMIT_SIGPENDING,
        "msgqueue" => libc::RLIMIT_MSGQUEUE,
        "nice" => libc::RLIMIT_NICE,
        "rtprio" => libc::RLIMIT_RTPRIO,
        "rttime" => libc::RLIMIT_RTTIME,
        _ => return Err(PalError::InvalidInput(format!("unknown rlimit resource: {name}"))),
    })
}

#[derive(Debug)]
pub struct ProcessHandle {
    pid: Pid,
    fd: OwnedFd,
}

impl ProcessHandleTrait for ProcessHandle {
    fn open(pid: Pid) -> PalResult<Self> {
        let raw = unsafe { libc::pidfd_open(pid.0 as libc::pid_t, 0) };
        if raw < 0 {
            return Err(last_os_err());
        }
        Ok(Self { pid, fd: unsafe { OwnedFd::from_raw_fd(raw) } })
    }

    fn open_nonblocking(pid: Pid) -> PalResult<Self> {
        let raw = unsafe { libc::pidfd_open(pid.0 as libc::pid_t, libc::PIDFD_NONBLOCK) };
        if raw < 0 {
            return Err(last_os_err());
        }
        Ok(Self { pid, fd: unsafe { OwnedFd::from_raw_fd(raw) } })
    }

    fn pid(&self) -> Pid {
        self.pid
    }

    fn send_signal(&self, sig: Signal) -> PalResult<()> {
        self.send_raw_signal(signal_to_raw(sig))
    }

    fn send_raw_signal(&self, sig: i32) -> PalResult<()> {
        if unsafe { libc::pidfd_send_signal(self.fd.as_raw_fd(), sig, std::ptr::null_mut(), 0) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn raw_fd(&self) -> Option<i32> {
        Some(self.fd.as_raw_fd())
    }

    fn into_owned_fd(self) -> PalResult<OwnedFd> {
        Ok(self.fd)
    }

    fn wait_exit(&self, timeout: Option<Duration>) -> PalResult<WaitOutcome> {
        let ms = match timeout {
            None => -1,
            Some(d) => d.as_millis().min(libc::c_int::MAX as u128) as libc::c_int,
        };
        let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        loop {
            let n = unsafe { libc::poll(&mut pfd, 1, ms) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(PalError::from_io(e));
            }
            return Ok(if n > 0 { WaitOutcome::Exited } else { WaitOutcome::TimedOut });
        }
    }
}

#[derive(Debug)]
pub struct ProcessExecWatcher(());

impl ProcessExecWatcherTrait for ProcessExecWatcher {
    fn open() -> PalResult<Self> { Err(PalError::Unsupported("process::ProcessExecWatcher")) }
    fn raw_fd(&self) -> Option<i32> { None }
    fn next_exec_pid(&self) -> PalResult<Option<Pid>> { Err(PalError::Unsupported("process::ProcessExecWatcher")) }
}

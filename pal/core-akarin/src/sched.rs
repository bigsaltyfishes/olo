//! Akarin scheduling (`setpriority`, `sched_*`) and process hardening
//! (`prctl(PR_SET_PDEATHSIG)`, `close_range`, `getrlimit`/`setrlimit`).

use olo_pal_core_api::{
    PalError, PalResult,
    process::{Pid, Signal, Tid},
    sched::{
        AllocatorControl as AllocatorControlTrait, IoPriorityClass,
        ProcessHardening as ProcessHardeningTrait, ResourceKind, ResourceLimit, SchedulePolicy,
        ThreadScheduler as ThreadSchedulerTrait, UtilClamp,
    },
};

use crate::{last_os_err, signal_to_raw};

#[derive(Debug, Default, Clone, Copy)]
pub struct ThreadScheduler;

impl ThreadSchedulerTrait for ThreadScheduler {
    fn set_nice(pid: Pid, nice: i32) -> PalResult<()> {
        if unsafe { libc::setpriority(libc::PRIO_PROCESS, pid.0, nice) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn set_policy(tid: Tid, policy: SchedulePolicy, reset_on_fork: bool) -> PalResult<()> {
        let (mut raw_policy, prio) = match policy {
            SchedulePolicy::Normal => (libc::SCHED_OTHER, 0),
            SchedulePolicy::Batch => (libc::SCHED_BATCH, 0),
            SchedulePolicy::Idle => (libc::SCHED_IDLE, 0),
            SchedulePolicy::Fifo { priority } => (libc::SCHED_FIFO, priority as libc::c_int),
            SchedulePolicy::RoundRobin { priority } => (libc::SCHED_RR, priority as libc::c_int),
            SchedulePolicy::Deadline => return Err(PalError::Unsupported("SCHED_DEADLINE")),
        };
        if reset_on_fork {
            raw_policy |= libc::SCHED_RESET_ON_FORK;
        }
        let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
        param.sched_priority = prio;
        if unsafe { libc::sched_setscheduler(tid.0 as libc::pid_t, raw_policy, &param) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn get_policy(tid: Tid) -> PalResult<SchedulePolicy> {
        let raw = unsafe { libc::sched_getscheduler(tid.0 as libc::pid_t) };
        if raw < 0 {
            return Err(last_os_err());
        }
        let base = raw & !libc::SCHED_RESET_ON_FORK;
        let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
        let _ = unsafe { libc::sched_getparam(tid.0 as libc::pid_t, &mut param) };
        let prio = param.sched_priority.max(0) as u32;
        Ok(match base {
            libc::SCHED_OTHER => SchedulePolicy::Normal,
            libc::SCHED_BATCH => SchedulePolicy::Batch,
            libc::SCHED_IDLE => SchedulePolicy::Idle,
            libc::SCHED_FIFO => SchedulePolicy::Fifo { priority: prio },
            libc::SCHED_RR => SchedulePolicy::RoundRobin { priority: prio },
            _ => SchedulePolicy::Normal,
        })
    }

    fn set_util_clamp(_tid: Tid, _clamp: UtilClamp) -> PalResult<()> {
        Err(PalError::Unsupported("sched::set_util_clamp"))
    }

    fn get_util_clamp(_tid: Tid) -> PalResult<UtilClamp> {
        Err(PalError::Unsupported("sched::get_util_clamp"))
    }

    fn set_io_priority(_pid: Pid, _prio: IoPriorityClass) -> PalResult<()> {
        Err(PalError::Unsupported("sched::set_io_priority"))
    }

    fn get_io_priority(_pid: Pid) -> PalResult<i32> {
        Ok(0)
    }

    fn set_io_priority_raw(_pid: Pid, _raw: i32) -> PalResult<()> {
        Ok(())
    }

    fn set_deadline(_tid: Tid, _runtime_ns: u64, _deadline_ns: u64, _period_ns: u64, _reset_on_fork: bool) -> PalResult<()> {
        Err(PalError::Unsupported("sched::set_deadline"))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AllocatorControl;

impl AllocatorControlTrait for AllocatorControl {
    fn trim_heap() -> bool {
        false
    }

    fn tune_streaming_heap(_mmap_threshold: usize, _trim_threshold: usize) -> bool {
        false
    }
}

fn rlimit_resource(kind: ResourceKind) -> libc::c_int {
    match kind {
        ResourceKind::OpenFiles => libc::RLIMIT_NOFILE,
        ResourceKind::CoreSize => libc::RLIMIT_CORE,
        ResourceKind::RealtimePrio => libc::RLIMIT_RTPRIO,
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessHardening;

impl ProcessHardeningTrait for ProcessHardening {
    fn set_dumpable(_dumpable: bool) -> PalResult<()> {
        Err(PalError::Unsupported("sched::set_dumpable"))
    }

    fn is_dumpable() -> PalResult<bool> {
        Err(PalError::Unsupported("sched::is_dumpable"))
    }

    fn set_parent_death_signal(signal: Signal) -> PalResult<()> {
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, signal_to_raw(signal) as libc::c_ulong, 0, 0, 0) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn clear_parent_death_signal() -> PalResult<()> {
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, 0 as libc::c_ulong, 0, 0, 0) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }

    fn mark_fds_cloexec_from(first_fd: u32) -> PalResult<()> {
        if unsafe { libc::close_range(first_fd, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) } == 0 {
            return Ok(());
        }
        Err(last_os_err())
    }

    fn close_fds_from(first_fd: u32) -> PalResult<()> {
        if unsafe { libc::close_range(first_fd, u32::MAX, 0) } == 0 {
            return Ok(());
        }
        Err(last_os_err())
    }

    fn close_fds_from_except(first_fd: u32, keep_fd: u32) -> PalResult<()> {
        if keep_fd <= first_fd {
            return Self::close_fds_from(first_fd.max(keep_fd.saturating_add(1)));
        }
        if unsafe { libc::close_range(first_fd, keep_fd.saturating_sub(1), 0) } == 0
            && unsafe { libc::close_range(keep_fd.saturating_add(1), u32::MAX, 0) } == 0
        {
            return Ok(());
        }
        Err(last_os_err())
    }

    fn get_rlimit(kind: ResourceKind) -> PalResult<ResourceLimit> {
        let mut rl = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        if unsafe { libc::getrlimit(rlimit_resource(kind), rl.as_mut_ptr()) } != 0 {
            return Err(last_os_err());
        }
        let rl = unsafe { rl.assume_init() };
        Ok(ResourceLimit { soft: rl.rlim_cur, hard: rl.rlim_max })
    }

    fn set_rlimit(kind: ResourceKind, limit: ResourceLimit) -> PalResult<()> {
        let rl = libc::rlimit { rlim_cur: limit.soft, rlim_max: limit.hard };
        if unsafe { libc::setrlimit(rlimit_resource(kind), &rl) } == 0 {
            Ok(())
        } else {
            Err(last_os_err())
        }
    }
}

//! Akarin system telemetry (`libruruka_sysinfo`, `uname`, `clock_gettime`, `sysconf`).

use std::{
    fs::File,
    time::{Duration, SystemTime},
};

use olo_pal_core_api::{
    PalError, PalResult,
    telemetry::{
        CpuCoreSnapshot, CpuSnapshot, CpuTimes, DiskIoCounter, HostIdentity, LoadAverage,
        MemorySnapshot, NetDevCounter, OpenSocket, OpenUnixSocket, PressureResource,
        PressureSnapshot, PressureWatcher as PressureWatcherTrait, SwapDeviceInfo, SystemLimits,
        SystemTelemetry as SystemTelemetryTrait, VmWritebackStats,
    },
};

use crate::{
    last_os_err,
    sysinfo_ffi::{
        RurukaCpuInfo, RurukaNetIfInfo, RurukaPlatformInfo, cbuf_to_string,
        ruruka_sysinfo_cpu_info, ruruka_sysinfo_list_netifs, ruruka_sysinfo_platform,
    },
};

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTelemetry;

impl SystemTelemetryTrait for SystemTelemetry {
    fn host_identity() -> PalResult<HostIdentity> {
        let mut uts = std::mem::MaybeUninit::<libc::utsname>::uninit();
        if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
            return Err(last_os_err());
        }
        let uts = unsafe { uts.assume_init() };
        let hostname = cbuf_to_string(&uts.nodename);
        let os_release = cbuf_to_string(&uts.release);
        let os_name = cbuf_to_string(&uts.sysname);
        let mut plat: RurukaPlatformInfo = unsafe { std::mem::zeroed() };
        let machine_vendor = if unsafe { ruruka_sysinfo_platform(&mut plat) } == 0 {
            let oem = cbuf_to_string(&plat.acpi_oem_id);
            (!oem.is_empty()).then_some(oem)
        } else {
            None
        };
        Ok(HostIdentity {
            hostname: if hostname.is_empty() { "akarin".into() } else { hostname },
            os_name: if os_name.is_empty() { "Akarin".into() } else { os_name },
            os_release,
            boot_id: None,
            machine_vendor,
            machine_model: None,
        })
    }

    fn boot_time() -> PalResult<SystemTime> {
        let up = Self::uptime().unwrap_or(Duration::ZERO);
        Ok(SystemTime::now().checked_sub(up).unwrap_or(SystemTime::UNIX_EPOCH))
    }

    fn uptime() -> PalResult<Duration> {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
            return Err(last_os_err());
        }
        Ok(Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.max(0) as u32))
    }

    fn load_average() -> PalResult<LoadAverage> {
        Ok(LoadAverage::default())
    }

    fn cpu_snapshot() -> PalResult<CpuSnapshot> {
        let mut plat: RurukaPlatformInfo = unsafe { std::mem::zeroed() };
        let count = if unsafe { ruruka_sysinfo_platform(&mut plat) } == 0 && plat.cpu_count > 0 {
            plat.cpu_count
        } else {
            std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1)
        };
        let mut cpu: RurukaCpuInfo = unsafe { std::mem::zeroed() };
        let model_name = if unsafe { ruruka_sysinfo_cpu_info(&mut cpu) } == 0 {
            let brand = cbuf_to_string(&cpu.brand);
            (!brand.is_empty()).then_some(brand)
        } else {
            None
        };
        let cores = (0..count)
            .map(|index| CpuCoreSnapshot {
                index,
                online: true,
                core_siblings: vec![index],
                ..CpuCoreSnapshot::default()
            })
            .collect();
        Ok(CpuSnapshot {
            model_name,
            total: CpuTimes::default(),
            cores,
            context_switches: None,
            interrupts: None,
        })
    }

    fn memory_snapshot() -> PalResult<MemorySnapshot> {
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) }.max(0) as u64;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
        let total_bytes = pages.saturating_mul(page_size);
        Ok(MemorySnapshot {
            total_bytes,
            available_bytes: total_bytes / 2,
            free_bytes: total_bytes / 2,
            ..MemorySnapshot::default()
        })
    }

    fn pressure(_resource: PressureResource) -> PalResult<Option<PressureSnapshot>> {
        Ok(None)
    }

    fn disk_io_counters() -> PalResult<Vec<DiskIoCounter>> {
        Ok(Vec::new())
    }

    fn net_dev_counters() -> PalResult<Vec<NetDevCounter>> {
        let mut buf: Vec<RurukaNetIfInfo> = vec![unsafe { std::mem::zeroed() }; 64];
        let n = unsafe { ruruka_sysinfo_list_netifs(buf.as_mut_ptr(), buf.len() as u32) };
        if n <= 0 {
            return Ok(Vec::new());
        }
        Ok(buf[..(n as usize).min(buf.len())]
            .iter()
            .map(|iface| NetDevCounter {
                interface: cbuf_to_string(&iface.name),
                rx_bytes: iface.rx_bytes,
                rx_packets: iface.rx_packets,
                rx_errors: 0,
                rx_drops: 0,
                tx_bytes: iface.tx_bytes,
                tx_packets: iface.tx_packets,
                tx_errors: 0,
                tx_drops: 0,
            })
            .collect())
    }

    fn open_sockets() -> PalResult<Vec<OpenSocket>> { Ok(Vec::new()) }
    fn open_unix_sockets() -> PalResult<Vec<OpenUnixSocket>> { Ok(Vec::new()) }
    fn kernel_cmdline() -> PalResult<String> { Ok(String::new()) }
    fn system_limits() -> PalResult<SystemLimits> { Ok(SystemLimits::default()) }
    fn vm_writeback_stats() -> PalResult<VmWritebackStats> { Err(PalError::Unsupported("telemetry::vm_writeback_stats")) }
    fn irq_count(_name: &str) -> PalResult<Option<u64>> { Ok(None) }
    fn package_thermal_throttle() -> PalResult<Option<(u64, u64)>> { Ok(None) }
    fn read_sysctl(_key: &str) -> PalResult<Option<String>> { Ok(None) }
    fn write_sysctl(_key: &str, _value: &str) -> PalResult<()> { Err(PalError::Unsupported("telemetry::write_sysctl")) }
    fn set_cpu_policy_governor(_policy: u32, _governor: &str) -> PalResult<()> { Err(PalError::Unsupported("telemetry::set_cpu_policy_governor")) }
    fn swap_devices() -> PalResult<Vec<SwapDeviceInfo>> { Ok(Vec::new()) }
}

pub struct PressureWatcher {
    queue: ruruka_ipc::IpcRef<object_sdk::ipc::EventQueue>,
    signal: ruruka_ipc::IpcRef<object_sdk::ipc::EventSignal>,
}

impl std::fmt::Debug for PressureWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PressureWatcher")
            .field("queue", &self.queue.cptr().raw())
            .field("signal", &self.signal.cptr().raw())
            .finish()
    }
}

impl PressureWatcher {
    const KEY_PRESSURE: u64 = 1;
    const PRESSURE_MASK: u32 = ipc_abi::EVENT_SIGNAL_USER_0 | ipc_abi::EVENT_SIGNAL_USER_1;

    fn arm(&self) -> PalResult<u32> {
        let q = crate::ooipc::borrow_proxy::<object_sdk::ipc::EventQueue, _>(
            self.queue.cptr(),
            object_sdk::ipc::EventQueueProxy::new,
        )
        .ok_or_else(|| PalError::Backend("invalid pressure EventQueue cptr".into()))?;
        match q.bind(
            self.signal.cptr().raw(),
            0,
            Self::KEY_PRESSURE,
            Self::PRESSURE_MASK,
            ipc_abi::EVENT_BIND_ONESHOT | ipc_abi::EVENT_BIND_RETURN_IF_READY,
        ) {
            Ok(Ok(ready)) => Ok(ready),
            Ok(Err(_)) => Err(PalError::Backend("pressure bind failed".into())),
            Err(_) => Err(PalError::Backend("pressure bind IPC error".into())),
        }
    }
}

impl PressureWatcherTrait for PressureWatcher {
    fn watch_memory(_stall: Duration, _window: Duration) -> PalResult<Self> {
        let jobs_cptr = crate::ooipc::auxv_cptr(ipc_abi::AT_RURUKA_JOBS_CPTR)
            .ok_or(PalError::Unsupported("telemetry::PressureWatcher (no Jobs cap)"))?;
        let jobs = crate::ooipc::borrow_proxy::<multitask_sdk::jobs::Jobs, _>(
            jobs_cptr,
            multitask_sdk::jobs::JobsProxy::new,
        )
        .ok_or(PalError::Unsupported("telemetry::PressureWatcher (borrowed Jobs cap)"))?;
        let signal = match jobs.memory_pressure_signal() {
            Ok(Ok(sig)) => sig,
            Ok(Err(_)) => {
                return Err(PalError::Backend("memory_pressure_signal failed".into()));
            }
            Err(_) => {
                return Err(PalError::Backend("memory_pressure_signal IPC error".into()));
            }
        };
        let queue = match object_sdk::ipc::EventQueueStaticProxy::create(16) {
            Ok(Ok(q)) => q,
            Ok(Err(_)) => return Err(PalError::Backend("EventQueue::create failed".into())),
            Err(_) => return Err(PalError::Backend("EventQueue::create IPC error".into())),
        };
        Ok(Self { queue, signal })
    }

    fn wait_trigger(&self, timeout: Option<Duration>) -> PalResult<bool> {
        if self.arm()? != 0 {
            return Ok(true);
        }
        let q = crate::ooipc::borrow_proxy::<object_sdk::ipc::EventQueue, _>(
            self.queue.cptr(),
            object_sdk::ipc::EventQueueProxy::new,
        )
        .ok_or_else(|| PalError::Backend("invalid pressure EventQueue cptr".into()))?;
        let timeout_ns = timeout.map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        match q.wait(8, timeout_ns) {
            Ok(Ok(packets)) => Ok(!packets.is_empty()),
            Ok(Err(object_sdk::ipc::EventControlError::TimedOut)) => Ok(false),
            Ok(Err(_)) => Err(PalError::Backend("pressure wait failed".into())),
            Err(_) => Err(PalError::Backend("pressure wait IPC error".into())),
        }
    }

    fn into_file(self) -> PalResult<File> {
        Err(PalError::Unsupported("telemetry::PressureWatcher::into_file"))
    }
}

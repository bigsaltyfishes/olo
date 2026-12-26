//! Akarin/Ruruka OS implementation of `olo-pal-sys-api`.
//!
//! Backed by `libruruka_sysinfo.dylib` (disks, network, Wi-Fi, Bluetooth),
//! `libaudio_ruruka.dylib` (audio devices, ports, volume, defaults),
//! OpenPAM `libpam.dylib` (password authentication), and relibc VT ioctls.
//! Linux-only kernel/hardware tuning knobs cleanly report unsupported via
//! `SysCapabilities` and `PalError::Unsupported` / empty discovery results.

#![cfg(target_os = "akarin")]

use olo_pal_core_api::PalError;

pub mod capabilities;
mod audio_ffi;
mod ooipc;
mod pam_ffi;
mod sysinfo_ffi;

fn unsupported<T>(feature: &'static str) -> olo_pal_core_api::PalResult<T> {
    Err(PalError::Unsupported(feature))
}

pub mod tuning {
    use olo_pal_core_api::PalResult;
    use olo_pal_sys_api::tuning::{
        BlockDeviceInfo, CpuTuningSnapshot, FanHardwareInfo,
        KernelTuningProvider as KernelTuningProviderTrait, NvmeControllerInfo, SchedExtInfo,
        ThunderboltDeviceInfo,
    };
    use crate::unsupported;

    #[derive(Debug, Default, Clone, Copy)]
    pub struct KernelTuningProvider;

    impl KernelTuningProviderTrait for KernelTuningProvider {
        fn read_debug_preempt() -> PalResult<Option<String>> { Ok(None) }
        fn read_debug_base_slice_ns() -> PalResult<Option<u64>> { Ok(None) }
        fn sched_ext_info() -> PalResult<Option<SchedExtInfo>> { Ok(None) }
        fn list_block_devices() -> PalResult<Vec<BlockDeviceInfo>> { Ok(Vec::new()) }
        fn list_nvme_controllers() -> PalResult<Vec<NvmeControllerInfo>> { Ok(Vec::new()) }
        fn sata_link_policy(_host: &str) -> PalResult<Option<String>> { Ok(None) }
        fn set_sata_link_policy(_host: &str, _policy: &str) -> PalResult<()> { unsupported("sys::tuning::set_sata_link_policy") }
        fn list_thunderbolt_devices() -> PalResult<Vec<ThunderboltDeviceInfo>> { Ok(Vec::new()) }
        fn authorize_thunderbolt_device(_id: &str) -> PalResult<()> { unsupported("sys::tuning::authorize_thunderbolt_device") }
        fn set_usb_power_control(_port: &str, _mode: &str) -> PalResult<()> { unsupported("sys::tuning::set_usb_power_control") }
        fn set_pci_power_control(_slot: &str, _mode: &str) -> PalResult<()> { unsupported("sys::tuning::set_pci_power_control") }
        fn trigger_device_uevent(_subsystem: &str, _device: &str, _action: &str) -> PalResult<()> { unsupported("sys::tuning::trigger_device_uevent") }
        fn read_cgroup_v2(_rel_path: &str) -> PalResult<Option<String>> { Ok(None) }
        fn write_cgroup_v2(_rel_path: &str, _value: &str) -> PalResult<()> { unsupported("sys::tuning::write_cgroup_v2") }
        fn write_module_parameter(_module: &str, _param: &str, _value: &str) -> PalResult<()> { unsupported("sys::tuning::write_module_parameter") }
        fn write_livepatch_enabled(_name: &str, _enabled: bool) -> PalResult<()> { unsupported("sys::tuning::write_livepatch_enabled") }
        fn cpu_tuning_snapshot() -> PalResult<Option<CpuTuningSnapshot>> { Ok(None) }
        fn cpu_hybrid_performance_cpus() -> PalResult<Option<Vec<usize>>> { Ok(None) }
        fn cpu_shared_cache_key(_cpu: usize) -> PalResult<Option<String>> { Ok(None) }
        fn fan_hardware_info() -> PalResult<FanHardwareInfo> { Ok(FanHardwareInfo::default()) }
        fn swap_off(_device_path: &str) -> PalResult<()> { unsupported("sys::tuning::swap_off") }
        fn open_route_control_fd() -> PalResult<std::os::fd::OwnedFd> { unsupported("sys::tuning::open_route_control_fd") }
        fn dump_sock_diag(_request_kind: u16, _body: &[u8]) -> PalResult<Vec<(u16, Vec<u8>)>> { unsupported("sys::tuning::dump_sock_diag") }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct ProcessPrivilegeControl;

    impl olo_pal_sys_api::tuning::ProcessPrivilegeControl for ProcessPrivilegeControl {
        fn cap_held(_cap: u32) -> bool { false }
        fn keep_caps() -> PalResult<()> { unsupported("sys::tuning::ProcessPrivilegeControl::keep_caps") }
        fn set_exact_cap(cap: Option<u32>, _inheritable: bool) -> PalResult<()> {
            if cap.is_none() { Ok(()) } else { unsupported("sys::tuning::ProcessPrivilegeControl::set_exact_cap") }
        }
        fn ambient_cap_is_set(_cap: u32) -> bool { false }
        fn raise_ambient_cap(_cap: u32) -> PalResult<()> { unsupported("sys::tuning::ProcessPrivilegeControl::raise_ambient_cap") }
        fn restrict_tcp_connect_port(_port: u16) -> PalResult<()> { unsupported("sys::tuning::ProcessPrivilegeControl::restrict_tcp_connect_port") }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct NvmeAdminProvider;

    impl olo_pal_sys_api::tuning::NvmeAdminProvider for NvmeAdminProvider {
        fn identify_controller(_controller: &str) -> PalResult<Vec<u8>> { unsupported("sys::tuning::NvmeAdminProvider::identify_controller") }
        fn get_power_state(_controller: &str) -> PalResult<u8> { unsupported("sys::tuning::NvmeAdminProvider::get_power_state") }
        fn set_power_state(_controller: &str, _state: u8) -> PalResult<()> { unsupported("sys::tuning::NvmeAdminProvider::set_power_state") }
        fn smart_health_log(_controller: &str) -> PalResult<[u8; 512]> { unsupported("sys::tuning::NvmeAdminProvider::smart_health_log") }
    }
}

pub mod power {
    use std::ffi::CString;
    use olo_pal_core_api::{PalError, PalResult};
    use olo_pal_sys_api::power::{
        LidState, PowerAction, PowerControl as PowerControlTrait, PowerProfile,
        PowerProfileControl as PowerProfileControlTrait,
        SessionInhibitor as SessionInhibitorTrait,
        VirtualTerminalControl as VirtualTerminalControlTrait,
    };
    use crate::unsupported;

    #[derive(Debug, Default, Clone, Copy)]
    pub struct PowerControl;

    impl PowerControlTrait for PowerControl {
        fn can_perform(action: PowerAction) -> PalResult<bool> {
            match action {
                PowerAction::PowerOff | PowerAction::Reboot => {
                    Ok(crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_ACPI_CPTR).is_some())
                }
                PowerAction::Suspend | PowerAction::Hibernate => Ok(false),
            }
        }

        fn perform(action: PowerAction) -> PalResult<()> {
            match action {
                PowerAction::PowerOff | PowerAction::Reboot => {
                    let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_ACPI_CPTR)
                        .ok_or(PalError::Unsupported("sys::power::perform (no acpid cap)"))?;
                    let acpi = crate::ooipc::borrow_proxy::<
                        acpi_sdk::contract::AcpiService,
                        _,
                    >(cptr, acpi_sdk::contract::AcpiServiceProxy::new)
                    .ok_or_else(|| PalError::Backend("invalid acpid capability".into()))?;
                    let res = match action {
                        PowerAction::PowerOff => acpi.poweroff(),
                        PowerAction::Reboot => acpi.reboot(),
                        _ => unreachable!(),
                    };
                    match res {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(_)) => Err(PalError::Backend("acpid power action failed".into())),
                        Err(_) => Err(PalError::Backend("acpid IPC error".into())),
                    }
                }
                PowerAction::Suspend | PowerAction::Hibernate => {
                    unsupported("sys::power::perform (suspend/hibernate)")
                }
            }
        }

        fn lid_state() -> PalResult<LidState> { Ok(LidState::Unknown) }
        fn set_backlight_percent(_device_id: &str, _percent: f32) -> PalResult<()> {
            unsupported("sys::power::set_backlight_percent")
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct PowerProfileControl;

    impl PowerProfileControlTrait for PowerProfileControl {
        fn current_profile() -> PalResult<Option<PowerProfile>> { Ok(None) }
        fn available_profiles() -> PalResult<Vec<PowerProfile>> { Ok(Vec::new()) }
        fn set_profile(_profile: PowerProfile) -> PalResult<()> {
            unsupported("sys::power::set_profile")
        }
    }

    #[derive(Debug)]
    pub struct SessionInhibitor(());

    impl SessionInhibitorTrait for SessionInhibitor {
        fn inhibit(_who: &str, _why: &str, _block_sleep: bool, _block_idle: bool) -> PalResult<Self> {
            unsupported("sys::power::SessionInhibitor::inhibit")
        }
    }

    const VT_ACTIVATE: libc::c_ulong = 0x5606;
    const VT_WAITACTIVE: libc::c_ulong = 0x5607;

    #[derive(Debug, Default, Clone, Copy)]
    pub struct VirtualTerminalControl;

    impl VirtualTerminalControlTrait for VirtualTerminalControl {
        fn activate_vt(vt: u32) -> PalResult<()> {
            if let Some(cptr) = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_LOGIND_CPTR)
                && let Some(logind) = crate::ooipc::borrow_proxy::<
                    logind_sdk::contract::LoginManager,
                    _,
                >(cptr, logind_sdk::contract::LoginManagerProxy::new)
                && matches!(logind.switch_vt(vt), Ok(Ok(())))
            {
                return Ok(());
            }
            // SAFETY: open /dev/tty0 and invoke Akarin VT_ACTIVATE / VT_WAITACTIVE ioctls.
            unsafe {
                let fd = libc::open(c"/dev/tty0".as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
                if fd < 0 {
                    return Err(PalError::from_io(std::io::Error::last_os_error()));
                }
                let r1 = libc::ioctl(fd, VT_ACTIVATE as _, vt as libc::c_ulong);
                let r2 = if r1 == 0 {
                    libc::ioctl(fd, VT_WAITACTIVE as _, vt as libc::c_ulong)
                } else {
                    0
                };
                let err = if r1 < 0 || r2 < 0 {
                    Some(std::io::Error::last_os_error())
                } else {
                    None
                };
                libc::close(fd);
                match err {
                    Some(e) => Err(PalError::from_io(e)),
                    None => Ok(()),
                }
            }
        }

        fn attach_session_tty(tty_name: &str) -> PalResult<()> {
            if tty_name.is_empty()
                || tty_name.contains('/')
                || tty_name.contains('\0')
                || tty_name == "."
                || tty_name == ".."
            {
                return Err(PalError::InvalidInput(format!("invalid tty name: {tty_name}")));
            }
            let path = CString::new(format!("/dev/{tty_name}"))
                .map_err(|_| PalError::InvalidInput("NUL in tty name".into()))?;
            // SAFETY: setsid + open controlling tty + TIOCSCTTY + dup2 onto stdio.
            unsafe {
                libc::setsid();
                let fd = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
                if fd < 0 {
                    return Err(PalError::from_io(std::io::Error::last_os_error()));
                }
                libc::ioctl(fd, libc::TIOCSCTTY as _, 1);
                for to in 0..3 {
                    libc::dup2(fd, to);
                }
                if fd > 2 {
                    libc::close(fd);
                }
            }
            Ok(())
        }
    }
}

pub mod audio {
    use olo_pal_core_api::{PalError, PalResult};
    use olo_pal_sys_api::audio::{
        AudioDevice, AudioDirection, AudioManager as AudioManagerTrait, VolumeState,
    };
    use crate::audio_ffi::{
        self, RURUKA_AUDIO_DIR_CAPTURE, RURUKA_AUDIO_DIR_PLAYBACK, RurukaAudioDevice,
        RurukaAudioPort,
    };
    use crate::sysinfo_ffi::cbuf_to_string;

    fn dir_code(direction: AudioDirection) -> u32 {
        match direction {
            AudioDirection::Output => RURUKA_AUDIO_DIR_PLAYBACK,
            AudioDirection::Input => RURUKA_AUDIO_DIR_CAPTURE,
        }
    }

    fn default_pair(direction: AudioDirection) -> PalResult<(u32, u32)> {
        let (mut play_dev, mut play_port, mut cap_dev, mut cap_port) = (0u32, 0u32, 0u32, 0u32);
        let rc = unsafe {
            audio_ffi::ruruka_audio_get_defaults(
                &mut play_dev,
                &mut play_port,
                &mut cap_dev,
                &mut cap_port,
            )
        };
        if rc < 0 {
            return Err(PalError::NotFound);
        }
        Ok(match direction {
            AudioDirection::Output => (play_dev, play_port),
            AudioDirection::Input => (cap_dev, cap_port),
        })
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct AudioManager;

    impl AudioManagerTrait for AudioManager {
        fn list_devices() -> PalResult<Vec<AudioDevice>> {
            let (def_play_dev, def_play_port) = default_pair(AudioDirection::Output).unwrap_or((u32::MAX, u32::MAX));
            let (def_cap_dev, def_cap_port) = default_pair(AudioDirection::Input).unwrap_or((u32::MAX, u32::MAX));

            let mut devs: Vec<RurukaAudioDevice> = vec![unsafe { std::mem::zeroed() }; 32];
            let n = unsafe { audio_ffi::ruruka_audio_list_devices(devs.as_mut_ptr(), devs.len() as u32) };
            if n <= 0 {
                return Ok(Vec::new());
            }

            let mut out = Vec::new();
            let mut ports: Vec<RurukaAudioPort> = vec![unsafe { std::mem::zeroed() }; 32];
            for d in &devs[..(n as usize).min(devs.len())] {
                let dev_name = cbuf_to_string(&d.device_name);
                let pn = unsafe {
                    audio_ffi::ruruka_audio_list_ports(d.device_id, ports.as_mut_ptr(), ports.len() as u32)
                };
                if pn <= 0 {
                    continue;
                }
                for p in &ports[..(pn as usize).min(ports.len())] {
                    let direction = if p.direction == RURUKA_AUDIO_DIR_CAPTURE {
                        AudioDirection::Input
                    } else {
                        AudioDirection::Output
                    };
                    let port_name = cbuf_to_string(&p.name);
                    let description = if port_name.is_empty() || port_name == dev_name {
                        dev_name.clone()
                    } else if dev_name.is_empty() {
                        port_name
                    } else {
                        format!("{dev_name} ({port_name})")
                    };
                    let is_default = match direction {
                        AudioDirection::Output => d.device_id == def_play_dev && p.port_id == def_play_port,
                        AudioDirection::Input => d.device_id == def_cap_dev && p.port_id == def_cap_port,
                    };
                    out.push(AudioDevice {
                        id: format!("{}:{}", d.device_id, p.port_id),
                        description,
                        direction,
                        is_default,
                        volume: VolumeState {
                            level: (p.volume_per_mille as f32 / 1000.0).clamp(0.0, 1.5),
                            muted: p.muted != 0,
                        },
                    });
                }
            }
            Ok(out)
        }

        fn default_volume(direction: AudioDirection) -> PalResult<VolumeState> {
            let (dev, port) = default_pair(direction)?;
            let mut vol_pm = 0u32;
            let mut muted = 0u8;
            let rc = unsafe { audio_ffi::ruruka_audio_get_volume(dev, port, &mut vol_pm, &mut muted) };
            if rc < 0 {
                return Err(PalError::NotFound);
            }
            Ok(VolumeState {
                level: (vol_pm as f32 / 1000.0).clamp(0.0, 1.5),
                muted: muted != 0,
            })
        }

        fn set_default_volume(direction: AudioDirection, volume: VolumeState) -> PalResult<()> {
            let (dev, port) = default_pair(direction)?;
            let vol_pm = (volume.level.clamp(0.0, 1.5) * 1000.0).round() as u32;
            let rc = unsafe {
                audio_ffi::ruruka_audio_set_volume(dev, port, vol_pm, u8::from(volume.muted))
            };
            if rc < 0 {
                return Err(PalError::Backend(format!("ruruka_audio_set_volume failed ({rc})")));
            }
            Ok(())
        }

        fn set_default_device(direction: AudioDirection, device_id: &str) -> PalResult<()> {
            let (dev, port) = if let Some((d, p)) = device_id.split_once(':') {
                (
                    d.parse::<u32>().map_err(|_| PalError::InvalidInput(format!("bad audio device id: {device_id}")))?,
                    p.parse::<u32>().map_err(|_| PalError::InvalidInput(format!("bad audio port id: {device_id}")))?,
                )
            } else {
                (
                    device_id.parse::<u32>().map_err(|_| PalError::InvalidInput(format!("bad audio device id: {device_id}")))?,
                    0,
                )
            };
            let rc = unsafe { audio_ffi::ruruka_audio_set_default(dir_code(direction), dev, port) };
            if rc < 0 {
                return Err(PalError::Backend(format!("ruruka_audio_set_default failed ({rc})")));
            }
            Ok(())
        }
    }
}

pub mod network {
    use olo_pal_core_api::{PalError, PalResult};
    use olo_pal_sys_api::network::{
        NetworkManager as NetworkManagerTrait, NetworkOverview, WifiNetwork,
    };
    use crate::sysinfo_ffi::{
        self, RURUKA_NET_IF_LOOPBACK, RURUKA_NET_IF_RUNNING, RURUKA_NET_IF_UP,
        RURUKA_WLAN_SEC_OPEN, RURUKA_WLAN_STATE_CONNECTED, RURUKA_WLAN_STATE_DOWN,
        RurukaDefaultRoute, RurukaNetIfInfo, RurukaWifiInfo, cbuf_to_string,
    };

    #[derive(Debug, Default, Clone, Copy)]
    pub struct NetworkManager;

    impl NetworkManagerTrait for NetworkManager {
        fn overview() -> PalResult<NetworkOverview> {
            let mut ifs: Vec<RurukaNetIfInfo> = vec![unsafe { std::mem::zeroed() }; 64];
            let n = unsafe { sysinfo_ffi::ruruka_sysinfo_list_netifs(ifs.as_mut_ptr(), ifs.len() as u32) };
            let mut route: RurukaDefaultRoute = unsafe { std::mem::zeroed() };
            let has_route = unsafe { sysinfo_ffi::ruruka_sysinfo_default_route(0, &mut route) } == 0;
            let route_if = if has_route {
                let s = cbuf_to_string(&route.if_name);
                (!s.is_empty()).then_some(s)
            } else {
                None
            };

            let mut online = false;
            let mut first_up = None;
            if n > 0 {
                for iface in &ifs[..(n as usize).min(ifs.len())] {
                    let loopback = (iface.flags & RURUKA_NET_IF_LOOPBACK) != 0;
                    let up = (iface.flags & RURUKA_NET_IF_UP) != 0;
                    let running = (iface.flags & RURUKA_NET_IF_RUNNING) != 0;
                    if !loopback && up && running && iface.has_ipv4 != 0 {
                        online = true;
                        if first_up.is_none() {
                            let name = cbuf_to_string(&iface.name);
                            if !name.is_empty() {
                                first_up = Some(name);
                            }
                        }
                    }
                }
            }

            let mut wifis: Vec<RurukaWifiInfo> = vec![unsafe { std::mem::zeroed() }; 16];
            let wn = unsafe { sysinfo_ffi::ruruka_sysinfo_list_wifi(wifis.as_mut_ptr(), wifis.len() as u32) };
            let mut wifi_enabled = false;
            let mut active_ssid = None;
            if wn > 0 {
                for w in &wifis[..(wn as usize).min(wifis.len())] {
                    if w.state != RURUKA_WLAN_STATE_DOWN {
                        wifi_enabled = true;
                    }
                    if w.state == RURUKA_WLAN_STATE_CONNECTED && active_ssid.is_none() {
                        let ssid = cbuf_to_string(&w.ssid);
                        if !ssid.is_empty() {
                            active_ssid = Some(ssid);
                        }
                    }
                }
            }

            Ok(NetworkOverview {
                online,
                wifi_enabled,
                active_ssid,
                active_interface: route_if.or(first_up),
            })
        }

        fn list_wifi() -> PalResult<Vec<WifiNetwork>> {
            let mut wifis: Vec<RurukaWifiInfo> = vec![unsafe { std::mem::zeroed() }; 16];
            let n = unsafe { sysinfo_ffi::ruruka_sysinfo_list_wifi(wifis.as_mut_ptr(), wifis.len() as u32) };
            if n <= 0 {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for w in &wifis[..(n as usize).min(wifis.len())] {
                let ssid = cbuf_to_string(&w.ssid);
                if ssid.is_empty() {
                    continue;
                }
                let strength_percent = ((w.rssi_dbm as i32 + 100) * 2).clamp(0, 100) as u8;
                out.push(WifiNetwork {
                    ssid,
                    strength_percent,
                    secured: w.security != RURUKA_WLAN_SEC_OPEN,
                    active: w.state == RURUKA_WLAN_STATE_CONNECTED,
                });
            }
            Ok(out)
        }

        fn set_wifi_enabled(enabled: bool) -> PalResult<()> {
            let wlan_cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_WLAN_CPTR)
                .ok_or(PalError::Unsupported("sys::network::set_wifi_enabled (no wland cap)"))?;
            let wlan = crate::ooipc::borrow_proxy::<
                wlan_sdk::contract::WlanService,
                _,
            >(wlan_cptr, wlan_sdk::contract::WlanServiceProxy::new)
            .ok_or_else(|| PalError::Backend("invalid wland capability".into()))?;
            let net_cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_NET_CPTR);
            let netd = net_cptr.and_then(|c| {
                crate::ooipc::borrow_proxy::<net_sdk::contract::NetService, _>(
                    c,
                    net_sdk::contract::NetServiceProxy::new,
                )
            });

            let ifaces = match wlan.list_interfaces() {
                Ok(Ok(list)) => list,
                Ok(Err(_)) => return Err(PalError::Backend("wland list_interfaces failed".into())),
                Err(_) => return Err(PalError::Backend("wland IPC error".into())),
            };
            if ifaces.is_empty() {
                return Err(PalError::NotFound);
            }
            let mut last_err = None;
            let mut changed = false;
            for iface in ifaces.iter() {
                let name = iface.name.as_str();
                if !enabled {
                    if let Ok(ipc_name) = crate::ooipc::ipc_str(name) {
                        let _ = wlan.disconnect(ipc_name);
                    }
                }
                if let Some(netd) = &netd {
                    let ipc_name = crate::ooipc::ipc_str(name)?;
                    match netd.set_interface_up(ipc_name, enabled) {
                        Ok(Ok(())) => changed = true,
                        Ok(Err(_)) => last_err = Some(PalError::Backend(format!("netd set_interface_up({name}) failed"))),
                        Err(_) => last_err = Some(PalError::Backend("netd IPC error".into())),
                    }
                } else if !enabled {
                    changed = true;
                }
            }
            if changed {
                Ok(())
            } else {
                Err(last_err.unwrap_or(PalError::Unsupported("sys::network::set_wifi_enabled")))
            }
        }

        fn set_airplane_mode(enabled: bool) -> PalResult<()> {
            use olo_pal_sys_api::bluetooth::BluetoothManager as _;
            let wifi_res = Self::set_wifi_enabled(!enabled);
            let bt_res = crate::bluetooth::BluetoothManager::set_powered(!enabled);
            if wifi_res.is_ok() || bt_res.is_ok() {
                Ok(())
            } else {
                wifi_res.or(bt_res)
            }
        }
    }
}

pub mod bluetooth {
    use olo_pal_core_api::{PalError, PalResult};
    use olo_pal_sys_api::bluetooth::{
        BluetoothDevice, BluetoothManager as BluetoothManagerTrait, BluetoothStatus,
    };
    use crate::sysinfo_ffi::{
        self, RurukaBtAdapterInfo, RurukaBtDeviceInfo, cbuf_to_string,
    };

    #[derive(Debug, Default, Clone, Copy)]
    pub struct BluetoothManager;

    impl BluetoothManagerTrait for BluetoothManager {
        fn status() -> PalResult<BluetoothStatus> {
            let mut adapters: Vec<RurukaBtAdapterInfo> = vec![unsafe { std::mem::zeroed() }; 8];
            let an = unsafe {
                sysinfo_ffi::ruruka_sysinfo_list_bt_adapters(adapters.as_mut_ptr(), adapters.len() as u32)
            };
            let available = an > 0;
            let powered = if an > 0 {
                adapters[..(an as usize).min(adapters.len())]
                    .iter()
                    .any(|a| a.powered != 0)
            } else {
                false
            };

            let mut raw_devs: Vec<RurukaBtDeviceInfo> = vec![unsafe { std::mem::zeroed() }; 64];
            let dn = unsafe {
                sysinfo_ffi::ruruka_sysinfo_list_bt_devices(raw_devs.as_mut_ptr(), raw_devs.len() as u32)
            };
            let mut devices = Vec::new();
            if dn > 0 {
                for d in &raw_devs[..(dn as usize).min(raw_devs.len())] {
                    let address = cbuf_to_string(&d.address);
                    if address.is_empty() {
                        continue;
                    }
                    let name = cbuf_to_string(&d.name);
                    devices.push(BluetoothDevice {
                        name: if name.is_empty() { address.clone() } else { name },
                        address,
                        paired: d.paired != 0,
                        connected: d.connected != 0,
                        battery_percent: None,
                    });
                }
            }
            Ok(BluetoothStatus { available, powered, devices })
        }

        fn set_powered(powered: bool) -> PalResult<()> {
            let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_BLUETOOTH_CPTR)
                .ok_or(PalError::Unsupported("sys::bluetooth::set_powered (no bluetoothd cap)"))?;
            let bt = crate::ooipc::borrow_proxy::<
                bluetooth_sdk::contract::BluetoothService,
                _,
            >(cptr, bluetooth_sdk::contract::BluetoothServiceProxy::new)
            .ok_or_else(|| PalError::Backend("invalid bluetoothd capability".into()))?;
            let adapters = match bt.list_adapters() {
                Ok(Ok(list)) => list,
                Ok(Err(_)) => return Err(PalError::Backend("bluetoothd list_adapters failed".into())),
                Err(_) => return Err(PalError::Backend("bluetoothd IPC error".into())),
            };
            if adapters.is_empty() {
                return Err(PalError::NotFound);
            }
            let mut last_err = None;
            let mut ok_any = false;
            for adapter in adapters.iter() {
                let name = crate::ooipc::ipc_str(adapter.name.as_str())?;
                match bt.set_powered(name, powered) {
                    Ok(Ok(())) => ok_any = true,
                    Ok(Err(_)) => last_err = Some(PalError::Backend("bluetoothd set_powered failed".into())),
                    Err(_) => last_err = Some(PalError::Backend("bluetoothd IPC error".into())),
                }
            }
            if ok_any { Ok(()) } else { Err(last_err.unwrap_or(PalError::NotFound)) }
        }

        fn connect(address: &str) -> PalResult<()> {
            let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_BLUETOOTH_CPTR)
                .ok_or(PalError::Unsupported("sys::bluetooth::connect (no bluetoothd cap)"))?;
            let bt = crate::ooipc::borrow_proxy::<
                bluetooth_sdk::contract::BluetoothService,
                _,
            >(cptr, bluetooth_sdk::contract::BluetoothServiceProxy::new)
            .ok_or_else(|| PalError::Backend("invalid bluetoothd capability".into()))?;
            let addr = crate::ooipc::ipc_str(address)?;
            match bt.connect(None, addr) {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(_)) => Err(PalError::Backend(format!("bluetoothd connect({address}) failed"))),
                Err(_) => Err(PalError::Backend("bluetoothd IPC error".into())),
            }
        }

        fn disconnect(address: &str) -> PalResult<()> {
            let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_BLUETOOTH_CPTR)
                .ok_or(PalError::Unsupported("sys::bluetooth::disconnect (no bluetoothd cap)"))?;
            let bt = crate::ooipc::borrow_proxy::<
                bluetooth_sdk::contract::BluetoothService,
                _,
            >(cptr, bluetooth_sdk::contract::BluetoothServiceProxy::new)
            .ok_or_else(|| PalError::Backend("invalid bluetoothd capability".into()))?;
            let addr = crate::ooipc::ipc_str(address)?;
            match bt.disconnect(None, addr) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(PalError::Backend(format!("bluetoothd disconnect({address}) failed"))),
                Err(_) => Err(PalError::Backend("bluetoothd IPC error".into())),
            }
        }
    }
}

pub mod storage {
    use std::path::PathBuf;
    use olo_pal_core_api::{PalError, PalResult};
    use olo_pal_sys_api::storage::{DiskDrive, DiskManager as DiskManagerTrait};
    use crate::sysinfo_ffi::{self, RurukaDiskInfo, cbuf_to_string};

    #[derive(Debug, Default, Clone, Copy)]
    pub struct DiskManager;

    impl DiskManagerTrait for DiskManager {
        fn list_drives() -> PalResult<Vec<DiskDrive>> {
            let mut disks: Vec<RurukaDiskInfo> = vec![unsafe { std::mem::zeroed() }; 32];
            let n = unsafe { sysinfo_ffi::ruruka_sysinfo_list_disks(disks.as_mut_ptr(), disks.len() as u32) };
            if n <= 0 {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for d in &disks[..(n as usize).min(disks.len())] {
                let id = cbuf_to_string(&d.name);
                if id.is_empty() {
                    continue;
                }
                let model = cbuf_to_string(&d.model);
                out.push(DiskDrive {
                    id: id.clone(),
                    model: if model.is_empty() { id } else { model },
                    size_bytes: d.byte_size,
                    removable: false,
                    volumes: Vec::new(),
                });
            }
            Ok(out)
        }

        fn mount(device: &str) -> PalResult<PathBuf> {
            let dev_path = if device.starts_with('/') {
                device.to_owned()
            } else {
                format!("/dev/{device}")
            };
            if let Some(cptr) = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_VFS_CPTR)
                && let Some(vfs) = crate::ooipc::borrow_proxy::<
                    vfs_sdk::contract::VfsNamespace,
                    _,
                >(cptr, vfs_sdk::contract::VfsNamespaceProxy::new)
                && let Ok(Ok(mounts)) = vfs.list_mounts()
            {
                for m in mounts.iter() {
                    if m.source.as_str() == dev_path || m.source.as_str() == device {
                        return Ok(PathBuf::from(m.mount_point.as_str()));
                    }
                }
            }
            let base = std::path::Path::new(&dev_path)
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| PalError::InvalidInput(format!("invalid device name: {device}")))?;
            let target = PathBuf::from("/mnt").join(base);
            let _ = std::fs::create_dir_all(&target);
            let status = std::process::Command::new("/sbin/mount")
                .arg(&dev_path)
                .arg(&target)
                .status()
                .or_else(|_| std::process::Command::new("mount").arg(&dev_path).arg(&target).status())
                .map_err(PalError::from_io)?;
            if status.success() {
                Ok(target)
            } else {
                Err(PalError::Backend(format!("mount {dev_path} failed with status {status}")))
            }
        }

        fn unmount(device: &str) -> PalResult<()> {
            let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_VFS_CPTR)
                .ok_or(PalError::Unsupported("sys::storage::unmount (no vfsd cap)"))?;
            let vfs = crate::ooipc::borrow_proxy::<
                vfs_sdk::contract::VfsNamespace,
                _,
            >(cptr, vfs_sdk::contract::VfsNamespaceProxy::new)
            .ok_or_else(|| PalError::Backend("invalid vfsd capability".into()))?;
            let dev_path = if device.starts_with('/') {
                device.to_owned()
            } else {
                format!("/dev/{device}")
            };
            let mount_point = match vfs.list_mounts() {
                Ok(Ok(mounts)) => mounts
                    .iter()
                    .find(|m| {
                        m.mount_point.as_str() == device
                            || m.source.as_str() == device
                            || m.source.as_str() == dev_path
                    })
                    .map(|m| m.mount_point.as_str().to_owned())
                    .unwrap_or_else(|| device.to_owned()),
                _ => device.to_owned(),
            };
            let mp = crate::ooipc::ipc_str(&mount_point)?;
            match vfs.unmount(mp) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(PalError::Backend(format!("vfsd unmount({mount_point}) failed"))),
                Err(_) => Err(PalError::Backend("vfsd IPC error".into())),
            }
        }

        fn eject(device: &str) -> PalResult<()> {
            Self::unmount(device)
        }
    }
}

pub mod auth {
    use std::ffi::CStr;
    use olo_pal_core_api::{PalError, PalResult};
    use olo_pal_sys_api::auth::{
        AuthOutcome, PasswordAuth as PasswordAuthTrait,
        SessionKeyBridge as SessionKeyBridgeTrait,
    };
    use crate::{pam_ffi, unsupported};

    #[derive(Debug, Default, Clone, Copy)]
    pub struct PasswordAuth;

    impl PasswordAuthTrait for PasswordAuth {
        fn current_user() -> PalResult<String> {
            // SAFETY: geteuid and getpwuid_r with valid buffer.
            let uid = unsafe { libc::geteuid() };
            let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
            let mut buf = vec![0u8; 4096];
            let mut res = std::ptr::null_mut();
            let rc = unsafe {
                libc::getpwuid_r(uid, pwd.as_mut_ptr(), buf.as_mut_ptr().cast(), buf.len(), &mut res)
            };
            if rc == 0 && !res.is_null() {
                let name = unsafe { CStr::from_ptr((*res).pw_name) };
                return Ok(name.to_string_lossy().into_owned());
            }
            std::env::var("USER")
                .ok()
                .filter(|s| !s.is_empty())
                .ok_or(PalError::NotFound)
        }

        fn verify_password(user: &str, password: &str) -> PalResult<AuthOutcome> {
            pam_ffi::verify_password(user, password)
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct SessionKeyBridge;

    impl SessionKeyBridgeTrait for SessionKeyBridge {
        fn store_login_key(_key_name: &str, _key: &[u8], _ttl_secs: u32) -> PalResult<()> {
            unsupported("sys::auth::store_login_key")
        }
        fn store_login_key_for_user(_key_name: &str, _key: &[u8], _uid: u32, _gid: u32, _ttl_secs: u32) -> PalResult<()> {
            unsupported("sys::auth::store_login_key_for_user")
        }
        fn read_login_key(_key_name: &str) -> PalResult<Option<Vec<u8>>> { Ok(None) }
        fn take_login_key(_key_name: &str) -> PalResult<Option<Vec<u8>>> { Ok(None) }
        fn remove_login_key(_key_name: &str) -> PalResult<()> { Ok(()) }
        fn join_private_session_keyring() -> PalResult<()> {
            unsupported("sys::auth::join_private_session_keyring")
        }
    }
}

pub mod desktop {
    use std::{fs, path::{Path, PathBuf}};
    use olo_pal_core_api::{PalError, PalResult};
    use olo_pal_sys_api::desktop::{
        PackageProvider as PackageProviderTrait, PackageUpdate,
        ServiceController as ServiceControllerTrait, ServiceStatus,
        TimeLocaleProvider as TimeLocaleProviderTrait, TimeStatus,
        UriOpener as UriOpenerTrait,
    };

    #[derive(Debug, Default, Clone, Copy)]
    pub struct TimeLocaleProvider;

    impl TimeLocaleProviderTrait for TimeLocaleProvider {
        fn status() -> PalResult<TimeStatus> {
            let timezone = fs::read_link("/etc/localtime")
                .ok()
                .and_then(|p| p.to_str()?.split("zoneinfo/").nth(1).map(str::to_owned))
                .or_else(|| fs::read_to_string("/etc/timezone").ok().map(|s| s.trim().to_owned()))
                .or_else(|| std::env::var("TZ").ok().filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "UTC".into());
            Ok(TimeStatus { timezone, ntp_enabled: false, ntp_synchronized: false })
        }

        fn list_timezones() -> PalResult<Vec<String>> {
            let mut out = Vec::new();
            let base = Path::new("/usr/share/zoneinfo");
            if let Ok(text) = fs::read_to_string(base.join("zone1970.tab")) {
                for line in text.lines() {
                    if line.starts_with('#') || line.trim().is_empty() {
                        continue;
                    }
                    if let Some(tz) = line.split('\t').nth(2) {
                        out.push(tz.trim().to_owned());
                    }
                }
                out.sort();
                out.dedup();
            }
            Ok(out)
        }

        fn set_timezone(tz: &str) -> PalResult<()> {
            if tz.is_empty()
                || tz.starts_with('/')
                || tz.contains("..")
                || tz.contains('\0')
            {
                return Err(PalError::InvalidInput(format!("invalid timezone: {tz}")));
            }
            let target = Path::new("/usr/share/zoneinfo").join(tz);
            if !target.is_file() {
                return Err(PalError::NotFound);
            }
            let tmp = Path::new("/etc/.localtime.olo.tmp");
            let _ = fs::remove_file(tmp);
            std::os::unix::fs::symlink(&target, tmp).map_err(PalError::from_io)?;
            fs::rename(tmp, "/etc/localtime").map_err(|e| {
                let _ = fs::remove_file(tmp);
                PalError::from_io(e)
            })?;
            let _ = fs::write("/etc/timezone", format!("{tz}\n"));
            Ok(())
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct ServiceController;

    impl ServiceControllerTrait for ServiceController {
        fn status(unit: &str, _user_scope: bool) -> PalResult<ServiceStatus> {
            let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_INITD_CPTR)
                .ok_or(PalError::Unsupported("sys::desktop::ServiceController::status (no initd cap)"))?;
            let initd = crate::ooipc::borrow_proxy::<
                initd_sdk::contract::ServiceControl,
                _,
            >(cptr, initd_sdk::contract::ServiceControlProxy::new)
            .ok_or_else(|| PalError::Backend("invalid initd capability".into()))?;
            let name = crate::ooipc::ipc_str(unit)?;
            match initd.service_status(name) {
                Ok(Ok(info)) => {
                    let active = matches!(
                        info.phase,
                        initd_sdk::contract::ServicePhase::Running
                            | initd_sdk::contract::ServicePhase::Degraded
                            | initd_sdk::contract::ServicePhase::Completed
                    );
                    let phase_str = match info.phase {
                        initd_sdk::contract::ServicePhase::Stopped => "stopped",
                        initd_sdk::contract::ServicePhase::Starting => "starting",
                        initd_sdk::contract::ServicePhase::Running => "running",
                        initd_sdk::contract::ServicePhase::Degraded => "degraded",
                        initd_sdk::contract::ServicePhase::Completed => "completed",
                        initd_sdk::contract::ServicePhase::Stopping => "stopping",
                        initd_sdk::contract::ServicePhase::Failed => "failed",
                        _ => "unknown",
                    };
                    Ok(ServiceStatus {
                        name: info.name.as_str().to_owned(),
                        active,
                        enabled: !info.optional,
                        description: format!("stage: {}, phase: {phase_str}, pid: {}", info.stage.as_str(), info.pid),
                    })
                }
                Ok(Err(initd_sdk::contract::ServiceControlError::NotFound)) => Err(PalError::NotFound),
                Ok(Err(initd_sdk::contract::ServiceControlError::PermissionDenied)) => {
                    Err(PalError::PermissionDenied)
                }
                Ok(Err(_)) => Err(PalError::Backend(format!("initd service_status({unit}) failed"))),
                Err(_) => Err(PalError::Backend("initd IPC error".into())),
            }
        }

        fn start(unit: &str, _user_scope: bool) -> PalResult<()> {
            let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_INITD_CPTR)
                .ok_or(PalError::Unsupported("sys::desktop::ServiceController::start (no initd cap)"))?;
            let initd = crate::ooipc::borrow_proxy::<
                initd_sdk::contract::ServiceControl,
                _,
            >(cptr, initd_sdk::contract::ServiceControlProxy::new)
            .ok_or_else(|| PalError::Backend("invalid initd capability".into()))?;
            let name = crate::ooipc::ipc_str(unit)?;
            match initd.start_service(name) {
                Ok(Ok(())) | Ok(Err(initd_sdk::contract::ServiceControlError::AlreadyRunning)) => Ok(()),
                Ok(Err(initd_sdk::contract::ServiceControlError::NotFound)) => Err(PalError::NotFound),
                Ok(Err(initd_sdk::contract::ServiceControlError::PermissionDenied)) => {
                    Err(PalError::PermissionDenied)
                }
                Ok(Err(_)) => Err(PalError::Backend(format!("initd start_service({unit}) failed"))),
                Err(_) => Err(PalError::Backend("initd IPC error".into())),
            }
        }

        fn stop(unit: &str, _user_scope: bool) -> PalResult<()> {
            let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_INITD_CPTR)
                .ok_or(PalError::Unsupported("sys::desktop::ServiceController::stop (no initd cap)"))?;
            let initd = crate::ooipc::borrow_proxy::<
                initd_sdk::contract::ServiceControl,
                _,
            >(cptr, initd_sdk::contract::ServiceControlProxy::new)
            .ok_or_else(|| PalError::Backend("invalid initd capability".into()))?;
            let name = crate::ooipc::ipc_str(unit)?;
            match initd.stop_service(name) {
                Ok(Ok(())) | Ok(Err(initd_sdk::contract::ServiceControlError::NotRunning)) => Ok(()),
                Ok(Err(initd_sdk::contract::ServiceControlError::NotFound)) => Err(PalError::NotFound),
                Ok(Err(initd_sdk::contract::ServiceControlError::PermissionDenied)) => {
                    Err(PalError::PermissionDenied)
                }
                Ok(Err(_)) => Err(PalError::Backend(format!("initd stop_service({unit}) failed"))),
                Err(_) => Err(PalError::Backend("initd IPC error".into())),
            }
        }

        fn restart(unit: &str, _user_scope: bool) -> PalResult<()> {
            let cptr = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_INITD_CPTR)
                .ok_or(PalError::Unsupported("sys::desktop::ServiceController::restart (no initd cap)"))?;
            let initd = crate::ooipc::borrow_proxy::<
                initd_sdk::contract::ServiceControl,
                _,
            >(cptr, initd_sdk::contract::ServiceControlProxy::new)
            .ok_or_else(|| PalError::Backend("invalid initd capability".into()))?;
            let name = crate::ooipc::ipc_str(unit)?;
            match initd.restart_service(name) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(initd_sdk::contract::ServiceControlError::NotFound)) => Err(PalError::NotFound),
                Ok(Err(initd_sdk::contract::ServiceControlError::PermissionDenied)) => {
                    Err(PalError::PermissionDenied)
                }
                Ok(Err(_)) => Err(PalError::Backend(format!("initd restart_service({unit}) failed"))),
                Err(_) => Err(PalError::Backend("initd IPC error".into())),
            }
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct PackageProvider;

    impl PackageProviderTrait for PackageProvider {
        fn manager_name() -> &'static str { "aport" }
        fn check_updates() -> PalResult<Vec<PackageUpdate>> { Ok(Vec::new()) }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct UriOpener;

    impl UriOpenerTrait for UriOpener {
        fn open_uri(uri: &str) -> PalResult<()> {
            use std::process::{Command, Stdio};
            Command::new("olo-open")
                .arg(uri)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .or_else(|_| {
                    Command::new("gio")
                        .args(["open", uri])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                })
                .map(|_| ())
                .map_err(PalError::from_io)
        }

        fn open_path(path: &PathBuf) -> PalResult<()> {
            use std::process::{Command, Stdio};
            Command::new("olo-open")
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .or_else(|_| {
                    Command::new("gio")
                        .arg("open")
                        .arg(path)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                })
                .map(|_| ())
                .map_err(PalError::from_io)
        }
    }
}

pub mod devices {
    use olo_pal_core_api::PalResult;
    use olo_pal_sys_api::devices::{
        AmbientLightReading, BacklightDeviceInfo, BacklightProvider as BacklightProviderTrait,
        CameraDevice, CameraProvider as CameraProviderTrait, CameraUsbId, DiagnosticItem,
        DiagnosticProvider as DiagnosticProviderTrait, FidoDevice,
        HidHotplugWatcher as HidHotplugWatcherTrait, HidProvider as HidProviderTrait, HidRawDevice,
        IioSensorProvider as IioSensorProviderTrait,
        KernelModuleDiagnostics as KernelModuleDiagnosticsTrait, PresenceReading,
        PresenceStream as PresenceStreamTrait,
        SecurityKeyProvider as SecurityKeyProviderTrait, SoundControlDev,
        SoundHardwareProvider as SoundHardwareProviderTrait,
    };
    use crate::unsupported;

    #[derive(Debug, Default, Clone, Copy)]
    pub struct CameraProvider;
    impl CameraProviderTrait for CameraProvider {
        fn list_cameras() -> PalResult<Vec<CameraDevice>> { Ok(Vec::new()) }
        fn usb_interface(_node: &std::path::Path) -> PalResult<Option<CameraUsbId>> { Ok(None) }
        fn read_usb_descriptors(_usb: &CameraUsbId) -> PalResult<Option<Vec<u8>>> { Ok(None) }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct HidProvider;
    impl HidProviderTrait for HidProvider {
        fn list_hidraw() -> PalResult<Vec<HidRawDevice>> { Ok(Vec::new()) }
        fn input_device_bustype(_sysname: &str) -> PalResult<Option<u32>> { Ok(None) }
    }

    #[derive(Debug)]
    pub struct HidHotplugWatcher(());
    impl HidHotplugWatcherTrait for HidHotplugWatcher {
        fn open() -> PalResult<Self> { unsupported("sys::devices::HidHotplugWatcher::open") }
        fn wait_hidraw_event(&self) -> PalResult<()> { unsupported("sys::devices::HidHotplugWatcher::wait_hidraw_event") }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct SoundHardwareProvider;
    impl SoundHardwareProviderTrait for SoundHardwareProvider {
        fn control_dev(_card_index: u32) -> PalResult<Option<SoundControlDev>> { Ok(None) }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct IioSensorProvider;
    impl IioSensorProviderTrait for IioSensorProvider {
        fn has_ambient_light() -> bool { false }
        fn read_ambient_light() -> PalResult<Option<AmbientLightReading>> { Ok(None) }
        fn has_accelerometer() -> bool { false }
        fn read_accelerometer() -> PalResult<Option<[f32; 3]>> { Ok(None) }
        fn presence_sensor_name() -> PalResult<Option<String>> { Ok(None) }
        fn presence_sensor_readable() -> bool { false }
        fn read_presence() -> PalResult<Option<PresenceReading>> { Ok(None) }
    }

    #[derive(Debug)]
    pub struct PresenceStream(());
    impl PresenceStreamTrait for PresenceStream {
        fn open() -> PalResult<Self> { unsupported("sys::devices::PresenceStream::open") }
        fn next_reading(&mut self, _last: PresenceReading) -> PalResult<Option<PresenceReading>> {
            unsupported("sys::devices::PresenceStream::next_reading")
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct BacklightProvider;
    impl BacklightProviderTrait for BacklightProvider {
        fn list_display_backlights() -> PalResult<Vec<BacklightDeviceInfo>> { Ok(Vec::new()) }
        fn list_keyboard_backlights() -> PalResult<Vec<BacklightDeviceInfo>> { Ok(Vec::new()) }
        fn read_brightness(_subsystem: &str, _name: &str) -> PalResult<Option<u32>> { Ok(None) }
        fn write_brightness(_subsystem: &str, _name: &str, _value: u32) -> PalResult<()> {
            unsupported("sys::devices::BacklightProvider::write_brightness")
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct SecurityKeyProvider;
    impl SecurityKeyProviderTrait for SecurityKeyProvider {
        fn list_keys() -> PalResult<Vec<FidoDevice>> { Ok(Vec::new()) }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct DiagnosticProvider;
    impl DiagnosticProviderTrait for DiagnosticProvider {
        fn platform_checks() -> PalResult<Vec<DiagnosticItem>> { Ok(Vec::new()) }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct KernelModuleDiagnostics;
    impl KernelModuleDiagnosticsTrait for KernelModuleDiagnostics {
        fn module_ships(_root: &std::path::Path, _release: &str, _subdir: &str, _name: &str) -> bool { false }
        fn running_build_ids(_root: &std::path::Path, _module: &str) -> Option<(String, String)> { None }
        fn is_qualified_build(_qualified_list: &str, _release: &str, _builds: &(String, String)) -> bool { false }
        fn is_module_loaded(_name: &str) -> bool { false }
        fn module_parameter(_module: &str, _param: &str) -> Option<String> { None }
        fn livepatch_enabled(_name: &str) -> Option<bool> { None }
        fn selinux_enforcing() -> Option<bool> { None }
        fn kernel_lockdown() -> Option<String> { None }
        fn sched_ext_state() -> Option<String> { None }
        fn notes_for_tests(_build_id_hex: &str) -> Vec<u8> { Vec::new() }
    }
}

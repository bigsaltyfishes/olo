//! Akarin hardware discovery (`libruruka_sysinfo` GPU/disk enumeration + `/dev/dri`).

use std::{
    fs,
    path::{Path, PathBuf},
};

use olo_pal_core_api::{
    PalError, PalResult,
    hardware::{
        AmbientLight, AmbientSensorProvider as AmbientSensorProviderTrait, BacklightDevice,
        BacklightId, BacklightProvider as BacklightProviderTrait, BatteryInfo, BlockDeviceInfo,
        BlockDeviceProvider as BlockDeviceProviderTrait, DrmConnectorEdid, FanControlMode,
        FanStatus, GpuDeviceInfo, GpuHardwareProvider as GpuHardwareProviderTrait, GpuLoadSample,
        GpuPowerState, GpuVendor, NvidiaRuntimePm, Orientation,
        PlatformProfileProvider as PlatformProfileProviderTrait,
        PowerSupplyProvider as PowerSupplyProviderTrait,
        RadioSwitchProvider as RadioSwitchProviderTrait, RfkillState,
        SensorProvider as SensorProviderTrait, SensorReading,
        ThermalFanControl as ThermalFanControlTrait,
    },
};

use crate::sysinfo_ffi::{
    RurukaDiskInfo, RurukaGpuInfo, cbuf_to_string, ruruka_sysinfo_list_disks,
    ruruka_sysinfo_list_gpus,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct PowerSupplyProvider;
impl PowerSupplyProviderTrait for PowerSupplyProvider {
    fn battery() -> PalResult<Option<BatteryInfo>> { Ok(None) }
    fn mains_online() -> PalResult<Option<bool>> { Ok(None) }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct BacklightProvider;
impl BacklightProviderTrait for BacklightProvider {
    fn list_display_backlights() -> PalResult<Vec<BacklightDevice>> { Ok(Vec::new()) }
    fn keyboard_backlight() -> PalResult<Option<BacklightDevice>> { Ok(None) }
    fn read_brightness(_id: &BacklightId) -> PalResult<u32> { Err(PalError::Unsupported("hardware::read_brightness")) }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SensorProvider;
impl SensorProviderTrait for SensorProvider {
    fn read_all() -> PalResult<Vec<SensorReading>> { Ok(Vec::new()) }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct GpuHardwareProvider;
impl GpuHardwareProviderTrait for GpuHardwareProvider {
    fn list_gpus() -> PalResult<Vec<GpuDeviceInfo>> {
        let mut buf: Vec<RurukaGpuInfo> = vec![unsafe { std::mem::zeroed() }; 16];
        let n = unsafe { ruruka_sysinfo_list_gpus(buf.as_mut_ptr(), buf.len() as u32) };
        if n <= 0 {
            return Ok(Vec::new());
        }
        let render_nodes = Self::list_render_nodes().unwrap_or_default();
        let mut out = Vec::new();
        for (idx, g) in buf[..(n as usize).min(buf.len())].iter().enumerate() {
            let vendor = match g.vendor_id {
                0x8086 => GpuVendor::Intel,
                0x1002 => GpuVendor::Amd,
                0x10de => GpuVendor::Nvidia,
                0x106b => GpuVendor::Apple,
                other => GpuVendor::Other(other),
            };
            let pci_id = format!("{:04x}:{:02x}:{:02x}.{}", g.segment, g.bus, g.device, g.function);
            let card_candidate = PathBuf::from(format!("/dev/dri/card{idx}"));
            let card_node = card_candidate.exists().then_some(card_candidate);
            let render_node = render_nodes.get(idx).cloned();
            let model = cbuf_to_string(&g.model);
            out.push(GpuDeviceInfo {
                id: pci_id,
                name: if model.is_empty() { format!("card{idx}") } else { model },
                vendor,
                pci_vendor_id: g.vendor_id,
                pci_device_id: g.device_id,
                is_boot_gpu: idx == 0,
                drives_displays: g.running != 0,
                power_state: if g.running != 0 { GpuPowerState::Active } else { GpuPowerState::Unknown },
                card_node,
                render_node,
            });
        }
        Ok(out)
    }

    fn sample_load(id: &str) -> PalResult<GpuLoadSample> {
        Ok(GpuLoadSample { id: id.to_owned(), ..GpuLoadSample::default() })
    }

    fn list_connector_edids() -> PalResult<Vec<DrmConnectorEdid>> { Ok(Vec::new()) }
    fn char_device_driver(_major: u32, _minor: u32) -> PalResult<Option<String>> { Ok(None) }
    fn nvidia_runtime_pm(_pci_id: &str) -> PalResult<Option<NvidiaRuntimePm>> { Ok(None) }

    fn list_render_nodes() -> PalResult<Vec<PathBuf>> {
        let Ok(rd) = fs::read_dir("/dev/dri") else { return Ok(Vec::new()) };
        let mut nodes: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("renderD")))
            .collect();
        nodes.sort();
        Ok(nodes)
    }

    fn open_render_node_by_dev(dev: u64) -> PalResult<fs::File> {
        use std::os::unix::fs::MetadataExt as _;
        for path in Self::list_render_nodes()? {
            if fs::metadata(&path).is_ok_and(|m| m.rdev() == dev) {
                return fs::OpenOptions::new().read(true).write(true).open(&path).map_err(PalError::from_io);
            }
        }
        Err(PalError::NotFound)
    }

    fn boot_render_node() -> PalResult<Option<PathBuf>> {
        Ok(Self::list_render_nodes()?.into_iter().next())
    }

    fn nvidia_device_nodes() -> PalResult<Vec<PathBuf>> { Ok(Vec::new()) }

    fn drm_device_dir() -> PalResult<Option<PathBuf>> {
        let p = Path::new("/dev/dri");
        Ok(p.is_dir().then(|| p.to_owned()))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct BlockDeviceProvider;
impl BlockDeviceProviderTrait for BlockDeviceProvider {
    fn list_block_devices() -> PalResult<Vec<BlockDeviceInfo>> {
        let mut buf: Vec<RurukaDiskInfo> = vec![unsafe { std::mem::zeroed() }; 64];
        let n = unsafe { ruruka_sysinfo_list_disks(buf.as_mut_ptr(), buf.len() as u32) };
        if n <= 0 {
            return Ok(Vec::new());
        }
        Ok(buf[..(n as usize).min(buf.len())]
            .iter()
            .map(|d| {
                let model = cbuf_to_string(&d.model);
                BlockDeviceInfo {
                    name: cbuf_to_string(&d.name),
                    model: (!model.is_empty()).then_some(model),
                    size_bytes: d.byte_size,
                    rotational: false,
                    removable: false,
                }
            })
            .collect())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RadioSwitchProvider;
impl RadioSwitchProviderTrait for RadioSwitchProvider {
    fn list_switches() -> PalResult<Vec<RfkillState>> { Ok(Vec::new()) }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AmbientSensorProvider;
impl AmbientSensorProviderTrait for AmbientSensorProvider {
    fn ambient_light() -> PalResult<Option<AmbientLight>> { Ok(None) }
    fn orientation() -> PalResult<Option<Orientation>> { Ok(None) }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ThermalFanControl;
impl ThermalFanControlTrait for ThermalFanControl {
    fn is_supported() -> bool { false }
    fn current_rpm() -> PalResult<Option<u32>> { Ok(None) }
    fn status() -> PalResult<Option<FanStatus>> { Ok(None) }
    fn set_mode(_mode: FanControlMode) -> PalResult<()> { Err(PalError::Unsupported("hardware::ThermalFanControl")) }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformProfileProvider;
impl PlatformProfileProviderTrait for PlatformProfileProvider {
    fn current_profile() -> PalResult<Option<String>> { Ok(None) }
    fn available_profiles() -> PalResult<Vec<String>> { Ok(Vec::new()) }
}

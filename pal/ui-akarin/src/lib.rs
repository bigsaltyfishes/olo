//! Akarin/Ruruka OS implementation of `olo-pal-ui-api` (GPU selection via
//! `libruruka_sysinfo`, `/dev/dri/renderD*`, EGL vendor discovery, Wayland).

#![cfg(target_os = "akarin")]

mod sysinfo_ffi {
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RurukaGpuInfo {
        pub vendor_id: u16,
        pub device_id: u16,
        pub segment: u16,
        pub bus: u8,
        pub device: u8,
        pub function: u8,
        pub subclass: u8,
        pub running: u8,
        pub _pad: u8,
        pub driver: [libc::c_char; 64],
        pub model: [libc::c_char; 128],
        pub path: [libc::c_char; 128],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RurukaPlatformInfo {
        pub cpu_count: u32,
        pub _pad: u32,
        pub counter_freq_hz: u64,
        pub uefi_boot: u8,
        pub _pad2: [u8; 7],
        pub acpi_oem_id: [libc::c_char; 16],
    }

    #[link(name = "ruruka_sysinfo")]
    unsafe extern "C" {
        pub fn ruruka_sysinfo_list_gpus(out: *mut RurukaGpuInfo, max_entries: u32) -> i32;
        pub fn ruruka_sysinfo_platform(out: *mut RurukaPlatformInfo) -> i32;
    }

    pub fn list_gpus() -> Vec<RurukaGpuInfo> {
        let mut buf: Vec<RurukaGpuInfo> = vec![unsafe { std::mem::zeroed() }; 16];
        let n = unsafe { ruruka_sysinfo_list_gpus(buf.as_mut_ptr(), buf.len() as u32) };
        if n <= 0 {
            return Vec::new();
        }
        buf.truncate((n as usize).min(buf.len()));
        buf
    }

    pub fn cbuf_to_string(buf: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = buf
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

pub mod graphics {
    use std::{
        fs,
        path::{Path, PathBuf},
    };
    use olo_pal_core_api::PalResult;
    use olo_pal_ui_api::graphics::{
        BootGpuInfo, GpuSelector as GpuSelectorTrait, HwDecoderCaps,
        HwVideoDecoderProvider as HwVideoDecoderProviderTrait,
    };
    use crate::sysinfo_ffi;

    #[derive(Debug, Default, Clone, Copy)]
    pub struct GpuSelector;

    impl GpuSelectorTrait for GpuSelector {
        fn boot_gpu() -> PalResult<Option<BootGpuInfo>> {
            let gpus = sysinfo_ffi::list_gpus();
            let Some(g) = gpus.iter().find(|g| g.running != 0).or_else(|| gpus.first()) else {
                return Ok(None);
            };
            let nodes = Self::render_nodes().unwrap_or_default();
            let card_node = fs::read_dir("/dev/dri")
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("card") && !n.contains('-'))
                });
            Ok(Some(BootGpuInfo {
                pci_id: format!(
                    "{:04x}:{:02x}:{:02x}.{:x}",
                    g.segment, g.bus, g.device, g.function
                ),
                vendor_id: g.vendor_id,
                device_id: g.device_id,
                render_node: nodes.into_iter().next(),
                card_node,
                is_nvidia: g.vendor_id == 0x10de,
            }))
        }

        fn nvidia_beside_another() -> bool {
            let gpus = sysinfo_ffi::list_gpus();
            let has_nvidia = gpus.iter().any(|g| g.vendor_id == 0x10de);
            let has_other = gpus.iter().any(|g| g.vendor_id != 0x10de && g.vendor_id != 0);
            has_nvidia && has_other
        }

        fn nvidia_drives_no_displays() -> bool {
            false
        }

        fn mesa_egl_vendor_file() -> Option<PathBuf> {
            [
                "/etc/glvnd/egl_vendor.d/50_mesa.json",
                "/usr/share/glvnd/egl_vendor.d/50_mesa.json",
            ]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        }

        fn render_nodes() -> PalResult<Vec<PathBuf>> {
            let mut out = Vec::new();
            let Ok(rd) = fs::read_dir("/dev/dri") else { return Ok(out) };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("renderD") {
                    out.push(entry.path());
                }
            }
            out.sort();
            Ok(out)
        }

        fn is_nvidia_render_node(_node: &Path) -> bool {
            let gpus = sysinfo_ffi::list_gpus();
            !gpus.is_empty() && gpus.iter().all(|g| g.vendor_id == 0x10de)
        }

        fn nvidia_compute_usable() -> Result<(), String> {
            Err("no NVIDIA compute driver on Akarin".into())
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct HwVideoDecoderProvider;

    impl HwVideoDecoderProviderTrait for HwVideoDecoderProvider {
        fn discover_decoders() -> PalResult<Vec<HwDecoderCaps>> {
            let vendor_id = sysinfo_ffi::list_gpus()
                .first()
                .map_or(0, |g| g.vendor_id);
            let mut out = Vec::new();
            for node in GpuSelector::render_nodes()? {
                out.push(HwDecoderCaps {
                    device_node: node,
                    vendor_id,
                    supported_codecs: Vec::new(),
                });
            }
            Ok(out)
        }
    }
}

pub mod windowing {
    use std::{
        io::Write as _,
        process::{Command, Stdio},
    };
    use olo_pal_core_api::{PalError, PalResult};
    use olo_pal_ui_api::windowing::{
        ClipboardBackend as ClipboardBackendTrait, ClipboardItem,
        DisplayEnvironment as DisplayEnvironmentTrait, DisplayServerKind,
    };

    #[derive(Debug, Default, Clone, Copy)]
    pub struct ClipboardBackend;
    impl ClipboardBackendTrait for ClipboardBackend {
        fn read(mime_types: &[&str]) -> PalResult<Option<ClipboardItem>> {
            let wants_text = mime_types.is_empty()
                || mime_types
                    .iter()
                    .any(|m| m.starts_with("text/") || *m == "UTF8_STRING" || *m == "STRING" || *m == "TEXT");
            if !wants_text {
                return Ok(None);
            }
            let out = Command::new("olo-pbpaste")
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .or_else(|_| {
                    Command::new("pbpaste")
                        .stdin(Stdio::null())
                        .stderr(Stdio::null())
                        .output()
                })
                .map_err(PalError::from_io)?;
            if !out.status.success() || out.stdout.is_empty() {
                return Ok(None);
            }
            let mime = mime_types
                .first()
                .copied()
                .unwrap_or("text/plain;charset=utf-8")
                .to_owned();
            Ok(Some(ClipboardItem { mime_type: mime, bytes: out.stdout }))
        }

        fn write(items: &[ClipboardItem]) -> PalResult<()> {
            let Some(item) = items.first() else {
                return Ok(());
            };
            let is_text = item.mime_type.starts_with("text/plain")
                || item.mime_type == "UTF8_STRING"
                || item.mime_type == "STRING"
                || item.mime_type == "TEXT";
            let spawn = |bin: &str| {
                let mut cmd = Command::new(bin);
                if !is_text && item.mime_type.contains('/') {
                    cmd.args(["--type", &item.mime_type]);
                }
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
            };
            let mut child = spawn("olo-pbcopy")
                .or_else(|_| spawn("pbcopy"))
                .map_err(PalError::from_io)?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(&item.bytes).map_err(PalError::from_io)?;
            }
            let status = child.wait().map_err(PalError::from_io)?;
            if status.success() {
                Ok(())
            } else {
                Err(PalError::Backend(format!("olo-pbcopy exited with {status}")))
            }
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct DisplayEnvironment;
    impl DisplayEnvironmentTrait for DisplayEnvironment {
        fn kind() -> DisplayServerKind {
            if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                DisplayServerKind::Wayland
            } else {
                DisplayServerKind::Headless
            }
        }
        fn display_name() -> Option<String> {
            std::env::var("WAYLAND_DISPLAY").ok().filter(|s| !s.is_empty())
        }
        fn keyboard_layout() -> PalResult<Option<String>> {
            Ok(std::env::var("XKB_DEFAULT_LAYOUT").ok().filter(|s| !s.is_empty()))
        }
    }
}

pub mod compositor {
    use olo_pal_core_api::PalResult;
    use olo_pal_ui_api::compositor::{
        CompositorHostBackend as CompositorHostBackendTrait, OutputDescriptor,
    };
    use crate::sysinfo_ffi;

    #[derive(Debug, Default, Clone, Copy)]
    pub struct CompositorHostBackend;

    impl CompositorHostBackendTrait for CompositorHostBackend {
        fn list_outputs() -> PalResult<Vec<OutputDescriptor>> { Ok(Vec::new()) }
        fn has_tablet_mode_switch() -> PalResult<bool> { Ok(false) }
        fn dpcd_backlight_enabled() -> bool { false }
        fn is_thinkpad() -> bool {
            let mut info: sysinfo_ffi::RurukaPlatformInfo = unsafe { std::mem::zeroed() };
            if unsafe { sysinfo_ffi::ruruka_sysinfo_platform(&mut info) } != 0 {
                return false;
            }
            let oem = sysinfo_ffi::cbuf_to_string(&info.acpi_oem_id);
            oem.contains("LENOVO")
        }
    }
}

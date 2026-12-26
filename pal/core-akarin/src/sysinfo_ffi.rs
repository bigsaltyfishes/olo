//! FFI bindings to `libruruka_sysinfo.dylib` (`sdk/sysinfo/include/ruruka_sysinfo.h`).

#![allow(dead_code)]

use std::ffi::CStr;

pub const RURUKA_NET_IF_UP: u32 = 1 << 0;
pub const RURUKA_NET_IF_LOOPBACK: u32 = 1 << 1;
pub const RURUKA_NET_IF_RUNNING: u32 = 1 << 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RurukaProcessInfo {
    pub pid: u64,
    pub ppid: u64,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub state: u8,
    pub _pad: [u8; 3],
    pub threads: u32,
    pub _pad2: u32,
    pub path: [libc::c_char; 256],
}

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
pub struct RurukaDiskInfo {
    pub byte_size: u64,
    pub block_size: u32,
    pub read_only: u8,
    pub _pad: [u8; 3],
    pub name: [libc::c_char; 64],
    pub model: [libc::c_char; 128],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RurukaNetIfInfo {
    pub if_index: u32,
    pub flags: u32,
    pub mtu: u32,
    pub mac: [u8; 6],
    pub ipv4: [u8; 4],
    pub prefix_len: u8,
    pub has_ipv4: u8,
    pub gateway: [u8; 4],
    pub has_gateway: u8,
    pub _pad: [u8; 3],
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub name: [libc::c_char; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RurukaDefaultRoute {
    pub if_index: u32,
    pub if_name: [libc::c_char; 32],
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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RurukaCpuInfo {
    pub vendor: [libc::c_char; 16],
    pub brand: [libc::c_char; 64],
    pub threads_per_core: u16,
    pub _pad: u16,
    pub _pad2: u32,
}

#[link(name = "ruruka_sysinfo")]
unsafe extern "C" {
    pub fn ruruka_sysinfo_get_process(pid: u64, out: *mut RurukaProcessInfo) -> i32;
    pub fn ruruka_sysinfo_list_processes(out: *mut RurukaProcessInfo, max_entries: u32) -> i32;
    pub fn ruruka_sysinfo_list_gpus(out: *mut RurukaGpuInfo, max_entries: u32) -> i32;
    pub fn ruruka_sysinfo_list_disks(out: *mut RurukaDiskInfo, max_entries: u32) -> i32;
    pub fn ruruka_sysinfo_list_netifs(out: *mut RurukaNetIfInfo, max_entries: u32) -> i32;
    pub fn ruruka_sysinfo_default_route(ipv6: u8, out: *mut RurukaDefaultRoute) -> i32;
    pub fn ruruka_sysinfo_platform(out: *mut RurukaPlatformInfo) -> i32;
    pub fn ruruka_sysinfo_cpu_info(out: *mut RurukaCpuInfo) -> i32;
}

pub fn cbuf_to_string(buf: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn cstr_ptr_to_string(ptr: *const libc::c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller provides a NUL-terminated C string pointer.
    Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

//! FFI bindings to `libruruka_sysinfo.dylib` (`sdk/sysinfo/include/ruruka_sysinfo.h`).

#![allow(dead_code)]

pub const RURUKA_NET_IF_UP: u32 = 1 << 0;
pub const RURUKA_NET_IF_LOOPBACK: u32 = 1 << 1;
pub const RURUKA_NET_IF_RUNNING: u32 = 1 << 2;

pub const RURUKA_WLAN_STATE_DOWN: u8 = 0;
pub const RURUKA_WLAN_STATE_CONNECTED: u8 = 6;

pub const RURUKA_WLAN_SEC_OPEN: u8 = 0;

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
pub struct RurukaWifiInfo {
    pub state: u8,
    pub security: u8,
    pub channel: u8,
    pub _pad: u8,
    pub freq_mhz: u16,
    pub rssi_dbm: i8,
    pub _pad2: u8,
    pub tx_rate_mbps_x2: u16,
    pub bssid: [u8; 6],
    pub name: [libc::c_char; 32],
    pub driver: [libc::c_char; 32],
    pub model: [libc::c_char; 96],
    pub ssid: [libc::c_char; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RurukaBtAdapterInfo {
    pub powered: u8,
    pub discoverable: u8,
    pub pairable: u8,
    pub _pad: u8,
    pub name: [libc::c_char; 32],
    pub address: [libc::c_char; 32],
    pub alias: [libc::c_char; 64],
    pub model: [libc::c_char; 96],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RurukaBtDeviceInfo {
    pub cod: u32,
    pub rssi: i16,
    pub paired: u8,
    pub connected: u8,
    pub volume_percent: u8,
    pub _pad: [u8; 3],
    pub address: [libc::c_char; 32],
    pub name: [libc::c_char; 96],
    pub adapter: [libc::c_char; 32],
}

#[link(name = "ruruka_sysinfo")]
unsafe extern "C" {
    pub fn ruruka_sysinfo_list_disks(out: *mut RurukaDiskInfo, max_entries: u32) -> i32;
    pub fn ruruka_sysinfo_list_netifs(out: *mut RurukaNetIfInfo, max_entries: u32) -> i32;
    pub fn ruruka_sysinfo_default_route(ipv6: u8, out: *mut RurukaDefaultRoute) -> i32;
    pub fn ruruka_sysinfo_list_wifi(out: *mut RurukaWifiInfo, max_entries: u32) -> i32;
    pub fn ruruka_sysinfo_list_bt_adapters(out: *mut RurukaBtAdapterInfo, max_entries: u32) -> i32;
    pub fn ruruka_sysinfo_list_bt_devices(out: *mut RurukaBtDeviceInfo, max_entries: u32) -> i32;
}

pub fn cbuf_to_string(buf: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

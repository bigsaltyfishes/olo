//! FFI bindings to `libaudio_ruruka.dylib` (`sdk/audio-client/include/ruruka_audio.h`).

#![allow(dead_code)]

pub const RURUKA_AUDIO_DIR_PLAYBACK: u32 = 0;
pub const RURUKA_AUDIO_DIR_CAPTURE: u32 = 1;
pub const RURUKA_AUDIO_MAX_RATES: usize = 16;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RurukaAudioDevice {
    pub device_id: u32,
    pub bus_kind: u32,
    pub playback_ports: u32,
    pub capture_ports: u32,
    pub is_default_playback: u8,
    pub is_default_capture: u8,
    pub exclusive_busy: u8,
    pub _pad: u8,
    pub driver_name: [libc::c_char; 32],
    pub device_name: [libc::c_char; 96],
    pub bus_path: [libc::c_char; 96],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RurukaAudioPort {
    pub port_id: u32,
    pub direction: u32,
    pub kind: u32,
    pub plugged: u8,
    pub active: u8,
    pub muted: u8,
    pub _pad: u8,
    pub volume_per_mille: u32,
    pub min_db_centi: i32,
    pub max_db_centi: i32,
    pub supported_formats_mask: u32,
    pub min_channels: u16,
    pub max_channels: u16,
    pub rate_count: u32,
    pub supported_rates: [u32; RURUKA_AUDIO_MAX_RATES],
    pub name: [libc::c_char; 64],
}

#[link(name = "audio_ruruka")]
unsafe extern "C" {
    pub fn ruruka_audio_list_devices(out: *mut RurukaAudioDevice, cap: u32) -> i32;
    pub fn ruruka_audio_list_ports(device_id: u32, out: *mut RurukaAudioPort, cap: u32) -> i32;
    pub fn ruruka_audio_get_defaults(
        play_dev: *mut u32,
        play_port: *mut u32,
        cap_dev: *mut u32,
        cap_port: *mut u32,
    ) -> i32;
    pub fn ruruka_audio_get_volume(
        device_id: u32,
        port_id: u32,
        volume_per_mille: *mut u32,
        muted: *mut u8,
    ) -> i32;
    pub fn ruruka_audio_set_volume(
        device_id: u32,
        port_id: u32,
        volume_per_mille: u32,
        muted: u8,
    ) -> i32;
    pub fn ruruka_audio_set_default(direction: u32, device_id: u32, port_id: u32) -> i32;
}

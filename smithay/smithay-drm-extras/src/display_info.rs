//! # EDID - Extended Display Identification Data
//!
//! This module is meant to help with extraction of EDID data from connectors
//!
//! ```no_run
//! # mod helpers { include!("./docs/doctest_helpers.rs"); };
//! # let drm_device: helpers::FakeDevice = todo!();
//! # let connector = todo!();
//! use smithay_drm_extras::display_info;
//!
//! let info = display_info::for_connector(&drm_device, connector).unwrap();
//!
//! println!("Monitor name: {:?}", info.model());
//! println!("Manufacturer name: {:?}", info.make());
//! ```

use drm::control::{Device as ControlDevice, connector};

#[cfg(not(target_os = "akarin"))]
pub use libdisplay_info::info::Info;

#[cfg(target_os = "akarin")]
mod akarin_ffi {
    use std::ffi::{CStr, c_char, c_void};

    #[repr(C)]
    struct DiInfo {
        _private: [u8; 0],
    }

    #[link(name = "display-info")]
    unsafe extern "C" {
        fn di_info_parse_edid(data: *const c_void, size: usize) -> *mut DiInfo;
        fn di_info_destroy(info: *mut DiInfo);
        fn di_info_get_make(info: *const DiInfo) -> *mut c_char;
        fn di_info_get_model(info: *const DiInfo) -> *mut c_char;
        fn di_info_get_serial(info: *const DiInfo) -> *mut c_char;
    }

    #[derive(Debug)]
    pub struct Info(*mut DiInfo);

    unsafe impl Send for Info {}

    impl Drop for Info {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { di_info_destroy(self.0) };
            }
        }
    }

    fn take_c_string(ptr: *mut c_char) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        unsafe { libc::free(ptr.cast()) };
        (!s.is_empty()).then_some(s)
    }

    impl Info {
        pub fn parse_edid(data: &[u8]) -> Result<Self, ()> {
            let ptr = unsafe { di_info_parse_edid(data.as_ptr().cast(), data.len()) };
            if ptr.is_null() { Err(()) } else { Ok(Self(ptr)) }
        }

        pub fn make(&self) -> Option<String> {
            take_c_string(unsafe { di_info_get_make(self.0) })
        }

        pub fn model(&self) -> Option<String> {
            take_c_string(unsafe { di_info_get_model(self.0) })
        }

        pub fn serial(&self) -> Option<String> {
            take_c_string(unsafe { di_info_get_serial(self.0) })
        }
    }
}

#[cfg(target_os = "akarin")]
pub use akarin_ffi::Info;

/// Try to read the [`Info`] from the connector EDID property
pub fn for_connector(device: &impl ControlDevice, connector: connector::Handle) -> Option<Info> {
    let props = device.get_properties(connector).ok()?;

    let (info, value) = props
        .into_iter()
        .filter_map(|(handle, value)| {
            let info = device.get_property(handle).ok()?;

            Some((info, value))
        })
        .find(|(info, _)| info.name().to_str() == Ok("EDID"))?;

    let blob = info.value_type().convert_value(value).as_blob()?;
    let data = device.get_property_blob(blob).ok()?;

    Info::parse_edid(&data).ok()
}

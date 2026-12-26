//! Akarin/Ruruka OS runtime capability matrix for `olo-pal-core`.
//!
//! Linux-only procfs/sysfs inspection features report `false` so callers
//! degrade cleanly without attempting Linux-specific reads.

use olo_pal_core_api::capabilities::{
    CapabilityProvider as CapabilityProviderTrait, CoreCapabilities,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct CapabilityProvider;

impl CapabilityProviderTrait for CapabilityProvider {
    fn capabilities() -> CoreCapabilities {
        CoreCapabilities {
            psi_pressure: true,
            exec_from_fd: true,
            mount_root_info: true,
            ..CoreCapabilities::NONE
        }
    }
}

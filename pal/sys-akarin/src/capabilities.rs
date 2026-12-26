//! Tier-2 capability matrix for Akarin/Ruruka OS.

use olo_pal_sys_api::capabilities::{
    SysCapabilities, SysCapabilityProvider as SysCapabilityProviderTrait,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct SysCapabilityProvider;

impl SysCapabilityProviderTrait for SysCapabilityProvider {
    fn capabilities() -> SysCapabilities {
        SysCapabilities {
            virtual_terminals: true,
            ..SysCapabilities::NONE
        }
    }
}

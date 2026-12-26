//! Akarin/Ruruka OOIPC capability bootstrap and proxy borrowing helpers.
//!
//! Reads process-lifetime `AT_RURUKA_*_CPTR` capabilities from the initial SysV
//! stack (`ruruka_libsystem_initial_sp`), falling back to
//! `procmgr::resolve_service_capability(tag)` for optional services not eagerly
//! injected at startup.

use std::{
    collections::BTreeMap,
    mem::ManuallyDrop,
    sync::{Mutex, OnceLock},
};

use ipc_abi::{AT_NULL, AT_RURUKA_PROCMGR_CPTR};
use olo_pal_core_api::{PalError, PalResult};
use procmgr_sdk::contract::{ProcessService, ProcessServiceProxy};
use ruruka_ipc::{CPtr, IpcObject, IpcRef};

unsafe extern "C" {
    fn ruruka_libsystem_initial_sp() -> u64;
}

const MAX_STACK_WORDS: usize = 4096;

fn auxv_entries() -> &'static [(u64, u64)] {
    static AUXV: OnceLock<Vec<(u64, u64)>> = OnceLock::new();
    AUXV.get_or_init(|| {
        // SAFETY: `ruruka_libsystem_initial_sp` is exported by `libSystem.dylib`
        // and returns the immutable initial SysV stack pointer (or 0 if unavailable).
        let sp = unsafe { ruruka_libsystem_initial_sp() };
        if sp == 0 || sp % 8 != 0 {
            return Vec::new();
        }
        let base = sp as *const u64;
        let read_word = |idx: usize| -> Option<u64> {
            if idx >= MAX_STACK_WORDS {
                return None;
            }
            // SAFETY: Bounded within the initial SysV stack frame.
            Some(unsafe { base.add(idx).read() })
        };

        let Some(argc) = read_word(0) else {
            return Vec::new();
        };
        let Ok(argc_usize) = usize::try_from(argc) else {
            return Vec::new();
        };
        // Skip argc + argv[0..argc] + trailing NULL pointer.
        let mut idx = 1usize.saturating_add(argc_usize).saturating_add(1);
        // Skip envp pointers until NULL terminator.
        while let Some(word) = read_word(idx) {
            idx += 1;
            if word == 0 {
                break;
            }
        }
        let mut out = Vec::new();
        while idx + 1 < MAX_STACK_WORDS {
            let Some(key) = read_word(idx) else { break };
            let Some(val) = read_word(idx + 1) else { break };
            idx += 2;
            if key == AT_NULL {
                break;
            }
            out.push((key, val));
        }
        out
    })
}

/// Look up a startup capability slot directly from `AT_RURUKA_*_CPTR`.
pub(crate) fn auxv_cptr(tag: u64) -> Option<CPtr> {
    let val = auxv_entries().iter().find_map(|&(k, v)| (k == tag).then_some(v))?;
    if val == 0 || val > u64::from(u32::MAX) {
        return None;
    }
    CPtr::new(val as u32)
}

/// Borrow a process-lifetime capability as a typed OOIPC proxy without
/// releasing the underlying slot on drop.
pub(crate) fn borrow_proxy<T, P>(
    cptr: CPtr,
    ctor: impl FnOnce(IpcRef<T>) -> P,
) -> Option<ManuallyDrop<P>>
where
    T: IpcObject,
{
    if cptr.is_borrowed() {
        return None;
    }
    // SAFETY: `ManuallyDrop` ensures the borrowed process-lifetime slot is
    // never deleted when the temporary proxy goes out of scope.
    let ipc_ref = unsafe { IpcRef::<T>::from_raw(cptr) };
    Some(ManuallyDrop::new(ctor(ipc_ref)))
}

/// Resolve a service capability slot: checks the startup auxiliary vector first,
/// then queries `procmgr::resolve_service_capability(tag)` and caches the slot
/// for the process lifetime.
pub(crate) fn resolve_service_cptr(tag: u64) -> Option<CPtr> {
    if let Some(cptr) = auxv_cptr(tag) {
        return Some(cptr);
    }
    if tag == AT_RURUKA_PROCMGR_CPTR {
        return None;
    }
    static CACHE: OnceLock<Mutex<BTreeMap<u64, Option<u32>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(&cached) = guard.get(&tag)
    {
        return cached.and_then(CPtr::new);
    }

    let procmgr_cptr = auxv_cptr(AT_RURUKA_PROCMGR_CPTR)?;
    let proxy = borrow_proxy::<ProcessService, _>(procmgr_cptr, ProcessServiceProxy::new)?;
    let resolved = match proxy.resolve_service_capability(tag) {
        Ok(Ok(cap)) => {
            let raw = cap.into_raw().raw();
            Some(raw)
        }
        _ => None,
    };
    if let Ok(mut guard) = cache.lock() {
        guard.insert(tag, resolved);
    }
    resolved.and_then(CPtr::new)
}

/// Convert a Rust `&str` into an OOIPC fallible string.
#[allow(dead_code)]
pub(crate) fn ipc_str(s: &str) -> PalResult<ruruka_ipc::fallible::String> {
    ruruka_ipc::fallible::String::try_from_str(s)
        .map_err(|_| PalError::Backend("OOIPC string allocation failed".into()))
}

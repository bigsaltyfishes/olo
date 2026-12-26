//! OpenPAM FFI bindings to `sdk/bsd/lib/libpam.dylib` (`security/pam_appl.h`).

use std::ffi::{CString, c_char, c_int, c_void};

use olo_pal_core_api::{PalError, PalResult};
use olo_pal_sys_api::auth::AuthOutcome;

const PAM_SUCCESS: c_int = 0;
const PAM_CONV_ERR: c_int = 6;
const PAM_PERM_DENIED: c_int = 7;
const PAM_MAXTRIES: c_int = 8;
const PAM_AUTH_ERR: c_int = 9;
const PAM_CRED_INSUFFICIENT: c_int = 11;
const PAM_USER_UNKNOWN: c_int = 13;
const PAM_ACCT_EXPIRED: c_int = 17;
const PAM_AUTHTOK_EXPIRED: c_int = 18;
const PAM_BUF_ERR: c_int = 5;

const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;
const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;

const PAM_SILENT: c_int = -0x7fff_ffff - 1;

#[repr(C)]
struct PamHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *mut c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type PamConvFn = unsafe extern "C" fn(
    num_msg: c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut c_void,
) -> c_int;

#[repr(C)]
struct PamConv {
    conv: Option<PamConvFn>,
    appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        pamh: *mut *mut PamHandle,
    ) -> c_int;
    fn pam_authenticate(pamh: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_acct_mgmt(pamh: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_end(pamh: *mut PamHandle, status: c_int) -> c_int;
}

unsafe extern "C" fn password_conv(
    num_msg: c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut c_void,
) -> c_int {
    if num_msg <= 0 || msg.is_null() || resp.is_null() || appdata_ptr.is_null() {
        return PAM_CONV_ERR;
    }
    let count = num_msg as usize;
    // SAFETY: OpenPAM frees the response array and each non-null resp string with free(3).
    let out = unsafe { libc::calloc(count, std::mem::size_of::<PamResponse>()) } as *mut PamResponse;
    if out.is_null() {
        return PAM_BUF_ERR;
    }
    let password_cstr = appdata_ptr as *const c_char;
    for i in 0..count {
        let m = unsafe { *msg.add(i) };
        if m.is_null() {
            unsafe { free_responses(out, count) };
            return PAM_CONV_ERR;
        }
        let style = unsafe { (*m).msg_style };
        match style {
            PAM_PROMPT_ECHO_OFF | PAM_PROMPT_ECHO_ON => {
                let dup = unsafe { libc::strdup(password_cstr) };
                if dup.is_null() {
                    unsafe { free_responses(out, count) };
                    return PAM_BUF_ERR;
                }
                unsafe {
                    (*out.add(i)).resp = dup;
                    (*out.add(i)).resp_retcode = 0;
                }
            }
            PAM_ERROR_MSG | PAM_TEXT_INFO => {}
            _ => {
                unsafe { free_responses(out, count) };
                return PAM_CONV_ERR;
            }
        }
    }
    unsafe { *resp = out };
    PAM_SUCCESS
}

unsafe fn free_responses(arr: *mut PamResponse, count: usize) {
    for i in 0..count {
        let p = unsafe { (*arr.add(i)).resp };
        if !p.is_null() {
            let len = unsafe { libc::strlen(p) };
            unsafe {
                libc::memset(p.cast(), 0, len);
                libc::free(p.cast());
            }
        }
    }
    unsafe { libc::free(arr.cast()) };
}

pub fn verify_password(user: &str, password: &str) -> PalResult<AuthOutcome> {
    let c_user = CString::new(user).map_err(|_| PalError::InvalidInput("NUL in username".into()))?;
    let mut pw_bytes = password.as_bytes().to_vec();
    if pw_bytes.contains(&0) {
        pw_bytes.fill(0);
        return Err(PalError::InvalidInput("NUL in password".into()));
    }
    pw_bytes.push(0);

    let conv = PamConv {
        conv: Some(password_conv),
        appdata_ptr: pw_bytes.as_ptr() as *mut c_void,
    };

    let mut pamh: *mut PamHandle = std::ptr::null_mut();
    // Try "olo" first, fall back to "login" if not configured.
    let mut rc = unsafe { pam_start(c"olo".as_ptr(), c_user.as_ptr(), &conv, &mut pamh) };
    if rc != PAM_SUCCESS || pamh.is_null() {
        pamh = std::ptr::null_mut();
        rc = unsafe { pam_start(c"login".as_ptr(), c_user.as_ptr(), &conv, &mut pamh) };
    }

    let outcome = if rc != PAM_SUCCESS || pamh.is_null() {
        AuthOutcome::Unavailable
    } else {
        let auth_rc = unsafe { pam_authenticate(pamh, PAM_SILENT) };
        let final_rc = if auth_rc == PAM_SUCCESS {
            unsafe { pam_acct_mgmt(pamh, PAM_SILENT) }
        } else {
            auth_rc
        };
        unsafe { pam_end(pamh, final_rc) };
        match final_rc {
            PAM_SUCCESS => AuthOutcome::Authenticated,
            PAM_AUTH_ERR
            | PAM_USER_UNKNOWN
            | PAM_MAXTRIES
            | PAM_PERM_DENIED
            | PAM_ACCT_EXPIRED
            | PAM_AUTHTOK_EXPIRED
            | PAM_CRED_INSUFFICIENT => AuthOutcome::Denied,
            _ => AuthOutcome::Unavailable,
        }
    };

    // Zero password buffer before dropping.
    for b in &mut pw_bytes {
        // SAFETY: volatile write prevents dead-store elimination on the secret buffer.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    Ok(outcome)
}

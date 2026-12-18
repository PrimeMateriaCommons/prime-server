#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

static CAPABILITIES: &[u8] = b"prime-server-ui:v0.1.0:runtime,dag,attestations,sqd,federation,avmail";

#[no_mangle]
pub extern "C" fn ui_capabilities_ptr() -> *const u8 {
    CAPABILITIES.as_ptr()
}

#[no_mangle]
pub extern "C" fn ui_capabilities_len() -> usize {
    CAPABILITIES.len()
}

#[no_mangle]
pub extern "C" fn ui_health_status(ok: u32) -> u32 {
    if ok != 0 { 200 } else { 503 }
}

//! What the web page calls: hand in a recording piece by piece, then ask for the report.

use crate::{capture::Capture, Watch};
use std::cell::RefCell;
use std::ffi::{c_char, CString};

thread_local!(static STATE: RefCell<(Capture, Watch)> = RefCell::default());

#[no_mangle]
pub extern "C" fn begin() {
    STATE.take();
}

/// The next pieces are from another file.
#[no_mangle]
pub extern "C" fn file() {
    STATE.with_borrow_mut(|s| s.0 = Capture::default());
}

#[no_mangle]
pub extern "C" fn room(size: usize) -> *mut u8 {
    Box::leak(vec![0; size].into_boxed_slice()).as_mut_ptr()
}

fn text(s: String) -> *mut c_char {
    CString::new(s).unwrap_or_default().into_raw()
}

/// Takes the next piece and gives its room back. Returns an error, or null.
///
/// # Safety
/// `data` has to come from [`room`] with the same size.
#[no_mangle]
pub unsafe extern "C" fn feed(data: *mut u8, size: usize) -> *mut c_char {
    let data = Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, size));
    STATE.with_borrow_mut(|(capture, watch)| {
        capture.push(&data, &mut |p| watch.packet(p)).map_or_else(text, |_| std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "C" fn report() -> *mut c_char {
    STATE.with_borrow(|(_, watch)| text(watch.report().json()))
}

/// # Safety
/// `s` has to come from one of the functions here.
#[no_mangle]
pub unsafe extern "C" fn done(s: *mut c_char) {
    drop(CString::from_raw(s));
}

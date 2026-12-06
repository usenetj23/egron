//! Egron's rule engine in Rust, behind a C interface. The Swift side hands over the configuration once as JSON and
//! then asks for decisions on prepared requests. It exists to measure the port against EgronCore's `RuleEngine`.

mod blocklist;
mod engine;
mod model;
mod net;

pub use engine::{Engine, Source, Verdict};
pub use model::{ConfigJ, Request, RequestJ};

use std::ffi::c_char;

fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    // SAFETY: the caller passes a buffer of `len` readable bytes.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

#[no_mangle]
pub extern "C" fn ee_engine_new(json: *const u8, len: usize) -> *mut Engine {
    let Ok(config) = serde_json::from_slice::<ConfigJ>(bytes(json, len)) else { return std::ptr::null_mut() };
    match Engine::new(config) {
        Some(engine) => Box::into_raw(Box::new(engine)),
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn ee_engine_free(engine: *mut Engine) {
    if !engine.is_null() {
        // SAFETY: created by `ee_engine_new` and freed once.
        drop(unsafe { Box::from_raw(engine) });
    }
}

#[no_mangle]
pub extern "C" fn ee_request_new(json: *const u8, len: usize) -> *mut Request {
    let Ok(request) = serde_json::from_slice::<RequestJ>(bytes(json, len)) else { return std::ptr::null_mut() };
    Box::into_raw(Box::new(Request::compile(request)))
}

#[no_mangle]
pub extern "C" fn ee_request_free(request: *mut Request) {
    if !request.is_null() {
        // SAFETY: created by `ee_request_new` and freed once.
        drop(unsafe { Box::from_raw(request) });
    }
}

#[repr(C)]
pub struct CVerdict {
    pub action: u8,
    /// 0 rule, 1 blocklist, 2 mode default, 3 incoming default, 4 filter disabled, 5 system essential, 6 local network incoming, 7 paused, 8 lockdown.
    pub source: u8,
    pub mode: u8,
    pub rule: [u8; 16],
    pub list: [u8; 16],
    /// The blocklist entry as published; owned by the engine.
    pub entry: *const c_char,
}

#[no_mangle]
pub extern "C" fn ee_evaluate(engine: *const Engine, request: *const Request, now: f64, out: *mut CVerdict) {
    // SAFETY: the pointers come from the constructors above and `out` points at a `CVerdict`.
    let (engine, request, out) = unsafe { (&*engine, &*request, &mut *out) };
    let verdict = engine.evaluate(request, now);
    out.action = verdict.action as u8;
    out.mode = 0;
    out.rule = [0; 16];
    out.list = [0; 16];
    out.entry = std::ptr::null();
    out.source = match verdict.source {
        Source::Rule(id) => {
            out.rule = id.to_be_bytes();
            0
        }
        Source::Blocklist { list, entry } => {
            out.list = list.to_be_bytes();
            out.entry = engine.entry(entry).as_ptr();
            1
        }
        Source::ModeDefault(mode) => {
            out.mode = mode as u8;
            2
        }
        Source::IncomingDefault => 3,
        Source::FilterDisabled => 4,
        Source::SystemEssential => 5,
        Source::LocalNetworkIncoming => 6,
        Source::Paused => 7,
        Source::Lockdown => 8,
    };
}

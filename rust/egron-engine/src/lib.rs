//! Egron's rule engine in Rust, behind a C interface. The Swift side hands over the rules once as JSON, the blocklists
//! once as text, and then asks for decisions with a flat request buffer. See `RustEngine.swift` in EgronCore.

pub mod blocklist;
mod engine;
mod model;
mod net;

pub use engine::{Engine, Source, Verdict};
pub use model::{ConfigJ, Request};

use blocklist::Index;
use std::sync::Arc;

fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    // SAFETY: the caller passes a buffer of `len` readable bytes.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

/// Starts a blocklist, which arrives as text in pieces of whole lines (see `Index::add`): `ee_blocklist_reserve`, then
/// `ee_blocklist_add` as often as needed, then `ee_blocklist_finish`, which gives the handle engines share.
#[no_mangle]
pub extern "C" fn ee_blocklist_begin() -> *mut Index {
    Box::into_raw(Box::new(Index::new()))
}

#[no_mangle]
pub extern "C" fn ee_blocklist_reserve(index: *mut Index, bytes: usize, entries: usize) {
    // SAFETY: a handle from `ee_blocklist_begin`, not yet finished.
    unsafe { &mut *index }.reserve(bytes, entries);
}

#[no_mangle]
pub extern "C" fn ee_blocklist_add(index: *mut Index, text: *const u8, len: usize) -> bool {
    let Ok(text) = std::str::from_utf8(bytes(text, len)) else { return false };
    // SAFETY: a handle from `ee_blocklist_begin`, not yet finished.
    unsafe { &mut *index }.add(text);
    true
}

#[no_mangle]
pub extern "C" fn ee_blocklist_finish(index: *mut Index) -> *const Index {
    // SAFETY: a handle from `ee_blocklist_begin`; it is consumed here.
    let mut index = unsafe { Box::from_raw(index) };
    index.finish();
    Arc::into_raw(Arc::new(*index))
}

#[no_mangle]
pub extern "C" fn ee_blocklist_free(index: *const Index) {
    if !index.is_null() {
        // SAFETY: created by `ee_blocklist_new`; each engine holds its own count.
        drop(unsafe { Arc::from_raw(index) });
    }
}

/// `blocklist` may be null: no list is active.
#[no_mangle]
pub extern "C" fn ee_engine_new(json: *const u8, len: usize, blocklist: *const Index) -> *mut Engine {
    let Ok(config) = serde_json::from_slice::<ConfigJ>(bytes(json, len)) else { return std::ptr::null_mut() };
    let shared = if blocklist.is_null() {
        None
    } else {
        // SAFETY: a live handle from `ee_blocklist_new`; this takes one more count for the engine.
        unsafe {
            Arc::increment_strong_count(blocklist);
            Some(Arc::from_raw(blocklist))
        }
    };
    match Engine::new(config, shared) {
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

#[repr(C)]
pub struct CVerdict {
    pub action: u8,
    /// 0 rule, 1 blocklist, 2 mode default, 3 incoming default, 4 filter disabled, 5 system essential, 6 local network incoming, 7 paused, 8 lockdown.
    pub source: u8,
    pub mode: u8,
    /// The action monitoring mode let through, or 255.
    pub would: u8,
    /// The deciding rule's index, or `u32::MAX`.
    pub rule: u32,
    pub list: [u8; 16],
    /// The blocklist entry as published; owned by the shared index.
    pub entry: *const u8,
    pub entry_len: u32,
}

/// Flag 1: leave monitoring mode out, and say what the rules decide.
#[no_mangle]
pub extern "C" fn ee_evaluate(engine: *const Engine, request: *const u8, len: usize, now: f64, flags: u32, out: *mut CVerdict) -> bool {
    // SAFETY: the pointers come from the caller of this interface; `out` points at a `CVerdict`.
    let (engine, out) = unsafe { (&*engine, &mut *out) };
    let Some(request) = Request::from_bytes(bytes(request, len)) else { return false };
    let verdict = engine.evaluate(&request, now, flags & 1 == 0);
    out.action = verdict.action as u8;
    out.mode = 0;
    out.would = verdict.would.map(|a| a as u8).unwrap_or(255);
    out.rule = verdict.rule.unwrap_or(u32::MAX);
    out.list = [0; 16];
    out.entry = std::ptr::null();
    out.entry_len = 0;
    out.source = match verdict.source {
        Source::Rule(_) => 0,
        Source::Blocklist { list, entry } => {
            out.list = list.to_be_bytes();
            let text = engine.entry(entry);
            out.entry = text.as_ptr();
            out.entry_len = text.len() as u32;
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
    true
}

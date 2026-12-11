//! C ABI hooks called by `SequiturRacePass` and `ziptrack_wrap.c`.
//!
//! All calls from C enter with the thread-local reentrancy guard `__zt_in_rt > 0`,
//! ensuring the global `Mutex<Option<ZipTrackRecorder>>` never recurses into
//! wrapped pthread calls.

use crate::recorder::{RecorderConfig, ZipTrackRecorder};
use std::sync::{Mutex, OnceLock};

static RECORDER: OnceLock<Mutex<ZipTrackRecorder>> = OnceLock::new();

#[inline]
fn global_recorder() -> &'static Mutex<ZipTrackRecorder> {
    RECORDER.get_or_init(|| Mutex::new(ZipTrackRecorder::new(RecorderConfig::from_env())))
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_init_from_env() {
    let _ = global_recorder();
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_begin_exec() {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.begin_exec();
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_end_exec() {
    if let Ok(mut guard) = global_recorder().lock() {
        let _ = guard.end_exec();
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_finish() {
    if let Some(m) = RECORDER.get() {
        if let Ok(mut guard) = m.lock() {
            guard.finish();
        }
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_on_fork_begin(parent_tid: u16) -> u16 {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.on_fork_begin(parent_tid)
    } else {
        1
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_on_fork_register(os_tid: u64, child_tid: u16) {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.on_fork_register(os_tid, child_tid);
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_on_fork_failed(child_tid: u16) {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.on_fork_failed(child_tid);
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_on_thread_exit(tid: u16) {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.on_thread_exit(tid);
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_on_join(parent_tid: u16, os_tid: u64) {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.on_join(parent_tid, os_tid);
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_record_read(tid: u16, addr: u64) {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.record_read(tid, addr);
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_record_write(tid: u16, addr: u64) {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.record_write(tid, addr);
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_record_acq(tid: u16, lock_addr: u64) {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.record_acquire(tid, lock_addr);
    }
}

#[no_mangle]
pub extern "C" fn ziptrack_rt_record_rel(tid: u16, lock_addr: u64) {
    if let Ok(mut guard) = global_recorder().lock() {
        guard.record_release(tid, lock_addr);
    }
}

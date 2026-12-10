//! C-ABI runtime hooks invoked by LLVM-instrumented C/C++ binaries and libFuzzer wrappers.
//!
//! Supports two recording modes controlled by [`RecordingMode`]:
//! - **Buffered** (default): `__sequitur_trace_branch` appends to a reusable
//!   thread-local `Vec<u32>` with zero locking and commits the slice on
//!   `sequitur_trace_end_exec`.
//! - **Incremental** (`SEQUITUR_MODE=incremental`, `SEQUITUR_INCREMENTAL=1`, or
//!   `sequitur_trace_set_incremental(1)`): `__sequitur_trace_branch` pushes each
//!   branch directly into the active Sequitur document immediately, keeping RAM
//!   proportional to the *compressed* grammar even for huge single traces.

use crate::recorder::{GrammarBackend, RecordingMode, TraceRecorder};
use crate::trace_log::{build_repair_grammar_from_traces, load_repair_grammar, TraceLogReader};
use std::cell::{Cell, RefCell};
use std::env;
use std::fs::File;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

/// Globally unique guard ID allocator shared across all linked translation units.
/// Starts at 1 so `(guard << 1) | cond` is always `>= 2` (leaving `0` free as separator).
static NEXT_GUARD_ID: AtomicU32 = AtomicU32::new(1);

/// Whether `sequitur_trace_finish` has already run.
static FINISHED: AtomicBool = AtomicBool::new(false);

/// Configured recording mode (`false` = buffered, `true` = incremental per-branch).
static INCREMENTAL_MODE: AtomicBool = AtomicBool::new(false);

/// Global recorder protected by a mutex. Acquired once per execution in buffered
/// mode, or per branch in incremental mode.
static GLOBAL_RECORDER: OnceLock<Mutex<TraceRecorder>> = OnceLock::new();

const TLS_INACTIVE: u8 = 0;
const TLS_BUFFERED: u8 = 1;
const TLS_INCREMENTAL: u8 = 2;

thread_local! {
    /// Current recording state for this thread (`TLS_INACTIVE`, `TLS_BUFFERED`, `TLS_INCREMENTAL`).
    static TLS_STATE: Cell<u8> = const { Cell::new(TLS_INACTIVE) };
    /// Reusable per-execution branch buffer used only in buffered mode.
    static TLS_TRACE: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
}

fn global_recorder() -> &'static Mutex<TraceRecorder> {
    GLOBAL_RECORDER.get_or_init(|| {
        let backend = env::var("SEQUITUR_BACKEND")
            .ok()
            .and_then(|v| GrammarBackend::parse(&v))
            .unwrap_or(GrammarBackend::Sequitur);
        Mutex::new(TraceRecorder::new(backend))
    })
}

/// Returns the total number of branch guard sites registered across all linked modules.
pub fn registered_guard_count() -> u32 {
    NEXT_GUARD_ID.load(Ordering::Relaxed).saturating_sub(1)
}

/// Returns the currently configured [`RecordingMode`].
pub fn recording_mode() -> RecordingMode {
    if INCREMENTAL_MODE.load(Ordering::Relaxed) {
        RecordingMode::Incremental
    } else {
        RecordingMode::Buffered
    }
}

/// Sets whether branch recording pushes incrementally into Sequitur on every
/// branch (`enabled != 0`) or buffers per execution (`enabled == 0`).
#[no_mangle]
pub extern "C" fn sequitur_trace_set_incremental(enabled: i32) {
    INCREMENTAL_MODE.store(enabled != 0, Ordering::Relaxed);
}

/// Initializes a module's guard array (`[start, stop)`) with globally unique IDs.
///
/// Called automatically at program startup via `@llvm.global_ctors` emitted by
/// `SequiturBranchPass`.
///
/// # Safety
///
/// `start` and `stop` must delimit a valid writable slice of `u32` guards
/// belonging to the calling module.
#[no_mangle]
pub unsafe extern "C" fn __sequitur_trace_init(start: *mut u32, stop: *mut u32) {
    if start.is_null() || stop.is_null() || start >= stop {
        return;
    }
    let count = stop.offset_from(start) as usize;
    let first_id = NEXT_GUARD_ID.fetch_add(count as u32, Ordering::Relaxed);
    for i in 0..count {
        let slot = start.add(i);
        // Only assign if not already initialized (defensive against duplicate ctors).
        if *slot == 0 {
            *slot = first_id + i as u32;
        }
    }
}

/// Hot-path branch hook called by LLVM instrumentation on every taken branch.
#[no_mangle]
pub extern "C" fn __sequitur_trace_branch(branch_id: u32) {
    TLS_STATE.with(|state| match state.get() {
        TLS_INACTIVE => {}
        TLS_BUFFERED => {
            TLS_TRACE.with(|buf| {
                buf.borrow_mut().push(branch_id);
            });
        }
        TLS_INCREMENTAL => {
            let rec = global_recorder();
            let mut guard = rec.lock().unwrap_or_else(|e| e.into_inner());
            guard.push_branch_incremental(branch_id);
        }
        _ => {}
    });
}

/// Configures the global in-process recorder from environment variables:
/// - `SEQUITUR_BACKEND`: `sequitur` (default), `rle`, or `none`
/// - `SEQUITUR_MODE`: `buffered` (default) or `incremental`
/// - `SEQUITUR_INCREMENTAL`: `"1"`/`"true"` for incremental, `"0"`/`"false"` for buffered
/// - `SEQUITUR_SEED_GRAMMAR`: optional `.sqgr` pre-built RePair grammar to seed `Sequitur`
/// - `SEQUITUR_SEED_CORPUS_LOG`: optional `.sqtr` initial-corpus trace log to preprocess via RePair at startup
/// - `SEQUITUR_TRACE_LOG`: optional output path for `.sqtr` binary trace log
/// - `SEQUITUR_MAX_BRANCHES`: optional per-execution branch cap
/// - `SEQUITUR_RECORD_DELTAS`: `"1"` or `"0"` to control per-exec delta tracking
#[no_mangle]
pub extern "C" fn sequitur_trace_init_from_env() {
    if let Ok(mode_str) = env::var("SEQUITUR_MODE") {
        if let Some(mode) = RecordingMode::parse(&mode_str) {
            INCREMENTAL_MODE.store(mode == RecordingMode::Incremental, Ordering::Relaxed);
        }
    }
    if let Ok(inc_str) = env::var("SEQUITUR_INCREMENTAL") {
        match inc_str.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => INCREMENTAL_MODE.store(true, Ordering::Relaxed),
            "0" | "false" | "no" => INCREMENTAL_MODE.store(false, Ordering::Relaxed),
            _ => {}
        }
    }

    let rec = global_recorder();
    let mut guard = rec.lock().unwrap_or_else(|e| e.into_inner());

    if let Ok(grammar_path) = env::var("SEQUITUR_SEED_GRAMMAR") {
        if !grammar_path.is_empty() {
            match load_repair_grammar(&grammar_path) {
                Ok(repair_docs) => guard.load_seed_grammar(repair_docs),
                Err(err) => {
                    eprintln!("[sequitur-trace] failed to load seed grammar {grammar_path}: {err}");
                }
            }
        }
    } else if let Ok(corpus_log_path) = env::var("SEQUITUR_SEED_CORPUS_LOG") {
        if !corpus_log_path.is_empty() {
            match TraceLogReader::open(&corpus_log_path).and_then(|r| r.read_all()) {
                Ok(traces) => {
                    let repair_docs = build_repair_grammar_from_traces(&traces);
                    guard.load_seed_grammar(repair_docs);
                }
                Err(err) => {
                    eprintln!(
                        "[sequitur-trace] failed to load seed corpus log {corpus_log_path}: {err}"
                    );
                }
            }
        }
    }

    if let Ok(path) = env::var("SEQUITUR_TRACE_LOG") {
        if !path.is_empty() {
            if let Err(err) = guard.enable_trace_log(&path) {
                eprintln!("[sequitur-trace] failed to open trace log {path}: {err}");
            }
        }
    }

    if let Ok(cap_str) = env::var("SEQUITUR_MAX_BRANCHES") {
        if let Ok(cap) = cap_str.parse::<usize>() {
            guard.set_max_branches_per_exec(Some(cap));
        }
    }

    // Only record O(grammar) per-execution deltas when explicitly requested
    // or when SEQUITUR_STATS_OUT is set (unless explicitly disabled with =0).
    let wants_stats_file = env::var("SEQUITUR_STATS_OUT")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let record_deltas = match env::var("SEQUITUR_RECORD_DELTAS").as_deref() {
        Ok("1") | Ok("true") | Ok("TRUE") => true,
        Ok("0") | Ok("false") | Ok("FALSE") => false,
        _ => wants_stats_file,
    };
    guard.set_record_deltas(record_deltas);
}

/// Marks the start of a fuzzing execution on the current thread.
#[no_mangle]
pub extern "C" fn sequitur_trace_begin_exec() {
    if INCREMENTAL_MODE.load(Ordering::Relaxed) {
        let rec = global_recorder();
        let mut guard = rec.lock().unwrap_or_else(|e| e.into_inner());
        guard.begin_incremental_exec();
        TLS_STATE.with(|state| state.set(TLS_INCREMENTAL));
    } else {
        TLS_TRACE.with(|buf| buf.borrow_mut().clear());
        TLS_STATE.with(|state| state.set(TLS_BUFFERED));
    }
}

/// Marks the end of a fuzzing execution and commits/finalizes the recorded
/// branch trace in-process into the shared Sequitur grammar.
#[no_mangle]
pub extern "C" fn sequitur_trace_end_exec() {
    let prev_mode = TLS_STATE.with(|state| state.replace(TLS_INACTIVE));
    match prev_mode {
        TLS_INCREMENTAL => {
            let rec = global_recorder();
            let mut guard = rec.lock().unwrap_or_else(|e| e.into_inner());
            let _delta = guard.end_incremental_exec();
        }
        TLS_BUFFERED => {
            TLS_TRACE.with(|buf| {
                let trace = buf.borrow();
                let rec = global_recorder();
                let mut guard = rec.lock().unwrap_or_else(|e| e.into_inner());
                let _delta = guard.commit_trace(&trace);
            });
        }
        _ => {}
    }
}

/// Flushes logs, optionally writes machine-readable stats to `SEQUITUR_STATS_OUT`,
/// and prints a compression summary to stderr (unless `SEQUITUR_QUIET=1`).
#[no_mangle]
pub extern "C" fn sequitur_trace_finish() {
    if FINISHED.swap(true, Ordering::SeqCst) {
        return;
    }

    let rec = global_recorder();
    let mut guard = rec.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(err) = guard.flush_log() {
        eprintln!("[sequitur-trace] failed to flush trace log: {err}");
    }

    let stats = guard.stats();
    let guards = registered_guard_count();
    let mode = recording_mode().as_str();

    if let Ok(stats_path) = env::var("SEQUITUR_STATS_OUT") {
        if !stats_path.is_empty() {
            if let Ok(mut f) = File::create(&stats_path) {
                let _ = writeln!(f, "backend={}", stats.backend.as_str());
                let _ = writeln!(f, "mode={mode}");
                let _ = writeln!(f, "guards={guards}");
                let _ = writeln!(f, "executions={}", stats.num_executions);
                let _ = writeln!(f, "total_branches={}", stats.total_branches);
                let _ = writeln!(f, "grammar_units={}", stats.total_grammar_units);
                let _ = writeln!(f, "num_rules={}", stats.num_rules);
                let _ = writeln!(
                    f,
                    "compression_ratio_pct={:.4}",
                    stats.compression_ratio_pct
                );
                if stats.seeded_executions > 0 {
                    let new_rules = stats.num_rules as isize - stats.seeded_rules as isize;
                    let fuzz_delta =
                        stats.total_grammar_units as isize - stats.seeded_grammar_units as isize;
                    let _ = writeln!(f, "seeded_executions={}", stats.seeded_executions);
                    let _ = writeln!(f, "seeded_branches={}", stats.seeded_branches);
                    let _ = writeln!(f, "seeded_grammar_units={}", stats.seeded_grammar_units);
                    let _ = writeln!(f, "seeded_rules={}", stats.seeded_rules);
                    let _ = writeln!(f, "new_rules={new_rules}");
                    let _ = writeln!(f, "fuzz_delta_units={fuzz_delta}");
                }
                for d in guard.deltas() {
                    let _ = writeln!(
                        f,
                        "exec={} branches={} units={} delta={} rules={}",
                        d.exec_id,
                        d.branches,
                        d.total_grammar_units,
                        d.delta_grammar_units,
                        d.num_rules
                    );
                }
            }
        }
    }

    let quiet = env::var("SEQUITUR_QUIET")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if !quiet && stats.num_executions > 0 {
        if stats.seeded_executions > 0 {
            let new_rules = stats.num_rules as isize - stats.seeded_rules as isize;
            let fuzz_delta =
                stats.total_grammar_units as isize - stats.seeded_grammar_units as isize;
            eprintln!(
                "[sequitur-trace] backend={} mode={} guards={} execs={} (seeded={}) branches={} grammar_units={} (fuzz_delta={}) rules={} (seeded={}, new={}) ratio={:.2}%",
                stats.backend.as_str(),
                mode,
                guards,
                stats.num_executions,
                stats.seeded_executions,
                stats.total_branches,
                stats.total_grammar_units,
                fuzz_delta,
                stats.num_rules,
                stats.seeded_rules,
                new_rules,
                stats.compression_ratio_pct
            );
        } else {
            eprintln!(
                "[sequitur-trace] backend={} mode={} guards={} execs={} branches={} grammar_units={} rules={} ratio={:.2}%",
                stats.backend.as_str(),
                mode,
                guards,
                stats.num_executions,
                stats.total_branches,
                stats.total_grammar_units,
                stats.num_rules,
                stats.compression_ratio_pct
            );
        }
    }
}

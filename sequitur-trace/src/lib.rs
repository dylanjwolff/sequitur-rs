//! # sequitur-trace
//!
//! LLVM branch-instrumentation pass and in-process `sequitur-rs` grammar
//! compression runtime for fuzzing loops (such as `libFuzzer`).
//!
//! ## Architecture
//!
//! 1. **LLVM Pass (`libsequitur_branch_pass.so`)**: Built automatically by
//!    `build.rs` against the installed LLVM New Pass Manager. Instruments every
//!    conditional branch and `switch` edge with a globally unique `u32` ID
//!    assigned at startup across all linked translation units via
//!    `__sequitur_trace_init(start, stop)`.
//! 2. **In-process Runtime (`libsequitur_trace.a`)**: Hot-path hook
//!    `__sequitur_trace_branch(u32)` appends to a reusable thread-local buffer.
//!    On each execution boundary (`sequitur_trace_begin_exec` /
//!    `sequitur_trace_end_exec`, wired automatically to libFuzzer via
//!    `-Wl,--wrap=LLVMFuzzerTestOneInput`), the execution's trace is committed
//!    as a new document entry in a shared [`sequitur_rs::SequiturDocuments`] or
//!    [`sequitur_rs::SequiturDocumentsRle`] grammar.
//! 3. **Trace Logging & Offline Compression**: Setting `SEQUITUR_TRACE_LOG`
//!    streams raw traces to a binary `.sqtr` file ([`TraceLogWriter`] /
//!    [`TraceLogReader`]) for debugging, lossless verification, and Criterion
//!    benchmarking across `SequiturDocuments`, `SequiturDocumentsRle`, and
//!    `Repair`.

pub mod compiler;
pub mod ffi;
pub mod recorder;
pub mod trace_log;

pub use compiler::{
    clang_path, clangxx_path, find_runtime_staticlib, fuzzer_wrap_incremental_obj_path,
    fuzzer_wrap_obj_path, pass_plugin_path, FuzzerBuildConfig,
};
pub use recorder::{ExecDelta, GrammarBackend, RecorderStats, RecordingMode, TraceRecorder};
pub use trace_log::{
    build_repair_grammar_from_traces, compress_traces_offline, evaluate_seeded_workflow,
    load_repair_grammar, save_repair_grammar, AlgorithmSummary, OfflineCompressionReport,
    SeededComparisonReport, SeededEvalSummary, TraceExecution, TraceLogReader, TraceLogWriter,
    REPAIR_TRACE_SEPARATOR,
};

#[cfg(test)]
mod unit_tests;

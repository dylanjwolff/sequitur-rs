//! ZipTrack-style data race detection over Sequitur grammar-compressed traces.
//!
//! This crate builds on top of the generic [`sequitur_rs`] compression library to
//! provide:
//! - Compact 8-byte multi-threaded memory & synchronization [`TraceEvent`]s
//! - Compositional Happens-Before ([`HbZipTrackAnalyzer`]) and LockSet
//!   ([`LockSetZipTrackAnalyzer`]) race detectors running directly on compressed
//!   [`sequitur_rs::SequiturDocuments`] grammars with a persistent rule-keyed
//!   KV store (`RuleKey -> Summary`) that shares computation across executions
//! - Thread-safe LLVM memory/atomic instrumentation pass (`SequiturRacePass`),
//!   pthread synchronization wrappers (`ziptrack_wrap.c`), and an in-process
//!   libFuzzer runtime ([`ZipTrackRecorder`])
//! - Compact `.zqtr` binary trace logging and offline ZipTrack vs. FastTrack
//!   evaluation utilities

pub mod compiler;
pub mod event;
pub mod ffi;
pub mod hb;
pub mod lockset;
pub mod oracle;
pub mod recorder;
pub mod trace_log;

#[cfg(test)]
mod unit_tests;

pub use compiler::{
    clang_path, clangxx_path, find_runtime_staticlib, pass_plugin_path, wrap_obj_path,
    FuzzerBuildConfig, WRAP_SYMBOLS,
};
pub use event::{EntitySet, EventOp, LockId, LockSetBits, ThreadId, TraceEvent, VarId};
pub use hb::{AnalyzerStats, HbAnalysisReport, HbChunkSummary, HbZipTrackAnalyzer};
pub use lockset::{
    LockSetAnalysisReport, LockSetChunkSummary, LockSetZipTrackAnalyzer, ThreadVarLockSet,
};
pub use oracle::{detect_hb_races_fasttrack, detect_lockset_violations_eraser, OracleRaceResult};
pub use recorder::{ExecRecord, RecorderConfig, ZipTrackRecorder};
pub use trace_log::{
    evaluate_trace_corpus, profile_trace_corpus, OfflineEvalReport, RecordedExecution,
    TraceCorpusProfile, TraceLogReader, TraceLogWriter,
};

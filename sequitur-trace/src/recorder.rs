//! In-process multi-execution branch trace recorder backed by `sequitur-rs`.
//!
//! Each fuzzing execution is stored as a separate document in a shared
//! [`SequiturDocuments`] or [`SequiturDocumentsRle`] grammar so similar
//! executions reuse existing grammar rules and cause only a small incremental
//! increase in compressed grammar size.
//!
//! Two recording modes are supported via [`RecordingMode`]:
//! - [`RecordingMode::Buffered`] (default): buffers taken branch IDs in a
//!   reusable thread-local `Vec<u32>` during execution and commits the trace on
//!   execution end. Lowest per-branch overhead for short/medium traces.
//! - [`RecordingMode::Incremental`]: pushes every taken branch directly into
//!   the active Sequitur document as it executes, keeping memory bounded by the
//!   *compressed* grammar size even for arbitrarily long individual traces.

use crate::trace_log::TraceLogWriter;
use sequitur_rs::{RepairDocuments, SequiturDocuments, SequiturDocumentsRle};
use std::io;
use std::path::Path;

/// How taken branch IDs are fed into the shared Sequitur grammar during fuzzing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecordingMode {
    /// Buffer taken branch IDs in a reusable thread-local vector during an
    /// execution and commit them to Sequitur when the execution finishes.
    #[default]
    Buffered,
    /// Push every taken branch directly into Sequitur on each branch hook,
    /// avoiding any uncompressed per-execution buffer in RAM.
    Incremental,
}

impl RecordingMode {
    /// Parses a recording mode from an environment variable or CLI flag.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "buffered" | "batch" => Some(Self::Buffered),
            "incremental" | "streaming" | "live" => Some(Self::Incremental),
            _ => None,
        }
    }

    /// Returns a human-readable label for this recording mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Buffered => "buffered",
            Self::Incremental => "incremental",
        }
    }
}

/// Compression backend used by [`TraceRecorder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrammarBackend {
    /// Standard multi-document Sequitur (`SequiturDocuments<u32, u64>`).
    Sequitur,
    /// Run-length encoded multi-document Sequitur (`SequiturDocumentsRle<u32, u64>`).
    /// Compresses tight branch loops (repeated identical branch IDs) into single nodes.
    SequiturRle,
    /// Skip in-process grammar compression (useful for pure trace-file logging
    /// or measuring raw LLVM instrumentation overhead).
    LogOnly,
}

impl GrammarBackend {
    /// Parses a backend name from an environment variable or CLI flag.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sequitur" | "standard" | "std" => Some(Self::Sequitur),
            "rle" | "sequitur-rle" | "sequitur_rle" => Some(Self::SequiturRle),
            "none" | "log-only" | "log_only" => Some(Self::LogOnly),
            _ => None,
        }
    }

    /// Returns a human-readable label for this backend.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sequitur => "sequitur",
            Self::SequiturRle => "sequitur-rle",
            Self::LogOnly => "log-only",
        }
    }
}

enum GrammarStore {
    Standard(Box<SequiturDocuments<u32, u64>>),
    Rle(Box<SequiturDocumentsRle<u32, u64>>),
    LogOnly { total_input: usize, num_docs: usize },
}

/// Incremental statistics recorded for a single execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecDelta {
    /// Monotonic execution ID (document key in the shared grammar).
    pub exec_id: u64,
    /// Number of branches executed during this run.
    pub branches: usize,
    /// Cumulative input branches across all executions so far.
    pub total_input_branches: usize,
    /// Total compressed grammar symbols/nodes across all executions + rules.
    pub total_grammar_units: usize,
    /// Change in `total_grammar_units` caused by this execution.
    pub delta_grammar_units: isize,
    /// Number of shared grammar rules after this execution.
    pub num_rules: usize,
}

/// Overall statistics for a [`TraceRecorder`] session.
#[derive(Debug, Clone, Copy)]
pub struct RecorderStats {
    pub backend: GrammarBackend,
    pub num_executions: usize,
    pub total_branches: usize,
    pub total_grammar_units: usize,
    pub num_rules: usize,
    pub compression_ratio_pct: f64,
    /// Number of initial-corpus executions preloaded from a RePair seed grammar (`0` if unseeded).
    pub seeded_executions: usize,
    /// Total branches belonging to the preloaded seed grammar.
    pub seeded_branches: usize,
    /// Grammar units present immediately after loading the seed grammar.
    pub seeded_grammar_units: usize,
    /// Number of shared rules present immediately after loading the seed grammar.
    pub seeded_rules: usize,
}

/// State of an in-flight incremental execution.
#[derive(Debug, Clone, Copy)]
struct ActiveIncrementalExec {
    exec_id: u64,
    branches: usize,
}

/// In-process recorder storing each fuzzing execution as a document in a shared
/// Sequitur grammar, with optional streaming to a `.sqtr` binary trace log.
pub struct TraceRecorder {
    backend: GrammarBackend,
    store: GrammarStore,
    next_exec_id: u64,
    recorded_executions: usize,
    seeded_executions: usize,
    seeded_branches: usize,
    seeded_grammar_units: usize,
    seeded_rules: usize,
    active_incremental: Option<ActiveIncrementalExec>,
    prev_grammar_units: usize,
    log_writer: Option<TraceLogWriter>,
    deltas: Vec<ExecDelta>,
    record_deltas: bool,
    max_branches_per_exec: Option<usize>,
}

impl TraceRecorder {
    /// Creates a new recorder using the specified grammar backend.
    pub fn new(backend: GrammarBackend) -> Self {
        let store = match backend {
            GrammarBackend::Sequitur => GrammarStore::Standard(Box::new(SequiturDocuments::new())),
            GrammarBackend::SequiturRle => GrammarStore::Rle(Box::new(SequiturDocumentsRle::new())),
            GrammarBackend::LogOnly => GrammarStore::LogOnly {
                total_input: 0,
                num_docs: 0,
            },
        };
        Self {
            backend,
            store,
            next_exec_id: 0,
            recorded_executions: 0,
            seeded_executions: 0,
            seeded_branches: 0,
            seeded_grammar_units: 0,
            seeded_rules: 0,
            active_incremental: None,
            prev_grammar_units: 0,
            log_writer: None,
            deltas: Vec::new(),
            record_deltas: true,
            max_branches_per_exec: None,
        }
    }

    /// Creates a new `Sequitur` recorder pre-seeded with an offline RePair grammar
    /// built from an initial fuzzing corpus.
    pub fn from_seed_grammar(repair_docs: RepairDocuments<u32, u64>) -> Self {
        let mut rec = Self::new(GrammarBackend::Sequitur);
        rec.load_seed_grammar(repair_docs);
        rec
    }

    /// Replaces the underlying grammar store with a live `SequiturDocuments`
    /// initialized from an offline `RepairDocuments` corpus grammar.
    ///
    /// Subsequent online fuzzing executions receive fresh `exec_id`s past the
    /// seeded corpus document IDs and immediately reuse the pre-warmed RePair rules.
    pub fn load_seed_grammar(&mut self, repair_docs: RepairDocuments<u32, u64>) {
        let max_doc_id = repair_docs.documents().iter().map(|(id, _, _)| *id).max();
        let docs = SequiturDocuments::from_repair_documents(repair_docs);
        let st = docs.overall_stats();
        self.backend = GrammarBackend::Sequitur;
        self.store = GrammarStore::Standard(Box::new(docs));
        self.next_exec_id = max_doc_id.map_or(0, |m| m.saturating_add(1));
        self.recorded_executions = 0;
        self.seeded_executions = st.num_documents;
        self.seeded_branches = st.total_input_length;
        self.seeded_grammar_units = st.total_grammar_symbols;
        self.seeded_rules = st.num_rules;
        self.prev_grammar_units = st.total_grammar_symbols;
    }

    /// Enables streaming raw execution traces to a binary `.sqtr` file.
    pub fn enable_trace_log(&mut self, path: impl AsRef<Path>) -> io::Result<()> {
        self.log_writer = Some(TraceLogWriter::create(path)?);
        Ok(())
    }

    /// Configures whether per-execution grammar deltas are stored in memory.
    pub fn set_record_deltas(&mut self, enabled: bool) {
        self.record_deltas = enabled;
    }

    /// Sets an optional cap on branches recorded per execution.
    pub fn set_max_branches_per_exec(&mut self, max: Option<usize>) {
        self.max_branches_per_exec = max;
    }

    /// Returns the active backend.
    pub fn backend(&self) -> GrammarBackend {
        self.backend
    }

    /// Commits a completed execution's branch trace (buffered mode) as a new
    /// document in the shared grammar and writes it to the trace log if enabled.
    pub fn commit_trace(&mut self, trace: &[u32]) -> ExecDelta {
        let slice = match self.max_branches_per_exec {
            Some(limit) if trace.len() > limit => &trace[..limit],
            _ => trace,
        };

        let exec_id = self.next_exec_id;
        self.next_exec_id += 1;
        self.recorded_executions += 1;

        if let Some(writer) = self.log_writer.as_mut() {
            let _ = writer.write_execution(exec_id, slice);
        }

        match &mut self.store {
            GrammarStore::Standard(docs) => {
                docs.extend_document_from_slice(exec_id, slice);
            }
            GrammarStore::Rle(docs) => {
                docs.extend_document_from_slice(exec_id, slice);
            }
            GrammarStore::LogOnly {
                total_input,
                num_docs,
            } => {
                *total_input += slice.len();
                *num_docs += 1;
            }
        }

        self.finalize_delta(exec_id, slice.len())
    }

    /// Starts a new execution in fully incremental mode (zero raw trace buffering).
    ///
    /// Subsequent calls to [`push_branch_incremental`](Self::push_branch_incremental)
    /// push directly into the shared Sequitur grammar under the returned `exec_id`.
    pub fn begin_incremental_exec(&mut self) -> u64 {
        let exec_id = self.next_exec_id;
        self.next_exec_id += 1;
        self.recorded_executions += 1;
        self.active_incremental = Some(ActiveIncrementalExec {
            exec_id,
            branches: 0,
        });
        exec_id
    }

    /// Immediately pushes a single taken branch into the active incremental
    /// execution's Sequitur document without buffering raw traces in memory.
    #[inline]
    pub fn push_branch_incremental(&mut self, branch_id: u32) {
        let Some(active) = self.active_incremental.as_mut() else {
            return;
        };
        if let Some(limit) = self.max_branches_per_exec {
            if active.branches >= limit {
                return;
            }
        }

        let exec_id = active.exec_id;
        active.branches += 1;

        match &mut self.store {
            GrammarStore::Standard(docs) => {
                docs.push_to_document(exec_id, branch_id);
            }
            GrammarStore::Rle(docs) => {
                docs.push_to_document(exec_id, branch_id);
            }
            GrammarStore::LogOnly { total_input, .. } => {
                *total_input += 1;
            }
        }
    }

    /// Finishes the active incremental execution, optionally streaming the
    /// compressed document directly out to the `.sqtr` trace log without
    /// allocating an intermediate `Vec<u32>`.
    pub fn end_incremental_exec(&mut self) -> Option<ExecDelta> {
        let active = self.active_incremental.take()?;
        let exec_id = active.exec_id;
        let branches = active.branches;

        match &mut self.store {
            GrammarStore::Standard(docs) => docs.flush(),
            GrammarStore::Rle(_) => {}
            GrammarStore::LogOnly { num_docs, .. } => {
                *num_docs += 1;
            }
        }

        if let Some(writer) = self.log_writer.as_mut() {
            match &self.store {
                GrammarStore::Standard(docs) => {
                    if let Some(iter) = docs.iter_document(&exec_id) {
                        let _ = writer.write_execution_with_len(exec_id, branches, iter.copied());
                    } else {
                        let _ = writer.write_execution(exec_id, &[]);
                    }
                }
                GrammarStore::Rle(docs) => {
                    if let Some(iter) = docs.iter_document(&exec_id) {
                        let _ = writer.write_execution_with_len(exec_id, branches, iter.copied());
                    } else {
                        let _ = writer.write_execution(exec_id, &[]);
                    }
                }
                GrammarStore::LogOnly { .. } => {
                    // LogOnly does not retain raw branches in incremental mode.
                }
            }
        }

        Some(self.finalize_delta(exec_id, branches))
    }

    fn finalize_delta(&mut self, exec_id: u64, branches: usize) -> ExecDelta {
        if !self.record_deltas {
            return ExecDelta {
                exec_id,
                branches,
                total_input_branches: 0,
                total_grammar_units: 0,
                delta_grammar_units: 0,
                num_rules: 0,
            };
        }

        let s = self.stats();
        let delta_units = s.total_grammar_units as isize - self.prev_grammar_units as isize;
        self.prev_grammar_units = s.total_grammar_units;

        let delta = ExecDelta {
            exec_id,
            branches,
            total_input_branches: s.total_branches,
            total_grammar_units: s.total_grammar_units,
            delta_grammar_units: delta_units,
            num_rules: s.num_rules,
        };

        self.deltas.push(delta);
        delta
    }

    /// Returns overall compression statistics across all committed executions.
    pub fn stats(&self) -> RecorderStats {
        match &self.store {
            GrammarStore::Standard(docs) => {
                let s = docs.overall_stats();
                RecorderStats {
                    backend: self.backend,
                    num_executions: self.seeded_executions + self.recorded_executions,
                    total_branches: s.total_input_length,
                    total_grammar_units: s.total_grammar_symbols,
                    num_rules: s.num_rules,
                    compression_ratio_pct: s.compression_ratio(),
                    seeded_executions: self.seeded_executions,
                    seeded_branches: self.seeded_branches,
                    seeded_grammar_units: self.seeded_grammar_units,
                    seeded_rules: self.seeded_rules,
                }
            }
            GrammarStore::Rle(docs) => {
                let s = docs.overall_stats();
                RecorderStats {
                    backend: self.backend,
                    num_executions: self.next_exec_id as usize,
                    total_branches: s.total_input_length,
                    total_grammar_units: s.total_grammar_nodes,
                    num_rules: s.num_rules,
                    compression_ratio_pct: s.compression_ratio(),
                    seeded_executions: 0,
                    seeded_branches: 0,
                    seeded_grammar_units: 0,
                    seeded_rules: 0,
                }
            }
            GrammarStore::LogOnly {
                total_input,
                num_docs,
            } => RecorderStats {
                backend: self.backend,
                num_executions: *num_docs,
                total_branches: *total_input,
                total_grammar_units: *total_input,
                num_rules: 0,
                compression_ratio_pct: if *total_input == 0 { 0.0 } else { 100.0 },
                seeded_executions: 0,
                seeded_branches: 0,
                seeded_grammar_units: 0,
                seeded_rules: 0,
            },
        }
    }

    /// Returns recorded per-execution deltas.
    pub fn deltas(&self) -> &[ExecDelta] {
        &self.deltas
    }

    /// Losslessly reconstructs the exact branch trace for `exec_id` from the
    /// shared Sequitur grammar. Returns `None` for `LogOnly` or unknown IDs.
    pub fn reconstruct_execution(&self, exec_id: u64) -> Option<Vec<u32>> {
        match &self.store {
            GrammarStore::Standard(docs) => {
                if exec_id >= self.next_exec_id {
                    return None;
                }
                match docs.iter_document(&exec_id) {
                    Some(iter) => Some(iter.copied().collect()),
                    None => Some(Vec::new()),
                }
            }
            GrammarStore::Rle(docs) => {
                if exec_id >= self.next_exec_id {
                    return None;
                }
                match docs.iter_document(&exec_id) {
                    Some(iter) => Some(iter.copied().collect()),
                    None => Some(Vec::new()),
                }
            }
            GrammarStore::LogOnly { .. } => None,
        }
    }

    /// Flushes the optional binary trace log file to disk.
    pub fn flush_log(&mut self) -> io::Result<()> {
        if let Some(writer) = self.log_writer.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }
}

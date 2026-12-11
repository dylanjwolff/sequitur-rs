//! Thread-safe in-process trace recorder and incremental ZipTrack race detector.
//!
//! Records memory accesses (`Read`/`Write`) and synchronization primitives
//! (`Acquire`/`Release`/`Fork`/`Join`) from concurrent threads into a shared
//! [`SequiturDocuments<TraceEvent, u64>`] grammar, and runs incremental
//! [`HbZipTrackAnalyzer`] race detection between executions reusing cached rule
//! summaries from the persistent rule-keyed KV store.

use crate::event::{LockId, ThreadId, TraceEvent, VarId};
use crate::hb::{HbAnalysisReport, HbZipTrackAnalyzer};
use crate::lockset::{LockSetAnalysisReport, LockSetZipTrackAnalyzer};
use crate::trace_log::TraceLogWriter;
use ahash::AHashMap;
use sequitur_rs::SequiturDocuments;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Configuration for the in-process ZipTrack recorder.
#[derive(Debug, Clone)]
pub struct RecorderConfig {
    /// If true, push each event directly into `SequiturDocuments` as it arrives
    /// instead of buffering per execution and ingesting with FastLanes slice matching.
    pub incremental_ingest: bool,
    /// Right-shift applied to data addresses before interning (`0` = exact byte address,
    /// `2` = 4-byte word granularity). Default `0` for zero false aliasing.
    pub addr_shift: u32,
    /// Run ZipTrack Happens-Before race detection between executions. Default `true`.
    pub run_hb_detection: bool,
    /// Also run ZipTrack LockSet violation detection between executions. Default `false`.
    pub run_lockset_detection: bool,
    /// Optional path to write raw `.zqtr` binary execution trace log.
    pub trace_log_path: Option<PathBuf>,
    /// Optional path to write key=value summary statistics on finish.
    pub stats_out_path: Option<PathBuf>,
    /// Optional cap on events recorded per execution (`0` = unlimited).
    pub max_events_per_exec: usize,
    /// Print per-execution lines in stats output (can be disabled for long fuzz runs).
    pub record_per_exec_stats: bool,
}

impl Default for RecorderConfig {
    fn default() -> Self {
        Self {
            incremental_ingest: false,
            addr_shift: 0,
            run_hb_detection: true,
            run_lockset_detection: false,
            trace_log_path: None,
            stats_out_path: None,
            max_events_per_exec: 0,
            record_per_exec_stats: true,
        }
    }
}

impl RecorderConfig {
    /// Parses configuration from `ZIPTRACK_*` environment variables.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("ZIPTRACK_INCREMENTAL") {
            cfg.incremental_ingest = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("ZIPTRACK_ADDR_SHIFT") {
            if let Ok(s) = v.parse::<u32>() {
                cfg.addr_shift = s.min(12);
            }
        }
        if let Ok(v) = std::env::var("ZIPTRACK_HB") {
            cfg.run_hb_detection = !(v == "0" || v.eq_ignore_ascii_case("false"));
        }
        if let Ok(v) = std::env::var("ZIPTRACK_LOCKSET") {
            cfg.run_lockset_detection = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("ZIPTRACK_TRACE_LOG") {
            if !v.is_empty() {
                cfg.trace_log_path = Some(PathBuf::from(v));
            }
        }
        if let Ok(v) = std::env::var("ZIPTRACK_STATS_OUT") {
            if !v.is_empty() {
                cfg.stats_out_path = Some(PathBuf::from(v));
            }
        }
        if let Ok(v) = std::env::var("ZIPTRACK_MAX_EVENTS") {
            if let Ok(m) = v.parse::<usize>() {
                cfg.max_events_per_exec = m;
            }
        }
        if let Ok(v) = std::env::var("ZIPTRACK_RECORD_EXECS") {
            cfg.record_per_exec_stats = !(v == "0" || v.eq_ignore_ascii_case("false"));
        }
        cfg
    }
}

/// Summary metrics for one completed execution.
#[derive(Debug, Clone)]
pub struct ExecRecord {
    pub exec_id: u64,
    pub events: usize,
    pub doc_symbols: usize,
    pub total_rules: usize,
    pub hb_has_race: bool,
    pub hb_raced_vars: usize,
    pub hb_cache_hits: usize,
    pub hb_cache_misses: usize,
    pub lockset_violations: usize,
}

/// Shared multi-execution ZipTrack recorder state (guarded by an external mutex).
pub struct ZipTrackRecorder {
    config: RecorderConfig,
    docs: SequiturDocuments<TraceEvent, u64>,
    hb_analyzer: HbZipTrackAnalyzer,
    ls_analyzer: LockSetZipTrackAnalyzer,
    var_intern: AHashMap<u64, VarId>,
    lock_intern: AHashMap<u64, LockId>,
    os_tid_map: AHashMap<u64, ThreadId>,
    next_child_tid: ThreadId,
    active_children: usize,
    recording: bool,
    current_exec_id: u64,
    current_exec_events: usize,
    exec_buf: Vec<TraceEvent>,
    log_writer: Option<TraceLogWriter>,
    exec_records: Vec<ExecRecord>,
    total_executions: usize,
    total_races_detected: usize,
    total_compress_time: Duration,
    total_hb_time: Duration,
    finished: bool,
}

impl ZipTrackRecorder {
    pub fn new(config: RecorderConfig) -> Self {
        let log_writer = config.trace_log_path.as_ref().and_then(|p| {
            TraceLogWriter::create(p)
                .map_err(|e| eprintln!("[ziptrack] failed to open trace log {}: {e}", p.display()))
                .ok()
        });
        Self {
            config,
            docs: SequiturDocuments::new(),
            hb_analyzer: HbZipTrackAnalyzer::new(),
            ls_analyzer: LockSetZipTrackAnalyzer::new(),
            var_intern: AHashMap::default(),
            lock_intern: AHashMap::default(),
            os_tid_map: AHashMap::default(),
            next_child_tid: 1,
            active_children: 0,
            recording: false,
            current_exec_id: 0,
            current_exec_events: 0,
            exec_buf: Vec::with_capacity(4096),
            log_writer,
            exec_records: Vec::new(),
            total_executions: 0,
            total_races_detected: 0,
            total_compress_time: Duration::ZERO,
            total_hb_time: Duration::ZERO,
            finished: false,
        }
    }

    #[inline]
    fn intern_var(&mut self, addr: u64) -> VarId {
        let key = addr >> self.config.addr_shift;
        let next = self.var_intern.len() as VarId;
        *self.var_intern.entry(key).or_insert(next)
    }

    #[inline]
    fn intern_lock(&mut self, addr: u64) -> LockId {
        let next = self.lock_intern.len() as LockId;
        *self.lock_intern.entry(addr).or_insert(next)
    }

    #[inline]
    fn push_event(&mut self, ev: TraceEvent) {
        if !self.recording {
            return;
        }
        if self.config.max_events_per_exec > 0
            && self.current_exec_events >= self.config.max_events_per_exec
        {
            return;
        }
        self.current_exec_events += 1;
        if self.config.incremental_ingest {
            self.docs.push_to_document(self.current_exec_id, ev);
            if self.log_writer.is_some() {
                self.exec_buf.push(ev);
            }
        } else {
            self.exec_buf.push(ev);
        }
    }

    /// Starts recording a new fuzzing execution.
    pub fn begin_exec(&mut self) {
        self.exec_buf.clear();
        self.current_exec_events = 0;
        // Reset dense logical child ThreadIds whenever no background worker threads
        // survived from the previous execution, maximizing cross-execution rule reuse.
        if self.active_children == 0 {
            self.next_child_tid = 1;
            self.os_tid_map.clear();
        }
        self.recording = true;
    }

    /// Allocates a logical child `ThreadId` and records `Fork(parent, child)`.
    pub fn on_fork_begin(&mut self, parent_tid: ThreadId) -> ThreadId {
        let child_tid = self.next_child_tid;
        self.next_child_tid = self.next_child_tid.saturating_add(1).max(1);
        self.active_children += 1;
        self.push_event(TraceEvent::fork(parent_tid, child_tid));
        child_tid
    }

    pub fn on_fork_register(&mut self, os_tid: u64, child_tid: ThreadId) {
        self.os_tid_map.insert(os_tid, child_tid);
    }

    pub fn on_fork_failed(&mut self, _child_tid: ThreadId) {
        self.active_children = self.active_children.saturating_sub(1);
    }

    pub fn on_thread_exit(&mut self, _tid: ThreadId) {
        self.active_children = self.active_children.saturating_sub(1);
    }

    pub fn on_join(&mut self, parent_tid: ThreadId, os_tid: u64) {
        if let Some(child_tid) = self.os_tid_map.remove(&os_tid) {
            self.push_event(TraceEvent::join(parent_tid, child_tid));
        }
    }

    #[inline]
    pub fn record_read(&mut self, tid: ThreadId, addr: u64) {
        if !self.recording {
            return;
        }
        let var = self.intern_var(addr);
        self.push_event(TraceEvent::read(tid, var));
    }

    #[inline]
    pub fn record_write(&mut self, tid: ThreadId, addr: u64) {
        if !self.recording {
            return;
        }
        let var = self.intern_var(addr);
        self.push_event(TraceEvent::write(tid, var));
    }

    #[inline]
    pub fn record_acquire(&mut self, tid: ThreadId, lock_addr: u64) {
        if !self.recording {
            return;
        }
        let lock = self.intern_lock(lock_addr);
        self.push_event(TraceEvent::acquire(tid, lock));
    }

    #[inline]
    pub fn record_release(&mut self, tid: ThreadId, lock_addr: u64) {
        if !self.recording {
            return;
        }
        let lock = self.intern_lock(lock_addr);
        self.push_event(TraceEvent::release(tid, lock));
    }

    /// Finishes the current execution, ingests its trace into `SequiturDocuments`,
    /// writes the optional `.zqtr` log record, and runs incremental ZipTrack race
    /// detection over the compressed document between executions.
    pub fn end_exec(
        &mut self,
    ) -> Option<(Option<HbAnalysisReport>, Option<LockSetAnalysisReport>)> {
        if !self.recording {
            return None;
        }
        self.recording = false;
        let exec_id = self.current_exec_id;
        self.current_exec_id += 1;
        self.total_executions += 1;

        if let Some(ref mut w) = self.log_writer {
            let _ = w.write_execution(exec_id, &self.exec_buf);
        }

        let t_comp = Instant::now();
        if self.config.incremental_ingest {
            self.docs.flush();
        } else {
            self.docs
                .extend_document_from_slice(exec_id, &self.exec_buf);
        }
        self.total_compress_time += t_comp.elapsed();

        let hb_rep = if self.config.run_hb_detection {
            let t_hb = Instant::now();
            let rep = self.hb_analyzer.analyze_document(&self.docs, &exec_id);
            self.total_hb_time += t_hb.elapsed();
            rep
        } else {
            None
        };

        let ls_rep = if self.config.run_lockset_detection {
            self.ls_analyzer.analyze_document(&self.docs, &exec_id)
        } else {
            None
        };

        if let Some(ref r) = hb_rep {
            if r.has_race {
                self.total_races_detected += 1;
            }
        }

        if self.config.record_per_exec_stats {
            let doc_syms = self
                .docs
                .document_stats(&exec_id)
                .map_or(0, |s| s.document_symbols);
            self.exec_records.push(ExecRecord {
                exec_id,
                events: self.current_exec_events,
                doc_symbols: doc_syms,
                total_rules: self.docs.rules().len(),
                hb_has_race: hb_rep.as_ref().is_some_and(|r| r.has_race),
                hb_raced_vars: hb_rep.as_ref().map_or(0, |r| r.raced_vars.len()),
                hb_cache_hits: hb_rep.as_ref().map_or(0, |r| r.rule_cache_hits),
                hb_cache_misses: hb_rep.as_ref().map_or(0, |r| r.rule_cache_misses),
                lockset_violations: ls_rep.as_ref().map_or(0, |r| r.violated_vars.len()),
            });
        }

        Some((hb_rep, ls_rep))
    }

    /// Flushes logs and writes summary statistics if configured.
    pub fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.docs.flush();
        if let Some(ref mut w) = self.log_writer {
            let _ = w.flush();
        }
        if let Some(ref path) = self.config.stats_out_path {
            if let Ok(mut f) = File::create(path) {
                let overall = self.docs.overall_stats();
                let astats = self.hb_analyzer.stats();
                let _ = writeln!(f, "executions={}", self.total_executions);
                let _ = writeln!(f, "total_events={}", overall.total_input_length);
                let _ = writeln!(f, "grammar_symbols={}", overall.total_grammar_symbols);
                let _ = writeln!(f, "rules={}", overall.num_rules);
                let _ = writeln!(f, "unique_vars={}", self.var_intern.len());
                let _ = writeln!(f, "unique_locks={}", self.lock_intern.len());
                let _ = writeln!(
                    f,
                    "compression_ratio_pct={:.4}",
                    overall.compression_ratio()
                );
                let _ = writeln!(f, "races_detected={}", self.total_races_detected);
                let _ = writeln!(f, "rule_cache_hits={}", astats.total_rule_cache_hits);
                let _ = writeln!(f, "rule_cache_misses={}", astats.total_rule_cache_misses);
                let _ = writeln!(
                    f,
                    "cache_hit_rate_pct={:.4}",
                    astats.overall_cache_hit_rate_pct()
                );
                let _ = writeln!(f, "store_entries={}", astats.current_store_entries);
                let _ = writeln!(
                    f,
                    "compress_ms={:.3}",
                    self.total_compress_time.as_secs_f64() * 1000.0
                );
                let _ = writeln!(
                    f,
                    "hb_analysis_ms={:.3}",
                    self.total_hb_time.as_secs_f64() * 1000.0
                );
                for rec in &self.exec_records {
                    let _ = writeln!(
                        f,
                        "exec={} events={} doc_syms={} rules={} race={} raced_vars={} hits={} misses={} ls_viol={}",
                        rec.exec_id,
                        rec.events,
                        rec.doc_symbols,
                        rec.total_rules,
                        u8::from(rec.hb_has_race),
                        rec.hb_raced_vars,
                        rec.hb_cache_hits,
                        rec.hb_cache_misses,
                        rec.lockset_violations,
                    );
                }
            }
        }
    }

    pub fn docs(&self) -> &SequiturDocuments<TraceEvent, u64> {
        &self.docs
    }

    pub fn hb_analyzer(&self) -> &HbZipTrackAnalyzer {
        &self.hb_analyzer
    }
}

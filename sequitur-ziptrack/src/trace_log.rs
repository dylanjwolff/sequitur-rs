//! Compact binary trace log format (`.zqtr`) for multi-threaded execution
//! traces and offline ZipTrack vs. FastTrack evaluation.
//!
//! File layout:
//! - Header: 8-byte magic `b"ZQTR\0\0\0\x01"`
//! - Repeated execution records:
//!   - `exec_id: u64` (little-endian)
//!   - `len: u32` (little-endian, number of `TraceEvent`s)
//!   - `len` packed `u64` `TraceEvent`s (little-endian)

use crate::event::{EventOp, TraceEvent};
use crate::hb::HbZipTrackAnalyzer;
use crate::oracle::detect_hb_races_fasttrack;
use ahash::AHashSet;
use sequitur_rs::SequiturDocuments;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const MAGIC: &[u8; 8] = b"ZQTR\0\0\0\x01";

/// One recorded multi-threaded execution trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedExecution {
    pub exec_id: u64,
    pub events: Vec<TraceEvent>,
}

/// Streaming writer for `.zqtr` multi-threaded trace logs.
pub struct TraceLogWriter {
    writer: BufWriter<File>,
}

impl TraceLogWriter {
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        writer.write_all(MAGIC)?;
        Ok(Self { writer })
    }

    pub fn write_execution(&mut self, exec_id: u64, events: &[TraceEvent]) -> io::Result<()> {
        let len = u32::try_from(events.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "execution trace exceeds u32::MAX events",
            )
        })?;
        self.writer.write_all(&exec_id.to_le_bytes())?;
        self.writer.write_all(&len.to_le_bytes())?;
        for &ev in events {
            self.writer.write_all(&ev.to_raw().to_le_bytes())?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Reader for `.zqtr` multi-threaded trace logs.
pub struct TraceLogReader {
    reader: BufReader<File>,
}

impl TraceLogReader {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let mut magic = [0u8; 8];
        reader.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ZQTR trace log magic header",
            ));
        }
        Ok(Self { reader })
    }

    pub fn read_next(&mut self) -> io::Result<Option<RecordedExecution>> {
        let mut hdr = [0u8; 12];
        let first_byte = self.reader.read(&mut hdr[..1])?;
        if first_byte == 0 {
            return Ok(None);
        }
        self.reader.read_exact(&mut hdr[1..])?;
        let exec_id = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;

        let mut raw_buf = vec![0u8; len * 8];
        self.reader.read_exact(&mut raw_buf)?;
        let mut events = Vec::with_capacity(len);
        for chunk in raw_buf.chunks_exact(8) {
            let raw = u64::from_le_bytes(chunk.try_into().unwrap());
            let ev = TraceEvent::from_raw(raw).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid TraceEvent tag in log")
            })?;
            events.push(ev);
        }
        Ok(Some(RecordedExecution { exec_id, events }))
    }

    pub fn read_all(&mut self) -> io::Result<Vec<RecordedExecution>> {
        let mut out = Vec::new();
        while let Some(rec) = self.read_next()? {
            out.push(rec);
        }
        Ok(out)
    }
}

/// Empirical trace profile extracted from a `.zqtr` multi-threaded trace corpus.
#[derive(Debug, Clone)]
pub struct TraceCorpusProfile {
    pub num_executions: usize,
    pub total_events: usize,
    pub min_events: usize,
    pub max_events: usize,
    pub unique_events: usize,
    pub unique_threads: usize,
    pub unique_locks: usize,
    pub unique_vars: usize,
    pub op_counts: [usize; 6],
    pub avg_thread_burst_len: f64,
}

/// Computes empirical statistics over a collection of recorded executions.
pub fn profile_trace_corpus(execs: &[RecordedExecution]) -> TraceCorpusProfile {
    let mut total_events = 0usize;
    let mut min_events = usize::MAX;
    let mut max_events = 0usize;
    let mut unique_events = AHashSet::default();
    let mut unique_threads = AHashSet::default();
    let mut unique_locks = AHashSet::default();
    let mut unique_vars = AHashSet::default();
    let mut op_counts = [0usize; 6];
    let mut total_bursts = 0usize;

    for rec in execs {
        let n = rec.events.len();
        total_events += n;
        min_events = min_events.min(n);
        max_events = max_events.max(n);
        let mut prev_tid = None;
        for &ev in &rec.events {
            unique_events.insert(ev);
            let t = ev.tid();
            unique_threads.insert(t);
            if prev_tid != Some(t) {
                total_bursts += 1;
                prev_tid = Some(t);
            }
            let op = ev.op();
            op_counts[op as usize] += 1;
            match op {
                EventOp::Read | EventOp::Write => {
                    unique_vars.insert(ev.target());
                }
                EventOp::Acquire | EventOp::Release => {
                    unique_locks.insert(ev.target());
                }
                EventOp::Fork | EventOp::Join => {
                    unique_threads.insert(ev.child_tid());
                }
            }
        }
    }

    if execs.is_empty() {
        min_events = 0;
    }

    let avg_thread_burst_len = if total_bursts == 0 {
        0.0
    } else {
        total_events as f64 / total_bursts as f64
    };

    TraceCorpusProfile {
        num_executions: execs.len(),
        total_events,
        min_events,
        max_events,
        unique_events: unique_events.len(),
        unique_threads: unique_threads.len(),
        unique_locks: unique_locks.len(),
        unique_vars: unique_vars.len(),
        op_counts,
        avg_thread_burst_len,
    }
}

/// Comparative offline evaluation report comparing uncompressed FastTrack vs.
/// compressed ZipTrack (cold vs. cross-execution rule KV store).
#[derive(Debug, Clone)]
pub struct OfflineEvalReport {
    pub profile: TraceCorpusProfile,
    pub grammar_symbols: usize,
    pub num_rules: usize,
    pub compression_ratio_pct: f64,
    pub compress_time: Duration,
    pub fasttrack_time: Duration,
    pub ziptrack_cached_time: Duration,
    pub ziptrack_cold_time: Duration,
    pub races_detected: usize,
    pub exact_match_with_fasttrack: bool,
    pub total_rule_cache_hits: usize,
    pub total_rule_cache_misses: usize,
    pub cache_hit_rate_pct: f64,
    pub speedup_vs_fasttrack: f64,
    pub speedup_vs_cold_ziptrack: f64,
}

/// Evaluates compression and race-detection performance on a recorded multi-threaded
/// trace corpus, verifying exact equivalence between compressed ZipTrack and
/// uncompressed FastTrack on every execution.
pub fn evaluate_trace_corpus(execs: &[RecordedExecution]) -> OfflineEvalReport {
    let profile = profile_trace_corpus(execs);

    // 1. Compress all executions into shared SequiturDocuments + analyze incrementally
    //    between executions using a single persistent rule-keyed KV store.
    let mut docs = SequiturDocuments::<TraceEvent, u64>::new();
    let mut cached_analyzer = HbZipTrackAnalyzer::new();
    let mut compress_time = Duration::ZERO;
    let mut ziptrack_cached_time = Duration::ZERO;
    let mut cached_results = Vec::with_capacity(execs.len());

    for rec in execs {
        let t0 = Instant::now();
        docs.extend_document_from_slice(rec.exec_id, &rec.events);
        compress_time += t0.elapsed();

        let t1 = Instant::now();
        let rep = cached_analyzer
            .analyze_document(&docs, &rec.exec_id)
            .unwrap();
        ziptrack_cached_time += t1.elapsed();
        cached_results.push(rep.raced_vars);
    }

    let overall = docs.overall_stats();
    let astats = cached_analyzer.stats();

    // 2. Uncompressed FastTrack oracle across all executions.
    let t_ft = Instant::now();
    let mut ft_results = Vec::with_capacity(execs.len());
    for rec in execs {
        let r = detect_hb_races_fasttrack(&rec.events);
        ft_results.push(r.raced_vars);
    }
    let fasttrack_time = t_ft.elapsed();

    // 3. Cold ZipTrack (fresh KV store per execution, no cross-execution sharing).
    let t_cold = Instant::now();
    for rec in execs {
        let mut cold = HbZipTrackAnalyzer::new();
        let _ = cold.analyze_document(&docs, &rec.exec_id).unwrap();
    }
    let ziptrack_cold_time = t_cold.elapsed();

    let exact_match = cached_results == ft_results;
    let races_detected = cached_results.iter().filter(|v| !v.is_empty()).count();

    let speedup_vs_fasttrack = if ziptrack_cached_time.as_nanos() > 0 {
        fasttrack_time.as_secs_f64() / ziptrack_cached_time.as_secs_f64()
    } else {
        0.0
    };
    let speedup_vs_cold = if ziptrack_cached_time.as_nanos() > 0 {
        ziptrack_cold_time.as_secs_f64() / ziptrack_cached_time.as_secs_f64()
    } else {
        0.0
    };

    OfflineEvalReport {
        profile,
        grammar_symbols: overall.total_grammar_symbols,
        num_rules: overall.num_rules,
        compression_ratio_pct: overall.compression_ratio(),
        compress_time,
        fasttrack_time,
        ziptrack_cached_time,
        ziptrack_cold_time,
        races_detected,
        exact_match_with_fasttrack: exact_match,
        total_rule_cache_hits: astats.total_rule_cache_hits,
        total_rule_cache_misses: astats.total_rule_cache_misses,
        cache_hit_rate_pct: astats.overall_cache_hit_rate_pct(),
        speedup_vs_fasttrack,
        speedup_vs_cold_ziptrack: speedup_vs_cold,
    }
}

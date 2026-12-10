//! Binary trace log format (`SQTR`) for debugging and offline Criterion benchmarks.
//!
//! File layout (all integers little-endian):
//! - Header: 4-byte magic `b"SQTR"` + `u32` format version (`1`).
//! - Sequence of execution records until EOF:
//!   - `exec_id: u64`
//!   - `len: u32`
//!   - `branches: [u32; len]`

use sequitur_rs::{Repair, RepairDocuments, SequiturDocuments, SequiturDocumentsRle};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const MAGIC: &[u8; 4] = b"SQTR";
const VERSION: u32 = 1;

const GRAMMAR_MAGIC: &[u8; 4] = b"SQGR";
const GRAMMAR_VERSION: u32 = 1;

/// Separator symbol used when concatenating traces for batch `Repair` compression.
/// Valid branch IDs emitted by `SequiturBranchPass` are always `>= 2`, so `0`
/// cannot collide with real branch IDs.
pub const REPAIR_TRACE_SEPARATOR: u32 = 0;

/// A single fuzzing execution's branch trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceExecution {
    /// Monotonic execution identifier.
    pub exec_id: u64,
    /// Sequence of taken branch IDs recorded during this execution.
    pub branches: Vec<u32>,
}

/// Streaming writer for binary `.sqtr` trace logs.
pub struct TraceLogWriter {
    writer: BufWriter<File>,
    executions_written: u64,
    branches_written: u64,
}

impl TraceLogWriter {
    /// Creates a new trace log file and writes the `SQTR` header.
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        writer.write_all(MAGIC)?;
        writer.write_all(&VERSION.to_le_bytes())?;
        Ok(Self {
            writer,
            executions_written: 0,
            branches_written: 0,
        })
    }

    /// Appends one execution's branch trace to the log.
    pub fn write_execution(&mut self, exec_id: u64, branches: &[u32]) -> io::Result<()> {
        self.write_execution_with_len(exec_id, branches.len(), branches.iter().copied())
    }

    /// Streams an execution's branch trace of known length `len` directly from
    /// an iterator without allocating an intermediate `Vec<u32>`.
    pub fn write_execution_with_len<I: IntoIterator<Item = u32>>(
        &mut self,
        exec_id: u64,
        len: usize,
        branches: I,
    ) -> io::Result<()> {
        let len_u32 = u32::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "trace exceeds u32::MAX"))?;
        self.writer.write_all(&exec_id.to_le_bytes())?;
        self.writer.write_all(&len_u32.to_le_bytes())?;
        let mut count = 0usize;
        for b in branches {
            self.writer.write_all(&b.to_le_bytes())?;
            count += 1;
        }
        debug_assert_eq!(count, len, "iterator length did not match declared len");
        self.executions_written += 1;
        self.branches_written += count as u64;
        Ok(())
    }

    /// Flushes all buffered data to disk.
    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }

    /// Returns the number of executions written so far.
    pub fn executions_written(&self) -> u64 {
        self.executions_written
    }

    /// Returns the total number of branch events written so far.
    pub fn branches_written(&self) -> u64 {
        self.branches_written
    }
}

/// Streaming reader for binary `.sqtr` trace logs.
pub struct TraceLogReader {
    reader: BufReader<File>,
}

impl TraceLogReader {
    /// Opens an existing `.sqtr` trace log and validates its header.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let mut header = [0u8; 8];
        reader.read_exact(&mut header)?;
        if &header[0..4] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SQTR trace log magic",
            ));
        }
        let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        if version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SQTR version {version}"),
            ));
        }
        Ok(Self { reader })
    }

    /// Reads the next execution record, returning `Ok(None)` at clean EOF.
    pub fn read_next(&mut self) -> io::Result<Option<TraceExecution>> {
        let mut id_bytes = [0u8; 8];
        match self.reader.read_exact(&mut id_bytes) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let exec_id = u64::from_le_bytes(id_bytes);

        let mut len_bytes = [0u8; 4];
        self.reader.read_exact(&mut len_bytes)?;
        let len = u32::from_le_bytes(len_bytes) as usize;

        let mut raw = vec![0u8; len * 4];
        self.reader.read_exact(&mut raw)?;

        let mut branches = Vec::with_capacity(len);
        for &chunk in raw.as_chunks::<4>().0 {
            branches.push(u32::from_le_bytes(chunk));
        }

        Ok(Some(TraceExecution { exec_id, branches }))
    }

    /// Reads all remaining execution records into a `Vec`.
    pub fn read_all(mut self) -> io::Result<Vec<TraceExecution>> {
        let mut traces = Vec::new();
        while let Some(exec) = self.read_next()? {
            traces.push(exec);
        }
        Ok(traces)
    }
}

/// Summary of offline compression results for a single algorithm.
#[derive(Debug, Clone)]
pub struct AlgorithmSummary {
    pub name: &'static str,
    pub total_input_branches: usize,
    pub compressed_units: usize,
    pub num_rules: usize,
    pub compression_ratio_pct: f64,
    pub elapsed: Duration,
    pub verified_roundtrip: bool,
}

/// Comparison report produced by [`compress_traces_offline`].
#[derive(Debug, Clone)]
pub struct OfflineCompressionReport {
    pub num_executions: usize,
    pub total_branches: usize,
    pub sequitur_docs: AlgorithmSummary,
    pub sequitur_docs_rle: AlgorithmSummary,
    pub repair_concat: AlgorithmSummary,
}

/// Compresses a slice of execution traces offline with `SequiturDocuments`,
/// `SequiturDocumentsRle`, and `Repair`, optionally verifying lossless roundtrip.
pub fn compress_traces_offline(
    traces: &[TraceExecution],
    verify: bool,
) -> OfflineCompressionReport {
    let total_branches: usize = traces.iter().map(|t| t.branches.len()).sum();

    // 1. Standard SequiturDocuments
    let start = Instant::now();
    let mut std_docs = SequiturDocuments::<u32, u64>::new();
    for exec in traces {
        std_docs.extend_document_from_slice(exec.exec_id, &exec.branches);
    }
    let std_elapsed = start.elapsed();
    let std_stats = std_docs.overall_stats();
    let std_ok = if verify {
        traces.iter().all(|exec| {
            let Some(iter) = std_docs.iter_document(&exec.exec_id) else {
                return exec.branches.is_empty();
            };
            iter.copied().eq(exec.branches.iter().copied())
        })
    } else {
        false
    };

    // 2. RLE SequiturDocumentsRle
    let start = Instant::now();
    let mut rle_docs = SequiturDocumentsRle::<u32, u64>::new();
    for exec in traces {
        rle_docs.extend_document(exec.exec_id, exec.branches.iter().copied());
    }
    let rle_elapsed = start.elapsed();
    let rle_stats = rle_docs.overall_stats();
    let rle_ok = if verify {
        traces.iter().all(|exec| {
            let Some(iter) = rle_docs.iter_document(&exec.exec_id) else {
                return exec.branches.is_empty();
            };
            iter.copied().eq(exec.branches.iter().copied())
        })
    } else {
        false
    };

    // 3. Batch RePair over concatenated traces separated by REPAIR_TRACE_SEPARATOR
    let start = Instant::now();
    let mut repair = Repair::<u32>::new();
    for (idx, exec) in traces.iter().enumerate() {
        if idx > 0 {
            repair.push(REPAIR_TRACE_SEPARATOR);
        }
        repair.extend(exec.branches.iter().copied());
    }
    repair.compress();
    let repair_elapsed = start.elapsed();
    let repair_stats = repair.stats();
    let repair_ok = if verify {
        let mut expected = Vec::with_capacity(total_branches + traces.len());
        for (idx, exec) in traces.iter().enumerate() {
            if idx > 0 {
                expected.push(REPAIR_TRACE_SEPARATOR);
            }
            expected.extend_from_slice(&exec.branches);
        }
        repair.iter().copied().eq(expected)
    } else {
        false
    };

    OfflineCompressionReport {
        num_executions: traces.len(),
        total_branches,
        sequitur_docs: AlgorithmSummary {
            name: "SequiturDocuments",
            total_input_branches: std_stats.total_input_length,
            compressed_units: std_stats.total_grammar_symbols,
            num_rules: std_stats.num_rules,
            compression_ratio_pct: std_stats.compression_ratio(),
            elapsed: std_elapsed,
            verified_roundtrip: std_ok,
        },
        sequitur_docs_rle: AlgorithmSummary {
            name: "SequiturDocumentsRle",
            total_input_branches: rle_stats.total_input_length,
            compressed_units: rle_stats.total_grammar_nodes,
            num_rules: rle_stats.num_rules,
            compression_ratio_pct: rle_stats.compression_ratio(),
            elapsed: rle_elapsed,
            verified_roundtrip: rle_ok,
        },
        repair_concat: AlgorithmSummary {
            name: "Repair (concat)",
            total_input_branches: repair_stats.input_length,
            compressed_units: repair_stats.grammar_symbols,
            num_rules: repair_stats.num_rules,
            compression_ratio_pct: repair_stats.compression_ratio(),
            elapsed: repair_elapsed,
            verified_roundtrip: repair_ok,
        },
    }
}

/// Builds an offline multi-document RePair grammar from a slice of corpus traces.
pub fn build_repair_grammar_from_traces(traces: &[TraceExecution]) -> RepairDocuments<u32, u64> {
    let mut rdocs = RepairDocuments::<u32, u64>::new();
    for (idx, exec) in traces.iter().enumerate() {
        rdocs.extend_document_from_slice(idx as u64, &exec.branches);
    }
    rdocs.compress();
    rdocs
}

/// Saves a compressed [`RepairDocuments<u32, u64>`] grammar to a compact binary
/// `.sqgr` file (`SQGR` v1) for fast loading at fuzzer startup.
pub fn save_repair_grammar(
    path: impl AsRef<Path>,
    repair_docs: &RepairDocuments<u32, u64>,
) -> io::Result<()> {
    let file = File::create(path)?;
    let mut w = BufWriter::new(file);
    w.write_all(GRAMMAR_MAGIC)?;
    w.write_all(&GRAMMAR_VERSION.to_le_bytes())?;

    let terms = repair_docs.terminals();
    let terms_len = u32::try_from(terms.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many terminals"))?;
    w.write_all(&terms_len.to_le_bytes())?;
    for &t in terms {
        w.write_all(&t.to_le_bytes())?;
    }

    let rules = repair_docs.rules();
    let rules_len = u32::try_from(rules.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many rules"))?;
    w.write_all(&rules_len.to_le_bytes())?;
    for &(l, r) in rules {
        w.write_all(&l.to_le_bytes())?;
        w.write_all(&r.to_le_bytes())?;
    }

    let docs = repair_docs.documents();
    let docs_len = u32::try_from(docs.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many documents"))?;
    w.write_all(&docs_len.to_le_bytes())?;
    for (doc_id, seq, orig_len) in docs {
        w.write_all(&doc_id.to_le_bytes())?;
        w.write_all(&(*orig_len as u64).to_le_bytes())?;
        let seq_len = u32::try_from(seq.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "document too long"))?;
        w.write_all(&seq_len.to_le_bytes())?;
        for &sym in seq {
            w.write_all(&sym.to_le_bytes())?;
        }
    }

    w.flush()
}

/// Loads a pre-built `.sqgr` binary grammar into a validated [`RepairDocuments<u32, u64>`].
pub fn load_repair_grammar(path: impl AsRef<Path>) -> io::Result<RepairDocuments<u32, u64>> {
    let file = File::open(path)?;
    let mut r = BufReader::new(file);

    let mut header = [0u8; 8];
    r.read_exact(&mut header)?;
    if &header[0..4] != GRAMMAR_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SQGR grammar magic",
        ));
    }
    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if version != GRAMMAR_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported SQGR version {version}"),
        ));
    }

    let read_u32 = |reader: &mut BufReader<File>| -> io::Result<u32> {
        let mut b = [0u8; 4];
        reader.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    };
    let read_u64 = |reader: &mut BufReader<File>| -> io::Result<u64> {
        let mut b = [0u8; 8];
        reader.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    };

    let num_terms = read_u32(&mut r)? as usize;
    let mut raw_terms = vec![0u8; num_terms * 4];
    r.read_exact(&mut raw_terms)?;
    let mut terminals = Vec::with_capacity(num_terms);
    for &chunk in raw_terms.as_chunks::<4>().0 {
        terminals.push(u32::from_le_bytes(chunk));
    }

    let num_rules = read_u32(&mut r)? as usize;
    let mut raw_rules = vec![0u8; num_rules * 8];
    r.read_exact(&mut raw_rules)?;
    let mut rules = Vec::with_capacity(num_rules);
    for &chunk in raw_rules.as_chunks::<8>().0 {
        let l = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let r_sym = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        rules.push((l, r_sym));
    }

    let num_docs = read_u32(&mut r)? as usize;
    let mut documents = Vec::with_capacity(num_docs);
    for _ in 0..num_docs {
        let doc_id = read_u64(&mut r)?;
        let orig_len = read_u64(&mut r)? as usize;
        let seq_len = read_u32(&mut r)? as usize;
        let mut raw_seq = vec![0u8; seq_len * 4];
        r.read_exact(&mut raw_seq)?;
        let mut seq = Vec::with_capacity(seq_len);
        for &chunk in raw_seq.as_chunks::<4>().0 {
            seq.push(u32::from_le_bytes(chunk));
        }
        documents.push((doc_id, seq, orig_len));
    }

    RepairDocuments::from_parts(terminals, rules, documents)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
}

/// Per-strategy metrics for comparing online-only vs. RePair-seeded Sequitur.
#[derive(Debug, Clone)]
pub struct SeededEvalSummary {
    pub name: &'static str,
    pub corpus_units: usize,
    pub corpus_rules: usize,
    pub total_units: usize,
    pub total_rules: usize,
    pub new_rules_during_fuzz: isize,
    pub fuzz_delta_units: isize,
    pub overall_ratio_pct: f64,
    pub fuzz_marginal_ratio_pct: f64,
    pub corpus_elapsed: Duration,
    pub fuzz_elapsed: Duration,
    pub verified_roundtrip: bool,
}

/// Side-by-side comparison report for corpus preprocessing with RePair vs. online-only Sequitur.
#[derive(Debug, Clone)]
pub struct SeededComparisonReport {
    pub corpus_execs: usize,
    pub corpus_branches: usize,
    pub fuzz_execs: usize,
    pub fuzz_branches: usize,
    pub online_only: SeededEvalSummary,
    pub repair_seeded: SeededEvalSummary,
    pub repair_all_offline: SeededEvalSummary,
}

/// Evaluates online-only `SequiturDocuments` vs. RePair-seeded `SequiturDocuments`
/// (plus full offline multi-document RePair as a lower-bound reference) on the
/// exact same `corpus` and `fuzz` trace slices.
pub fn evaluate_seeded_workflow(
    corpus: &[TraceExecution],
    fuzz: &[TraceExecution],
    verify: bool,
) -> SeededComparisonReport {
    let corpus_branches: usize = corpus.iter().map(|t| t.branches.len()).sum();
    let fuzz_branches: usize = fuzz.iter().map(|t| t.branches.len()).sum();
    let total_branches = corpus_branches + fuzz_branches;

    let ratio = |units: usize, branches: usize| -> f64 {
        if branches == 0 {
            0.0
        } else {
            (units as f64 / branches as f64) * 100.0
        }
    };
    let marginal_ratio = |delta: isize, branches: usize| -> f64 {
        if branches == 0 {
            0.0
        } else {
            (delta as f64 / branches as f64) * 100.0
        }
    };

    // 1. Online-only SequiturDocuments (corpus + fuzz both online)
    let t0 = Instant::now();
    let mut online_docs = SequiturDocuments::<u32, u64>::new();
    for (i, exec) in corpus.iter().enumerate() {
        online_docs.extend_document_from_slice(i as u64, &exec.branches);
    }
    let online_corpus_elapsed = t0.elapsed();
    let online_corpus_stats = online_docs.overall_stats();

    let t1 = Instant::now();
    for (j, exec) in fuzz.iter().enumerate() {
        let doc_id = (corpus.len() + j) as u64;
        online_docs.extend_document_from_slice(doc_id, &exec.branches);
    }
    let online_fuzz_elapsed = t1.elapsed();
    let online_total_stats = online_docs.overall_stats();
    let online_ok = if verify {
        corpus.iter().enumerate().all(|(i, exec)| {
            online_docs
                .iter_document(&(i as u64))
                .is_some_and(|it| it.copied().eq(exec.branches.iter().copied()))
        }) && fuzz.iter().enumerate().all(|(j, exec)| {
            let doc_id = (corpus.len() + j) as u64;
            online_docs
                .iter_document(&doc_id)
                .is_some_and(|it| it.copied().eq(exec.branches.iter().copied()))
        })
    } else {
        false
    };
    let online_delta = online_total_stats.total_grammar_symbols as isize
        - online_corpus_stats.total_grammar_symbols as isize;
    let online_new_rules =
        online_total_stats.num_rules as isize - online_corpus_stats.num_rules as isize;

    // 2. RePair-seeded SequiturDocuments (corpus offline via RePair -> online Sequitur on fuzz)
    let t0 = Instant::now();
    let corpus_repair = build_repair_grammar_from_traces(corpus);
    let mut seeded_docs = SequiturDocuments::from_repair_documents(corpus_repair);
    let seeded_corpus_elapsed = t0.elapsed();
    let seeded_corpus_stats = seeded_docs.overall_stats();

    let t1 = Instant::now();
    for (j, exec) in fuzz.iter().enumerate() {
        let doc_id = (corpus.len() + j) as u64;
        seeded_docs.extend_document_from_slice(doc_id, &exec.branches);
    }
    let seeded_fuzz_elapsed = t1.elapsed();
    let seeded_total_stats = seeded_docs.overall_stats();
    let seeded_ok = if verify {
        corpus.iter().enumerate().all(|(i, exec)| {
            seeded_docs
                .iter_document(&(i as u64))
                .is_some_and(|it| it.copied().eq(exec.branches.iter().copied()))
        }) && fuzz.iter().enumerate().all(|(j, exec)| {
            let doc_id = (corpus.len() + j) as u64;
            seeded_docs
                .iter_document(&doc_id)
                .is_some_and(|it| it.copied().eq(exec.branches.iter().copied()))
        })
    } else {
        false
    };
    let seeded_delta = seeded_total_stats.total_grammar_symbols as isize
        - seeded_corpus_stats.total_grammar_symbols as isize;
    let seeded_new_rules =
        seeded_total_stats.num_rules as isize - seeded_corpus_stats.num_rules as isize;

    // 3. Offline multi-document RePair over corpus + fuzz (pruned to Sequitur Rule Utility)
    let t0 = Instant::now();
    let mut all_repair = RepairDocuments::<u32, u64>::new();
    for (i, exec) in corpus.iter().enumerate() {
        all_repair.extend_document_from_slice(i as u64, &exec.branches);
    }
    for (j, exec) in fuzz.iter().enumerate() {
        all_repair.extend_document_from_slice((corpus.len() + j) as u64, &exec.branches);
    }
    all_repair.compress();
    let offline_docs = SequiturDocuments::from_repair_documents(all_repair);
    let offline_elapsed = t0.elapsed();
    let offline_stats = offline_docs.overall_stats();
    let offline_ok = if verify {
        corpus.iter().enumerate().all(|(i, exec)| {
            offline_docs
                .iter_document(&(i as u64))
                .is_some_and(|it| it.copied().eq(exec.branches.iter().copied()))
        }) && fuzz.iter().enumerate().all(|(j, exec)| {
            let doc_id = (corpus.len() + j) as u64;
            offline_docs
                .iter_document(&doc_id)
                .is_some_and(|it| it.copied().eq(exec.branches.iter().copied()))
        })
    } else {
        false
    };

    SeededComparisonReport {
        corpus_execs: corpus.len(),
        corpus_branches,
        fuzz_execs: fuzz.len(),
        fuzz_branches,
        online_only: SeededEvalSummary {
            name: "Sequitur (online-only)",
            corpus_units: online_corpus_stats.total_grammar_symbols,
            corpus_rules: online_corpus_stats.num_rules,
            total_units: online_total_stats.total_grammar_symbols,
            total_rules: online_total_stats.num_rules,
            new_rules_during_fuzz: online_new_rules,
            fuzz_delta_units: online_delta,
            overall_ratio_pct: ratio(online_total_stats.total_grammar_symbols, total_branches),
            fuzz_marginal_ratio_pct: marginal_ratio(online_delta, fuzz_branches),
            corpus_elapsed: online_corpus_elapsed,
            fuzz_elapsed: online_fuzz_elapsed,
            verified_roundtrip: online_ok,
        },
        repair_seeded: SeededEvalSummary {
            name: "RePair-seeded -> Seq",
            corpus_units: seeded_corpus_stats.total_grammar_symbols,
            corpus_rules: seeded_corpus_stats.num_rules,
            total_units: seeded_total_stats.total_grammar_symbols,
            total_rules: seeded_total_stats.num_rules,
            new_rules_during_fuzz: seeded_new_rules,
            fuzz_delta_units: seeded_delta,
            overall_ratio_pct: ratio(seeded_total_stats.total_grammar_symbols, total_branches),
            fuzz_marginal_ratio_pct: marginal_ratio(seeded_delta, fuzz_branches),
            corpus_elapsed: seeded_corpus_elapsed,
            fuzz_elapsed: seeded_fuzz_elapsed,
            verified_roundtrip: seeded_ok,
        },
        repair_all_offline: SeededEvalSummary {
            name: "RePair (all offline)",
            corpus_units: seeded_corpus_stats.total_grammar_symbols,
            corpus_rules: seeded_corpus_stats.num_rules,
            total_units: offline_stats.total_grammar_symbols,
            total_rules: offline_stats.num_rules,
            new_rules_during_fuzz: offline_stats.num_rules as isize
                - seeded_corpus_stats.num_rules as isize,
            fuzz_delta_units: offline_stats.total_grammar_symbols as isize
                - seeded_corpus_stats.total_grammar_symbols as isize,
            overall_ratio_pct: ratio(offline_stats.total_grammar_symbols, total_branches),
            fuzz_marginal_ratio_pct: marginal_ratio(
                offline_stats.total_grammar_symbols as isize
                    - seeded_corpus_stats.total_grammar_symbols as isize,
                fuzz_branches,
            ),
            corpus_elapsed: Duration::ZERO,
            fuzz_elapsed: offline_elapsed,
            verified_roundtrip: offline_ok,
        },
    }
}

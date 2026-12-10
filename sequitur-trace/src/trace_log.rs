//! Binary trace log format (`SQTR`) for debugging and offline Criterion benchmarks.
//!
//! File layout (all integers little-endian):
//! - Header: 4-byte magic `b"SQTR"` + `u32` format version (`1`).
//! - Sequence of execution records until EOF:
//!   - `exec_id: u64`
//!   - `len: u32`
//!   - `branches: [u32; len]`

use sequitur_rs::{Repair, SequiturDocuments, SequiturDocumentsRle};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const MAGIC: &[u8; 4] = b"SQTR";
const VERSION: u32 = 1;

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

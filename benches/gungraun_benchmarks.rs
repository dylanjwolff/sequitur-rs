//! Deterministic Valgrind/Callgrind benchmark suite powered by Gungraun.
//!
//! Designed as the primary CI benchmark runner so instruction counts, cache hits,
//! and estimated cycles remain immune to noisy-neighbor jitter on shared runners.
//!
//! Run locally (requires Valgrind and matching `gungraun-runner`):
//! ```bash
//! cargo bench --bench gungraun_benchmarks
//! ```

use ahash::AHashMap;
use gungraun::prelude::*;
use sequitur_rs::{
    Repair, RepairDocuments, RuleKey, Sequitur, SequiturDocuments, SequiturRle, SymbolRef,
};
use std::hint::black_box;

// =============================================================================
// Deterministic workload generators (executed in `setup`, excluded from counts)
// =============================================================================

fn generate_repetitive_text(size: usize) -> String {
    let pattern = "the quick brown fox jumps over the lazy dog ";
    let mut s = pattern.repeat(size / pattern.len() + 1);
    s.truncate(size);
    s
}

fn generate_source_code(size: usize) -> String {
    let patterns = [
        "fn main() {\n",
        "    let x = 42;\n",
        "    println!(\"Hello, world!\");\n",
        "    if x > 0 {\n",
        "        return x;\n",
        "    }\n",
        "}\n",
    ];
    let mut result = String::with_capacity(size + 64);
    let mut i = 0;
    while result.len() < size {
        result.push_str(patterns[i % patterns.len()]);
        i += 1;
    }
    result.truncate(size);
    result
}

fn generate_low_repetition(size: usize) -> String {
    let chars = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity(size);
    let mut seed = 12345u64;
    for _ in 0..size {
        seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
        let idx = ((seed >> 16) as usize) % chars.len();
        result.push(chars[idx] as char);
    }
    result
}

fn generate_long_runs(size: usize) -> Vec<u8> {
    let mut result = Vec::with_capacity(size);
    let chars = *b"abcd";
    let mut i = 0;
    let run_length = 100;
    while result.len() < size {
        let ch = chars[i % chars.len()];
        let take = run_length.min(size - result.len());
        result.extend(std::iter::repeat_n(ch, take));
        i += 1;
    }
    result
}

fn generate_synthetic_fuzz_traces(num_execs: usize, base_len: usize) -> Vec<Vec<u32>> {
    let mut base = Vec::with_capacity(base_len);
    for i in 0..base_len {
        if (i % 40) < 12 {
            base.push(100 + ((i / 40) as u32 % 5) * 2);
        } else {
            base.push(2 + ((i * 7 + 3) as u32 % 48) * 2 + ((i % 3 == 0) as u32));
        }
    }

    let mut traces = Vec::with_capacity(num_execs);
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for exec_id in 0..num_execs {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut trace = base.clone();
        let num_flips = 1 + (seed as usize % 3);
        for _ in 0..num_flips {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let pos = (seed as usize) % base_len;
            trace[pos] ^= 1;
        }
        if exec_id % 11 == 0 {
            trace.truncate(base_len / 2);
            trace.push(500);
        }
        traces.push(trace);
    }
    traces
}

fn setup_sequitur_repetitive(size: usize) -> Sequitur<char> {
    let data = generate_repetitive_text(size);
    let mut seq = Sequitur::new();
    seq.extend(data.chars());
    seq
}

fn setup_documents_repetitive(size: usize) -> SequiturDocuments<char, u32> {
    let data = generate_repetitive_text(size);
    let mut docs = SequiturDocuments::new();
    docs.extend_document(1, data.chars());
    docs
}

fn setup_rle_long_runs(size: usize) -> SequiturRle<u8> {
    let data = generate_long_runs(size);
    let mut rle = SequiturRle::new();
    rle.extend_from_slice(&data);
    rle
}

fn setup_fuzz_online(
    num_execs: usize,
    base_len: usize,
) -> (SequiturDocuments<u32, u64>, Vec<Vec<u32>>) {
    let all = generate_synthetic_fuzz_traces(num_execs, base_len);
    let split = (num_execs / 5).max(1);
    let mut docs = SequiturDocuments::new();
    for (i, trace) in all[..split].iter().enumerate() {
        docs.extend_document_from_slice(i as u64, trace);
    }
    (docs, all[split..].to_vec())
}

fn setup_fuzz_repair_seeded(
    num_execs: usize,
    base_len: usize,
) -> (SequiturDocuments<u32, u64>, Vec<Vec<u32>>) {
    let all = generate_synthetic_fuzz_traces(num_execs, base_len);
    let split = (num_execs / 5).max(1);
    let mut rdocs = RepairDocuments::new();
    for (i, trace) in all[..split].iter().enumerate() {
        rdocs.extend_document_from_slice(i as u64, trace);
    }
    rdocs.compress();
    let docs = SequiturDocuments::from_repair_documents(rdocs);
    (docs, all[split..].to_vec())
}

// =============================================================================
// Group 1: Sequitur compression
// =============================================================================

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = generate_repetitive_text)]
#[bench::n10k(args = (10_000), setup = generate_repetitive_text)]
fn bench_sequitur_repetitive(data: String) -> Sequitur<char> {
    let mut seq = Sequitur::new();
    seq.extend(black_box(&data).chars());
    black_box(seq)
}

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = generate_source_code)]
#[bench::n10k(args = (10_000), setup = generate_source_code)]
fn bench_sequitur_source_code(data: String) -> Sequitur<char> {
    let mut seq = Sequitur::new();
    seq.extend(black_box(&data).chars());
    black_box(seq)
}

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = generate_low_repetition)]
#[bench::n10k(args = (10_000), setup = generate_low_repetition)]
fn bench_sequitur_low_repetition(data: String) -> Sequitur<char> {
    let mut seq = Sequitur::new();
    seq.extend(black_box(&data).chars());
    black_box(seq)
}

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = generate_long_runs)]
#[bench::n10k(args = (10_000), setup = generate_long_runs)]
#[bench::n100k(args = (100_000), setup = generate_long_runs)]
fn bench_sequitur_long_runs_slice(data: Vec<u8>) -> Sequitur<u8> {
    let mut seq = Sequitur::new();
    seq.extend_from_slice(black_box(&data));
    black_box(seq)
}

library_benchmark_group!(
    name = sequitur_compress,
    benchmarks = [
        bench_sequitur_repetitive,
        bench_sequitur_source_code,
        bench_sequitur_low_repetition,
        bench_sequitur_long_runs_slice,
    ]
);

// =============================================================================
// Group 2: Sequitur decompression (fused iteration & bulk decode_into)
// =============================================================================

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = setup_sequitur_repetitive)]
#[bench::n10k(args = (10_000), setup = setup_sequitur_repetitive)]
#[bench::n100k(args = (100_000), setup = setup_sequitur_repetitive)]
fn bench_sequitur_iter_checksum(seq: Sequitur<char>) -> u64 {
    let sum = black_box(&seq)
        .iter()
        .fold(0u64, |acc, &c| acc.wrapping_add(c as u64));
    black_box(sum)
}

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = setup_sequitur_repetitive)]
#[bench::n10k(args = (10_000), setup = setup_sequitur_repetitive)]
#[bench::n100k(args = (100_000), setup = setup_sequitur_repetitive)]
fn bench_sequitur_decode_into(seq: Sequitur<char>) -> Vec<char> {
    let mut out = Vec::new();
    black_box(&seq).decode_into(&mut out);
    black_box(out)
}

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = setup_documents_repetitive)]
#[bench::n10k(args = (10_000), setup = setup_documents_repetitive)]
fn bench_documents_iter_checksum(docs: SequiturDocuments<char, u32>) -> u64 {
    let sum = black_box(&docs)
        .iter_document(&1)
        .unwrap()
        .fold(0u64, |acc, &c| acc.wrapping_add(c as u64));
    black_box(sum)
}

library_benchmark_group!(
    name = sequitur_decompress,
    benchmarks = [
        bench_sequitur_iter_checksum,
        bench_sequitur_decode_into,
        bench_documents_iter_checksum,
    ]
);

// =============================================================================
// Group 3: RLE-Sequitur
// =============================================================================

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = generate_long_runs)]
#[bench::n10k(args = (10_000), setup = generate_long_runs)]
fn bench_rle_long_runs_slice(data: Vec<u8>) -> SequiturRle<u8> {
    let mut seq = SequiturRle::new();
    seq.extend_from_slice(black_box(&data));
    black_box(seq)
}

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = setup_rle_long_runs)]
#[bench::n10k(args = (10_000), setup = setup_rle_long_runs)]
fn bench_rle_iter_checksum(rle: SequiturRle<u8>) -> u64 {
    let sum = black_box(&rle)
        .iter()
        .fold(0u64, |acc, &b| acc.wrapping_add(b as u64));
    black_box(sum)
}

library_benchmark_group!(
    name = rle_sequitur,
    benchmarks = [bench_rle_long_runs_slice, bench_rle_iter_checksum]
);

// =============================================================================
// Group 4: Offline RePair
// =============================================================================

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = generate_repetitive_text)]
#[bench::n10k(args = (10_000), setup = generate_repetitive_text)]
fn bench_repair_repetitive(data: String) -> Repair<char> {
    let mut repair = Repair::new();
    repair.extend(black_box(&data).chars());
    repair.compress();
    black_box(repair)
}

#[library_benchmark]
#[bench::n1k(args = (1_000), setup = generate_source_code)]
#[bench::n10k(args = (10_000), setup = generate_source_code)]
fn bench_repair_source_code(data: String) -> Repair<char> {
    let mut repair = Repair::new();
    repair.extend(black_box(&data).chars());
    repair.compress();
    black_box(repair)
}

library_benchmark_group!(
    name = repair_offline,
    benchmarks = [bench_repair_repetitive, bench_repair_source_code]
);

// =============================================================================
// Group 5: Multi-execution fuzzing traces (online-only vs. RePair-seeded)
// =============================================================================

#[library_benchmark]
#[bench::f50x200(args = (50, 200), setup = setup_fuzz_online)]
#[bench::f200x500(args = (200, 500), setup = setup_fuzz_online)]
fn bench_fuzz_traces_online_only(
    (mut docs, fuzz_traces): (SequiturDocuments<u32, u64>, Vec<Vec<u32>>),
) -> SequiturDocuments<u32, u64> {
    let base_id = docs.num_documents() as u64;
    for (i, trace) in black_box(&fuzz_traces).iter().enumerate() {
        docs.extend_document_from_slice(base_id + i as u64, trace);
    }
    black_box(docs)
}

#[library_benchmark]
#[bench::f50x200(args = (50, 200), setup = setup_fuzz_repair_seeded)]
#[bench::f200x500(args = (200, 500), setup = setup_fuzz_repair_seeded)]
fn bench_fuzz_traces_repair_seeded(
    (mut docs, fuzz_traces): (SequiturDocuments<u32, u64>, Vec<Vec<u32>>),
) -> SequiturDocuments<u32, u64> {
    let base_id = docs.num_documents() as u64;
    for (i, trace) in black_box(&fuzz_traces).iter().enumerate() {
        docs.extend_document_from_slice(base_id + i as u64, trace);
    }
    black_box(docs)
}

library_benchmark_group!(
    name = fuzz_traces,
    benchmarks = [
        bench_fuzz_traces_online_only,
        bench_fuzz_traces_repair_seeded,
    ]
);

// =============================================================================
// Group 6: Multi-threaded u64 memory/sync traces (calibrated from zstd MT OSS-Fuzz)
// =============================================================================

fn generate_mt_zstd_traces(num_execs: usize, events_per_exec: usize) -> Vec<Vec<u64>> {
    let pack = |op: u64, tid: u16, target: u32| -> u64 {
        (op << 48) | ((tid as u64) << 32) | (target as u64)
    };
    let next_rng = |state: &mut u64| -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    };
    let make_motif = |tid: u16, base_var: u32, len: usize| -> Vec<u64> {
        (0..len)
            .map(|i| {
                let op = if i % 3 == 2 { 1 } else { 0 };
                pack(op, tid, base_var + ((i * 7) % 24) as u32)
            })
            .collect()
    };

    let m0 = [make_motif(0, 100, 32), make_motif(0, 140, 24)];
    let m1 = [make_motif(1, 200, 40), make_motif(1, 260, 32)];
    let m2 = [make_motif(2, 400, 40), make_motif(2, 460, 32)];

    let mut out = Vec::with_capacity(num_execs);
    for exec_id in 0..num_execs {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ ((exec_id as u64).wrapping_mul(0x517C_C1B7));
        let mut trace = Vec::with_capacity(events_per_exec);
        let slab = if next_rng(&mut rng) % 10 < 7 {
            (next_rng(&mut rng) % 4) as u32
        } else {
            4 + (exec_id as u32 % 16)
        };
        let lock_base = slab * 8;
        let var_base = 10_000 + slab * 2048;

        for v in 0..8u32 {
            trace.push(pack(1, 0, var_base + v));
        }
        trace.push(pack(4, 0, 1));
        trace.push(pack(4, 0, 2));

        let mut tid: u16 = 0;
        let mut burst: usize = 0;
        let mut cur_var: u32 = 0;
        while trace.len() + 6 < events_per_exec {
            if burst == 0 {
                let lk = lock_base + (next_rng(&mut rng) % 3) as u32;
                trace.push(pack(2, tid, lk));
                trace.push(pack(0, tid, var_base));
                trace.push(pack(1, tid, var_base + 1));
                trace.push(pack(3, tid, lk));
                tid = (tid + 1 + (next_rng(&mut rng) % 2) as u16) % 3;
                burst = 250 + (next_rng(&mut rng) as usize % 500);
            }
            if next_rng(&mut rng) % 100 < 70 {
                let motif = match tid {
                    0 => &m0[(next_rng(&mut rng) as usize) % m0.len()],
                    1 => &m1[(next_rng(&mut rng) as usize) % m1.len()],
                    _ => &m2[(next_rng(&mut rng) as usize) % m2.len()],
                };
                let take = motif
                    .len()
                    .min(burst)
                    .min(events_per_exec - 6 - trace.len());
                trace.extend_from_slice(&motif[..take]);
                burst -= take;
            } else {
                let scan = (12 + (next_rng(&mut rng) as usize % 20))
                    .min(burst)
                    .min(events_per_exec - 6 - trace.len());
                for k in 0..scan {
                    let op = if k % 3 == 2 { 1 } else { 0 };
                    trace.push(pack(op, tid, var_base + 64 + ((cur_var + k as u32) % 1024)));
                }
                cur_var = cur_var.wrapping_add(scan as u32);
                burst -= scan;
            }
        }
        trace.push(pack(5, 0, 1));
        trace.push(pack(5, 0, 2));
        trace.push(pack(0, 0, var_base));
        out.push(trace);
    }
    out
}

fn setup_mt_zstd_docs(
    num_execs: usize,
    events_per_exec: usize,
) -> (SequiturDocuments<u64, u64>, usize) {
    let traces = generate_mt_zstd_traces(num_execs, events_per_exec);
    let mut docs = SequiturDocuments::new();
    for (id, t) in traces.iter().enumerate() {
        docs.extend_document_from_slice(id as u64, t);
    }
    (docs, num_execs)
}

#[library_benchmark]
#[bench::mt30x1k(args = (30, 1_000), setup = generate_mt_zstd_traces)]
fn bench_mt_trace_zstd_online_compress(traces: Vec<Vec<u64>>) -> SequiturDocuments<u64, u64> {
    let mut docs = SequiturDocuments::new();
    for (id, t) in black_box(&traces).iter().enumerate() {
        docs.extend_document_from_slice(id as u64, t);
    }
    black_box(docs)
}

#[library_benchmark]
#[bench::mt30x1k(args = (30, 1_000), setup = setup_mt_zstd_docs)]
fn bench_mt_trace_zstd_dag_rule_kv_walk(
    (docs, num_execs): (SequiturDocuments<u64, u64>, usize),
) -> (u64, usize) {
    let mut kv: AHashMap<RuleKey, u64> = AHashMap::default();
    let mut stack: Vec<(RuleKey, bool)> = Vec::new();
    let mut total = 0u64;
    let mut hits = 0usize;

    for doc_id in 0..num_execs as u64 {
        let top: Vec<SymbolRef> = black_box(&docs)
            .document_symbols(&doc_id)
            .unwrap()
            .collect();
        for &sym in &top {
            if let SymbolRef::Rule(rk) = sym {
                if !kv.contains_key(&rk) {
                    stack.push((rk, false));
                }
            }
        }
        while let Some((rk, ready)) = stack.pop() {
            if kv.contains_key(&rk) {
                continue;
            }
            if !ready {
                stack.push((rk, true));
                for sym in docs.rule_symbols(rk).unwrap() {
                    if let SymbolRef::Rule(child) = sym {
                        if !kv.contains_key(&child) {
                            stack.push((child, false));
                        }
                    }
                }
            } else {
                let mut acc = 0u64;
                for sym in docs.rule_symbols(rk).unwrap() {
                    match sym {
                        SymbolRef::Terminal(tid) => {
                            acc = acc.wrapping_add(*docs.terminal(tid).unwrap());
                        }
                        SymbolRef::Rule(child) => {
                            acc = acc.wrapping_add(kv[&child]);
                            hits += 1;
                        }
                    }
                }
                kv.insert(rk, acc);
            }
        }
        for sym in top {
            match sym {
                SymbolRef::Terminal(tid) => {
                    total = total.wrapping_add(*docs.terminal(tid).unwrap());
                }
                SymbolRef::Rule(rk) => {
                    total = total.wrapping_add(kv[&rk]);
                    hits += 1;
                }
            }
        }
    }
    black_box((total, hits))
}

library_benchmark_group!(
    name = mt_trace_zstd_profile,
    benchmarks = [
        bench_mt_trace_zstd_online_compress,
        bench_mt_trace_zstd_dag_rule_kv_walk,
    ]
);

main!(
    library_benchmark_groups = sequitur_compress,
    sequitur_decompress,
    rle_sequitur,
    repair_offline,
    fuzz_traces,
    mt_trace_zstd_profile
);

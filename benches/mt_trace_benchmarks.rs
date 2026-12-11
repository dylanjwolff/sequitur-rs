//! Benchmarks for `sequitur-rs` calibrated directly from real multi-threaded
//! memory & synchronization execution logs collected by fuzzing Meta's
//! `facebook/zstd` (`tests/fuzz/stream_round_trip.c`, `-DZSTD_MULTITHREAD`)
//! with `sequitur-ziptrack` and libFuzzer.
//!
//! ## Empirical Reference Profile (`zstd` MT OSS-Fuzz, 120 libFuzzer runs)
//!
//! Recorded with `ZIPTRACK_ADDR_SHIFT=3` (8-byte word granularity),
//! `ZIPTRACK_MAX_EVENTS=25000`, `-seed=42 -runs=120 -max_len=2048`:
//! - Total events: `2,205,498` (`min=1,132`, `max=25,000`, mean `~18,379`/exec)
//! - Token format: packed 64-bit `u64` `(op << 48) | (tid << 32) | target`
//! - Threads: `3` (`0` main + `1..=2` `pool.c` worker threads)
//! - Locks: `1,154` (mutexes/condvars across heap-allocated `ZSTD_CCtx` pools)
//! - Variables: `96,095` (hot job-queue/ring-buffer fields + inner compression loops + heap churn)
//! - Operation mix: `66.5% Read`, `32.7% Write`, `0.34% Acquire`, `0.39% Release`,
//!   `0.01% Fork`, `0.01% Join`
//! - Contiguous single-thread burst length: `~1,098` events/burst
//! - Observed `SequiturDocuments` ratio: `34.30%` (`756,465` symbols, `98,134` rules)
//! - Observed ZipTrack `RuleKey` KV cache hit rate: `67.24%`
//!
//! This benchmark reproduces that multi-threaded `u64` trace workload
//! deterministically without requiring `zstd` or LLVM to be built, measuring:
//! 1. Online multi-execution `SequiturDocuments<u64, u64>` compression (slice & streaming)
//! 2. Offline RePair corpus seeding -> online `SequiturDocuments` continuation
//! 3. Incremental DAG inspection (`document_symbols` + `rule_symbols` + `RuleKey` KV store)
//! 4. Compressed document decompression (`decode_document_into` & `iter_document`)

use ahash::AHashMap;
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use sequitur_rs::{RepairDocuments, RuleKey, SequiturDocuments, SymbolRef};

const OP_READ: u64 = 0;
const OP_WRITE: u64 = 1;
const OP_ACQUIRE: u64 = 2;
const OP_RELEASE: u64 = 3;
const OP_FORK: u64 = 4;
const OP_JOIN: u64 = 5;

#[inline(always)]
fn pack_event(op: u64, tid: u16, target: u32) -> u64 {
    (op << 48) | ((tid as u64) << 32) | (target as u64)
}

#[inline(always)]
fn next_rng(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Deterministically synthesizes multi-threaded `u64` memory/sync traces matching
/// the empirical `facebook/zstd` MT OSS-Fuzz profile:
/// - 3 threads (`0` main + `1, 2` pool workers)
/// - `~66.5% Read`, `~32.7% Write`, `~0.75% Acquire/Release`, `Fork`/`Join`
/// - Long single-thread bursts (`~500..1,100` events) separated by lock handoffs
/// - Shared reusable slab addresses (~70%) mixed with per-execution heap offset
///   churn (~30%) and input-driven branch mutations.
fn generate_zstd_mt_traces(num_execs: usize, events_per_exec: usize) -> Vec<Vec<u64>> {
    // Reusable inner compression motifs (mirroring zstd_fast / zstd_lazy / fse_compress loops).
    let make_motif = |tid: u16, base_var: u32, len: usize| -> Vec<u64> {
        let mut m = Vec::with_capacity(len);
        for i in 0..len {
            let op = if i % 3 == 2 { OP_WRITE } else { OP_READ };
            let var = base_var + ((i * 7) % 24) as u32;
            m.push(pack_event(op, tid, var));
        }
        m
    };

    let motifs_t0 = [make_motif(0, 100, 36), make_motif(0, 140, 28)];
    let motifs_t1 = [
        make_motif(1, 200, 48),
        make_motif(1, 260, 40),
        make_motif(1, 320, 32),
    ];
    let motifs_t2 = [
        make_motif(2, 400, 48),
        make_motif(2, 460, 40),
        make_motif(2, 520, 32),
    ];

    let mut execs = Vec::with_capacity(num_execs);
    for exec_id in 0..num_execs {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ ((exec_id as u64).wrapping_mul(0x517C_C1B7));
        let mut trace = Vec::with_capacity(events_per_exec);

        // ~70% of executions reuse one of 4 hot allocator slabs; ~30% shift heap base.
        let slab_slot = if next_rng(&mut rng) % 10 < 7 {
            (next_rng(&mut rng) % 4) as u32
        } else {
            4 + (exec_id as u32 % 16)
        };
        let lock_base = slab_slot * 8;
        let heap_var_base = 10_000 + slab_slot * 2048;

        // Context setup + spawn worker pool (threads 1 and 2).
        for v in 0..12u32 {
            trace.push(pack_event(OP_WRITE, 0, heap_var_base + v));
        }
        trace.push(pack_event(OP_FORK, 0, 1));
        trace.push(pack_event(OP_FORK, 0, 2));

        let mut active_tid: u16 = 0;
        let mut burst_rem: usize = 0;
        let mut cursor_var: u32 = 0;

        while trace.len() + 6 < events_per_exec {
            if burst_rem == 0 {
                // Job-queue mutex / condvar handoff at thread burst boundary.
                let q_lock = lock_base + (next_rng(&mut rng) % 3) as u32;
                trace.push(pack_event(OP_ACQUIRE, active_tid, q_lock));
                trace.push(pack_event(OP_READ, active_tid, heap_var_base));
                trace.push(pack_event(OP_WRITE, active_tid, heap_var_base + 1));
                trace.push(pack_event(OP_RELEASE, active_tid, q_lock));

                active_tid = ((active_tid + 1 + (next_rng(&mut rng) % 2) as u16) % 3) as u16;
                // Contiguous thread burst length ~400..1,200 events (matching avg ~1,098).
                burst_rem = 400 + (next_rng(&mut rng) as usize % 800);
            }

            let step = next_rng(&mut rng) % 100;
            if step < 68 {
                // Hot repeating compression motif (drives Sequitur rule formation & reuse).
                let motif = match active_tid {
                    0 => &motifs_t0[(next_rng(&mut rng) as usize) % motifs_t0.len()],
                    1 => &motifs_t1[(next_rng(&mut rng) as usize) % motifs_t1.len()],
                    _ => &motifs_t2[(next_rng(&mut rng) as usize) % motifs_t2.len()],
                };
                let take = motif
                    .len()
                    .min(burst_rem)
                    .min(events_per_exec - 6 - trace.len());
                trace.extend_from_slice(&motif[..take]);
                burst_rem -= take;
            } else if step < 94 {
                // Sequential buffer / hash-table scan (unique/strided addresses per burst).
                let scan_len = (16 + (next_rng(&mut rng) as usize % 32))
                    .min(burst_rem)
                    .min(events_per_exec - 6 - trace.len());
                for k in 0..scan_len {
                    let op = if k % 3 == 2 { OP_WRITE } else { OP_READ };
                    let var = heap_var_base + 64 + ((cursor_var + k as u32) % 1024);
                    trace.push(pack_event(op, active_tid, var));
                }
                cursor_var = cursor_var.wrapping_add(scan_len as u32);
                burst_rem -= scan_len;
            } else {
                // Fine-grained mutex critical section inside the burst.
                let m_lock = lock_base + 3 + (next_rng(&mut rng) % 4) as u32;
                let need = 6.min(events_per_exec - 6 - trace.len());
                if need >= 4 {
                    trace.push(pack_event(OP_ACQUIRE, active_tid, m_lock));
                    trace.push(pack_event(OP_READ, active_tid, heap_var_base + 2));
                    trace.push(pack_event(OP_WRITE, active_tid, heap_var_base + 3));
                    trace.push(pack_event(OP_RELEASE, active_tid, m_lock));
                    burst_rem = burst_rem.saturating_sub(4);
                } else {
                    burst_rem = 0;
                }
            }
        }

        // Teardown: join both worker threads + final main-thread checksum read.
        trace.push(pack_event(OP_JOIN, 0, 1));
        trace.push(pack_event(OP_JOIN, 0, 2));
        trace.push(pack_event(OP_READ, 0, heap_var_base));
        execs.push(trace);
    }

    execs
}

/// Walks a compressed document's grammar DAG bottom-up using `document_symbols`,
/// `rule_symbols`, and a persistent `RuleKey`-keyed KV store (modeling incremental
/// ZipTrack / compressed dynamic analysis over `SequiturDocuments`).
fn dag_fold_with_rule_kv_store(
    docs: &SequiturDocuments<u64, u64>,
    doc_id: u64,
    kv_store: &mut AHashMap<RuleKey, u64>,
) -> (u64, usize, usize) {
    let top: Vec<SymbolRef> = docs.document_symbols(&doc_id).unwrap().collect();
    let mut stack: Vec<(RuleKey, bool)> = Vec::new();
    let mut hits = 0usize;
    let mut misses = 0usize;

    for &sym in &top {
        if let SymbolRef::Rule(rk) = sym {
            if !kv_store.contains_key(&rk) {
                stack.push((rk, false));
            }
        }
    }

    while let Some((rk, ready)) = stack.pop() {
        if kv_store.contains_key(&rk) {
            continue;
        }
        if !ready {
            stack.push((rk, true));
            for sym in docs.rule_symbols(rk).unwrap() {
                if let SymbolRef::Rule(child) = sym {
                    if !kv_store.contains_key(&child) {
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
                        acc = acc.wrapping_add(kv_store[&child]);
                        hits += 1;
                    }
                }
            }
            kv_store.insert(rk, acc);
            misses += 1;
        }
    }

    let mut total = 0u64;
    for sym in top {
        match sym {
            SymbolRef::Terminal(tid) => total = total.wrapping_add(*docs.terminal(tid).unwrap()),
            SymbolRef::Rule(rk) => {
                total = total.wrapping_add(kv_store[&rk]);
                hits += 1;
            }
        }
    }
    (total, hits.saturating_sub(misses), misses)
}

fn bench_mt_trace_compression(c: &mut Criterion) {
    let mut group = c.benchmark_group("mt_trace_zstd_profile_compress");

    for &(num_execs, events_per_exec) in &[(40usize, 4_000usize), (80, 10_000)] {
        let traces = generate_zstd_mt_traces(num_execs, events_per_exec);
        let total_events: usize = traces.iter().map(Vec::len).sum();
        group.throughput(Throughput::Elements(total_events as u64));

        group.bench_with_input(
            BenchmarkId::new("online_slice", format!("{num_execs}x{events_per_exec}")),
            &traces,
            |b, traces| {
                b.iter(|| {
                    let mut docs = SequiturDocuments::<u64, u64>::new();
                    for (id, t) in traces.iter().enumerate() {
                        docs.extend_document_from_slice(id as u64, black_box(t));
                    }
                    black_box(docs.rules().len())
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("online_push", format!("{num_execs}x{events_per_exec}")),
            &traces,
            |b, traces| {
                b.iter(|| {
                    let mut docs = SequiturDocuments::<u64, u64>::new();
                    for (id, t) in traces.iter().enumerate() {
                        for &ev in t {
                            docs.push_to_document(id as u64, black_box(ev));
                        }
                    }
                    docs.flush();
                    black_box(docs.rules().len())
                })
            },
        );

        // Seed offline RePair on the first 20% of executions, then continue online with Sequitur.
        let split = (num_execs / 5).max(1);
        group.bench_with_input(
            BenchmarkId::new(
                "repair_seeded_fuzz",
                format!("{num_execs}x{events_per_exec}"),
            ),
            &traces,
            |b, traces| {
                b.iter(|| {
                    let mut r = RepairDocuments::<u64, u64>::new();
                    for (id, t) in traces[..split].iter().enumerate() {
                        r.extend_document_from_slice(id as u64, black_box(t));
                    }
                    let mut docs = SequiturDocuments::from_repair_documents(r);
                    for (i, t) in traces[split..].iter().enumerate() {
                        docs.extend_document_from_slice((split + i) as u64, black_box(t));
                    }
                    black_box(docs.rules().len())
                })
            },
        );
    }

    group.finish();
}

fn bench_mt_trace_dag_inspection_and_decode(c: &mut Criterion) {
    let mut group = c.benchmark_group("mt_trace_zstd_profile_dag_and_decode");
    let traces = generate_zstd_mt_traces(60, 8_000);
    let total_events: usize = traces.iter().map(Vec::len).sum();
    group.throughput(Throughput::Elements(total_events as u64));

    let mut docs = SequiturDocuments::<u64, u64>::new();
    for (id, t) in traces.iter().enumerate() {
        docs.extend_document_from_slice(id as u64, t);
    }

    group.bench_function("dag_walk_persistent_rule_kv_60x8k", |b| {
        b.iter(|| {
            let mut kv = AHashMap::default();
            let mut acc = 0u64;
            let mut total_hits = 0usize;
            for id in 0..traces.len() as u64 {
                let (v, hits, _misses) = dag_fold_with_rule_kv_store(&docs, id, &mut kv);
                acc = acc.wrapping_add(v);
                total_hits += hits;
            }
            black_box((acc, total_hits))
        })
    });

    group.bench_function("decode_document_into_60x8k", |b| {
        b.iter(|| {
            let mut buf = Vec::with_capacity(8_000);
            let mut sum = 0u64;
            for id in 0..traces.len() as u64 {
                buf.clear();
                docs.decode_document_into(&id, &mut buf);
                sum = sum.wrapping_add(buf.len() as u64);
            }
            black_box(sum)
        })
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_mt_trace_compression,
    bench_mt_trace_dag_inspection_and_decode
);
criterion_main!(benches);

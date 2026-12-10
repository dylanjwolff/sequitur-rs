use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use sequitur_rs::{Repair, SequiturDocuments, SequiturDocumentsRle};
use sequitur_trace::{TraceExecution, TraceLogReader, REPAIR_TRACE_SEPARATOR};

/// Generates realistic multi-execution fuzzing branch traces:
/// a shared base execution path (with tight loops and branching structure)
/// mutated slightly per execution, plus occasional divergent paths.
fn generate_synthetic_fuzz_traces(num_execs: usize, base_len: usize) -> Vec<TraceExecution> {
    let mut base = Vec::with_capacity(base_len);
    for i in 0..base_len {
        if (i % 40) < 12 {
            // Simulate a tight loop taking the same back-edge branch repeatedly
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

        // Perturb 1-3 branch decisions to mimic mutated fuzz inputs
        let num_flips = 1 + (seed as usize % 3);
        for _ in 0..num_flips {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let pos = (seed as usize) % base_len;
            trace[pos] ^= 1; // Flip true/false branch direction
        }

        // Occasionally take an early-exit path
        if exec_id % 11 == 0 {
            trace.truncate(base_len / 2);
            trace.push(500);
        }

        traces.push(TraceExecution {
            exec_id: exec_id as u64,
            branches: trace,
        });
    }

    traces
}

fn bench_trace_compressors(c: &mut Criterion) {
    let mut group = c.benchmark_group("fuzz_trace_compression");

    // Optionally benchmark a real logged `.sqtr` trace file if provided via env var.
    let datasets: Vec<(String, Vec<TraceExecution>)> =
        if let Ok(path) = std::env::var("SEQUITUR_BENCH_TRACE_LOG") {
            let traces = TraceLogReader::open(&path)
                .expect("failed to open SEQUITUR_BENCH_TRACE_LOG")
                .read_all()
                .expect("failed to read trace log");
            vec![(format!("real_log_{}_execs", traces.len()), traces)]
        } else {
            vec![
                (
                    "synthetic_50x200".to_string(),
                    generate_synthetic_fuzz_traces(50, 200),
                ),
                (
                    "synthetic_200x500".to_string(),
                    generate_synthetic_fuzz_traces(200, 500),
                ),
            ]
        };

    for (label, traces) in &datasets {
        group.bench_with_input(
            BenchmarkId::new("SequiturDocuments", label),
            traces,
            |b, traces| {
                b.iter(|| {
                    let mut docs = SequiturDocuments::<u32, u64>::new();
                    for exec in traces {
                        docs.extend_document(
                            exec.exec_id,
                            black_box(exec.branches.iter().copied()),
                        );
                    }
                    black_box(docs)
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("SequiturDocumentsRle", label),
            traces,
            |b, traces| {
                b.iter(|| {
                    let mut docs = SequiturDocumentsRle::<u32, u64>::new();
                    for exec in traces {
                        docs.extend_document(
                            exec.exec_id,
                            black_box(exec.branches.iter().copied()),
                        );
                    }
                    black_box(docs)
                });
            },
        );

        group.bench_with_input(BenchmarkId::new("Repair", label), traces, |b, traces| {
            b.iter(|| {
                let mut repair = Repair::<u32>::new();
                for (i, exec) in traces.iter().enumerate() {
                    if i > 0 {
                        repair.push(REPAIR_TRACE_SEPARATOR);
                    }
                    repair.extend(black_box(exec.branches.iter().copied()));
                }
                repair.compress();
                black_box(repair)
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench_trace_compressors);
criterion_main!(benches);

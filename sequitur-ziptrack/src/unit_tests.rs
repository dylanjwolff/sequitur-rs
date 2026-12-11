use crate::{
    detect_hb_races_fasttrack, detect_lockset_violations_eraser, HbZipTrackAnalyzer, LockId,
    LockSetZipTrackAnalyzer, ThreadId, TraceEvent, VarId,
};
use proptest::prelude::*;
use sequitur_rs::SequiturDocuments;
use std::collections::HashMap;

/// Figure 2 (`σ1`) from Kini, Mathur, Viswanathan (ESEC/FSE 2018):
/// - HB-race ONLY on `y` (events 10 and 13), NOT on `x`
/// - LockSet discipline violated on BOTH `x` and `y`
#[test]
fn test_paper_figure_2_sigma1() {
    let x: VarId = 1;
    let y: VarId = 2;
    let l: LockId = 1;

    let sigma1 = vec![
        TraceEvent::write(1, x),   // 1: <1: w(x)>
        TraceEvent::fork(1, 2),    // 2: <1: fork(2)>
        TraceEvent::read(2, x),    // 3: <2: r(x)>
        TraceEvent::acquire(2, l), // 4: <2: acq(l)>
        TraceEvent::write(2, y),   // 5: <2: w(y)>
        TraceEvent::release(2, l), // 6: <2: rel(l)>
        TraceEvent::read(1, x),    // 7: <1: r(x)>
        TraceEvent::acquire(1, l), // 8: <1: acq(l)>
        TraceEvent::release(1, l), // 9: <1: rel(l)>
        TraceEvent::write(1, y),   // 10: <1: w(y)>
        TraceEvent::read(2, x),    // 11: <2: r(x)>
        TraceEvent::acquire(2, l), // 12: <2: acq(l)>
        TraceEvent::write(2, y),   // 13: <2: w(y)>
        TraceEvent::release(2, l), // 14: <2: rel(l)>
        TraceEvent::join(1, 2),    // 15: <1: join(2)>
        TraceEvent::write(1, y),   // 16: <1: w(y)>
    ];

    let mut docs = SequiturDocuments::<TraceEvent, u64>::new();
    docs.extend_document_from_slice(0, &sigma1);

    let mut hb = HbZipTrackAnalyzer::new();
    let hb_rep = hb.analyze_document(&docs, &0).unwrap();
    let ft_oracle = detect_hb_races_fasttrack(&sigma1);

    assert!(hb_rep.has_race);
    assert_eq!(hb_rep.raced_vars, vec![y]);
    assert_eq!(hb_rep.raced_vars, ft_oracle.raced_vars);

    let mut ls = LockSetZipTrackAnalyzer::new();
    let ls_rep = ls.analyze_document(&docs, &0).unwrap();
    let er_oracle = detect_lockset_violations_eraser(&sigma1);

    assert!(ls_rep.has_violation);
    assert_eq!(ls_rep.violated_vars, vec![x, y]);
    assert_eq!(ls_rep.violated_vars, er_oracle.raced_vars);
}

/// Figure 3 (`σ2`) from Kini, Mathur, Viswanathan (ESEC/FSE 2018):
/// - NO HB-race and NO LockSet violation.
#[test]
fn test_paper_figure_3_sigma2() {
    let x: VarId = 1;
    let y: VarId = 2;
    let z: VarId = 3;
    let l: LockId = 1;

    let sigma2 = vec![
        TraceEvent::read(1, x),    // 1
        TraceEvent::acquire(1, l), // 2
        TraceEvent::write(1, y),   // 3
        TraceEvent::release(1, l), // 4
        TraceEvent::acquire(2, l), // 5
        TraceEvent::read(2, x),    // 6
        TraceEvent::write(2, y),   // 7
        TraceEvent::release(2, l), // 8
        TraceEvent::read(2, x),    // 9
        TraceEvent::write(1, z),   // 10
    ];

    let mut docs = SequiturDocuments::<TraceEvent, u64>::new();
    docs.extend_document_from_slice(0, &sigma2);

    let mut hb = HbZipTrackAnalyzer::new();
    let hb_rep = hb.analyze_document(&docs, &0).unwrap();
    let ft_oracle = detect_hb_races_fasttrack(&sigma2);

    assert!(!hb_rep.has_race);
    assert!(hb_rep.raced_vars.is_empty());
    assert_eq!(hb_rep.raced_vars, ft_oracle.raced_vars);

    let mut ls = LockSetZipTrackAnalyzer::new();
    let ls_rep = ls.analyze_document(&docs, &0).unwrap();
    let er_oracle = detect_lockset_violations_eraser(&sigma2);

    assert!(!ls_rep.has_violation);
    assert!(ls_rep.violated_vars.is_empty());
    assert_eq!(ls_rep.violated_vars, er_oracle.raced_vars);
}

/// Tests reentrant lock handling across repeated grammar chunks (Figure 5 of paper)
/// and entity overflow (`tid >= 64`, `lock >= 64`).
#[test]
fn test_reentrant_locks_and_high_entity_ids() {
    let t1: ThreadId = 70;
    let t2: ThreadId = 130;
    let l: LockId = 99;
    let x: VarId = 42;

    let mut trace = Vec::new();
    trace.push(TraceEvent::fork(t1, t2));
    for _ in 0..8 {
        trace.push(TraceEvent::acquire(t1, l));
        trace.push(TraceEvent::acquire(t1, l));
        trace.push(TraceEvent::write(t1, x));
        trace.push(TraceEvent::release(t1, l));
        trace.push(TraceEvent::read(t1, x)); // Still protected by outer acquire!
        trace.push(TraceEvent::release(t1, l));

        trace.push(TraceEvent::acquire(t2, l));
        trace.push(TraceEvent::write(t2, x));
        trace.push(TraceEvent::release(t2, l));
    }
    trace.push(TraceEvent::join(t1, t2));

    let mut docs = SequiturDocuments::<TraceEvent, u64>::new();
    docs.extend_document_from_slice(0, &trace);

    let mut hb = HbZipTrackAnalyzer::new();
    let hb_rep = hb.analyze_document(&docs, &0).unwrap();
    assert!(!hb_rep.has_race);
    assert_eq!(
        hb_rep.raced_vars,
        detect_hb_races_fasttrack(&trace).raced_vars
    );

    let mut ls = LockSetZipTrackAnalyzer::new();
    let ls_rep = ls.analyze_document(&docs, &0).unwrap();
    assert!(!ls_rep.has_violation);
    assert_eq!(
        ls_rep.violated_vars,
        detect_lockset_violations_eraser(&trace).raced_vars
    );
}

/// Tests cross-execution rule KV store sharing across 25 similar executions
/// (matching our fuzzing workflow: analyze each execution incrementally as it
/// arrives into `SequiturDocuments`).
#[test]
fn test_cross_execution_rule_kv_store_reuse() {
    let mut docs = SequiturDocuments::<TraceEvent, u64>::new();
    let mut hb = HbZipTrackAnalyzer::new();
    let mut ls = LockSetZipTrackAnalyzer::new();

    let mut later_hits = 0usize;
    let mut later_misses = 0usize;

    for exec in 0..25u64 {
        let mut trace = Vec::new();
        trace.push(TraceEvent::write(0, 1));
        trace.push(TraceEvent::fork(0, 1));
        trace.push(TraceEvent::fork(0, 2));

        // Common repetitive synchronized work shared across all executions.
        for _ in 0..20 {
            trace.push(TraceEvent::acquire(1, 10));
            trace.push(TraceEvent::read(1, 2));
            trace.push(TraceEvent::write(1, 2));
            trace.push(TraceEvent::release(1, 10));

            trace.push(TraceEvent::acquire(2, 10));
            trace.push(TraceEvent::read(2, 2));
            trace.push(TraceEvent::write(2, 2));
            trace.push(TraceEvent::release(2, 10));
        }

        // Small per-execution variation; inject a real race on every 5th execution!
        let racy = exec % 5 == 4;
        if racy {
            trace.push(TraceEvent::write(1, 99));
            trace.push(TraceEvent::write(2, 99));
        } else {
            trace.push(TraceEvent::acquire(1, 11));
            trace.push(TraceEvent::write(1, 50 + (exec as u32 % 3)));
            trace.push(TraceEvent::release(1, 11));
        }

        trace.push(TraceEvent::join(0, 1));
        trace.push(TraceEvent::join(0, 2));

        docs.extend_document_from_slice(exec, &trace);
        let hb_rep = hb.analyze_document(&docs, &exec).unwrap();
        let ls_rep = ls.analyze_document(&docs, &exec).unwrap();

        let ft = detect_hb_races_fasttrack(&trace);
        let er = detect_lockset_violations_eraser(&trace);
        assert_eq!(hb_rep.has_race, racy, "exec {exec}");
        assert_eq!(hb_rep.raced_vars, ft.raced_vars, "exec {exec}");
        assert_eq!(ls_rep.violated_vars, er.raced_vars, "exec {exec}");

        if exec >= 5 {
            later_hits += hb_rep.rule_cache_hits;
            later_misses += hb_rep.rule_cache_misses;
        }
    }

    let hit_rate = (later_hits as f64 / (later_hits + later_misses) as f64) * 100.0;
    assert!(
        hit_rate > 85.0,
        "expected >85% cross-execution rule KV cache hit rate, got {hit_rate:.1}% (hits={later_hits}, misses={later_misses})"
    );
}

/// High-repetition multi-threaded workload (analogous to Figure 1 / `bufwriter`
/// in Kini et al., ESEC/FSE 2018) across 20 similar fuzzing executions: verifies
/// exact equivalence with uncompressed FastTrack AND substantial speedup from
/// grammar compression + cross-execution rule KV store reuse.
#[test]
fn test_high_repetition_mt_beats_fasttrack_and_matches_exact() {
    use crate::{evaluate_trace_corpus, RecordedExecution};

    let mut execs = Vec::new();
    for exec_id in 0..20u64 {
        let mut trace = Vec::with_capacity(6000);
        trace.push(TraceEvent::write(0, 0));
        trace.push(TraceEvent::fork(0, 1));
        trace.push(TraceEvent::fork(0, 2));

        // 250 synchronized loop iterations per execution (~3,000 events/exec).
        for _ in 0..250 {
            trace.push(TraceEvent::acquire(1, 0));
            trace.push(TraceEvent::read(1, 1));
            trace.push(TraceEvent::write(1, 1));
            trace.push(TraceEvent::read(1, 2));
            trace.push(TraceEvent::write(1, 2));
            trace.push(TraceEvent::release(1, 0));

            trace.push(TraceEvent::acquire(2, 0));
            trace.push(TraceEvent::read(2, 1));
            trace.push(TraceEvent::write(2, 1));
            trace.push(TraceEvent::read(2, 2));
            trace.push(TraceEvent::write(2, 2));
            trace.push(TraceEvent::release(2, 0));
        }

        // Small per-execution variation; inject an HB race on exec 10.
        if exec_id == 10 {
            trace.push(TraceEvent::write(1, 999));
            trace.push(TraceEvent::write(2, 999));
        } else {
            trace.push(TraceEvent::acquire(1, 1));
            trace.push(TraceEvent::write(1, 100 + (exec_id as u32 % 4)));
            trace.push(TraceEvent::release(1, 1));
        }

        trace.push(TraceEvent::join(0, 1));
        trace.push(TraceEvent::join(0, 2));
        trace.push(TraceEvent::read(0, 1));
        execs.push(RecordedExecution {
            exec_id,
            events: trace,
        });
    }

    let rep = evaluate_trace_corpus(&execs);
    eprintln!(
        "[high-rep MT 20-exec] events={} ratio={:.2}% rules={} hits={} misses={} hit_rate={:.1}% | fasttrack={:.2}ms vs ziptrack_cached={:.2}ms ({:.2}x) vs cold={:.2}ms ({:.2}x)",
        rep.profile.total_events,
        rep.compression_ratio_pct,
        rep.num_rules,
        rep.total_rule_cache_hits,
        rep.total_rule_cache_misses,
        rep.cache_hit_rate_pct,
        rep.fasttrack_time.as_secs_f64() * 1000.0,
        rep.ziptrack_cached_time.as_secs_f64() * 1000.0,
        rep.speedup_vs_fasttrack,
        rep.ziptrack_cold_time.as_secs_f64() * 1000.0,
        rep.speedup_vs_cold_ziptrack,
    );
    assert!(rep.exact_match_with_fasttrack);
    assert_eq!(rep.races_detected, 1);
    assert!(
        rep.compression_ratio_pct < 2.0,
        "expected <2% ratio on repetitive MT corpus, got {:.2}%",
        rep.compression_ratio_pct
    );
    assert!(
        rep.cache_hit_rate_pct > 70.0,
        "expected >70% rule KV store hit rate, got {:.2}%",
        rep.cache_hit_rate_pct
    );
    #[cfg(not(debug_assertions))]
    assert!(
        rep.speedup_vs_fasttrack > 5.0,
        "expected >5x speedup over uncompressed FastTrack on high-repetition MT traces, got {:.2}x",
        rep.speedup_vs_fasttrack
    );
}

/// Generates a well-formed multi-threaded trace from raw fuzzer bytes:
/// - Main thread `0` forks `num_workers` child threads (`1..=num_workers`).
/// - Threads perform reads, writes, and well-nested reentrant mutex acquire/release
///   (with proper mutual exclusion: at most one thread holds lock `l` at any time!).
/// - Includes repeated bursts so Sequitur builds non-trivial multi-level grammars.
/// - All still-held locks are released before main thread joins all workers.
fn build_valid_mt_trace(
    seed_ops: &[u8],
    num_workers: u16,
    num_locks: u32,
    num_vars: u32,
) -> Vec<TraceEvent> {
    let mut trace = Vec::new();
    let total_threads = num_workers + 1;

    // Pre-fork init writes on main thread 0.
    for v in 0..num_vars.min(2) {
        trace.push(TraceEvent::write(0, v));
    }
    for w in 1..=num_workers {
        trace.push(TraceEvent::fork(0, w));
    }

    // Lock ownership: lock_id -> (owner_tid, depth)
    let mut lock_owner: HashMap<LockId, (ThreadId, u32)> = HashMap::new();

    for &b in seed_ops {
        let tid = (b as u16) % total_threads;
        let kind = (b >> 2) % 6;
        let target = ((b >> 5) as u32) % num_vars.max(1);
        let lock = ((b >> 5) as u32) % num_locks.max(1);

        match kind {
            0 | 1 => {
                // Repeated read burst (encourages grammar rules)
                let reps = if (b & 1) == 0 { 1 } else { 3 };
                for _ in 0..reps {
                    trace.push(TraceEvent::read(tid, target));
                }
            }
            2 | 3 => {
                let reps = if (b & 1) == 0 { 1 } else { 2 };
                for _ in 0..reps {
                    trace.push(TraceEvent::write(tid, target));
                }
            }
            4 => {
                // Acquire lock if free or already owned by `tid` (reentrant!).
                match lock_owner.get_mut(&lock) {
                    None => {
                        lock_owner.insert(lock, (tid, 1));
                        trace.push(TraceEvent::acquire(tid, lock));
                    }
                    Some((owner, depth)) if *owner == tid && *depth < 3 => {
                        *depth += 1;
                        trace.push(TraceEvent::acquire(tid, lock));
                    }
                    _ => {
                        // Lock held by another thread: emit a read instead.
                        trace.push(TraceEvent::read(tid, target));
                    }
                }
            }
            _ => {
                // Release lock if owned by `tid`.
                if let Some((owner, depth)) = lock_owner.get_mut(&lock) {
                    if *owner == tid {
                        trace.push(TraceEvent::release(tid, lock));
                        *depth -= 1;
                        if *depth == 0 {
                            lock_owner.remove(&lock);
                        }
                    }
                }
            }
        }
    }

    // Release all remaining held locks cleanly before joins.
    let mut rem: Vec<(LockId, ThreadId, u32)> = lock_owner
        .into_iter()
        .map(|(l, (t, d))| (l, t, d))
        .collect();
    rem.sort_unstable();
    for (l, t, d) in rem {
        for _ in 0..d {
            trace.push(TraceEvent::release(t, l));
        }
    }

    for w in 1..=num_workers {
        trace.push(TraceEvent::join(0, w));
    }
    // Post-join access on main thread 0 (must be HB-ordered after all worker accesses!).
    trace.push(TraceEvent::write(0, 0));
    trace
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Differential property test: across random sequences of multi-threaded executions
    /// compressed into a shared `SequiturDocuments` grammar, the incremental ZipTrack HB
    /// and LockSet analyzers (reusing their persistent rule-keyed KV stores across
    /// executions!) MUST match the uncompressed FastTrack and Eraser oracles on EVERY
    /// single execution and EVERY single racing variable.
    #[test]
    fn prop_ziptrack_matches_uncompressed_oracles_multi_exec(
        num_workers in 1u16..=4u16,
        num_locks in 1u32..=3u32,
        num_vars in 1u32..=5u32,
        exec_seeds in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..80), 1..10),
    ) {
        let mut docs = SequiturDocuments::<TraceEvent, u64>::new();
        let mut hb = HbZipTrackAnalyzer::new();
        let mut ls = LockSetZipTrackAnalyzer::new();

        for (exec_id, seed_ops) in exec_seeds.iter().enumerate() {
            let trace = build_valid_mt_trace(seed_ops, num_workers, num_locks, num_vars);
            docs.extend_document_from_slice(exec_id as u64, &trace);

            let hb_rep = hb.analyze_document(&docs, &(exec_id as u64)).unwrap();
            let ft_oracle = detect_hb_races_fasttrack(&trace);
            prop_assert_eq!(hb_rep.has_race, ft_oracle.has_race);
            prop_assert_eq!(hb_rep.raced_vars, ft_oracle.raced_vars);

            let ls_rep = ls.analyze_document(&docs, &(exec_id as u64)).unwrap();
            let er_oracle = detect_lockset_violations_eraser(&trace);
            prop_assert_eq!(ls_rep.has_violation, er_oracle.has_race);
            prop_assert_eq!(ls_rep.violated_vars, er_oracle.raced_vars);
        }
    }
}

use crate::recorder::{GrammarBackend, TraceRecorder};
use crate::trace_log::{compress_traces_offline, TraceExecution, TraceLogReader, TraceLogWriter};
use proptest::prelude::*;
use tempfile::tempdir;

#[test]
fn test_similar_back_to_back_executions_small_delta() {
    for backend in [GrammarBackend::Sequitur, GrammarBackend::SequiturRle] {
        let mut rec = TraceRecorder::new(backend);

        // Simulate a 200-branch trace representing parsing a structured input
        let mut trace1: Vec<u32> = Vec::new();
        for i in 0..200u32 {
            trace1.push(2 + (i % 37));
        }

        // Second execution differs in only 2 branches near the end
        let mut trace2 = trace1.clone();
        trace2[180] = 999;
        trace2[181] = 1001;

        // Third execution identical to trace1
        let trace3 = trace1.clone();

        let d1 = rec.commit_trace(&trace1);
        let d2 = rec.commit_trace(&trace2);
        let d3 = rec.commit_trace(&trace3);

        // First execution establishes the baseline grammar size.
        assert!(d1.delta_grammar_units > 0);
        // Back-to-back similar execution should add far fewer units than its raw length.
        assert!(
            d2.delta_grammar_units < (trace2.len() as isize) / 4,
            "backend={:?}: expected small delta for similar execution, got {} (raw len={})",
            backend,
            d2.delta_grammar_units,
            trace2.len()
        );
        // Identical third execution should add only a tiny fraction of its raw length.
        assert!(
            d3.delta_grammar_units <= (trace3.len() as isize) / 10,
            "backend={:?}: expected tiny delta for identical execution, got {} (raw len={})",
            backend,
            d3.delta_grammar_units,
            trace3.len()
        );

        // Lossless reconstruction for every execution
        assert_eq!(rec.reconstruct_execution(0).unwrap(), trace1);
        assert_eq!(rec.reconstruct_execution(1).unwrap(), trace2);
        assert_eq!(rec.reconstruct_execution(2).unwrap(), trace3);
    }
}

#[test]
fn test_trace_log_roundtrip_and_offline_compression() {
    let dir = tempdir().unwrap();
    let log_path = dir.path().join("traces.sqtr");

    let traces = vec![
        TraceExecution {
            exec_id: 0,
            branches: vec![2, 4, 6, 8, 8, 8, 8, 8, 10, 12],
        },
        TraceExecution {
            exec_id: 1,
            branches: vec![2, 4, 6, 8, 8, 8, 8, 8, 10, 14],
        },
        TraceExecution {
            exec_id: 2,
            branches: vec![],
        },
        TraceExecution {
            exec_id: 3,
            branches: vec![2, 4, 6, 8, 8, 8, 8, 8, 10, 12],
        },
    ];

    {
        let mut writer = TraceLogWriter::create(&log_path).unwrap();
        for exec in &traces {
            writer
                .write_execution(exec.exec_id, &exec.branches)
                .unwrap();
        }
        writer.flush().unwrap();
        assert_eq!(writer.executions_written(), 4);
    }

    let read_back = TraceLogReader::open(&log_path).unwrap().read_all().unwrap();
    assert_eq!(read_back, traces);

    let report = compress_traces_offline(&read_back, true);
    assert_eq!(report.num_executions, 4);
    assert!(report.sequitur_docs.verified_roundtrip);
    assert!(report.sequitur_docs_rle.verified_roundtrip);
    assert!(report.repair_concat.verified_roundtrip);
}

#[test]
fn test_recorder_streams_log_and_reconstructs() {
    let dir = tempdir().unwrap();
    let log_path = dir.path().join("streamed.sqtr");

    let mut rec = TraceRecorder::new(GrammarBackend::SequiturRle);
    rec.enable_trace_log(&log_path).unwrap();

    let t0 = vec![10, 20, 30, 40, 50, 60];
    let t1 = vec![10, 20, 30, 40, 50, 62];
    rec.commit_trace(&t0);
    rec.commit_trace(&t1);
    rec.flush_log().unwrap();

    let logged = TraceLogReader::open(&log_path).unwrap().read_all().unwrap();
    assert_eq!(logged.len(), 2);
    assert_eq!(logged[0].branches, t0);
    assert_eq!(logged[1].branches, t1);
    assert_eq!(rec.reconstruct_execution(0).unwrap(), t0);
    assert_eq!(rec.reconstruct_execution(1).unwrap(), t1);
}

proptest! {
    #[test]
    fn prop_recorder_lossless_multi_exec(
        traces in prop::collection::vec(prop::collection::vec(2u32..32, 0..80), 1..15)
    ) {
        for backend in [GrammarBackend::Sequitur, GrammarBackend::SequiturRle] {
            let mut rec = TraceRecorder::new(backend);
            for trace in &traces {
                rec.commit_trace(trace);
            }
            for (idx, expected) in traces.iter().enumerate() {
                let got = rec.reconstruct_execution(idx as u64).unwrap();
                prop_assert_eq!(&got, expected);
            }
        }
    }

    #[test]
    fn prop_incremental_matches_buffered_exact(
        traces in prop::collection::vec(prop::collection::vec(2u32..32, 0..80), 1..15)
    ) {
        for backend in [GrammarBackend::Sequitur, GrammarBackend::SequiturRle] {
            let mut buffered = TraceRecorder::new(backend);
            let mut incremental = TraceRecorder::new(backend);

            for trace in &traces {
                let d_buf = buffered.commit_trace(trace);

                incremental.begin_incremental_exec();
                for &b in trace {
                    incremental.push_branch_incremental(b);
                }
                let d_inc = incremental.end_incremental_exec().unwrap();

                prop_assert_eq!(d_buf, d_inc);
            }

            let s_buf = buffered.stats();
            let s_inc = incremental.stats();
            prop_assert_eq!(s_buf.num_executions, s_inc.num_executions);
            prop_assert_eq!(s_buf.total_branches, s_inc.total_branches);
            prop_assert_eq!(s_buf.total_grammar_units, s_inc.total_grammar_units);
            prop_assert_eq!(s_buf.num_rules, s_inc.num_rules);

            for (idx, expected) in traces.iter().enumerate() {
                prop_assert_eq!(&incremental.reconstruct_execution(idx as u64).unwrap(), expected);
            }
        }
    }
}

#[test]
fn test_incremental_streaming_trace_log() {
    let dir = tempdir().unwrap();
    let log_path = dir.path().join("incremental.sqtr");

    let mut rec = TraceRecorder::new(GrammarBackend::Sequitur);
    rec.enable_trace_log(&log_path).unwrap();

    let traces = vec![
        vec![2u32, 4, 6, 8, 2, 4, 6, 8],
        vec![],
        vec![2, 4, 6, 8, 2, 4, 6, 10],
    ];

    for trace in &traces {
        rec.begin_incremental_exec();
        for &b in trace {
            rec.push_branch_incremental(b);
        }
        rec.end_incremental_exec().unwrap();
    }
    rec.flush_log().unwrap();

    let logged = TraceLogReader::open(&log_path).unwrap().read_all().unwrap();
    assert_eq!(logged.len(), traces.len());
    for (got, expected) in logged.iter().zip(&traces) {
        assert_eq!(&got.branches, expected);
    }
}

#[test]
fn test_sqgr_grammar_save_load_and_seeded_recorder() {
    use crate::trace_log::{
        build_repair_grammar_from_traces, evaluate_seeded_workflow, load_repair_grammar,
        save_repair_grammar,
    };

    let dir = tempdir().unwrap();
    let sqgr_path = dir.path().join("corpus.sqgr");

    let mut base: Vec<u32> = (2..62).map(|x| x * 2).collect();
    let mut corpus = Vec::new();
    for i in 0..8u64 {
        let mut t = base.clone();
        t[(i as usize * 7) % base.len()] ^= 1;
        corpus.push(TraceExecution {
            exec_id: i,
            branches: t,
        });
    }
    let mut fuzz = Vec::new();
    for i in 0..16u64 {
        let mut t = base.clone();
        t[(i as usize * 5 + 3) % base.len()] ^= 1;
        fuzz.push(TraceExecution {
            exec_id: 100 + i,
            branches: t,
        });
    }
    base[0] ^= 1;

    let repair_docs = build_repair_grammar_from_traces(&corpus);
    save_repair_grammar(&sqgr_path, &repair_docs).unwrap();
    let loaded = load_repair_grammar(&sqgr_path).unwrap();

    let mut rec = TraceRecorder::from_seed_grammar(loaded);
    let init_stats = rec.stats();
    assert_eq!(init_stats.seeded_executions, corpus.len());
    assert!(init_stats.seeded_rules > 0);

    for exec in &fuzz {
        rec.commit_trace(&exec.branches);
    }
    let final_stats = rec.stats();
    assert_eq!(final_stats.num_executions, corpus.len() + fuzz.len());

    // Lossless reconstruction of both seeded corpus docs and new fuzz docs
    for (i, exec) in corpus.iter().enumerate() {
        assert_eq!(rec.reconstruct_execution(i as u64).unwrap(), exec.branches);
    }
    for (j, exec) in fuzz.iter().enumerate() {
        let id = (corpus.len() + j) as u64;
        assert_eq!(rec.reconstruct_execution(id).unwrap(), exec.branches);
    }

    let report = evaluate_seeded_workflow(&corpus, &fuzz, true);
    assert!(report.online_only.verified_roundtrip);
    assert!(report.repair_seeded.verified_roundtrip);
    assert!(report.repair_all_offline.verified_roundtrip);
}

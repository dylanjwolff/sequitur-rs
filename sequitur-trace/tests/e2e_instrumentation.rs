//! End-to-end tests that compile real C and C++ programs with `SequiturBranchPass`,
//! link them against `libsequitur_trace.a` + `libFuzzer`, and verify:
//! - Both `-O0` and `-O2` instrumentation
//! - Both C and C++ targets, including `if`, loops, and `switch` statements
//! - Multi-translation-unit global guard registration
//! - Small incremental grammar growth for similar back-to-back executions
//! - In-process libFuzzer fuzzing loop (`-runs=N`) with shared Sequitur grammar
//! - Trace logging to `.sqtr` and offline lossless roundtrip verification

use sequitur_trace::{
    build_repair_grammar_from_traces, compress_traces_offline, evaluate_seeded_workflow,
    save_repair_grammar, FuzzerBuildConfig, TraceLogReader,
};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

const TOY_HELPER_C: &str = r#"
#include <stddef.h>
#include <stdint.h>

uint32_t toy_checksum(const uint8_t *data, size_t size) {
    uint32_t acc = 0;
    for (size_t i = 0; i < size; i++) {
        uint8_t b = data[i];
        switch (b & 3) {
            case 0:
                acc += (uint32_t)b * 3u;
                break;
            case 1:
                acc ^= ((uint32_t)b << 2);
                break;
            case 2:
                if (b > 100) {
                    acc += 17;
                } else {
                    acc += 5;
                }
                break;
            default:
                acc = (acc << 1) | (b & 1);
                break;
        }
    }
    return acc;
}
"#;

const TOY_HARNESS_C: &str = r#"
#include <stddef.h>
#include <stdint.h>

extern uint32_t toy_checksum(const uint8_t *data, size_t size);

static volatile uint32_t g_sink = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    uint32_t sum = toy_checksum(data, size);

    // Structured header checks to exercise nested branches
    if (data[0] == 'S') {
        if (data[1] == 'E') {
            if (data[2] == 'Q') {
                if (data[3] == '!') {
                    sum ^= 0x12345678u;
                }
            }
        }
    }

    // Tight loop to exercise repeated branch patterns (RLE vs standard)
    uint32_t loops = (size > 32) ? 32 : (uint32_t)size;
    for (uint32_t i = 0; i < loops; i++) {
        if ((data[i] & 1) == 0) {
            sum += i;
        } else {
            sum -= i;
        }
    }

    g_sink = sum;
    return 0;
}
"#;

const TOY_CPP_HARNESS: &str = r#"
#include <cstddef>
#include <cstdint>
#include <vector>

namespace {
struct Parser {
    uint32_t state = 0;
    void feed(uint8_t b) {
        switch (b % 4) {
            case 0: state += b; break;
            case 1: state ^= (uint32_t)b << 3; break;
            case 2: state = (state * 33u) + b; break;
            default: state -= (b > 64) ? 1u : 2u; break;
        }
    }
};
} // namespace

static volatile uint32_t g_cpp_sink = 0;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    Parser p;
    std::vector<uint8_t> buf(data, data + (size < 64 ? size : 64));
    for (uint8_t b : buf) {
        p.feed(b);
    }
    if (p.state % 7 == 0) {
        g_cpp_sink = p.state;
    }
    return 0;
}
"#;

#[derive(Debug)]
struct ParsedStats {
    kv: HashMap<String, String>,
    execs: Vec<(u64, usize, usize, isize, usize)>,
}

fn parse_stats_file(path: &Path) -> ParsedStats {
    let text = fs::read_to_string(path).expect("failed to read stats output");
    let mut kv = HashMap::new();
    let mut execs = Vec::new();

    for line in text.lines() {
        if line.starts_with("exec=") {
            let mut vals = HashMap::new();
            for part in line.split_whitespace() {
                if let Some((k, v)) = part.split_once('=') {
                    vals.insert(k, v);
                }
            }
            execs.push((
                vals["exec"].parse().unwrap(),
                vals["branches"].parse().unwrap(),
                vals["units"].parse().unwrap(),
                vals["delta"].parse().unwrap(),
                vals["rules"].parse().unwrap(),
            ));
        } else if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.to_string(), v.to_string());
        }
    }

    ParsedStats { kv, execs }
}

#[test]
fn test_multi_tu_c_o2_and_o0_similar_back_to_back_and_fuzz_loop() {
    for opt in ["-O2", "-O0"] {
        let dir = tempdir().unwrap();
        let helper_c = dir.path().join("helper.c");
        let harness_c = dir.path().join("harness.c");
        fs::write(&helper_c, TOY_HELPER_C).unwrap();
        fs::write(&harness_c, TOY_HARNESS_C).unwrap();

        let bin_path = dir.path().join("toy_fuzzer");
        let mut cfg = FuzzerBuildConfig::new(&bin_path);
        cfg.opt_level = opt.to_string();
        cfg.sources.push(helper_c);
        cfg.sources.push(harness_c);
        cfg.build(&dir.path().join("objs"))
            .expect("failed to build toy C fuzzer");

        // --- Part 1: Two similar executions back-to-back ---
        let seed_a = dir.path().join("seed_a");
        let seed_b = dir.path().join("seed_b");
        let mut input_a =
            b"SEQ!0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec();
        let mut input_b = input_a.clone();
        // Mutate a single byte near the end so almost all branches match
        *input_b.last_mut().unwrap() ^= 0x01;
        // Ensure seed_a is unchanged
        input_a[4] = b'0';
        fs::write(&seed_a, &input_a).unwrap();
        fs::write(&seed_b, &input_b).unwrap();

        let stats_file = dir.path().join("back_to_back.stats");
        let log_file = dir.path().join("back_to_back.sqtr");

        let out = Command::new(&bin_path)
            .arg(&seed_a)
            .arg(&seed_b)
            .env("SEQUITUR_BACKEND", "rle")
            .env("SEQUITUR_STATS_OUT", &stats_file)
            .env("SEQUITUR_TRACE_LOG", &log_file)
            .output()
            .expect("failed to execute toy_fuzzer");
        assert!(
            out.status.success(),
            "opt={opt}: toy_fuzzer failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let parsed = parse_stats_file(&stats_file);
        let guards: u32 = parsed.kv["guards"].parse().unwrap();
        assert!(
            guards >= 10,
            "opt={opt}: expected guards from both TUs, got {guards}"
        );
        assert_eq!(parsed.execs.len(), 2, "opt={opt}: expected 2 executions");

        let (_, branches_0, units_0, delta_0, _) = parsed.execs[0];
        let (_, branches_1, _units_1, delta_1, rules_1) = parsed.execs[1];

        assert!(
            branches_0 > 100 && branches_1 > 100,
            "opt={opt}: expected >100 branches per exec, got {branches_0}, {branches_1}"
        );
        assert!(delta_0 > 0);
        // Back-to-back similar execution must add much less than the first execution's size!
        assert!(
            delta_1 < (units_0 as isize) / 2,
            "opt={opt}: second similar execution delta ({delta_1}) was too large vs first ({units_0}, raw branches={branches_1})"
        );
        assert!(
            rules_1 > 0,
            "opt={opt}: expected shared rules to be created"
        );

        // Verify trace log matches and compresses losslessly offline
        let logged = TraceLogReader::open(&log_file).unwrap().read_all().unwrap();
        assert_eq!(logged.len(), 2);
        assert_eq!(logged[0].branches.len(), branches_0);
        assert_eq!(logged[1].branches.len(), branches_1);
        let report = compress_traces_offline(&logged, true);
        assert!(report.sequitur_docs.verified_roundtrip);
        assert!(report.sequitur_docs_rle.verified_roundtrip);
        assert!(report.repair_concat.verified_roundtrip);

        // --- Part 2: In-process libFuzzer fuzzing loop (-runs=250) ---
        let corpus = dir.path().join("corpus");
        fs::create_dir_all(&corpus).unwrap();
        fs::write(corpus.join("seed"), &input_a).unwrap();

        let fuzz_stats = dir.path().join("fuzz.stats");
        let fuzz_log = dir.path().join("fuzz.sqtr");

        let out = Command::new(&bin_path)
            .arg("-runs=250")
            .arg("-max_len=128")
            .arg(&corpus)
            .env("SEQUITUR_BACKEND", "rle")
            .env("SEQUITUR_STATS_OUT", &fuzz_stats)
            .env("SEQUITUR_TRACE_LOG", &fuzz_log)
            .output()
            .expect("failed to run libFuzzer loop");
        assert!(
            out.status.success(),
            "opt={opt}: libFuzzer loop failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let fuzz_parsed = parse_stats_file(&fuzz_stats);
        let exec_count: usize = fuzz_parsed.kv["executions"].parse().unwrap();
        let ratio: f64 = fuzz_parsed.kv["compression_ratio_pct"].parse().unwrap();
        assert!(
            exec_count >= 250,
            "opt={opt}: expected >=250 fuzz executions, got {exec_count}"
        );
        assert!(
            ratio < 25.0,
            "opt={opt}: expected strong shared-grammar compression (<25%), got {ratio:.2}%"
        );

        let fuzz_traces = TraceLogReader::open(&fuzz_log).unwrap().read_all().unwrap();
        assert_eq!(fuzz_traces.len(), exec_count);
        let offline = compress_traces_offline(&fuzz_traces, true);
        assert!(offline.sequitur_docs.verified_roundtrip);
        assert!(offline.sequitur_docs_rle.verified_roundtrip);
        assert!(offline.repair_concat.verified_roundtrip);
    }
}

#[test]
fn test_cpp_target_instrumentation_and_libfuzzer() {
    let dir = tempdir().unwrap();
    let harness_cpp = dir.path().join("harness.cpp");
    fs::write(&harness_cpp, TOY_CPP_HARNESS).unwrap();

    let bin_path = dir.path().join("toy_cpp_fuzzer");
    let mut cfg = FuzzerBuildConfig::new(&bin_path);
    cfg.sources.push(harness_cpp);
    cfg.build(&dir.path().join("objs"))
        .expect("failed to build toy C++ fuzzer");

    let corpus = dir.path().join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(corpus.join("seed"), b"hello cpp fuzzing world!").unwrap();

    let stats_file = dir.path().join("cpp.stats");
    let log_file = dir.path().join("cpp.sqtr");

    let out = Command::new(&bin_path)
        .arg("-runs=150")
        .arg("-max_len=64")
        .arg(&corpus)
        .env("SEQUITUR_BACKEND", "sequitur")
        .env("SEQUITUR_STATS_OUT", &stats_file)
        .env("SEQUITUR_TRACE_LOG", &log_file)
        .output()
        .expect("failed to run C++ fuzzer");
    assert!(
        out.status.success(),
        "C++ fuzzer failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed = parse_stats_file(&stats_file);
    let execs: usize = parsed.kv["executions"].parse().unwrap();
    let total_branches: usize = parsed.kv["total_branches"].parse().unwrap();
    let ratio: f64 = parsed.kv["compression_ratio_pct"].parse().unwrap();
    assert!(execs >= 150);
    assert!(total_branches > 1_000);
    assert!(
        ratio < 30.0,
        "expected <30% ratio on C++ target, got {ratio:.2}%"
    );

    let logged = TraceLogReader::open(&log_file).unwrap().read_all().unwrap();
    assert_eq!(logged.len(), execs);
    let offline = compress_traces_offline(&logged, true);
    assert!(offline.sequitur_docs.verified_roundtrip);
    assert!(offline.sequitur_docs_rle.verified_roundtrip);
    assert!(offline.repair_concat.verified_roundtrip);
}

#[test]
fn test_incremental_mode_runtime_flag_and_build_flag() {
    let dir = tempdir().unwrap();
    let helper_c = dir.path().join("helper.c");
    let harness_c = dir.path().join("harness.c");
    fs::write(&helper_c, TOY_HELPER_C).unwrap();
    fs::write(&harness_c, TOY_HARNESS_C).unwrap();

    // 1. Default (buffered) binary, toggled via SEQUITUR_MODE=incremental
    let bin_buf = dir.path().join("toy_buf");
    let mut cfg = FuzzerBuildConfig::new(&bin_buf);
    cfg.sources.push(helper_c.clone());
    cfg.sources.push(harness_c.clone());
    cfg.build(&dir.path().join("objs_buf")).unwrap();

    let seed = b"SEQ!0123456789abcdefghijklmnopqrstuvwxyz";
    let corpus_buf = dir.path().join("corpus_buf");
    let corpus_inc = dir.path().join("corpus_inc");
    fs::create_dir_all(&corpus_buf).unwrap();
    fs::create_dir_all(&corpus_inc).unwrap();
    fs::write(corpus_buf.join("seed"), seed).unwrap();
    fs::write(corpus_inc.join("seed"), seed).unwrap();

    let stats_buf = dir.path().join("buf.stats");
    let stats_inc = dir.path().join("inc.stats");
    let log_buf = dir.path().join("buf.sqtr");
    let log_inc = dir.path().join("inc.sqtr");

    let out_buf = Command::new(&bin_buf)
        .args(["-seed=42", "-runs=100", "-max_len=64"])
        .arg(&corpus_buf)
        .env("SEQUITUR_BACKEND", "sequitur")
        .env("SEQUITUR_MODE", "buffered")
        .env("SEQUITUR_STATS_OUT", &stats_buf)
        .env("SEQUITUR_TRACE_LOG", &log_buf)
        .output()
        .unwrap();
    assert!(out_buf.status.success());

    let out_inc = Command::new(&bin_buf)
        .args(["-seed=42", "-runs=100", "-max_len=64"])
        .arg(&corpus_inc)
        .env("SEQUITUR_BACKEND", "sequitur")
        .env("SEQUITUR_MODE", "incremental")
        .env("SEQUITUR_STATS_OUT", &stats_inc)
        .env("SEQUITUR_TRACE_LOG", &log_inc)
        .output()
        .unwrap();
    assert!(out_inc.status.success());

    let p_buf = parse_stats_file(&stats_buf);
    let p_inc = parse_stats_file(&stats_inc);
    assert_eq!(p_buf.kv["mode"], "buffered");
    assert_eq!(p_inc.kv["mode"], "incremental");
    assert_eq!(p_buf.kv["executions"], p_inc.kv["executions"]);
    assert_eq!(p_buf.kv["total_branches"], p_inc.kv["total_branches"]);
    assert_eq!(p_buf.kv["grammar_units"], p_inc.kv["grammar_units"]);
    assert_eq!(p_buf.kv["num_rules"], p_inc.kv["num_rules"]);

    let t_buf = TraceLogReader::open(&log_buf).unwrap().read_all().unwrap();
    let t_inc = TraceLogReader::open(&log_inc).unwrap().read_all().unwrap();
    assert_eq!(t_buf, t_inc);

    // 2. Binary built with `incremental = true` (--incremental) defaults to incremental,
    //    and can still be overridden at runtime with SEQUITUR_INCREMENTAL=0.
    let bin_inc = dir.path().join("toy_inc");
    let mut cfg_inc = FuzzerBuildConfig::new(&bin_inc);
    cfg_inc.incremental = true;
    cfg_inc.sources.push(helper_c);
    cfg_inc.sources.push(harness_c);
    cfg_inc.build(&dir.path().join("objs_inc")).unwrap();

    let seed_file = dir.path().join("single_seed");
    fs::write(&seed_file, seed).unwrap();

    let stats_default_inc = dir.path().join("default_inc.stats");
    let out = Command::new(&bin_inc)
        .arg(&seed_file)
        .env("SEQUITUR_STATS_OUT", &stats_default_inc)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        parse_stats_file(&stats_default_inc).kv["mode"],
        "incremental"
    );

    let stats_override = dir.path().join("override_buf.stats");
    let out = Command::new(&bin_inc)
        .arg(&seed_file)
        .env("SEQUITUR_INCREMENTAL", "0")
        .env("SEQUITUR_STATS_OUT", &stats_override)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(parse_stats_file(&stats_override).kv["mode"], "buffered");
}

#[test]
fn test_repair_seeded_corpus_workflow_e2e() {
    let dir = tempdir().unwrap();
    let helper_c = dir.path().join("helper.c");
    let harness_c = dir.path().join("harness.c");
    fs::write(&helper_c, TOY_HELPER_C).unwrap();
    fs::write(&harness_c, TOY_HARNESS_C).unwrap();

    let bin_path = dir.path().join("toy_seeded_fuzzer");
    let mut cfg = FuzzerBuildConfig::new(&bin_path);
    cfg.sources.push(helper_c);
    cfg.sources.push(harness_c);
    cfg.build(&dir.path().join("objs")).unwrap();

    // Create a diverse initial corpus of 12 seeds exercising multiple branches.
    let corpus = dir.path().join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    let seeds: Vec<Vec<u8>> = (0u8..12)
        .map(|i| {
            let mut s = b"SEQ!0123456789abcdefghijklmnopqrstuvwxyz".to_vec();
            s[0] = if i % 3 == 0 { b'S' } else { b'X' };
            s[4 + (i as usize % 20)] = i.wrapping_mul(29);
            s
        })
        .collect();
    for (i, seed) in seeds.iter().enumerate() {
        fs::write(corpus.join(format!("seed_{i:02}")), seed).unwrap();
    }

    // Stage 1: Collect initial corpus traces (log-only, -runs=0).
    let corpus_sqtr = dir.path().join("corpus.sqtr");
    let out = Command::new(&bin_path)
        .arg("-runs=0")
        .arg(&corpus)
        .env("SEQUITUR_BACKEND", "none")
        .env("SEQUITUR_TRACE_LOG", &corpus_sqtr)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "corpus trace collection failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let corpus_traces = TraceLogReader::open(&corpus_sqtr)
        .unwrap()
        .read_all()
        .unwrap();
    assert!(corpus_traces.len() >= seeds.len());

    // Stage 2: Build offline RePair grammar (.sqgr) from the initial corpus traces.
    let corpus_sqgr = dir.path().join("corpus.sqgr");
    let repair_docs = build_repair_grammar_from_traces(&corpus_traces);
    save_repair_grammar(&corpus_sqgr, &repair_docs).unwrap();

    // Stage 3: Run libFuzzer with SEQUITUR_SEED_GRAMMAR loaded into online Sequitur.
    let seeded_stats = dir.path().join("seeded.stats");
    let fuzz_sqtr = dir.path().join("fuzz.sqtr");
    let out = Command::new(&bin_path)
        .args(["-seed=7", "-runs=200", "-max_len=96"])
        .arg(&corpus)
        .env("SEQUITUR_BACKEND", "sequitur")
        .env("SEQUITUR_SEED_GRAMMAR", &corpus_sqgr)
        .env("SEQUITUR_STATS_OUT", &seeded_stats)
        .env("SEQUITUR_TRACE_LOG", &fuzz_sqtr)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "seeded fuzzer run failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed = parse_stats_file(&seeded_stats);
    let seeded_execs: usize = parsed.kv["seeded_executions"].parse().unwrap();
    let seeded_rules: usize = parsed.kv["seeded_rules"].parse().unwrap();
    let total_execs: usize = parsed.kv["executions"].parse().unwrap();
    let ratio: f64 = parsed.kv["compression_ratio_pct"].parse().unwrap();
    assert_eq!(seeded_execs, corpus_traces.len());
    assert!(seeded_rules > 0);
    assert!(total_execs >= seeded_execs + 200);
    assert!(ratio < 25.0, "expected <25% ratio, got {ratio:.2}%");

    // Verify lossless A/B comparison on the recorded corpus + fuzz traces.
    let fuzz_traces = TraceLogReader::open(&fuzz_sqtr)
        .unwrap()
        .read_all()
        .unwrap();
    let report = evaluate_seeded_workflow(&corpus_traces, &fuzz_traces, true);
    assert!(report.online_only.verified_roundtrip);
    assert!(report.repair_seeded.verified_roundtrip);
    assert!(report.repair_all_offline.verified_roundtrip);
}

/// Real OSS-Fuzz gate test against `madler/zlib` + `zlib_uncompress_fuzzer.cc`.
///
/// Run with:
/// `ZLIB_SRC_DIR=/path/to/configured/zlib cargo test --release -p sequitur-trace --test e2e_instrumentation test_oss_fuzz_zlib -- --ignored --nocapture`
#[test]
#[ignore]
fn test_oss_fuzz_zlib() {
    let zlib_dir = std::path::PathBuf::from(
        std::env::var("ZLIB_SRC_DIR")
            .expect("Set ZLIB_SRC_DIR to a configured madler/zlib checkout containing zlib_uncompress_fuzzer.cc"),
    );

    let dir = tempdir().unwrap();
    let bin_path = dir.path().join("zlib_uncompress_fuzzer");

    let mut cfg = FuzzerBuildConfig::new(&bin_path);
    cfg.include_dirs.push(zlib_dir.clone());
    for file in [
        "adler32.c",
        "compress.c",
        "crc32.c",
        "deflate.c",
        "infback.c",
        "inffast.c",
        "inflate.c",
        "inftrees.c",
        "trees.c",
        "uncompr.c",
        "zutil.c",
        "zlib_uncompress_fuzzer.cc",
    ] {
        cfg.sources.push(zlib_dir.join(file));
    }
    cfg.build(&dir.path().join("objs"))
        .expect("failed to build instrumented zlib OSS-Fuzz target");

    // Seed with two valid zlib-compressed streams (valid zlib header + stored blocks)
    // differing in 1 byte so their inflate branch traces are nearly identical.
    let make_stored_zlib = |payload: &[u8]| -> Vec<u8> {
        let len = payload.len() as u16;
        let nlen = !len;
        let mut out = vec![0x78, 0x01, 0x01]; // CMF/FLG + final stored block
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(payload);
        // Adler-32 checksum
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in payload {
            s1 = (s1 + b as u32) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        let adler = (s2 << 16) | s1;
        out.extend_from_slice(&adler.to_be_bytes());
        out
    };

    let mut payload_a = b"The quick brown fox jumps over the lazy dog. ".repeat(8);
    let mut payload_b = payload_a.clone();
    let last_idx = payload_b.len() - 5;
    payload_b[last_idx] = b'c';
    payload_a[0] = b'T';

    let seed_a = dir.path().join("z_a.bin");
    let seed_b = dir.path().join("z_b.bin");
    fs::write(&seed_a, make_stored_zlib(&payload_a)).unwrap();
    fs::write(&seed_b, make_stored_zlib(&payload_b)).unwrap();

    // 1. Back-to-back similar executions on real zlib
    let b2b_stats = dir.path().join("b2b.stats");
    let out = Command::new(&bin_path)
        .arg(&seed_a)
        .arg(&seed_b)
        .env("SEQUITUR_BACKEND", "sequitur")
        .env("SEQUITUR_STATS_OUT", &b2b_stats)
        .output()
        .expect("failed to run zlib_uncompress_fuzzer");
    assert!(
        out.status.success(),
        "zlib back-to-back failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = parse_stats_file(&b2b_stats);
    let guards: u32 = parsed.kv["guards"].parse().unwrap();
    assert!(guards > 1000, "expected >1000 zlib guards, got {guards}");
    assert_eq!(parsed.execs.len(), 2);
    let (_, b0, u0, _, _) = parsed.execs[0];
    let (_, b1, _, delta1, _) = parsed.execs[1];
    assert!(b0 > 20 && b1 > 20);
    assert!(
        delta1 < (u0 as isize) / 2,
        "second similar zlib execution delta ({delta1}) too large vs first ({u0})"
    );

    // 2. Real in-process libFuzzer fuzzing loop (-runs=1000) + trace log verification
    let corpus = dir.path().join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::copy(&seed_a, corpus.join("seed_a")).unwrap();
    let fuzz_stats = dir.path().join("fuzz.stats");
    let fuzz_log = dir.path().join("fuzz.sqtr");

    let out = Command::new(&bin_path)
        .arg("-seed=42")
        .arg("-runs=1000")
        .arg("-max_len=1024")
        .arg(&corpus)
        .env("SEQUITUR_BACKEND", "sequitur")
        .env("SEQUITUR_RECORD_DELTAS", "0")
        .env("SEQUITUR_STATS_OUT", &fuzz_stats)
        .env("SEQUITUR_TRACE_LOG", &fuzz_log)
        .output()
        .expect("failed to run zlib libFuzzer loop");
    assert!(
        out.status.success(),
        "zlib fuzz loop failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let fuzz_parsed = parse_stats_file(&fuzz_stats);
    let execs: usize = fuzz_parsed.kv["executions"].parse().unwrap();
    let ratio: f64 = fuzz_parsed.kv["compression_ratio_pct"].parse().unwrap();
    assert!(execs >= 1000);
    assert!(
        ratio < 10.0,
        "expected <10% compression ratio on 1000 zlib runs, got {ratio:.2}%"
    );

    let traces = TraceLogReader::open(&fuzz_log).unwrap().read_all().unwrap();
    assert_eq!(traces.len(), execs);
    let offline = compress_traces_offline(&traces, true);
    assert!(offline.sequitur_docs.verified_roundtrip);
    assert!(offline.sequitur_docs_rle.verified_roundtrip);
    assert!(offline.repair_concat.verified_roundtrip);

    // 3. Evaluate RePair-seeded initial-corpus preprocessing vs online-only Sequitur
    //    (using the first 20% of executions as the initial corpus).
    let split = (traces.len() / 5).max(1);
    let seeded_report = evaluate_seeded_workflow(&traces[..split], &traces[split..], true);
    assert!(seeded_report.online_only.verified_roundtrip);
    assert!(seeded_report.repair_seeded.verified_roundtrip);
    assert!(seeded_report.repair_all_offline.verified_roundtrip);
    assert!(
        seeded_report.repair_seeded.corpus_units <= seeded_report.online_only.corpus_units,
        "RePair corpus preprocessing should not produce more corpus units than online Sequitur ({} vs {})",
        seeded_report.repair_seeded.corpus_units,
        seeded_report.online_only.corpus_units
    );
    eprintln!(
        "[zlib seeded eval] corpus={} fuzz={} | online_only={:.2}% ({} units, {} rules) | repair_seeded={:.2}% ({} units, {} rules) | repair_all={:.2}% ({} units)",
        seeded_report.corpus_execs,
        seeded_report.fuzz_execs,
        seeded_report.online_only.overall_ratio_pct,
        seeded_report.online_only.total_units,
        seeded_report.online_only.total_rules,
        seeded_report.repair_seeded.overall_ratio_pct,
        seeded_report.repair_seeded.total_units,
        seeded_report.repair_seeded.total_rules,
        seeded_report.repair_all_offline.overall_ratio_pct,
        seeded_report.repair_all_offline.total_units,
    );
}

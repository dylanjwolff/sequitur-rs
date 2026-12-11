//! End-to-end tests compiling real multi-threaded C libFuzzer targets with
//! `SequiturRacePass`, pthread synchronization wrappers, and `libsequitur_ziptrack.a`.

use sequitur_ziptrack::{evaluate_trace_corpus, FuzzerBuildConfig, TraceLogReader};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

/// Multi-threaded C fuzzer with mutex-protected shared state and an input-triggered
/// data race when `data[0] == 'R' && data[1] == '!'`.
const TOY_MT_FUZZER_C: &str = r#"
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_protected_sum = 0;
static uint64_t g_protected_count = 0;
static uint64_t g_unprotected_slot = 0;

typedef struct {
    const uint8_t *data;
    size_t len;
    int worker_id;
    int trigger_race;
} worker_ctx_t;

static void *worker_fn(void *raw) {
    worker_ctx_t *ctx = (worker_ctx_t *)raw;
    size_t iters = ctx->len < 32 ? ctx->len : 32;

    for (size_t i = 0; i < iters; i++) {
        uint8_t b = ctx->data[i];
        pthread_mutex_lock(&g_lock);
        g_protected_sum += (uint64_t)b + (uint64_t)ctx->worker_id;
        g_protected_count += 1;
        pthread_mutex_unlock(&g_lock);
    }

    if (ctx->trigger_race) {
        /* Intentional data race: concurrent unprotected writes from both workers! */
        g_unprotected_slot = (uint64_t)(ctx->worker_id + 1);
    }

    return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    int trigger_race = (data[0] == 'R' && data[1] == '!');
    g_protected_sum = 0;
    g_protected_count = 0;
    g_unprotected_slot = 0;

    worker_ctx_t c0 = { data, size, 0, trigger_race };
    worker_ctx_t c1 = { data, size, 1, trigger_race };

    pthread_t t0, t1;
    if (pthread_create(&t0, NULL, worker_fn, &c0) != 0) return 0;
    if (pthread_create(&t1, NULL, worker_fn, &c1) != 0) {
        pthread_join(t0, NULL);
        return 0;
    }

    pthread_join(t0, NULL);
    pthread_join(t1, NULL);

    /* Post-join reads on main thread must be HB-ordered after both workers. */
    volatile uint64_t sink = g_protected_sum + g_protected_count + g_unprotected_slot;
    (void)sink;
    return 0;
}
"#;

/// Multi-threaded producer-consumer C fuzzer using `pthread_cond_wait` /
/// `pthread_cond_signal` AND C11 `_Atomic` release/acquire handoff (zero races).
const COND_AND_ATOMIC_FUZZER_C: &str = r#"
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_ready = 0;
static uint64_t g_cond_payload = 0;

static _Atomic int g_atomic_flag = 0;
static uint64_t g_atomic_payload = 0;

static void *consumer_fn(void *arg) {
    (void)arg;
    /* 1. Wait on condvar for payload written by main thread. */
    pthread_mutex_lock(&g_mu);
    while (!g_ready) {
        pthread_cond_wait(&g_cv, &g_mu);
    }
    uint64_t v = g_cond_payload;
    g_cond_payload = v + 1;
    pthread_mutex_unlock(&g_mu);

    /* 2. Publish response via C11 atomic release store. */
    g_atomic_payload = v * 3 + 7;
    atomic_store_explicit(&g_atomic_flag, 1, memory_order_release);
    return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    g_ready = 0;
    g_cond_payload = 0;
    g_atomic_payload = 0;
    atomic_store_explicit(&g_atomic_flag, 0, memory_order_relaxed);

    pthread_t worker;
    if (pthread_create(&worker, NULL, consumer_fn, NULL) != 0) {
        return 0;
    }

    /* Produce payload and signal worker via condvar. */
    pthread_mutex_lock(&g_mu);
    g_cond_payload = (uint64_t)data[0] + ((uint64_t)data[1] << 8);
    g_ready = 1;
    pthread_cond_signal(&g_cv);
    pthread_mutex_unlock(&g_mu);

    /* Spin-wait on atomic acquire load for consumer's payload. */
    while (atomic_load_explicit(&g_atomic_flag, memory_order_acquire) == 0) {
        sched_yield();
    }
    volatile uint64_t observed = g_atomic_payload;
    (void)observed;

    pthread_join(worker, NULL);
    return 0;
}
"#;

#[derive(Debug)]
struct ParsedStats {
    kv: HashMap<String, String>,
    execs: Vec<HashMap<String, String>>,
}

fn parse_stats(path: &Path) -> ParsedStats {
    let text = fs::read_to_string(path).expect("failed to read stats file");
    let mut kv = HashMap::new();
    let mut execs = Vec::new();
    for line in text.lines() {
        if line.starts_with("exec=") {
            let mut row = HashMap::new();
            for part in line.split_whitespace() {
                if let Some((k, v)) = part.split_once('=') {
                    row.insert(k.to_string(), v.to_string());
                }
            }
            execs.push(row);
        } else if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.to_string(), v.to_string());
        }
    }
    ParsedStats { kv, execs }
}

#[test]
fn test_toy_mt_safe_vs_racy_and_fuzz_loop() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("toy_mt.c");
    fs::write(&src, TOY_MT_FUZZER_C).unwrap();

    let bin = dir.path().join("toy_mt_fuzzer");
    let mut cfg = FuzzerBuildConfig::new(&bin);
    cfg.sources.push(src);
    cfg.build(&dir.path().join("objs"))
        .expect("failed to build toy multi-threaded fuzzer");

    // 1. Deterministic safe vs racy back-to-back executions.
    let safe_seed = dir.path().join("safe.bin");
    let racy_seed = dir.path().join("racy.bin");
    fs::write(&safe_seed, b"SAFE_0123456789abcdef0123456789abcdef").unwrap();
    fs::write(&racy_seed, b"R!CY_0123456789abcdef0123456789abcdef").unwrap();

    let stats_path = dir.path().join("det.stats");
    let log_path = dir.path().join("det.zqtr");

    let out = Command::new(&bin)
        .arg(&safe_seed)
        .arg(&racy_seed)
        .env("ZIPTRACK_STATS_OUT", &stats_path)
        .env("ZIPTRACK_TRACE_LOG", &log_path)
        .output()
        .expect("failed to run toy_mt_fuzzer");
    assert!(
        out.status.success(),
        "toy_mt_fuzzer failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed = parse_stats(&stats_path);
    assert_eq!(parsed.execs.len(), 2);
    assert_eq!(
        parsed.execs[0]["race"], "0",
        "safe execution must report 0 races: {:?}",
        parsed.execs[0]
    );
    assert_eq!(
        parsed.execs[1]["race"], "1",
        "racy execution must detect HB race: {:?}",
        parsed.execs[1]
    );

    // Offline verification against uncompressed FastTrack oracle.
    let logged = TraceLogReader::open(&log_path).unwrap().read_all().unwrap();
    assert_eq!(logged.len(), 2);
    let eval = evaluate_trace_corpus(&logged);
    assert!(
        eval.exact_match_with_fasttrack,
        "ZipTrack must match uncompressed FastTrack on every execution"
    );
    assert_eq!(eval.races_detected, 1);

    // 2. Multi-execution libFuzzer loop (-runs=60) measuring cross-execution rule KV reuse.
    let corpus = dir.path().join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(
        corpus.join("seed"),
        b"SAFE_0123456789abcdef0123456789abcdef",
    )
    .unwrap();

    let fuzz_stats = dir.path().join("fuzz.stats");
    let fuzz_log = dir.path().join("fuzz.zqtr");

    let out = Command::new(&bin)
        .arg("-seed=7")
        .arg("-runs=60")
        .arg("-max_len=64")
        .arg(&corpus)
        .env("ZIPTRACK_STATS_OUT", &fuzz_stats)
        .env("ZIPTRACK_TRACE_LOG", &fuzz_log)
        .output()
        .expect("failed to run libFuzzer loop");
    assert!(
        out.status.success(),
        "libFuzzer loop failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let fuzz_parsed = parse_stats(&fuzz_stats);
    let execs: usize = fuzz_parsed.kv["executions"].parse().unwrap();
    let ratio: f64 = fuzz_parsed.kv["compression_ratio_pct"].parse().unwrap();
    let hit_rate: f64 = fuzz_parsed.kv["cache_hit_rate_pct"].parse().unwrap();
    assert!(execs >= 60);
    assert!(
        ratio < 20.0,
        "expected strong compression (<20%) on 60 MT executions, got {ratio:.2}%"
    );
    assert!(
        hit_rate > 60.0,
        "expected >60% cross-execution rule KV store cache hit rate, got {hit_rate:.2}%"
    );

    let fuzz_logged = TraceLogReader::open(&fuzz_log).unwrap().read_all().unwrap();
    let fuzz_eval = evaluate_trace_corpus(&fuzz_logged);
    assert!(fuzz_eval.exact_match_with_fasttrack);
    eprintln!(
        "[toy MT 60-exec eval] events={} ratio={:.2}% rules={} hit_rate={:.1}% | fasttrack={:.2}ms vs ziptrack_cached={:.2}ms ({:.2}x) vs cold={:.2}ms ({:.2}x)",
        fuzz_eval.profile.total_events,
        fuzz_eval.compression_ratio_pct,
        fuzz_eval.num_rules,
        fuzz_eval.cache_hit_rate_pct,
        fuzz_eval.fasttrack_time.as_secs_f64() * 1000.0,
        fuzz_eval.ziptrack_cached_time.as_secs_f64() * 1000.0,
        fuzz_eval.speedup_vs_fasttrack,
        fuzz_eval.ziptrack_cold_time.as_secs_f64() * 1000.0,
        fuzz_eval.speedup_vs_cold_ziptrack,
    );
}

#[test]
fn test_condvar_and_atomic_sync_zero_false_positives() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("cond_atomic.c");
    fs::write(&src, COND_AND_ATOMIC_FUZZER_C).unwrap();

    let bin = dir.path().join("cond_atomic_fuzzer");
    let mut cfg = FuzzerBuildConfig::new(&bin);
    cfg.sources.push(src);
    cfg.build(&dir.path().join("objs"))
        .expect("failed to build condvar+atomic fuzzer");

    let corpus = dir.path().join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(corpus.join("s1"), b"AB1234").unwrap();

    let stats_path = dir.path().join("ca.stats");
    let log_path = dir.path().join("ca.zqtr");

    let out = Command::new(&bin)
        .arg("-seed=11")
        .arg("-runs=20")
        .arg(&corpus)
        .env("ZIPTRACK_STATS_OUT", &stats_path)
        .env("ZIPTRACK_TRACE_LOG", &log_path)
        .output()
        .expect("failed to run cond_atomic_fuzzer");
    assert!(
        out.status.success(),
        "cond_atomic_fuzzer failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed = parse_stats(&stats_path);
    let races: usize = parsed.kv["races_detected"].parse().unwrap();
    assert_eq!(
        races, 0,
        "properly synchronized condvar + atomic release/acquire program must have 0 races"
    );

    let logged = TraceLogReader::open(&log_path).unwrap().read_all().unwrap();
    let eval = evaluate_trace_corpus(&logged);
    assert!(eval.exact_match_with_fasttrack);
    assert_eq!(eval.races_detected, 0);
}

/// Real-world multi-threaded OSS-Fuzz evaluation against Meta's `facebook/zstd`
/// (`tests/fuzz/stream_round_trip.c` compiled with `-DZSTD_MULTITHREAD`, using
/// `lib/common/pool.c` + `lib/compress/zstdmt_compress.c` pthread worker pools).
///
/// Run with:
/// `ZSTD_SRC_DIR=/tmp/zstd-ossfuzz cargo test --release -p sequitur-ziptrack --test e2e_race_detection test_oss_fuzz_zstd_mt -- --ignored --nocapture`
#[test]
#[ignore]
fn test_oss_fuzz_zstd_mt() {
    let zstd_dir = std::path::PathBuf::from(
        std::env::var("ZSTD_SRC_DIR").expect("Set ZSTD_SRC_DIR to a facebook/zstd checkout"),
    );

    let dir = tempdir().unwrap();
    let bin = dir.path().join("zstd_stream_round_trip_mt");

    let mut cfg = FuzzerBuildConfig::new(&bin);
    cfg.cflags.extend([
        "-DZSTD_MULTITHREAD".to_string(),
        "-DZSTD_DISABLE_ASM".to_string(),
        "-DZSTD_LEGACY_SUPPORT=0".to_string(),
        "-DXXH_NAMESPACE=ZSTD_".to_string(),
        "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION".to_string(),
    ]);
    for inc in [
        "lib",
        "lib/common",
        "lib/compress",
        "lib/decompress",
        "lib/dictBuilder",
        "programs",
        "contrib/externalSequenceProducer",
        "tests/fuzz",
    ] {
        cfg.include_dirs.push(zstd_dir.join(inc));
    }

    // Collect pure C sources for libzstd (common, compress, decompress, dictBuilder)
    // plus official OSS-Fuzz `stream_round_trip` harness & helpers.
    for sub in [
        "lib/common",
        "lib/compress",
        "lib/decompress",
        "lib/dictBuilder",
    ] {
        let mut files: Vec<_> = fs::read_dir(zstd_dir.join(sub))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("c"))
            .collect();
        files.sort();
        cfg.sources.extend(files);
    }
    for extra in [
        "programs/util.c",
        "contrib/externalSequenceProducer/sequence_producer.c",
        "tests/fuzz/fuzz_helpers.c",
        "tests/fuzz/zstd_helpers.c",
        "tests/fuzz/fuzz_data_producer.c",
        "tests/fuzz/stream_round_trip.c",
    ] {
        cfg.sources.push(zstd_dir.join(extra));
    }

    cfg.build(&dir.path().join("objs"))
        .expect("failed to build instrumented zstd MT OSS-Fuzz target");

    // Seed corpus with varied compressible inputs that exercise zstdmt_compress worker pools.
    let corpus = dir.path().join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    let seed1 = b"The quick brown fox jumps over the lazy dog. ".repeat(24);
    let mut seed2 = seed1.clone();
    seed2.extend_from_slice(&[
        0x02, 0x01, 0x05, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01,
    ]);
    fs::write(corpus.join("seed1"), &seed1).unwrap();
    fs::write(corpus.join("seed2"), &seed2).unwrap();

    let stats_path = dir.path().join("zstd_mt.stats");
    let log_path = std::env::var("ZSTD_SAVE_LOG")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| dir.path().join("zstd_mt.zqtr"));

    let runs = std::env::var("ZSTD_FUZZ_RUNS").unwrap_or_else(|_| "40".to_string());
    let out = Command::new(&bin)
        .arg("-seed=42")
        .arg(format!("-runs={runs}"))
        .arg("-max_len=2048")
        .arg(&corpus)
        .env("ZIPTRACK_STATS_OUT", &stats_path)
        .env("ZIPTRACK_TRACE_LOG", &log_path)
        .env("ZIPTRACK_MAX_EVENTS", "25000")
        .output()
        .expect("failed to execute zstd_stream_round_trip_mt");
    assert!(
        out.status.success(),
        "zstd MT fuzzer failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed = parse_stats(&stats_path);
    let execs: usize = parsed.kv["executions"].parse().unwrap();
    let total_events: usize = parsed.kv["total_events"].parse().unwrap();
    let ratio: f64 = parsed.kv["compression_ratio_pct"].parse().unwrap();
    let hit_rate: f64 = parsed.kv["cache_hit_rate_pct"].parse().unwrap();
    assert!(execs >= 40);
    assert!(total_events > 10_000);

    let logged = TraceLogReader::open(&log_path).unwrap().read_all().unwrap();
    let eval = evaluate_trace_corpus(&logged);
    assert!(
        eval.exact_match_with_fasttrack,
        "ZipTrack HB must match uncompressed FastTrack on every real zstd MT execution"
    );
    assert!(
        eval.profile.unique_threads >= 2,
        "expected multi-threaded execution (>=2 threads), got {}",
        eval.profile.unique_threads
    );
    assert!(
        eval.profile.unique_locks >= 1,
        "expected synchronization locks in zstd MT, got {}",
        eval.profile.unique_locks
    );

    eprintln!(
        "[zstd MT OSS-Fuzz eval]\n  execs={} total_events={} (min={} max={})\n  unique_events={} threads={} locks={} vars={}\n  ops(R/W/A/L/F/J)={:?} avg_thread_burst={:.2}\n  grammar: {} syms, {} rules, ratio={:.2}% (in-proc ratio={:.2}%)\n  races={} (exact_fasttrack_match={})\n  rule_kv_cache: hits={} misses={} hit_rate={:.2}% (in-proc={:.2}%)\n  timings: compress={:.2}ms | fasttrack={:.2}ms | ziptrack_cold={:.2}ms | ziptrack_cached={:.2}ms\n  speedup: {:.2}x vs FastTrack, {:.2}x vs cold ZipTrack",
        eval.profile.num_executions,
        eval.profile.total_events,
        eval.profile.min_events,
        eval.profile.max_events,
        eval.profile.unique_events,
        eval.profile.unique_threads,
        eval.profile.unique_locks,
        eval.profile.unique_vars,
        eval.profile.op_counts,
        eval.profile.avg_thread_burst_len,
        eval.grammar_symbols,
        eval.num_rules,
        eval.compression_ratio_pct,
        ratio,
        eval.races_detected,
        eval.exact_match_with_fasttrack,
        eval.total_rule_cache_hits,
        eval.total_rule_cache_misses,
        eval.cache_hit_rate_pct,
        hit_rate,
        eval.compress_time.as_secs_f64() * 1000.0,
        eval.fasttrack_time.as_secs_f64() * 1000.0,
        eval.ziptrack_cold_time.as_secs_f64() * 1000.0,
        eval.ziptrack_cached_time.as_secs_f64() * 1000.0,
        eval.speedup_vs_fasttrack,
        eval.speedup_vs_cold_ziptrack,
    );
}

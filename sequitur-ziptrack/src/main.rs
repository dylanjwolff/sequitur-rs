//! CLI driver for `sequitur-ziptrack`:
//! - `build-fuzzer`: compiles and links a multi-threaded C/C++ libFuzzer target
//!   with `SequiturRacePass` and pthread synchronization wrappers.
//! - `eval-log`: runs offline comparative evaluation (compression, FastTrack vs.
//!   cold ZipTrack vs. cross-execution Rule-KV-Store ZipTrack) on a `.zqtr` log.

use sequitur_ziptrack::{evaluate_trace_corpus, FuzzerBuildConfig, TraceLogReader};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         sequitur-ziptrack build-fuzzer -o <out> [-O0|-O2] [-I <dir>] [--cflag <flag>] [--ldflag <flag>] <src1.c> ...\n  \
         sequitur-ziptrack eval-log <trace.zqtr>"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::FAILURE;
    }

    match args[0].as_str() {
        "build-fuzzer" => {
            let mut out: Option<PathBuf> = None;
            let mut cfg = FuzzerBuildConfig::new("fuzzer");
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-o" => {
                        i += 1;
                        out = args.get(i).map(PathBuf::from);
                    }
                    "-I" => {
                        i += 1;
                        if let Some(d) = args.get(i) {
                            cfg.include_dirs.push(PathBuf::from(d));
                        }
                    }
                    "--cflag" => {
                        i += 1;
                        if let Some(f) = args.get(i) {
                            cfg.cflags.push(f.clone());
                        }
                    }
                    "--ldflag" => {
                        i += 1;
                        if let Some(f) = args.get(i) {
                            cfg.ldflags.push(f.clone());
                        }
                    }
                    flag if flag.starts_with("-O") => {
                        cfg.opt_level = flag.to_string();
                    }
                    path => {
                        cfg.sources.push(PathBuf::from(path));
                    }
                }
                i += 1;
            }
            let Some(out_path) = out else {
                eprintln!("error: missing -o <output>");
                print_usage();
                return ExitCode::FAILURE;
            };
            cfg.output = out_path.clone();
            let obj_dir = out_path.with_extension("objs");
            match cfg.build(&obj_dir) {
                Ok(p) => {
                    println!("Built race-instrumented fuzzer: {}", p.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "eval-log" => {
            let Some(log_path) = args.get(1) else {
                print_usage();
                return ExitCode::FAILURE;
            };
            let execs = match TraceLogReader::open(log_path).and_then(|mut r| r.read_all()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("error reading {log_path}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let rep = evaluate_trace_corpus(&execs);
            println!("Executions:            {}", rep.profile.num_executions);
            println!("Total events:          {}", rep.profile.total_events);
            println!(
                "Events/exec (min/max): {} / {}",
                rep.profile.min_events, rep.profile.max_events
            );
            println!("Unique events:         {}", rep.profile.unique_events);
            println!(
                "Threads / Locks / Vars: {} / {} / {}",
                rep.profile.unique_threads, rep.profile.unique_locks, rep.profile.unique_vars
            );
            println!("Op mix (R/W/A/L/F/J):  {:?}", rep.profile.op_counts);
            println!(
                "Avg thread burst len:  {:.2}",
                rep.profile.avg_thread_burst_len
            );
            println!(
                "Grammar:               {} symbols, {} rules ({:.2}% ratio)",
                rep.grammar_symbols, rep.num_rules, rep.compression_ratio_pct
            );
            println!(
                "Races detected:        {} (exact FastTrack match: {})",
                rep.races_detected, rep.exact_match_with_fasttrack
            );
            println!(
                "Rule KV cache:         {} hits, {} misses ({:.2}% hit rate)",
                rep.total_rule_cache_hits, rep.total_rule_cache_misses, rep.cache_hit_rate_pct
            );
            println!(
                "Timings:               compress={:.2}ms | fasttrack={:.2}ms | ziptrack_cold={:.2}ms | ziptrack_cached={:.2}ms",
                rep.compress_time.as_secs_f64() * 1000.0,
                rep.fasttrack_time.as_secs_f64() * 1000.0,
                rep.ziptrack_cold_time.as_secs_f64() * 1000.0,
                rep.ziptrack_cached_time.as_secs_f64() * 1000.0,
            );
            println!(
                "Speedup:               {:.2}x vs FastTrack, {:.2}x vs cold ZipTrack",
                rep.speedup_vs_fasttrack, rep.speedup_vs_cold_ziptrack
            );
            if rep.exact_match_with_fasttrack {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => {
            print_usage();
            ExitCode::FAILURE
        }
    }
}

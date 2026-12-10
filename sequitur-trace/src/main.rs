//! CLI for inspecting LLVM pass / runtime artifacts, building instrumented
//! libFuzzer targets, and compressing `.sqtr` branch trace logs offline.

use sequitur_trace::{
    build_repair_grammar_from_traces, compress_traces_offline, evaluate_seeded_workflow,
    find_runtime_staticlib, fuzzer_wrap_incremental_obj_path, fuzzer_wrap_obj_path,
    pass_plugin_path, save_repair_grammar, FuzzerBuildConfig, TraceLogReader,
};
use std::env;
use std::path::PathBuf;
use std::process;

fn print_usage() {
    eprintln!(
        "Usage: sequitur-trace <command> [args]\n\n\
         Commands:\n\
           pass-path                    Print path to libsequitur_branch_pass.so\n\
           wrap-path                    Print path to sequitur_fuzzer_wrap.o (buffered default)\n\
           wrap-inc-path                Print path to sequitur_fuzzer_wrap_inc.o (incremental default)\n\
           rt-path                      Print path to libsequitur_trace.a\n\
           compress-log <file.sqtr> [--no-verify]\n\
                                        Compress a logged trace file with Sequitur, RLE, and RePair\n\
           build-grammar <corpus.sqtr> -o <out.sqgr>\n\
                                        Build an offline RePair grammar from initial corpus traces\n\
           eval-seeded <corpus.sqtr> <fuzz.sqtr> [--no-verify]\n\
           eval-seeded <combined.sqtr> --split <N> [--no-verify]\n\
                                        Compare online-only Sequitur vs. RePair-seeded Sequitur\n\
           build-fuzzer -o <out> [--incremental] [-O0|-O2] [-I <dir>]... [--cflag <flag>]... <src>...\n\
                                        Instrument C/C++ sources and link with libFuzzer + runtime"
    );
}

fn cmd_compress_log(args: &[String]) {
    if args.is_empty() {
        eprintln!("Missing <file.sqtr> argument");
        process::exit(1);
    }
    let path = &args[0];
    let verify = !args.iter().any(|a| a == "--no-verify");

    let reader = TraceLogReader::open(path).unwrap_or_else(|e| {
        eprintln!("Failed to open {path}: {e}");
        process::exit(1);
    });
    let traces = reader.read_all().unwrap_or_else(|e| {
        eprintln!("Failed to read {path}: {e}");
        process::exit(1);
    });

    let report = compress_traces_offline(&traces, verify);
    println!(
        "Trace log: {path} ({} executions, {} total branches)\n",
        report.num_executions, report.total_branches
    );
    println!(
        "{:<24} {:>12} {:>10} {:>10} {:>12} {:>10}",
        "Algorithm", "Units", "Rules", "Ratio", "Time", "Verified"
    );
    println!("{}", "-".repeat(84));

    for summary in [
        &report.sequitur_docs,
        &report.sequitur_docs_rle,
        &report.repair_concat,
    ] {
        println!(
            "{:<24} {:>12} {:>10} {:>9.2}% {:>10.2?} {:>10}",
            summary.name,
            summary.compressed_units,
            summary.num_rules,
            summary.compression_ratio_pct,
            summary.elapsed,
            if verify {
                if summary.verified_roundtrip {
                    "ok"
                } else {
                    "MISMATCH"
                }
            } else {
                "skipped"
            }
        );
        if verify && !summary.verified_roundtrip {
            process::exit(2);
        }
    }
}

fn cmd_build_grammar(args: &[String]) {
    let mut input: Option<&str> = None;
    let mut output: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" {
            i += 1;
            if i >= args.len() {
                eprintln!("Missing value after -o");
                process::exit(1);
            }
            output = Some(&args[i]);
        } else if input.is_none() {
            input = Some(&args[i]);
        } else {
            eprintln!("Unexpected argument: {}", args[i]);
            process::exit(1);
        }
        i += 1;
    }

    let (Some(in_path), Some(out_path)) = (input, output) else {
        eprintln!("Usage: sequitur-trace build-grammar <corpus.sqtr> -o <out.sqgr>");
        process::exit(1);
    };

    let traces = TraceLogReader::open(in_path)
        .and_then(|r| r.read_all())
        .unwrap_or_else(|e| {
            eprintln!("Failed to read {in_path}: {e}");
            process::exit(1);
        });

    let t0 = std::time::Instant::now();
    let rdocs = build_repair_grammar_from_traces(&traces);
    let elapsed = t0.elapsed();
    let stats = rdocs.stats();
    save_repair_grammar(out_path, &rdocs).unwrap_or_else(|e| {
        eprintln!("Failed to save grammar to {out_path}: {e}");
        process::exit(1);
    });

    println!(
        "Built RePair grammar {out_path} from {in_path} in {elapsed:.2?}: \
         docs={} branches={} repair_symbols={} repair_rules={} ratio={:.2}%",
        stats.num_documents,
        stats.total_input_length,
        stats.total_grammar_symbols,
        stats.num_rules,
        stats.compression_ratio()
    );
}

fn cmd_eval_seeded(args: &[String]) {
    let verify = !args.iter().any(|a| a == "--no-verify");
    let mut split_at: Option<usize> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--no-verify" => {}
            "--split" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Missing value after --split");
                    process::exit(1);
                }
                split_at = Some(args[i].parse().unwrap_or_else(|_| {
                    eprintln!("Invalid --split count: {}", args[i]);
                    process::exit(1);
                }));
            }
            arg => positional.push(arg),
        }
        i += 1;
    }

    let (corpus, fuzz) = if let Some(n) = split_at {
        if positional.len() != 1 {
            eprintln!(
                "Usage: sequitur-trace eval-seeded <combined.sqtr> --split <N> [--no-verify]"
            );
            process::exit(1);
        }
        let all = TraceLogReader::open(positional[0])
            .and_then(|r| r.read_all())
            .unwrap_or_else(|e| {
                eprintln!("Failed to read {}: {e}", positional[0]);
                process::exit(1);
            });
        let split = n.min(all.len());
        (all[..split].to_vec(), all[split..].to_vec())
    } else if positional.len() == 2 {
        let corpus = TraceLogReader::open(positional[0])
            .and_then(|r| r.read_all())
            .unwrap_or_else(|e| {
                eprintln!("Failed to read {}: {e}", positional[0]);
                process::exit(1);
            });
        let fuzz = TraceLogReader::open(positional[1])
            .and_then(|r| r.read_all())
            .unwrap_or_else(|e| {
                eprintln!("Failed to read {}: {e}", positional[1]);
                process::exit(1);
            });
        (corpus, fuzz)
    } else {
        eprintln!(
            "Usage:\n  sequitur-trace eval-seeded <corpus.sqtr> <fuzz.sqtr> [--no-verify]\n  \
             sequitur-trace eval-seeded <combined.sqtr> --split <N> [--no-verify]"
        );
        process::exit(1);
    };

    let report = evaluate_seeded_workflow(&corpus, &fuzz, verify);
    println!(
        "Corpus: {} execs ({} branches) | Fuzz: {} execs ({} branches) | Total: {} branches\n",
        report.corpus_execs,
        report.corpus_branches,
        report.fuzz_execs,
        report.fuzz_branches,
        report.corpus_branches + report.fuzz_branches
    );
    println!(
        "{:<24} {:>10} {:>10} {:>10} {:>10} {:>9} {:>10} {:>10} {:>9}",
        "Workflow",
        "CorpUnits",
        "TotalUnits",
        "CorpRules",
        "NewRules",
        "Overall%",
        "FuzzMarg%",
        "FuzzTime",
        "Verified"
    );
    println!("{}", "-".repeat(110));

    for s in [
        &report.online_only,
        &report.repair_seeded,
        &report.repair_all_offline,
    ] {
        println!(
            "{:<24} {:>10} {:>10} {:>10} {:>+10} {:>8.2}% {:>9.2}% {:>10.2?} {:>9}",
            s.name,
            s.corpus_units,
            s.total_units,
            s.corpus_rules,
            s.new_rules_during_fuzz,
            s.overall_ratio_pct,
            s.fuzz_marginal_ratio_pct,
            s.fuzz_elapsed,
            if verify {
                if s.verified_roundtrip {
                    "ok"
                } else {
                    "MISMATCH"
                }
            } else {
                "skipped"
            }
        );
        if verify && !s.verified_roundtrip {
            process::exit(2);
        }
    }
}

fn cmd_build_fuzzer(args: &[String]) {
    let mut output: Option<PathBuf> = None;
    let mut cfg = FuzzerBuildConfig::new("");
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "-o" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Missing value after -o");
                    process::exit(1);
                }
                output = Some(PathBuf::from(&args[i]));
            }
            "-I" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Missing value after -I");
                    process::exit(1);
                }
                cfg.include_dirs.push(PathBuf::from(&args[i]));
            }
            "--cflag" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Missing value after --cflag");
                    process::exit(1);
                }
                cfg.cflags.push(args[i].clone());
            }
            "--ldflag" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Missing value after --ldflag");
                    process::exit(1);
                }
                cfg.ldflags.push(args[i].clone());
            }
            "--incremental" => {
                cfg.incremental = true;
            }
            flag if flag.starts_with("-O") => {
                cfg.opt_level = flag.to_string();
            }
            path_arg => {
                let p = PathBuf::from(path_arg);
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                if matches!(ext, "o" | "a") {
                    cfg.extra_objects.push(p);
                } else {
                    cfg.sources.push(p);
                }
            }
        }
        i += 1;
    }

    let Some(out_path) = output else {
        eprintln!("Missing required -o <output>");
        process::exit(1);
    };
    cfg.output = out_path;

    let obj_dir = env::temp_dir().join(format!("sequitur_trace_objs_{}", process::id()));
    match cfg.build(&obj_dir) {
        Ok(bin) => {
            let _ = std::fs::remove_dir_all(&obj_dir);
            println!("Built instrumented fuzzer: {}", bin.display());
        }
        Err(err) => {
            let _ = std::fs::remove_dir_all(&obj_dir);
            eprintln!("{err}");
            process::exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        process::exit(1);
    };

    match cmd {
        "pass-path" => println!("{}", pass_plugin_path().display()),
        "wrap-path" => println!("{}", fuzzer_wrap_obj_path().display()),
        "wrap-inc-path" => println!("{}", fuzzer_wrap_incremental_obj_path().display()),
        "rt-path" => match find_runtime_staticlib() {
            Some(p) => println!("{}", p.display()),
            None => {
                eprintln!("libsequitur_trace.a not found");
                process::exit(1);
            }
        },
        "compress-log" => cmd_compress_log(&args[1..]),
        "build-grammar" => cmd_build_grammar(&args[1..]),
        "eval-seeded" => cmd_eval_seeded(&args[1..]),
        "build-fuzzer" => cmd_build_fuzzer(&args[1..]),
        _ => {
            print_usage();
            process::exit(1);
        }
    }
}

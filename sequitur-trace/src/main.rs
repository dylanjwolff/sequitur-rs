//! CLI for inspecting LLVM pass / runtime artifacts, building instrumented
//! libFuzzer targets, and compressing `.sqtr` branch trace logs offline.

use sequitur_trace::{
    compress_traces_offline, find_runtime_staticlib, fuzzer_wrap_incremental_obj_path,
    fuzzer_wrap_obj_path, pass_plugin_path, FuzzerBuildConfig, TraceLogReader,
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
        "build-fuzzer" => cmd_build_fuzzer(&args[1..]),
        _ => {
            print_usage();
            process::exit(1);
        }
    }
}

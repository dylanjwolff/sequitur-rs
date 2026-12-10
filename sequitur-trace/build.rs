use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_llvm_config() -> String {
    if let Ok(explicit) = env::var("LLVM_CONFIG") {
        if !explicit.is_empty() {
            return explicit;
        }
    }

    for candidate in [
        "llvm-config-20",
        "llvm-config-19",
        "llvm-config-18",
        "llvm-config-17",
        "llvm-config",
    ] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return candidate.to_string();
        }
    }

    panic!(
        "Could not find llvm-config (tried llvm-config-20..17, llvm-config). \
         Install LLVM development headers or set LLVM_CONFIG."
    );
}

fn find_clang(llvm_config: &str, cpp: bool) -> String {
    let base = if cpp { "clang++" } else { "clang" };

    // Prefer the matching versioned clang in llvm-config's bindir
    if let Ok(out) = Command::new(llvm_config).arg("--bindir").output() {
        if out.status.success() {
            let bindir = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let candidate = Path::new(&bindir).join(base);
            if candidate.exists() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }

    // Fallback to matching version suffix or unversioned
    if let Some(ver) = llvm_config.strip_prefix("llvm-config-") {
        let versioned = format!("{base}-{ver}");
        if Command::new(&versioned)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return versioned;
        }
    }

    base.to_string()
}

fn llvm_config_args(llvm_config: &str, flag: &str) -> Vec<String> {
    let out = Command::new(llvm_config)
        .arg(flag)
        .output()
        .unwrap_or_else(|e| panic!("Failed to run {llvm_config} {flag}: {e}"));
    assert!(
        out.status.success(),
        "{llvm_config} {flag} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(String::from)
        .collect()
}

fn main() {
    println!("cargo:rerun-if-changed=llvm-pass/SequiturBranchPass.cpp");
    println!("cargo:rerun-if-changed=c-rt/fuzzer_wrap.c");
    println!("cargo:rerun-if-env-changed=LLVM_CONFIG");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let llvm_config = find_llvm_config();
    let clang = find_clang(&llvm_config, false);
    let clangxx = find_clang(&llvm_config, true);

    let cxxflags = llvm_config_args(&llvm_config, "--cxxflags");
    let has_rtti = llvm_config_args(&llvm_config, "--has-rtti")
        .first()
        .is_some_and(|v| v == "YES");

    // 1. Build LLVM New Pass Manager plugin (.so)
    let pass_so = out_dir.join("libsequitur_branch_pass.so");
    let mut cmd = Command::new(&clangxx);
    cmd.args(&cxxflags)
        .arg("-shared")
        .arg("-fPIC")
        .arg("-O2")
        .arg("-Wall")
        .arg("-Wextra");
    if !has_rtti {
        cmd.arg("-fno-rtti");
    }
    cmd.arg("llvm-pass/SequiturBranchPass.cpp")
        .arg("-o")
        .arg(&pass_so);

    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("Failed to invoke {clangxx}: {e}"));
    assert!(
        status.success(),
        "Failed to compile LLVM pass plugin with {clangxx}"
    );

    // 2. Build libFuzzer wrapper object (.o)
    let wrap_obj = out_dir.join("sequitur_fuzzer_wrap.o");
    let status = Command::new(&clang)
        .args([
            "-O2",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-c",
            "c-rt/fuzzer_wrap.c",
            "-o",
        ])
        .arg(&wrap_obj)
        .status()
        .unwrap_or_else(|e| panic!("Failed to invoke {clang}: {e}"));
    assert!(
        status.success(),
        "Failed to compile c-rt/fuzzer_wrap.c with {clang}"
    );

    let wrap_inc_obj = out_dir.join("sequitur_fuzzer_wrap_inc.o");
    let status = Command::new(&clang)
        .args([
            "-O2",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-DSEQUITUR_DEFAULT_INCREMENTAL=1",
            "-c",
            "c-rt/fuzzer_wrap.c",
            "-o",
        ])
        .arg(&wrap_inc_obj)
        .status()
        .unwrap_or_else(|e| panic!("Failed to invoke {clang}: {e}"));
    assert!(
        status.success(),
        "Failed to compile incremental c-rt/fuzzer_wrap.c with {clang}"
    );

    println!("cargo:rustc-env=SEQUITUR_PASS_PLUGIN={}", pass_so.display());
    println!(
        "cargo:rustc-env=SEQUITUR_FUZZER_WRAP_OBJ={}",
        wrap_obj.display()
    );
    println!(
        "cargo:rustc-env=SEQUITUR_FUZZER_WRAP_INC_OBJ={}",
        wrap_inc_obj.display()
    );
    println!("cargo:rustc-env=SEQUITUR_CLANG={clang}");
    println!("cargo:rustc-env=SEQUITUR_CLANGXX={clangxx}");
}

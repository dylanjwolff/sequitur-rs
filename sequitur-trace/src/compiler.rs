//! Compiler driver helpers for building LLVM-instrumented C/C++ libFuzzer targets.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Path to the compiled LLVM New Pass Manager plugin (`libsequitur_branch_pass.so`).
pub fn pass_plugin_path() -> &'static Path {
    Path::new(env!("SEQUITUR_PASS_PLUGIN"))
}

/// Path to the compiled libFuzzer `--wrap=LLVMFuzzerTestOneInput` shim object
/// (buffered recording default).
pub fn fuzzer_wrap_obj_path() -> &'static Path {
    Path::new(env!("SEQUITUR_FUZZER_WRAP_OBJ"))
}

/// Path to the compiled libFuzzer `--wrap=LLVMFuzzerTestOneInput` shim object
/// that defaults to fully incremental per-branch recording.
pub fn fuzzer_wrap_incremental_obj_path() -> &'static Path {
    Path::new(env!("SEQUITUR_FUZZER_WRAP_INC_OBJ"))
}

/// Path to the C compiler matching the LLVM version used to build the pass plugin.
pub fn clang_path() -> &'static str {
    env!("SEQUITUR_CLANG")
}

/// Path to the C++ compiler matching the LLVM version used to build the pass plugin.
pub fn clangxx_path() -> &'static str {
    env!("SEQUITUR_CLANGXX")
}

/// Attempts to locate the built `libsequitur_trace.a` runtime staticlib in Cargo's target directory.
pub fn find_runtime_staticlib() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("SEQUITUR_TRACE_RT") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Some(p);
        }
    }

    // Derive from the current executable path (works for `sequitur-trace` CLI
    // and Cargo integration test binaries under `target/{debug,release}/deps/`).
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(3) {
            let candidate = ancestor.join("libsequitur_trace.a");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    // Fallback: search workspace target directory relative to CARGO_MANIFEST_DIR.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(workspace_root) = manifest_dir.parent() {
        for profile in ["release", "debug"] {
            let candidate = workspace_root
                .join("target")
                .join(profile)
                .join("libsequitur_trace.a");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Builder for compiling and linking C/C++ sources with `SequiturBranchPass`
/// and the in-process libFuzzer runtime.
#[derive(Debug, Clone)]
pub struct FuzzerBuildConfig {
    /// C/C++ source files to compile with `-fpass-plugin`.
    pub sources: Vec<PathBuf>,
    /// Precompiled object files or static libraries to link (e.g., instrumented `libz.a`).
    pub extra_objects: Vec<PathBuf>,
    /// Include directories (`-I`).
    pub include_dirs: Vec<PathBuf>,
    /// Extra compiler flags (e.g., `-O2`, `-DFOO=1`).
    pub cflags: Vec<String>,
    /// Extra linker flags (e.g., `-lm`).
    pub ldflags: Vec<String>,
    /// Optimization flag (default `"-O2"`).
    pub opt_level: String,
    /// Link using C++ driver (`clang++`) if true.
    pub use_cpp_linker: bool,
    /// If true, link the incremental-default wrapper so every branch pushes
    /// directly into Sequitur without per-execution buffering (still overridable
    /// at runtime via `SEQUITUR_MODE` / `SEQUITUR_INCREMENTAL`).
    pub incremental: bool,
    /// Output executable path.
    pub output: PathBuf,
    /// Optional explicit path to `libsequitur_trace.a`.
    pub runtime_lib: Option<PathBuf>,
}

impl FuzzerBuildConfig {
    /// Creates a new config with default `-O2` optimization.
    pub fn new(output: impl Into<PathBuf>) -> Self {
        Self {
            sources: Vec::new(),
            extra_objects: Vec::new(),
            include_dirs: Vec::new(),
            cflags: Vec::new(),
            ldflags: Vec::new(),
            opt_level: "-O2".to_string(),
            use_cpp_linker: false,
            incremental: false,
            output: output.into(),
            runtime_lib: None,
        }
    }

    /// Compiles each source file with `-fpass-plugin=<pass.so>` and `-fsanitize=fuzzer-no-link`,
    /// then links all objects with `-fsanitize=fuzzer -Wl,--wrap=LLVMFuzzerTestOneInput`
    /// and `libsequitur_trace.a`.
    pub fn build(&self, obj_dir: &Path) -> Result<PathBuf, String> {
        let rt_lib = self
            .runtime_lib
            .clone()
            .or_else(find_runtime_staticlib)
            .ok_or_else(|| {
                "Could not locate libsequitur_trace.a (build with `cargo build -p sequitur-trace` or set SEQUITUR_TRACE_RT)".to_string()
            })?;

        std::fs::create_dir_all(obj_dir)
            .map_err(|e| format!("failed to create {}: {e}", obj_dir.display()))?;

        let pass_arg = format!("-fpass-plugin={}", pass_plugin_path().display());
        let mut objects = Vec::with_capacity(self.sources.len() + self.extra_objects.len());
        let mut any_cpp = self.use_cpp_linker;

        for (idx, src) in self.sources.iter().enumerate() {
            let is_cpp = src
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "cc" | "cpp" | "cxx" | "C"));
            if is_cpp {
                any_cpp = true;
            }
            let compiler = if is_cpp { clangxx_path() } else { clang_path() };
            let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("unit");
            let obj_path = obj_dir.join(format!("{idx}_{stem}.o"));

            let mut cmd = Command::new(compiler);
            cmd.arg(&self.opt_level)
                .arg("-g")
                .arg(&pass_arg)
                .arg("-fsanitize=fuzzer-no-link");
            for inc in &self.include_dirs {
                cmd.arg("-I").arg(inc);
            }
            cmd.args(&self.cflags)
                .arg("-c")
                .arg(src)
                .arg("-o")
                .arg(&obj_path);

            let out = cmd
                .output()
                .map_err(|e| format!("failed to spawn {compiler}: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "compilation failed for {}:\n{}",
                    src.display(),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            objects.push(obj_path);
        }

        objects.extend(self.extra_objects.iter().cloned());

        let wrap_obj = if self.incremental {
            fuzzer_wrap_incremental_obj_path()
        } else {
            fuzzer_wrap_obj_path()
        };

        let linker = if any_cpp {
            clangxx_path()
        } else {
            clang_path()
        };
        let mut link = Command::new(linker);
        link.arg("-fsanitize=fuzzer")
            .args(&objects)
            .arg(wrap_obj)
            .arg(&rt_lib)
            .arg("-Wl,--wrap=LLVMFuzzerTestOneInput")
            .args(&self.ldflags)
            .args(["-lpthread", "-ldl", "-lm"])
            .arg("-o")
            .arg(&self.output);

        let out = link
            .output()
            .map_err(|e| format!("failed to spawn linker {linker}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "linking failed for {}:\n{}",
                self.output.display(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }

        Ok(self.output.clone())
    }
}

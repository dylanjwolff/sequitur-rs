//! Compiler driver helpers for building LLVM race-instrumented multi-threaded
//! C/C++ libFuzzer targets.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Path to the compiled LLVM New Pass Manager plugin (`libsequitur_race_pass.so`).
pub fn pass_plugin_path() -> &'static Path {
    Path::new(env!("ZIPTRACK_PASS_PLUGIN"))
}

/// Path to the compiled C pthread + libFuzzer wrap shim (`ziptrack_wrap.o`).
pub fn wrap_obj_path() -> &'static Path {
    Path::new(env!("ZIPTRACK_WRAP_OBJ"))
}

/// Path to the C compiler matching the LLVM version used to build the pass plugin.
pub fn clang_path() -> &'static str {
    env!("ZIPTRACK_CLANG")
}

/// Path to the C++ compiler matching the LLVM version used to build the pass plugin.
pub fn clangxx_path() -> &'static str {
    env!("ZIPTRACK_CLANGXX")
}

/// All symbols interposed via `-Wl,--wrap=<sym>` when linking a ZipTrack fuzzer.
pub const WRAP_SYMBOLS: &[&str] = &[
    "LLVMFuzzerTestOneInput",
    "pthread_create",
    "pthread_join",
    "pthread_mutex_lock",
    "pthread_mutex_trylock",
    "pthread_mutex_unlock",
    "pthread_rwlock_rdlock",
    "pthread_rwlock_wrlock",
    "pthread_rwlock_tryrdlock",
    "pthread_rwlock_trywrlock",
    "pthread_rwlock_unlock",
    "pthread_cond_wait",
    "pthread_cond_timedwait",
    "pthread_cond_signal",
    "pthread_cond_broadcast",
];

/// Attempts to locate the built `libsequitur_ziptrack.a` runtime staticlib.
pub fn find_runtime_staticlib() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("ZIPTRACK_RT_LIB") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Some(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(3) {
            let candidate = ancestor.join("libsequitur_ziptrack.a");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(workspace_root) = manifest_dir.parent() {
        for profile in ["release", "debug"] {
            let candidate = workspace_root
                .join("target")
                .join(profile)
                .join("libsequitur_ziptrack.a");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Builder for compiling and linking C/C++ sources with `SequiturRacePass`,
/// pthread synchronization wrappers, and the in-process libFuzzer runtime.
#[derive(Debug, Clone)]
pub struct FuzzerBuildConfig {
    /// C/C++ source files to compile with `-fpass-plugin=<race_pass.so>`.
    pub sources: Vec<PathBuf>,
    /// Precompiled object files or static libraries to link.
    pub extra_objects: Vec<PathBuf>,
    /// Include directories (`-I`).
    pub include_dirs: Vec<PathBuf>,
    /// Extra compiler flags (e.g., `-DZSTD_MULTITHREAD`).
    pub cflags: Vec<String>,
    /// Extra linker flags.
    pub ldflags: Vec<String>,
    /// Optimization flag (default `"-O2"`).
    pub opt_level: String,
    /// Link using C++ driver (`clang++`) if true.
    pub use_cpp_linker: bool,
    /// Output executable path.
    pub output: PathBuf,
    /// Optional explicit path to `libsequitur_ziptrack.a`.
    pub runtime_lib: Option<PathBuf>,
}

impl FuzzerBuildConfig {
    pub fn new(output: impl Into<PathBuf>) -> Self {
        Self {
            sources: Vec::new(),
            extra_objects: Vec::new(),
            include_dirs: Vec::new(),
            cflags: Vec::new(),
            ldflags: Vec::new(),
            opt_level: "-O2".to_string(),
            use_cpp_linker: false,
            output: output.into(),
            runtime_lib: None,
        }
    }

    /// Compiles each source with `SequiturRacePass` and `-fsanitize=fuzzer-no-link`,
    /// then links with `-fsanitize=fuzzer`, all `--wrap` synchronization hooks,
    /// `ziptrack_wrap.o`, and `libsequitur_ziptrack.a`.
    pub fn build(&self, obj_dir: &Path) -> Result<PathBuf, String> {
        let rt_lib = self
            .runtime_lib
            .clone()
            .or_else(find_runtime_staticlib)
            .ok_or_else(|| {
                "Could not locate libsequitur_ziptrack.a (build with `cargo build -p sequitur-ziptrack` or set ZIPTRACK_RT_LIB)".to_string()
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
                .arg("-pthread")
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

        let linker = if any_cpp {
            clangxx_path()
        } else {
            clang_path()
        };
        let mut link = Command::new(linker);
        link.arg("-fsanitize=fuzzer")
            .arg("-pthread")
            .args(&objects)
            .arg(wrap_obj_path())
            .arg(&rt_lib);
        for sym in WRAP_SYMBOLS {
            link.arg(format!("-Wl,--wrap={sym}"));
        }
        link.args(&self.ldflags)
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

# sequitur-rs

A Rust workspace implementing context-free grammar compression algorithms and compressed-trace dynamic program analysis applications (branch tracing and ZipTrack-style multi-threaded data race detection for fuzzing).

## Workspace Crates

- **`sequitur-rs`** (root crate — generic compression library):
  - **`Sequitur` / `SequiturDocuments`**: Incremental context-free grammar compression enforcing Digram Uniqueness and Rule Utility, with multi-document shared grammar support, slice fast paths (`extend_from_slice`, `extend_document_from_slice`), and explicit `flush()`.
  - **Generational Grammar DAG Inspection (`RuleKey`, `SymbolRef`, `ChainSymbolsIter`)**: Zero-allocation inspection of document and rule bodies (`document_symbols`, `rule_symbols`, `terminal`, `is_rule_live`, `rule_term_len`) with monotonic generational `RuleKey`s whose expanded terminal sequence is invariant for the rule's entire active lifetime — enabling compositional downstream analyses to memoize per-rule results safely across executions.
  - **`SequiturRle` / `SequiturDocumentsRle`**: Run-length encoded Sequitur for sequences with long repeated runs.
  - **`Repair` / `RepairDocuments`**: Offline O(n) Larsson & Moffat RePair grammar compressor (single-sequence and boundary-isolated multi-document), convertible directly into live `Sequitur::from_repair` / `SequiturDocuments::from_repair_documents` grammars with Rule-Utility pruning and pre-warmed speculative replay predictors.
- **`sequitur-trace`** (`sequitur-trace/`):
  - **LLVM New Pass Manager plugin (`libsequitur_branch_pass.so`)**: Instruments conditional branches and `switch` edges across single- or multi-translation-unit C/C++ programs with globally unique `u32` branch IDs.
  - **In-process libFuzzer runtime (`libsequitur_trace.a` + `sequitur_fuzzer_wrap.o`)**: Wraps `LLVMFuzzerTestOneInput` via `-Wl,--wrap=LLVMFuzzerTestOneInput`, buffers taken branch IDs in a lock-free thread-local vector during each execution, and commits each execution as a separate document into a shared `SequiturDocuments` (or `SequiturDocumentsRle`) grammar in-process.
  - **Trace logging & offline benchmarking**: Streams raw execution traces to binary `.sqtr` files (`SEQUITUR_TRACE_LOG`) for debugging, lossless verification, and Criterion benchmarking.
- **`sequitur-ziptrack`** (`sequitur-ziptrack/`):
  - **ZipTrack-style Data Race Detection over Compressed Traces**: Implements compositional Happens-Before (`HbZipTrackAnalyzer`) and LockSet (`LockSetZipTrackAnalyzer`) race detectors inspired by Kini, Mathur, and Viswanathan (ESEC/FSE 2018), operating directly over `SequiturDocuments<TraceEvent, u64>` with a persistent rule-keyed KV store (`RuleKey -> Arc<Summary>`) that shares computed race-detection summaries across executions.
  - **Thread-safe LLVM Pass (`libsequitur_race_pass.so`) & Sync Wrappers (`ziptrack_wrap.o`)**: Instruments escaping non-atomic loads/stores and atomic acquire/release operations, and interposes `pthread_create`, `pthread_join`, `pthread_mutex_*`, `pthread_rwlock_*`, `pthread_cond_*`, and `LLVMFuzzerTestOneInput` with reentrancy guards and strict Happens-Before trace ordering.
  - **Uncompressed Reference Oracles & Offline Evaluation**: Includes uncompressed FastTrack HB and Eraser LockSet oracles for differential testing and speedup measurement over `.zqtr` binary trace logs.

## Examples

### File Compression (`sequitur-rs`)

```bash
cargo run --example main <filename>
cargo run --example documents
```

### Instrumenting and Fuzzing a C/C++ Target (`sequitur-trace`)

Build `sequitur-trace` in release mode (requires LLVM/Clang development headers, e.g. LLVM 20):

```bash
cargo build --release -p sequitur-trace
```

Compile and link a C/C++ libFuzzer / OSS-Fuzz target (for example `madler/zlib` with OSS-Fuzz's `zlib_uncompress_fuzzer.cc`):

```bash
./target/release/sequitur-trace build-fuzzer \
  -o zlib_uncompress_fuzzer \
  -O2 -I /path/to/zlib \
  /path/to/zlib/adler32.c /path/to/zlib/compress.c /path/to/zlib/crc32.c \
  /path/to/zlib/deflate.c /path/to/zlib/infback.c /path/to/zlib/inffast.c \
  /path/to/zlib/inflate.c /path/to/zlib/inftrees.c /path/to/zlib/trees.c \
  /path/to/zlib/uncompr.c /path/to/zlib/zutil.c \
  /path/to/zlib/zlib_uncompress_fuzzer.cc
```

Run the instrumented fuzzer in-process (each execution becomes a new document in the shared Sequitur grammar):

```bash
SEQUITUR_BACKEND=sequitur SEQUITUR_TRACE_LOG=zlib.sqtr \
  ./zlib_uncompress_fuzzer -runs=2000 corpus_dir/
```

Runtime environment variables:
- `SEQUITUR_BACKEND`: `sequitur` (default), `rle`, or `none` (log-only)
- `SEQUITUR_MODE`: `buffered` (default, per-execution TLS buffer) or `incremental` (push directly into Sequitur on every branch with zero raw trace buffer — ideal for very long individual traces)
- `SEQUITUR_INCREMENTAL`: `1` or `0` shorthand for `SEQUITUR_MODE=incremental` / `buffered` (you can also pass `--incremental` to `sequitur-trace build-fuzzer` to make incremental mode the binary's default)
- `SEQUITUR_SEED_GRAMMAR`: optional `.sqgr` pre-built offline RePair grammar to seed `SequiturDocuments` at fuzzer startup
- `SEQUITUR_SEED_CORPUS_LOG`: optional `.sqtr` initial-corpus trace log to preprocess via offline RePair at fuzzer startup
- `SEQUITUR_TRACE_LOG`: optional `.sqtr` binary trace log output path
- `SEQUITUR_STATS_OUT`: optional file path for summary stats (and per-exec deltas)
- `SEQUITUR_RECORD_DELTAS`: `1` or `0` to toggle per-execution delta tracking
- `SEQUITUR_MAX_BRANCHES`: optional per-execution branch cap
- `SEQUITUR_QUIET`: `1` to suppress exit summary on stderr

### RePair-Seeded Initial Corpus Workflow (`sequitur-trace`)

Preprocess an initial fuzzing corpus offline with multi-document RePair to obtain a compact starting grammar, then load it into online `SequiturDocuments` during fuzzing:

```bash
# 1. Capture initial corpus branch traces
SEQUITUR_BACKEND=none SEQUITUR_TRACE_LOG=corpus.sqtr \
  ./zlib_uncompress_fuzzer -runs=0 corpus_dir/

# 2. Build a compact binary RePair grammar (.sqgr) from the corpus traces
./target/release/sequitur-trace build-grammar corpus.sqtr -o corpus.sqgr

# 3. Fuzz online with Sequitur seeded from the RePair grammar
SEQUITUR_BACKEND=sequitur SEQUITUR_SEED_GRAMMAR=corpus.sqgr \
  ./zlib_uncompress_fuzzer -runs=5000 corpus_dir/

# 4. Evaluate online-only vs. RePair-seeded vs. all-offline RePair on recorded traces
./target/release/sequitur-trace eval-seeded corpus.sqtr fuzz.sqtr
./target/release/sequitur-trace eval-seeded combined.sqtr --split 500
```

Analyze and losslessly verify a logged `.sqtr` trace offline across `SequiturDocuments`, `SequiturDocumentsRle`, and `Repair`:

```bash
./target/release/sequitur-trace compress-log zlib.sqtr
```

### Multi-Threaded Data Race Detection (`sequitur-ziptrack`)

Build `sequitur-ziptrack` in release mode (requires LLVM/Clang development headers):

```bash
cargo build --release -p sequitur-ziptrack
```

Compile and link a multi-threaded C/C++ libFuzzer target (e.g., Meta's `facebook/zstd` `tests/fuzz/stream_round_trip.c` with `-DZSTD_MULTITHREAD`) and run race detection between executions using the persistent rule-keyed KV store:

```bash
./target/release/sequitur-ziptrack build-fuzzer \
  -o my_mt_fuzzer -O2 my_mt_target.c

ZIPTRACK_TRACE_LOG=mt.zqtr ZIPTRACK_STATS_OUT=mt.stats \
  ./my_mt_fuzzer -runs=100 corpus_dir/

# Compare compressed ZipTrack (cached rule KV store vs. cold) against uncompressed FastTrack
./target/release/sequitur-ziptrack eval-log mt.zqtr
```

Runtime environment variables:
- `ZIPTRACK_HB`: `1` (default) or `0` to toggle in-between-execution Happens-Before race detection
- `ZIPTRACK_LOCKSET`: `1` or `0` (default) to also run LockSet violation detection
- `ZIPTRACK_INCREMENTAL`: `1` or `0` (default) to push events directly into Sequitur vs. per-execution slice ingestion
- `ZIPTRACK_ADDR_SHIFT`: bit right-shift for address granularity (`0` = exact byte address by default; `3` = 8-byte word granularity)
- `ZIPTRACK_MAX_EVENTS`: optional per-execution event cap (`0` = unlimited)
- `ZIPTRACK_TRACE_LOG`: optional `.zqtr` binary trace log output path
- `ZIPTRACK_STATS_OUT`: optional summary stats file path

Real-world OSS-Fuzz gate test (`facebook/zstd` `stream_round_trip.c` with `-DZSTD_MULTITHREAD`, exercising `pool.c` + `zstdmt_compress.c`):

```bash
ZSTD_SRC_DIR=/path/to/zstd \
  cargo test --release -p sequitur-ziptrack --test e2e_race_detection test_oss_fuzz_zstd_mt -- --ignored --nocapture
```

### Benchmarks

#### Deterministic Benchmarks in CI ([Gungraun](https://github.com/gungraun/gungraun))

CI runs [`benches/gungraun_benchmarks.rs`](benches/gungraun_benchmarks.rs) via [`.github/workflows/benchmarks.yml`](.github/workflows/benchmarks.yml) using Valgrind/Callgrind instruction counts and cache simulation (immune to noisy neighbors on shared runners), including the `mt_trace_zstd_profile` group calibrated from real `zstd` multi-threaded trace logs. On pushes to `main`/`master` it updates the cached baseline; on PRs it compares against that baseline and publishes the diff in the job summary.

To run Gungraun benchmarks locally (requires Linux + Valgrind + matching `gungraun-runner`):

```bash
cargo install --locked gungraun-runner --version 0.20.1
cargo bench --bench gungraun_benchmarks
```

#### Wall-Clock Microbenchmarks (Criterion)

```bash
# Core sequitur-rs wall-clock benchmarks
cargo bench --bench compression

# Multi-threaded u64 trace compression & RuleKey DAG inspection benchmarks
# (calibrated from real facebook/zstd MT OSS-Fuzz logs; zero external setup needed)
cargo bench --bench mt_trace_benchmarks

# Trace compression benchmarks (synthetic or real logged .sqtr trace)
cargo bench -p sequitur-trace
SEQUITUR_BENCH_TRACE_LOG=zlib.sqtr cargo bench -p sequitur-trace
```

## Performance Architecture (`Sequitur` / `SequiturDocuments`)

The core `Grammar` engine is optimized for both general throughput and high cache-hit workloads (repeated patterns / steady-state fuzzing traces where >95% of pushes do not introduce a new rule):

- **Compact Arena & Symbol Packing**: Flat 12-byte doubly-linked `Vec<Node>` arena with LIFO recycling, interned `u32` terminals, dense 16-byte `Vec<RuleMeta>` storage, and exact injective `u64` digram keys.
- **Fast Digram Index & In-Place Tail Reduction**: SwissTable `HashMap` with a zero-seed 1-multiply 64-bit mixer, `COMPLETE_RULE_BIT` tagging to bypass pointer chases on rule reuse, and an iterative register-resident tail-reduction loop in `append_symbol`.
- **Speculative Rule-Replay Automaton**: Lazily materializes hot rules into a bounded contiguous arena (`cache_terms`) on first hit, predicts successor rules via 64-byte single-cache-line 8-way transition predictors with inline `first_sym` tags (plus a 2-way global re-entry table), performs zero-rollback sibling switching on prefix divergences, and commits partial matches in O(log k) time via two-phase sub-rule emission. In-flight speculative matches are transparently yielded by `iter()` / `iter_document()` and automatically flushed by `extend*`, document switches, or explicit `flush()`.
- **FastLanes-Inspired Portable Vectorization & Fused Decoding (`fastlanes.rs`)**:
  - **L1-Resident Vector Staging**: `extend` / `extend_document` stage arbitrary iterators into a reusable L1-resident buffer (up to 1024 elements) to amortize control flow and unlock slice-level matching and run-length collapsing (`SequiturRle::extend_from_slice`, `SequiturDocumentsRle::extend_document_from_slice`).
  - **Portable Auto-Vectorized Virtual-Register Kernels**: Pure safe scalar Rust kernels (`first_mismatch`, `count_run_prefix`, `match_lanes_8`) operate on compile-time fixed-width blocks (up to 1024-bit virtual registers) with 4-accumulator dependency-free reductions so LLVM auto-vectorizes across SSE2/AVX2/AVX-512/NEON without platform-specific intrinsics, combined with 2-symbol lookahead pre-filtering to avoid false-start replay aborts.
  - **Fused Cached-Slice Iteration & Bulk Decoding**: `SequiturIter` and `DocumentIter` stream materialized `cache_terms` spans directly in `next()` and `fold()` without per-symbol linked-list pointer chasing, and `decode_into` / `decode_document_into` bulk-copy cached spans via `extend_from_slice`. `RleSequiturIter` / `RleDocumentIter` use an inline stack, cached run-value references, and fused run loops, while `RleGrammar` replaces SipHash with a 1-multiply mixer.

## References

- [Original Sequitur Website](http://www.sequitur.info/)
- Nevill-Manning, C.G. and Witten, I.H. (1997) "Identifying Hierarchical Structure in Sequences: A linear-time algorithm"
- Larsson, N.J. and Moffat, A. (2000) "Off-line dictionary-based compression" (Re-Pair)
- Afroozeh, A. and Boncz, P. (2023) "The FastLanes Compression Layout: Decoding >100 Billion Integers per Second with Scalar Code" (PVLDB 16(9))
- Gates, N. (2024) ["Life in the FastLanes"](https://spiraldb.com/blog/life-in-the-fastlanes) (SpiralDB Engineering Blog)
- Kini, D., Mathur, U., and Viswanathan, M. (2018) "Data Race Detection on Compressed Traces" (ESEC/FSE '18, ZipTrack)

## Contributing

Contributions welcome! Please ensure:
- All tests pass (`cargo test --workspace`)
- Code follows Rust conventions (`cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D clippy::all`)
- New features include tests and documentation

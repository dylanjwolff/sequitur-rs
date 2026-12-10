/* Linker wrapper for libFuzzer targets (`-Wl,--wrap=LLVMFuzzerTestOneInput`).
 *
 * Wraps each libFuzzer execution in-process with `sequitur_trace_begin_exec()`
 * and `sequitur_trace_end_exec()`, configures the recorder from environment
 * variables on startup, and flushes logs / prints stats on process exit.
 *
 * Compile with `-DSEQUITUR_DEFAULT_INCREMENTAL=1` to default to fully
 * incremental per-branch Sequitur recording (still overridable via
 * `SEQUITUR_MODE` / `SEQUITUR_INCREMENTAL`).
 */

#include <stddef.h>
#include <stdint.h>

extern int __real_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern void sequitur_trace_set_incremental(int enabled);
extern void sequitur_trace_init_from_env(void);
extern void sequitur_trace_begin_exec(void);
extern void sequitur_trace_end_exec(void);
extern void sequitur_trace_finish(void);

__attribute__((constructor(200))) static void __sequitur_wrap_ctor(void) {
#ifdef SEQUITUR_DEFAULT_INCREMENTAL
  sequitur_trace_set_incremental(1);
#endif
  sequitur_trace_init_from_env();
}

__attribute__((destructor(200))) static void __sequitur_wrap_dtor(void) {
  sequitur_trace_finish();
}

int __wrap_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  sequitur_trace_begin_exec();
  int ret = __real_LLVMFuzzerTestOneInput(data, size);
  sequitur_trace_end_exec();
  return ret;
}

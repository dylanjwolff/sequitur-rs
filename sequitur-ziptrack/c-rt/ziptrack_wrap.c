/* Thread-safe linker wrap shims for sequitur-ziptrack.
 *
 * Wraps:
 *   - LLVMFuzzerTestOneInput (execution boundaries + in-between-execution ZipTrack analysis)
 *   - pthread_create / pthread_join (Fork / Join + dense logical ThreadId propagation)
 *   - pthread_mutex_{lock,trylock,unlock} (Acquire / Release)
 *   - pthread_rwlock_{rdlock,wrlock,tryrdlock,trywrlock,unlock} (Acquire / Release)
 *   - pthread_cond_{wait,timedwait,signal,broadcast} (Release / Acquire)
 *
 * Ordering guarantees for sound Happens-Before traces:
 *   - `fork(child)` is recorded BEFORE spawning the child thread.
 *   - `join(child)` is recorded AFTER `__real_pthread_join` returns.
 *   - `acq(m)` is recorded AFTER `__real_pthread_mutex_lock` succeeds (while holding `m`).
 *   - `rel(m)` is recorded BEFORE `__real_pthread_mutex_unlock` (while still holding `m`).
 *   - `rel(c)` is recorded BEFORE `pthread_cond_signal/broadcast`.
 *   - `pthread_cond_wait(c, m)` records `rel(m)` before wait, and `acq(c)` + `acq(m)` after wake.
 *
 * Reentrancy safety:
 *   A thread-local `__ziptrack_in_rt` counter ensures that any internal mutex/alloc
 *   calls made by the Rust runtime or Sequitur never recurse into tracing.
 */

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

/* Thread-local logical ThreadId (0 = main/fuzzer thread; 1.. = worker threads)
 * and reentrancy guard (non-zero while executing inside the ZipTrack runtime). */
static __thread uint16_t __zt_tid = 0;
static __thread int __zt_in_rt = 0;

extern int __real_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int __real_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                                 void *(*start_routine)(void *), void *arg);
extern int __real_pthread_join(pthread_t thread, void **retval);
extern int __real_pthread_mutex_lock(pthread_mutex_t *mutex);
extern int __real_pthread_mutex_trylock(pthread_mutex_t *mutex);
extern int __real_pthread_mutex_unlock(pthread_mutex_t *mutex);
extern int __real_pthread_rwlock_rdlock(pthread_rwlock_t *rwlock);
extern int __real_pthread_rwlock_wrlock(pthread_rwlock_t *rwlock);
extern int __real_pthread_rwlock_tryrdlock(pthread_rwlock_t *rwlock);
extern int __real_pthread_rwlock_trywrlock(pthread_rwlock_t *rwlock);
extern int __real_pthread_rwlock_unlock(pthread_rwlock_t *rwlock);
extern int __real_pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex);
extern int __real_pthread_cond_timedwait(pthread_cond_t *cond,
                                         pthread_mutex_t *mutex,
                                         const struct timespec *abstime);
extern int __real_pthread_cond_signal(pthread_cond_t *cond);
extern int __real_pthread_cond_broadcast(pthread_cond_t *cond);

/* Rust runtime FFI hooks (defined in src/ffi.rs). */
extern void ziptrack_rt_init_from_env(void);
extern void ziptrack_rt_begin_exec(void);
extern void ziptrack_rt_end_exec(void);
extern void ziptrack_rt_finish(void);
extern uint16_t ziptrack_rt_on_fork_begin(uint16_t parent_tid);
extern void ziptrack_rt_on_fork_register(uint64_t os_tid, uint16_t child_tid);
extern void ziptrack_rt_on_fork_failed(uint16_t child_tid);
extern void ziptrack_rt_on_thread_exit(uint16_t tid);
extern void ziptrack_rt_on_join(uint16_t parent_tid, uint64_t os_tid);
extern void ziptrack_rt_record_read(uint16_t tid, uint64_t addr);
extern void ziptrack_rt_record_write(uint16_t tid, uint64_t addr);
extern void ziptrack_rt_record_acq(uint16_t tid, uint64_t lock_addr);
extern void ziptrack_rt_record_rel(uint16_t tid, uint64_t lock_addr);

__attribute__((constructor(200))) static void __ziptrack_wrap_ctor(void) {
  __zt_in_rt++;
  ziptrack_rt_init_from_env();
  __zt_in_rt--;
}

__attribute__((destructor(200))) static void __ziptrack_wrap_dtor(void) {
  __zt_in_rt++;
  ziptrack_rt_finish();
  __zt_in_rt--;
}

int __wrap_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  __zt_tid = 0;
  __zt_in_rt++;
  ziptrack_rt_begin_exec();
  __zt_in_rt--;

  int ret = __real_LLVMFuzzerTestOneInput(data, size);

  __zt_in_rt++;
  ziptrack_rt_end_exec();
  __zt_in_rt--;
  return ret;
}

/* --- Instrumentation callbacks emitted by SequiturRacePass --- */

void __ziptrack_read(uint64_t addr) {
  if (__builtin_expect(__zt_in_rt != 0, 0)) {
    return;
  }
  __zt_in_rt++;
  ziptrack_rt_record_read(__zt_tid, addr);
  __zt_in_rt--;
}

void __ziptrack_write(uint64_t addr) {
  if (__builtin_expect(__zt_in_rt != 0, 0)) {
    return;
  }
  __zt_in_rt++;
  ziptrack_rt_record_write(__zt_tid, addr);
  __zt_in_rt--;
}

void __ziptrack_atomic_acq(uint64_t addr) {
  if (__builtin_expect(__zt_in_rt != 0, 0)) {
    return;
  }
  __zt_in_rt++;
  /* Tag atomic addresses with bit 0 flipped into a separate lock namespace if needed;
   * using high bit distinguishes atomic addresses from mutex addresses if colocated. */
  ziptrack_rt_record_acq(__zt_tid, addr ^ (1ULL << 63));
  __zt_in_rt--;
}

void __ziptrack_atomic_rel(uint64_t addr) {
  if (__builtin_expect(__zt_in_rt != 0, 0)) {
    return;
  }
  __zt_in_rt++;
  ziptrack_rt_record_rel(__zt_tid, addr ^ (1ULL << 63));
  __zt_in_rt--;
}

/* --- Thread creation & join wrappers --- */

typedef struct {
  uint16_t child_tid;
  void *(*start_routine)(void *);
  void *arg;
} ziptrack_thread_start_t;

static void *ziptrack_thread_trampoline(void *raw) {
  __zt_in_rt++;
  ziptrack_thread_start_t *pack = (ziptrack_thread_start_t *)raw;
  uint16_t my_tid = pack->child_tid;
  void *(*fn)(void *) = pack->start_routine;
  void *arg = pack->arg;
  free(pack);
  __zt_tid = my_tid;
  __zt_in_rt--;

  void *ret = fn(arg);

  __zt_in_rt++;
  ziptrack_rt_on_thread_exit(my_tid);
  __zt_in_rt--;
  return ret;
}

int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                          void *(*start_routine)(void *), void *arg) {
  if (__zt_in_rt != 0) {
    return __real_pthread_create(thread, attr, start_routine, arg);
  }

  __zt_in_rt++;
  uint16_t child_tid = ziptrack_rt_on_fork_begin(__zt_tid);
  ziptrack_thread_start_t *pack =
      (ziptrack_thread_start_t *)malloc(sizeof(ziptrack_thread_start_t));
  if (!pack) {
    ziptrack_rt_on_fork_failed(child_tid);
    __zt_in_rt--;
    return __real_pthread_create(thread, attr, start_routine, arg);
  }
  pack->child_tid = child_tid;
  pack->start_routine = start_routine;
  pack->arg = arg;

  int rc = __real_pthread_create(thread, attr, ziptrack_thread_trampoline, pack);
  if (rc == 0) {
    ziptrack_rt_on_fork_register((uint64_t)(uintptr_t)(*thread), child_tid);
  } else {
    free(pack);
    ziptrack_rt_on_fork_failed(child_tid);
  }
  __zt_in_rt--;
  return rc;
}

int __wrap_pthread_join(pthread_t thread, void **retval) {
  if (__zt_in_rt != 0) {
    return __real_pthread_join(thread, retval);
  }
  int rc = __real_pthread_join(thread, retval);
  if (rc == 0) {
    __zt_in_rt++;
    ziptrack_rt_on_join(__zt_tid, (uint64_t)(uintptr_t)thread);
    __zt_in_rt--;
  }
  return rc;
}

/* --- Mutex wrappers --- */

int __wrap_pthread_mutex_lock(pthread_mutex_t *mutex) {
  if (__zt_in_rt != 0) {
    return __real_pthread_mutex_lock(mutex);
  }
  int rc = __real_pthread_mutex_lock(mutex);
  if (rc == 0) {
    __zt_in_rt++;
    ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)mutex);
    __zt_in_rt--;
  }
  return rc;
}

int __wrap_pthread_mutex_trylock(pthread_mutex_t *mutex) {
  if (__zt_in_rt != 0) {
    return __real_pthread_mutex_trylock(mutex);
  }
  int rc = __real_pthread_mutex_trylock(mutex);
  if (rc == 0) {
    __zt_in_rt++;
    ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)mutex);
    __zt_in_rt--;
  }
  return rc;
}

int __wrap_pthread_mutex_unlock(pthread_mutex_t *mutex) {
  if (__zt_in_rt != 0) {
    return __real_pthread_mutex_unlock(mutex);
  }
  __zt_in_rt++;
  ziptrack_rt_record_rel(__zt_tid, (uint64_t)(uintptr_t)mutex);
  __zt_in_rt--;
  return __real_pthread_mutex_unlock(mutex);
}

/* --- RWLock wrappers --- */

int __wrap_pthread_rwlock_rdlock(pthread_rwlock_t *rwlock) {
  if (__zt_in_rt != 0) {
    return __real_pthread_rwlock_rdlock(rwlock);
  }
  int rc = __real_pthread_rwlock_rdlock(rwlock);
  if (rc == 0) {
    __zt_in_rt++;
    ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)rwlock);
    __zt_in_rt--;
  }
  return rc;
}

int __wrap_pthread_rwlock_wrlock(pthread_rwlock_t *rwlock) {
  if (__zt_in_rt != 0) {
    return __real_pthread_rwlock_wrlock(rwlock);
  }
  int rc = __real_pthread_rwlock_wrlock(rwlock);
  if (rc == 0) {
    __zt_in_rt++;
    ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)rwlock);
    __zt_in_rt--;
  }
  return rc;
}

int __wrap_pthread_rwlock_tryrdlock(pthread_rwlock_t *rwlock) {
  if (__zt_in_rt != 0) {
    return __real_pthread_rwlock_tryrdlock(rwlock);
  }
  int rc = __real_pthread_rwlock_tryrdlock(rwlock);
  if (rc == 0) {
    __zt_in_rt++;
    ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)rwlock);
    __zt_in_rt--;
  }
  return rc;
}

int __wrap_pthread_rwlock_trywrlock(pthread_rwlock_t *rwlock) {
  if (__zt_in_rt != 0) {
    return __real_pthread_rwlock_trywrlock(rwlock);
  }
  int rc = __real_pthread_rwlock_trywrlock(rwlock);
  if (rc == 0) {
    __zt_in_rt++;
    ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)rwlock);
    __zt_in_rt--;
  }
  return rc;
}

int __wrap_pthread_rwlock_unlock(pthread_rwlock_t *rwlock) {
  if (__zt_in_rt != 0) {
    return __real_pthread_rwlock_unlock(rwlock);
  }
  __zt_in_rt++;
  ziptrack_rt_record_rel(__zt_tid, (uint64_t)(uintptr_t)rwlock);
  __zt_in_rt--;
  return __real_pthread_rwlock_unlock(rwlock);
}

/* --- Condition variable wrappers --- */

int __wrap_pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex) {
  if (__zt_in_rt != 0) {
    return __real_pthread_cond_wait(cond, mutex);
  }
  __zt_in_rt++;
  ziptrack_rt_record_rel(__zt_tid, (uint64_t)(uintptr_t)mutex);
  __zt_in_rt--;

  int rc = __real_pthread_cond_wait(cond, mutex);

  __zt_in_rt++;
  ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)cond);
  ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)mutex);
  __zt_in_rt--;
  return rc;
}

int __wrap_pthread_cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex,
                                  const struct timespec *abstime) {
  if (__zt_in_rt != 0) {
    return __real_pthread_cond_timedwait(cond, mutex, abstime);
  }
  __zt_in_rt++;
  ziptrack_rt_record_rel(__zt_tid, (uint64_t)(uintptr_t)mutex);
  __zt_in_rt--;

  int rc = __real_pthread_cond_timedwait(cond, mutex, abstime);

  __zt_in_rt++;
  ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)cond);
  ziptrack_rt_record_acq(__zt_tid, (uint64_t)(uintptr_t)mutex);
  __zt_in_rt--;
  return rc;
}

int __wrap_pthread_cond_signal(pthread_cond_t *cond) {
  if (__zt_in_rt != 0) {
    return __real_pthread_cond_signal(cond);
  }
  __zt_in_rt++;
  ziptrack_rt_record_rel(__zt_tid, (uint64_t)(uintptr_t)cond);
  __zt_in_rt--;
  return __real_pthread_cond_signal(cond);
}

int __wrap_pthread_cond_broadcast(pthread_cond_t *cond) {
  if (__zt_in_rt != 0) {
    return __real_pthread_cond_broadcast(cond);
  }
  __zt_in_rt++;
  ziptrack_rt_record_rel(__zt_tid, (uint64_t)(uintptr_t)cond);
  __zt_in_rt--;
  return __real_pthread_cond_broadcast(cond);
}

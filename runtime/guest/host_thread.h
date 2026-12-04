/* Host threads that run translated code or runtime code with thread-local state.
 *
 * The Switch build is compiled with -mtp=el0: a thread-local access reads the thread pointer
 * from TPIDR_EL0 in one instruction. libnx keeps its own thread pointer elsewhere (behind
 * TPIDRRO_EL0, read by __aarch64_read_tp) and leaves TPIDR_EL0 at zero, so every thread that
 * runs such code starts through runtime/switch/switch_main.c, which copies libnx's pointer into
 * TPIDR_EL0 first. The kernel keeps TPIDR_EL0 per thread (libnx's ThreadContext.tpidr).
 * Elsewhere this is pthread_create. */
#ifndef HOST_THREAD_H
#define HOST_THREAD_H
#include <pthread.h>
#ifdef __SWITCH__
int psychonauts_thread_create(pthread_t *thread, const pthread_attr_t *attribute, void *(*entry)(void *), void *argument);
#define host_thread_create psychonauts_thread_create
/* Moves the calling thread to another core (switch_main.c: the game's threads start on core 1). */
void psychonauts_thread_core(int core);
#define host_thread_core(core) psychonauts_thread_core(core)
/* The core for host threads that do not run the game's code: 3 when the process has four cores
 * (started from a four-core forwarder), else 2. */
int psychonauts_spare_core(void);
#define host_spare_core() psychonauts_spare_core()
/* CPU time the calling thread has run, in milliseconds; negative when the kernel cannot say. */
double psychonauts_thread_cpu_ms(void);
#define host_thread_cpu_ms psychonauts_thread_cpu_ms
#else
#include <time.h>
#define host_thread_create pthread_create
#define host_thread_core(core) ((void)(core))
#define host_spare_core() 2
static inline double host_thread_cpu_ms(void) {
    struct timespec cpu;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu)) return -1.0;
    return (double)cpu.tv_sec * 1000.0 + (double)cpu.tv_nsec / 1e6;
}
#endif
#endif

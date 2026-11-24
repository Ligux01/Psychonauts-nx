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
#else
#define host_thread_create pthread_create
#define host_thread_core(core) ((void)(core))
#endif
#endif

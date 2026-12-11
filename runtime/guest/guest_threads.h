/* Game threads that take turns (roadmap decision D7).
 *
 * Each guest thread runs on its own host thread, because translated code keeps its call
 * stack on the host stack and its registers in thread-local globals. Exactly one guest
 * thread runs at a time. A thread gives up its turn only where Windows would let another
 * thread in: Sleep, waiting on another thread (GetExitCodeThread while it still runs),
 * entering a critical section someone else owns, and returning from its start function.
 * The next thread is chosen in a fixed round-robin order, so a run is repeatable, which the
 * replay check needs (decision D1).
 *
 * Every switch is a recorded crossing that carries the resumed thread's full state
 * (registers, x87 and SSE state, thread block address), so the replay needs no memory of
 * suspended threads.
 *
 * Guest memory for thread N: stack and thread block at GUEST_THREAD_AREA + N*GUEST_THREAD_SPAN,
 * committed like VirtualAlloc pages. The thread block copies the process id from the main
 * thread's and gets its own thread id, stack bounds and empty thread-local slots.
 *
 * Fail-closed: CREATE_SUSPENDED and other creation flags, more than GUEST_THREAD_LIMIT
 * threads running at once (or GUEST_THREAD_HANDLES open thread handles), a start address that is not a proven function, and a deadlock (every thread
 * blocked) all stop the run.
 */
#ifndef GUEST_THREADS_H
#define GUEST_THREADS_H

#ifdef PSYCH_D3D9_NATIVE
#include "../d3d9/d3d9_host.h"
#endif
#include <pthread.h>
#include <stdint.h>
#include "host_thread.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
/* PSYNX_TRACE_THREADS=1: one line per thread start, handle close and return (slot numbers). */
static int guest_threads_trace(void) {
    static int on = -1;
    if (on < 0) on = getenv("PSYNX_TRACE_THREADS") != NULL;
    return on;
}

enum {
    GUEST_THREAD_LIMIT = 16,
    GUEST_THREAD_AREA = 0x05000000u,
    GUEST_THREAD_SPAN = 0x00200000u,       /* stack (up to 2 MiB less one page) + thread block */
    GUEST_THREAD_DEFAULT_STACK = 0x00100000u,
    GUEST_THREAD_HANDLE = 0x0f0b0000u,     /* thread handles: base + 4 * record index (1..) */
    GUEST_THREAD_HANDLES = 4096,           /* handle records; the game never closes its loader threads' */
    GUEST_THREAD_RETURN = 0xfe00fff0u,     /* where a start function returns to; never code */
    GUEST_STILL_ACTIVE = 259u,
};

typedef enum { THREAD_FREE, THREAD_NEW, THREAD_READY, THREAD_RUNNING, THREAD_BLOCKED, THREAD_EXITED } guest_thread_state;

typedef struct {
    guest_thread_state state;
    pthread_t host;
    pthread_cond_t wake;
    uint32_t id, tib, stack_low, stack_top;
    uint32_t start, parameter, exit_code;
    uint32_t blocked_on; /* critical section address while BLOCKED */
    unsigned handle;     /* its handle record (0: none, the sound DLLs' timer) */
} guest_thread;

/* Thread handles are records apart from the running threads, as Windows keeps a thread object
 * (its exit code) for as long as a handle is open, while the thread's stack goes when it ends.
 * The game starts a loader thread for each level load and never closes its handle: tied to the
 * 16 running slots, the 16th load stopped the game (desktop soak, 2026-11-23). */
enum { HANDLE_UNUSED, HANDLE_RUNNING, HANDLE_ENDED, HANDLE_CLOSED };
static struct { unsigned char state, slot; uint32_t exit_code; } guest_thread_handles[GUEST_THREAD_HANDLES];
static unsigned guest_thread_handles_used = 1; /* record 0 is never a handle */

static guest_thread guest_threads[GUEST_THREAD_LIMIT];
static pthread_mutex_t guest_baton = PTHREAD_MUTEX_INITIALIZER;
static unsigned guest_current;         /* index of the thread whose turn it is */
#ifndef GUEST_SELF_DEFINED
static __thread unsigned guest_self;   /* this host thread's index; 0 for the main thread */
#endif
static int guest_threads_started;

/* Hooks supplied by the host program. */
static void guest_threads_stop(uint32_t reason, uint32_t target);            /* a fail-closed stop */
static recomp_func_t guest_threads_lookup(uint32_t address);                 /* a proven function or NULL */
static int guest_threads_commit(uint32_t address, uint32_t size);            /* make guest pages usable */
static void guest_threads_switched(void);                                    /* recorder: a switch happened */
static void guest_threads_resume(uint32_t start);                           /* recorder: a new thread starts */
static void guest_threads_returned(void);                                    /* recorder: a start function returned */

static void guest_threads_init(void) {
    if (guest_threads_started) return;
    guest_threads_started = 1;
    guest_threads[0].state = THREAD_RUNNING;
    guest_threads[0].tib = g_fs_base;
    guest_threads[0].id = MEM32(g_fs_base + 0x24);
    pthread_cond_init(&guest_threads[0].wake, NULL);
    guest_current = 0;
}

/* The next thread in round-robin order that can run, or GUEST_THREAD_LIMIT. Called with the baton held. */
static unsigned guest_threads_pick(void) {
    for (unsigned step = 1; step <= GUEST_THREAD_LIMIT; step++) {
        unsigned i = (guest_self + step) % GUEST_THREAD_LIMIT;
        if (i != guest_self && (guest_threads[i].state == THREAD_READY || guest_threads[i].state == THREAD_NEW)) return i;
    }
    return GUEST_THREAD_LIMIT;
}

/* Hand the turn to `next` and wait until it comes back. Called with the baton held. */
static void guest_threads_switch(unsigned next) {
    const unsigned self = guest_self;
    guest_threads[next].state = THREAD_RUNNING;
    guest_current = next;
    guest_threads_switched();
#ifdef PSYCH_D3D9_NATIVE
    psych_d9_host_thread_leave(); /* the next thread may need the OpenGL context */
#endif
    pthread_cond_signal(&guest_threads[next].wake);
    while (guest_current != self) pthread_cond_wait(&guest_threads[self].wake, &guest_baton);
}

/* Sleep and polling: let the next ready thread run, if there is one. */
static void guest_threads_yield(void) {
    if (!guest_threads_started) return;
    pthread_mutex_lock(&guest_baton);
    unsigned next = guest_threads_pick();
    if (next != GUEST_THREAD_LIMIT) {
        guest_threads[guest_self].state = THREAD_READY;
        guest_threads_switch(next);
    }
    pthread_mutex_unlock(&guest_baton);
}

/* Wait until critical section `address` is free. `owned_by_other` re-reads the owner. */
static void guest_threads_wait_for(uint32_t address, int (*owned_by_other)(uint32_t address)) {
    while (owned_by_other(address)) {
        pthread_mutex_lock(&guest_baton);
        guest_threads[guest_self].state = THREAD_BLOCKED;
        guest_threads[guest_self].blocked_on = address;
        unsigned next = guest_threads_pick();
        if (next == GUEST_THREAD_LIMIT) {
            pthread_mutex_unlock(&guest_baton);
            guest_threads_stop(8, address); /* every thread is waiting: a deadlock */
        }
        guest_threads_switch(next);
        pthread_mutex_unlock(&guest_baton);
    }
}

/* A critical section was released: whoever waits for it may run again. */
static void guest_threads_release(uint32_t address) {
    if (!guest_threads_started) return;
    pthread_mutex_lock(&guest_baton);
    for (unsigned i = 0; i < GUEST_THREAD_LIMIT; i++)
        if (guest_threads[i].state == THREAD_BLOCKED && guest_threads[i].blocked_on == address) {
            guest_threads[i].state = THREAD_READY;
            guest_threads[i].blocked_on = 0;
        }
    pthread_mutex_unlock(&guest_baton);
}

static void *guest_threads_host_main(void *argument) {
    const unsigned self = (unsigned)(uintptr_t)argument;
    guest_thread *t = &guest_threads[self];
    guest_self = self;
    pthread_mutex_lock(&guest_baton);
    while (guest_current != self) pthread_cond_wait(&t->wake, &guest_baton);
    pthread_mutex_unlock(&guest_baton);
    /* Registers as a new Windows thread starts them, with the stdcall argument and a return
     * address that leaves guest code. */
    g_fs_base = t->tib;
    g_eax = g_ecx = g_edx = g_ebx = g_esi = g_edi = g_ebp = g_seh_ebp = 0;
    g_df = 0;
    g_fp_top = 0;
    g_fp_control_word = 0x027f;
    g_esp = t->stack_top;
    PUSH32(g_esp, t->parameter);
    PUSH32(g_esp, GUEST_THREAD_RETURN);
    recomp_func_t start = guest_threads_lookup(t->start);
    guest_threads_resume(t->start);
#ifdef GUEST_RUN
    GUEST_RUN(RECOMP_ABI_CALL(t->start, start));
#else
    RECOMP_ABI_CALL(t->start, start);
#endif
    /* The start function returned (its RET popped the address and its argument). */
    guest_threads_returned();
    pthread_mutex_lock(&guest_baton);
    t->exit_code = g_eax;
    /* The handle keeps the exit code independently of the host thread. */
    if (t->handle && guest_thread_handles[t->handle].state == HANDLE_RUNNING) {
        guest_thread_handles[t->handle].state = HANDLE_ENDED;
        guest_thread_handles[t->handle].exit_code = g_eax;
    }
    if (guest_threads_trace()) fprintf(stderr, "thread %u (start %08X) returned\n", self, t->start);
    t->state = THREAD_EXITED;
    unsigned next = guest_threads_pick();
    if (next == GUEST_THREAD_LIMIT) {
        pthread_mutex_unlock(&guest_baton);
        guest_threads_stop(8, GUEST_THREAD_RETURN); /* nobody left to run */
    }
    guest_threads[next].state = THREAD_RUNNING;
    guest_current = next;
    guest_threads_switched();
#ifdef PSYCH_D3D9_NATIVE
    psych_d9_host_thread_leave();
#endif
    pthread_cond_signal(&guest_threads[next].wake);
    pthread_mutex_unlock(&guest_baton);
    return NULL;
}

/* Join after taking the guest turn and with the baton mutex unlocked. The old worker
 * has handed off the turn and needs no more guest execution. libnx's pthread_detach
 * returns ENOSYS, so joining is required to reclaim the host stack before reuse. */
static unsigned guest_threads_claim_slot(void) {
    unsigned available = GUEST_THREAD_LIMIT;
    for (unsigned slot = 1; slot < GUEST_THREAD_LIMIT; slot++) {
        guest_thread *t = &guest_threads[slot];
        if (t->state == THREAD_EXITED) {
            int error = pthread_join(t->host, NULL);
            if (!error) error = pthread_cond_destroy(&t->wake);
            if (error) {
                fprintf(stderr, "guest thread %u (%08X): host cleanup failed (%d)\n", slot, t->start, error);
                guest_threads_stop(8, t->start);
            }
            t->state = THREAD_FREE;
        }
        if (available == GUEST_THREAD_LIMIT && t->state == THREAD_FREE) available = slot;
    }
    return available;
}

/* CreateThread(attributes, stack size, start, parameter, flags, &id). Returns the handle. */
static uint32_t guest_threads_create(uint32_t attributes, uint32_t stack_size, uint32_t start, uint32_t parameter,
                                     uint32_t flags, uint32_t id_out) {
    guest_threads_init();
    if (attributes || flags || !guest_threads_lookup(start)) guest_threads_stop(8, start);
    const unsigned slot = guest_threads_claim_slot();
    if (slot == GUEST_THREAD_LIMIT) {
        fprintf(stderr, "CreateThread (%08X): no free guest thread slots\n", start);
        guest_threads_stop(8, start);
    }
    unsigned record = guest_thread_handles_used;
    if (record < GUEST_THREAD_HANDLES)
        guest_thread_handles_used++;
    else /* all handed out: reuse a closed one */
        for (record = 1; record < GUEST_THREAD_HANDLES && guest_thread_handles[record].state != HANDLE_CLOSED; record++) {}
    if (record == GUEST_THREAD_HANDLES) {
        fprintf(stderr, "CreateThread (%08X): thread handle table full\n", start);
        guest_threads_stop(8, start);
    }
    uint32_t stack = stack_size ? (stack_size + 0xfffu) & ~0xfffu : GUEST_THREAD_DEFAULT_STACK;
    if (stack > GUEST_THREAD_SPAN - 0x1000u) guest_threads_stop(8, start);
    const uint32_t base = GUEST_THREAD_AREA + slot * GUEST_THREAD_SPAN;
    const uint32_t tib = base + stack;
    if (!guest_threads_commit(base, stack + 0x1000u)) guest_threads_stop(8, start);
    guest_thread *t = &guest_threads[slot];
    memset(t, 0, sizeof *t);
    t->tib = tib;
    t->stack_low = base;
    t->stack_top = tib;
    t->start = start;
    t->parameter = parameter;
    t->handle = record;
    t->id = guest_threads[0].id + 4u * slot;
    memset((void *)XBOX_PTR(tib), 0, 0x1000);
    MEM32(tib + 0x00) = 0xffffffffu;               /* end of the exception handler chain */
    MEM32(tib + 0x04) = t->stack_top;              /* stack base (highest address) */
    MEM32(tib + 0x08) = t->stack_low;              /* stack limit */
    MEM32(tib + 0x18) = tib;                       /* self */
    MEM32(tib + 0x20) = MEM32(guest_threads[0].tib + 0x20); /* process id */
    MEM32(tib + 0x24) = t->id;                     /* thread id */
    if (id_out) MEM32(id_out) = t->id;
    pthread_cond_init(&t->wake, NULL);
    t->state = THREAD_NEW;
    guest_thread_handles[record].state = HANDLE_RUNNING;
    guest_thread_handles[record].slot = (unsigned char)slot;
    guest_thread_handles[record].exit_code = GUEST_STILL_ACTIVE;
    pthread_attr_t attribute;
    pthread_attr_init(&attribute);
    pthread_attr_setstacksize(&attribute, 64u << 20); /* translated code recurses on the host stack */
    const int error = host_thread_create(&t->host, &attribute, guest_threads_host_main, (void *)(uintptr_t)slot);
    pthread_attr_destroy(&attribute);
    if (error) {
        fprintf(stderr, "CreateThread (%08X): host thread creation failed (%d)\n", start, error);
        guest_threads_stop(8, start);
    }
    if (guest_threads_trace()) fprintf(stderr, "thread %u (start %08X) created, handle record %u\n", slot, start, record);
    return GUEST_THREAD_HANDLE + 4u * record;
}

static unsigned guest_threads_record(uint32_t handle) {
    if (handle < GUEST_THREAD_HANDLE + 4u || handle >= GUEST_THREAD_HANDLE + 4u * GUEST_THREAD_HANDLES || (handle & 3u)) return 0;
    const unsigned record = (handle - GUEST_THREAD_HANDLE) / 4u;
    const unsigned state = guest_thread_handles[record].state;
    return state == HANDLE_RUNNING || state == HANDLE_ENDED ? record : 0;
}
static int guest_threads_is_handle(uint32_t handle) { return guest_threads_record(handle) != 0; }

/* GetExitCodeThread: polling a running thread lets it run first, as a waiting game loop expects. */
static uint32_t guest_threads_exit_code(uint32_t handle) {
    const unsigned record = guest_threads_record(handle);
    if (guest_thread_handles[record].state == HANDLE_RUNNING) guest_threads_yield();
    return guest_thread_handles[record].state == HANDLE_ENDED ? guest_thread_handles[record].exit_code : GUEST_STILL_ACTIVE;
}

/* CloseHandle of a thread handle (guest_threads_is_handle): the record is free for reuse; a
 * running thread keeps running. */
static void guest_threads_close(uint32_t handle) {
    const unsigned record = guest_threads_record(handle);
    pthread_mutex_lock(&guest_baton);
    if (guest_thread_handles[record].state == HANDLE_RUNNING)
        guest_threads[guest_thread_handles[record].slot].handle = 0;
    guest_thread_handles[record].state = HANDLE_CLOSED;
    pthread_mutex_unlock(&guest_baton);
    if (guest_threads_trace()) fprintf(stderr, "thread handle record %u closed\n", record);
}

#endif

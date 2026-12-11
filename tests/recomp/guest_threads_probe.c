/* Exercises runtime/guest/guest_threads.h with C stand-ins for translated game functions. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#define RECOMP_TLS __thread
typedef void (*recomp_func_t)(void);
RECOMP_TLS uint32_t g_eax, g_ecx, g_edx, g_ebx, g_esp, g_ebp, g_esi, g_edi, g_fs_base, g_seh_ebp;
RECOMP_TLS int g_df, g_fp_top;
RECOMP_TLS uint16_t g_fp_control_word;
static uint8_t *arena;
#define XBOX_PTR(a) (arena + (uint32_t)(a))
#define MEM32(a) (*(uint32_t *)XBOX_PTR(a))
#define PUSH32(sp, v) do { (sp) -= 4; MEM32(sp) = (v); } while (0)
#define RECOMP_ABI_CALL(va, fn) (fn)()

static void guest_threads_stop(uint32_t reason, uint32_t target);
static recomp_func_t guest_threads_lookup(uint32_t address);
static int guest_threads_commit(uint32_t address, uint32_t size) { (void)address; (void)size; return 1; }
static int switches;
static void guest_threads_switched(void) { switches++; }
static void guest_threads_resume(uint32_t start) { (void)start; }
static void guest_threads_returned(void) {}
#include "../../runtime/guest/guest_threads.h"

static char trace[512];
static void note(const char *text) { strcat(trace, text); strcat(trace, " "); }

/* Critical sections owned by thread block address, as the host's are. */
static struct { uint32_t address, owner, depth; } sections[2] = {{0x9000, 0, 0}, {0x9100, 0, 0}};
static unsigned section(uint32_t address) { return address == 0x9000 ? 0 : 1; }
static int cs_owned_by_other(uint32_t address) {
    const unsigned i = section(address);
    return sections[i].owner && sections[i].owner != g_fs_base;
}
static void cs_enter(uint32_t address) {
    if (cs_owned_by_other(address)) guest_threads_wait_for(address, cs_owned_by_other);
    sections[section(address)].owner = g_fs_base;
    sections[section(address)].depth++;
}
static void cs_leave(uint32_t address) {
    const unsigned i = section(address);
    if (!--sections[i].depth) { sections[i].owner = 0; guest_threads_release(address); }
}

static int stopped;
static uint32_t stopped_at;
static void guest_threads_stop(uint32_t reason, uint32_t target) {
    (void)reason;
    stopped = 1; stopped_at = target;
    printf("stop %08x\n", target);
    fflush(stdout);
    _exit(guest_self == 0 ? 10 : 11);
}

static void worker_a(void) {
    for (int i = 0; i < 3; i++) { note(i == 0 ? "A0" : i == 1 ? "A1" : "A2"); guest_threads_yield(); }
    g_eax = 7; g_esp += 8; /* ret 4 */
}
static void worker_b(void) {
    note("B-wants"); cs_enter(0x9000); note("B-in"); guest_threads_yield(); note("B-out"); cs_leave(0x9000);
    g_eax = 9; g_esp += 8;
}
static void worker_c(void) { /* deadlock case: takes Y, then wants X */
    cs_enter(0x9100); note("C-has-Y"); guest_threads_yield(); note("C-wants-X"); cs_enter(0x9000);
    g_eax = 1; g_esp += 8;
}
/* A second critical section for the deadlock case, kept separately. */
static int quick_runs;
static void worker_d(void) { quick_runs++; g_eax = 5; } /* returns at once */
static recomp_func_t guest_threads_lookup(uint32_t address) {
    return address == 0x401000 ? worker_a : address == 0x402000 ? worker_b : address == 0x403000 ? worker_c :
           address == 0x404000 ? worker_d : NULL;
}

int main(int argc, char **argv) {
    (void)argv;
    arena = mmap(NULL, 1ull << 32, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (arena == MAP_FAILED) return 2;
    g_fs_base = 0x2001000; MEM32(g_fs_base + 0x20) = 0x2100; MEM32(g_fs_base + 0x24) = 0x2101;
    g_esp = 0x1010000;
    guest_threads_init();
    if (argc > 1) {
        /* Deadlock: main holds X and then wants Y; C holds Y and then wants X. */
        (void)argv;
        cs_enter(0x9000);
        guest_threads_create(0, 0, 0x403000, 0, 0, 0);
        guest_threads_yield(); /* C takes Y and yields back */
        cs_enter(0x9100);      /* main waits for C; C wakes, wants X: nobody can run */
        printf("FAIL: no deadlock\n");
        return 1;
    }
    cs_enter(0x9000); note("main-in");
    uint32_t id_a = 0, id_b = 0;
    uint32_t a = guest_threads_create(0, 0, 0x401000, 0x11, 0, 0x8000);
    id_a = MEM32(0x8000);
    uint32_t b = guest_threads_create(0, 0x20000, 0x402000, 0x22, 0, 0x8004);
    id_b = MEM32(0x8004);
    uint32_t code;
    while ((code = guest_threads_exit_code(a)) == GUEST_STILL_ACTIVE) note("main-poll");
    note("main-out"); cs_leave(0x9000);
    uint32_t code_b;
    while ((code_b = guest_threads_exit_code(b)) == GUEST_STILL_ACTIVE) note("main-poll-b");
    printf("%s\n", trace);
    int ok = 1;
    /* Strict round robin from each thread that gives up its turn. */
    const char *expected = "main-in A0 B-wants main-poll A1 main-poll A2 main-poll main-out B-in main-poll-b B-out ";
    if (strcmp(trace, expected)) { printf("FAIL trace\nwant %s\n", expected); ok = 0; }
    if (code != 7 || code_b != 9) { printf("FAIL exit codes %u %u\n", code, code_b); ok = 0; }
    if (id_a != 0x2105 || id_b != 0x2109) { printf("FAIL ids %x %x\n", id_a, id_b); ok = 0; }
    const uint32_t tib_b = GUEST_THREAD_AREA + 2 * GUEST_THREAD_SPAN + 0x20000;
    if (MEM32(tib_b) != 0xffffffffu || MEM32(tib_b + 4) != tib_b || MEM32(tib_b + 8) != tib_b - 0x20000 ||
        MEM32(tib_b + 0x18) != tib_b || MEM32(tib_b + 0x20) != 0x2100 || MEM32(tib_b + 0x24) != 0x2109) {
        printf("FAIL thread block\n"); ok = 0;
    }
    /* Reuse the same host slot while retaining old guest handles and their exit codes. */
    if (!guest_threads_is_handle(a)) { printf("FAIL handle a\n"); ok = 0; }
    guest_threads_close(a);
    guest_threads_close(b);
    if (guest_threads_is_handle(a) || guest_threads_is_handle(b)) { printf("FAIL closed handles still open\n"); ok = 0; }
    uint32_t first = 0;
    for (unsigned i = 0; i < 40 && ok; i++) {
        const uint32_t h = guest_threads_create(0, 0, 0x404000, i, 0, 0);
        if (i & 1) {
            guest_threads_close(h);          /* closed before it ran */
            guest_threads_yield();           /* it runs and returns */
        } else {                             /* the game's loader threads: waited for, never closed */
            uint32_t c;
            while ((c = guest_threads_exit_code(h)) == GUEST_STILL_ACTIVE) {}
            if (c != 5) { printf("FAIL quick exit code %u\n", c); ok = 0; }
            if (!first) first = h;
        }
    }
    if (!guest_threads_is_handle(first) || guest_threads_exit_code(first) != 5) { printf("FAIL old handle\n"); ok = 0; }
    if (quick_runs != 40) { printf("FAIL quick runs %d\n", quick_runs); ok = 0; }
    if (guest_threads[1].state != THREAD_EXITED || guest_threads_claim_slot() != 1 ||
        guest_threads[1].state != THREAD_FREE) { printf("FAIL slot 1 not reaped\n"); ok = 0; }
    if (guest_threads[2].state != THREAD_FREE) { printf("FAIL slot 2 not reaped\n"); ok = 0; }
    /* At high water, the first closed record can be reused before its old worker runs. */
    guest_thread_handles_used = GUEST_THREAD_HANDLES;
    const uint32_t old = guest_threads_create(0, 0, 0x404000, 0, 0, 0);
    guest_threads_close(old);
    const uint32_t replacement = guest_threads_create(0, 0, 0x402000, 0, 0, 0);
    if (replacement != old) { printf("FAIL expected handle reuse\n"); ok = 0; }
    if (guest_threads_exit_code(replacement) != GUEST_STILL_ACTIVE) {
        printf("FAIL old worker completed a replacement handle\n");
        ok = 0;
    }
    if (guest_threads_exit_code(replacement) != 9) { printf("FAIL replacement exit code\n"); ok = 0; }
    if (ok) puts("guest threads passed");
    return ok ? 0 : 1;
}

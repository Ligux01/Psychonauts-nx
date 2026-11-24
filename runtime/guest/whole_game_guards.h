/* Included before the host bridges. Keep pre-entry failures as host errors
 * and terminate guest execution through the same recorder as dispatch stops. */
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#ifdef __SWITCH__
/* Horizon has no POSIX signals: CPU exceptions reach libnx's exception handler, which ends the
 * process (sh2_calls_host.c). The jump buffer below is then only used by guards. */
typedef jmp_buf sigjmp_buf;
#define sigsetjmp(env, save) setjmp(env)
#define siglongjmp(env, value) longjmp((env), (value))
#endif

static _Noreturn void lock_stop_at(uint32_t reason, uint32_t target);
static _Thread_local sigjmp_buf *guest_fault_env;
static _Thread_local volatile sig_atomic_t guest_fault_code;
static _Thread_local volatile uintptr_t guest_fault_address;

static _Noreturn void guest_guard_at(unsigned code, uint32_t site, const char *file, int line)
{
    fprintf(stderr, "guest guard exit %u at %s:%d (site %08x)\n", code, file, line, site);
    if (guest_fault_env) {
        guest_fault_env = NULL;
        lock_stop_at(0x100u + code, site);
    }
    (exit)((int)code);
}

#define GUEST_GUARD_AT(code, site) guest_guard_at((code), (site), __FILE__, __LINE__)
#define exit(code) GUEST_GUARD_AT((code), 0)

static _Noreturn void guest_fault_stop(unsigned code, uintptr_t address)
{
    /* Leave the signal handler before writing records or touching stdio. */
    if (guest_fault_env) {
        guest_fault_code = (sig_atomic_t)code;
        guest_fault_address = address;
        siglongjmp(*guest_fault_env, 1);
    }
    _exit((int)code);
}

#define GUEST_RUN(statement) do { \
    sigjmp_buf fault_env; \
    guest_fault_env = &fault_env; \
    if (sigsetjmp(fault_env, 1) == 0) { \
        statement; \
    } else { \
        fprintf(stderr, "native guest fault address=%p\n", (void *)guest_fault_address); \
        GUEST_GUARD_AT((unsigned)guest_fault_code, 0); \
    } \
    guest_fault_env = NULL; \
} while (0)

/* Original strict test host. Instruction semantics come from kit x86.h.
 * No interpreter, import services, platform runtime, or guest patching. */
#include "x86.h"
#include <stdio.h>
#include <stdlib.h>
#include <fenv.h>

uint8_t *g_mem;
const int recomp_resumable_stacks = 0;
uint32_t g_watch_base, g_watch_len, g_dirty_count;
RecompDirty g_dirty[RECOMP_DIRTY_SLOTS];

#ifdef TEST_SINGLE_FRAME_WRITE
static uint32_t guard_esp;
static unsigned guard_writes;
#endif

static void stop(const char *why, uint32_t addr) {
    fprintf(stderr, "%s:%08x\n", why, addr);
    exit(70);
}
void recomp_watch_hit(uint32_t a, uint32_t n, uint64_t v) {
#ifdef TEST_SINGLE_FRAME_WRITE
    if (a != guard_esp - 4 || n != 4 || ++guard_writes != 1)
        stop("unexpected_write", a);
#else
    stop("watch", a);
#endif
}
void recomp_unknown_call(X86 *c, uint32_t a) { stop("unknown_call", a); }
void recomp_unknown_jump(X86 *c, uint32_t a) { stop("unknown_jump", a); }
void recomp_unmodelled(X86 *c, uint32_t a) { stop("unmodelled", a); }
void recomp_null_access(uint32_t a, int w) { stop("null_access", a); }
void recomp_callback_return(X86 *c) { stop("unexpected_callback", c->eip); }
int32_t recomp_module_lookup(uint32_t a) { return -1; }
int recomp_module_is_call_return(uint32_t a) { return 0; }
void recomp_div_error(X86 *c, uint32_t a) { stop("division_error", a); }

int main(void) {
    uint32_t input[11], output[13];
    if (fread(input, sizeof(input), 1, stdin) != 1) return 71;
    g_mem = calloc(1, GUEST_SIZE);
    if (!g_mem || fread(g_mem, GUEST_SIZE, 1, stdin) != 1) return 72;
    X86 c;
    memset(&c, 0, sizeof(c));
    memcpy(c.r, input, sizeof(c.r));
    x86_set_eflags(&c, input[8]);
    c.fpu_cw = (uint16_t)input[9];
    c.fpu_tag = 0xffffu;
    c.eip = input[10];
    if (fesetround(FE_TONEAREST) != 0) return 73;
#ifdef TEST_SINGLE_FRAME_WRITE
    guard_esp = c.r[R_ESP];
    g_watch_base = 0;
    g_watch_len = GUEST_SIZE;
#endif
    recomp_call(&c, input[10]);
#ifdef TEST_SINGLE_FRAME_WRITE
    if (guard_writes != 1) stop("missing_frame_write", c.eip);
#endif
    memcpy(output, c.r, sizeof(c.r));
    output[8] = x86_get_eflags(&c);
    output[9] = c.eip;
    output[10] = c.fpu_cw;
    output[11] = c.fpu_top;
    output[12] = c.fpu_tag;
    if (fwrite(output, sizeof(output), 1, stdout) != 1 ||
        fwrite(g_mem, GUEST_SIZE, 1, stdout) != 1) return 74;
    free(g_mem);
    return 0;
}

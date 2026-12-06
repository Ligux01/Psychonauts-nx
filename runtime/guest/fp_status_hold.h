/* The floating-point status around a host helper (the D3DX fixtures): what feholdexcept/fesetenv
 * did for them, without their cost (2026-12-05, desktop: the pair was 2.7% of the game thread;
 * on the console it writes FPCR, a serialising write, twice a call).
 *
 * The helpers check the rounding mode themselves (fegetround) and never read the exception flags;
 * all they need is that the flags they raise do not reach the caller. So:
 *   hold:    refuses (returns nonzero, the helper then refuses as before) when any floating-point
 *            trap is enabled (never, in this program; feholdexcept would have masked it), and
 *            remembers the status: x86-64 MXCSR and the x87 status word, AArch64 FPSR;
 *   restore: puts the status back if the helper changed it. MXCSR is written whole (flags; the
 *            control half is unchanged, so writing it back is exact); the x87 flags, which SSE
 *            code never changes, are put back through fnstenv/fldenv only if they changed.
 * Other hosts keep feholdexcept/fesetenv. */
#ifndef PSYNX_FP_STATUS_HOLD_H
#define PSYNX_FP_STATUS_HOLD_H
#include <fenv.h>
#include <stdint.h>
#if defined(__x86_64__)
typedef struct { uint32_t mxcsr; uint16_t x87; } psynx_fp_status;
static inline int psynx_fp_hold(psynx_fp_status *s) {
    uint32_t csr;
    uint16_t sw, cw;
    __asm__ volatile("stmxcsr %0" : "=m"(csr) : : "memory");
    __asm__ volatile("fnstsw %0" : "=am"(sw) : : "memory");
    __asm__ volatile("fnstcw %0" : "=m"(cw) : : "memory");
    if ((csr & 0x1f80u) != 0x1f80u || (cw & 0x3fu) != 0x3fu) return 1; /* a trap enabled */
    s->mxcsr = csr;
    s->x87 = sw;
    return 0;
}
static inline int psynx_fp_restore(const psynx_fp_status *s) {
    uint32_t csr;
    uint16_t sw;
    __asm__ volatile("stmxcsr %0" : "=m"(csr) : : "memory");
    if (csr != s->mxcsr) __asm__ volatile("ldmxcsr %0" : : "m"(s->mxcsr) : "memory");
    __asm__ volatile("fnstsw %0" : "=am"(sw) : : "memory");
    if ((sw ^ s->x87) & 0xffu) { /* exception, stack-fault and summary bits */
        uint16_t env[14];
        __asm__ volatile("fnstenv %0" : "=m"(env) : : "memory");
        env[2] = (uint16_t)((env[2] & ~0xffu) | (s->x87 & 0xffu));
        __asm__ volatile("fldenv %0" : : "m"(env) : "memory");
    }
    return 0;
}
#elif defined(__aarch64__)
typedef struct { uint64_t fpsr; } psynx_fp_status;
static inline int psynx_fp_hold(psynx_fp_status *s) {
    uint64_t fpcr, fpsr;
    __asm__ volatile("mrs %0, fpcr" : "=r"(fpcr) : : "memory");
    if (fpcr & 0x9f00u) return 1; /* IOE, DZE, OFE, UFE, IXE, IDE: a trap enabled */
    __asm__ volatile("mrs %0, fpsr" : "=r"(fpsr) : : "memory");
    s->fpsr = fpsr;
    return 0;
}
static inline int psynx_fp_restore(const psynx_fp_status *s) {
    uint64_t fpsr;
    __asm__ volatile("mrs %0, fpsr" : "=r"(fpsr) : : "memory");
    if (fpsr != s->fpsr) __asm__ volatile("msr fpsr, %0" : : "r"(s->fpsr) : "memory");
    return 0;
}
#else
typedef fenv_t psynx_fp_status;
static inline int psynx_fp_hold(psynx_fp_status *s) { return feholdexcept(s); }
static inline int psynx_fp_restore(const psynx_fp_status *s) { return fesetenv(s); }
#endif
#endif

/* The fast functions' vector SSE helpers (runtime/guest/fast_functions/recomp_types.h) against the
 * translator's lane-wise ones: the same bits for random lanes, NaNs, infinities, denormals and zeros
 * included, and for every shuffle immediate. Exit 0 when all agree. */
#define RECOMP_GENERATED_CODE
#include "recomp_types.h"
#include <stdio.h>
#include <string.h>
static uint32_t state = 0x12345678u;
static uint32_t next(void) { uint32_t x = state; x ^= x << 13; x ^= x >> 17; x ^= x << 5; return state = x; }
static uint32_t lane(void) {
    static const uint32_t special[] = {0, 0x80000000u, 0x7f800000u, 0xff800000u, 0x7fc00000u, 0xffc00001u, 0x7f800001u,
                                       0x00000001u, 0x807fffffu, 0x00800000u, 0x7f7fffffu, 0x3f800000u, 0xbf800000u};
    const uint32_t k = next() % 8u;
    if (k == 0) return special[next() % (sizeof special / sizeof *special)];
    if (k == 1) return next() & 0x807fffffu; /* denormal */
    return next();
}
static RecompXmm vec(void) { RecompXmm r; for (int i = 0; i < 4; i++) r.u[i] = lane(); return r; }
static int same(RecompXmm a, RecompXmm b) { return !memcmp(&a, &b, 16); }
int main(void) {
    for (unsigned n = 0; n < 200000u; n++) {
        const RecompXmm a = vec(), b = vec();
        float f; uint32_t bits = lane(); memcpy(&f, &bits, 4);
        if (!same(XMM_ADD(a, b), recomp_fast_xmm_add(a, b)) || !same(XMM_SUB(a, b), recomp_fast_xmm_sub(a, b)) ||
            !same(XMM_MUL(a, b), recomp_fast_xmm_mul(a, b)) || !same(XMM_UNPACK_LOW(a, b), recomp_fast_xmm_unpack_low(a, b)) ||
            !same(XMM_SCALAR(f), recomp_fast_xmm_scalar(f))) {
            fprintf(stderr, "differs at %u\n", n);
            return 1;
        }
        const uint32_t imm = n & 255u;
        if (!same(XMM_SHUFFLE(a, b, imm), recomp_fast_xmm_shuffle(a, b, imm))) { fprintf(stderr, "shuffle %u differs\n", imm); return 1; }
    }
    return 0;
}

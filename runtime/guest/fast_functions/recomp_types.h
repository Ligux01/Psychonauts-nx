/* recomp_types.h with the forms the "fast functions" use (tools/pipeline/fast_functions.py).
 *
 * Found ahead of the translator's own recomp_types.h on every target (tools/pipeline/arm64_audit.py).
 * It only adds names; nothing changes for a function until it rebinds them around its own text
 * (#pragma push_macro/pop_macro, emitted by fast_functions.py for the functions listed in
 * manifests/switch/fast_functions.json). In such a function:
 *
 *   - the guest's integer registers are locals (r_eax..r_edi): loaded at entry, written back to the
 *     globals before anything can see them (every call, return, tail jump, host helper, recorded
 *     crossing and setjmp) and loaded again after a call, so callees, host services, guest thread
 *     switches (inside calls), the recorder and the replay see the same values as before;
 *   - guest memory is read and written as plain memory (any alignment, aliasing anything) instead
 *     of volatile: nothing else touches it while the function runs between two calls, and a call is
 *     a full barrier for it;
 *   - the x87 stack is a local copy (fast_functions.py, FP_LOAD/FP_SAVE in the function's text).
 *
 * For all translated functions it also moves the x87 24-bit rounding out of line (below).
 *
 * Measured with tools/perf/estimate_arm.py (2026-11-21): on the Switch compiler these remove about
 * a sixth of the executed instructions of the functions they help; the list keeps only those.
 */
#include_next "recomp_types.h"
/* Hardware profile (runtime/switch/switch_main.c, profile.txt): the running translated function's
 * name, stored at a fast function's entry and after every call returns; host calls store "host"
 * and their token (sh2_calls_host.c). A host global, never guest memory: the replay is untouched.
 * Weak, so builds without the sampler link too. */
#if defined(__SWITCH__)
__attribute__((weak)) const char *volatile psynx_profile_at;
#endif
/* Only the profile build stores the marker (tools/switch/build_game.py --profile-markers, which
 * defines PSYNX_PROFILE_MARKERS): it costs about five instructions after every call. */
#if defined(__SWITCH__) && defined(PSYNX_PROFILE_MARKERS) && !defined(PSYNX_PROFILE_HERE)
#define PSYNX_PROFILE_HERE() ((void)(psynx_profile_at = __func__))
#elif !defined(PSYNX_PROFILE_HERE)
#define PSYNX_PROFILE_HERE() ((void)0)
#endif
#if defined(__SWITCH__) && !defined(PSYNX_HOT_SECTION)
/* manifests/switch/hot_functions.json (tools/perf/select_hot_functions.py): the code gameplay runs
 * gathered in .text.hot, right after the start-up code (libnx's switch.ld). Placement only. */
#define PSYNX_HOT_SECTION(name) __attribute__((section(".text.hot." #name)))
#elif !defined(PSYNX_HOT_SECTION)
#define PSYNX_HOT_SECTION(name)
#endif
#if defined(RECOMP_GENERATED_CODE) && !defined(RECOMP_FAST_FUNCTIONS)
#define RECOMP_FAST_FUNCTIONS 1
typedef uint8_t recomp_fast_u8 __attribute__((may_alias));
typedef uint16_t recomp_fast_u16 __attribute__((may_alias, aligned(1)));
typedef uint32_t recomp_fast_u32 __attribute__((may_alias, aligned(1)));
typedef int8_t recomp_fast_s8 __attribute__((may_alias));
typedef int16_t recomp_fast_s16 __attribute__((may_alias, aligned(1)));
typedef int32_t recomp_fast_s32 __attribute__((may_alias, aligned(1)));
typedef int64_t recomp_fast_s64 __attribute__((may_alias, aligned(1)));
typedef float recomp_fast_f32 __attribute__((may_alias, aligned(1)));
typedef double recomp_fast_f64 __attribute__((may_alias, aligned(1)));
#define MEM8_PLAIN(a)   (*(recomp_fast_u8 *)RECOMP_FAST_PTR(a))
#define MEM16_PLAIN(a)  (*(recomp_fast_u16 *)RECOMP_FAST_PTR(a))
#define MEM32_PLAIN(a)  (*(recomp_fast_u32 *)RECOMP_FAST_PTR(a))
#define SMEM8_PLAIN(a)  (*(recomp_fast_s8 *)RECOMP_FAST_PTR(a))
#define SMEM16_PLAIN(a) (*(recomp_fast_s16 *)RECOMP_FAST_PTR(a))
#define SMEM32_PLAIN(a) (*(recomp_fast_s32 *)RECOMP_FAST_PTR(a))
#define SMEM64_PLAIN(a) (*(recomp_fast_s64 *)RECOMP_FAST_PTR(a))
#define MEMF_PLAIN(a)   (*(recomp_fast_f32 *)RECOMP_FAST_PTR(a))
#define MEMD_PLAIN(a)   (*(recomp_fast_f64 *)RECOMP_FAST_PTR(a))

/* Frame shadows (tools/pipeline/fast_functions.py frame_shadow): a slot is kept as its 32 bits;
 * MEMF reads and writes reinterpret them. */
static inline float recomp_sv_f(uint32_t v) { float f; __builtin_memcpy(&f, &v, 4); return f; }
static inline uint32_t recomp_sv_u(float f) { uint32_t v; __builtin_memcpy(&v, &f, 4); return v; }
/* The guest memory's host offset, read once at entry: game code always runs with the same value
 * (only the replay recorder changes it, pointing it at its second view while host code runs and
 * back before control returns to game code), but a plain store could alias the global, which made
 * the compiler reload it after every store. (Reloading it after calls as well cost 0.5%.) */
#define RECOMP_FAST_PTR(a) ((uintptr_t)(uint32_t)(a) + r_mem)
/* x87 precision control at 24 bits (the RECOMP_FP_PC of fast functions): out of line and cold.
 * Gameplay never runs it (the game keeps 53 or 64 bits), and inline the compiler made a second
 * copy of every hot function for it. */
__attribute__((noinline, cold, unused)) static double recomp_fp_round24_cold(double x) { return recomp_fp_round24(x); }
/* The same for every other translated function: the translator's RECOMP_FP_PC, with the rare
 * branch out of line (same values). */
#undef RECOMP_FP_PC
#define RECOMP_FP_PC(x) (__builtin_expect((g_fp_control_word & 0x300u) != 0, 1) ? (double)(x) : recomp_fp_round24_cold(x))
/* SSE registers in a fast function that uses them (fast_functions.py): locals r_xmm0..r_xmm7 like
 * the integer registers, and the translator's 16- and 8-byte SSE memory moves on plain memory. Its
 * own XMM_MEM, XMM_STORE and half moves are functions that read and write through the volatile
 * MEM32 (they were defined before any fast function rebinds it), so a fast function rebinds them to
 * these. Same bytes in the same order of lanes; plain, as every other access of a fast function. */
static inline RecompXmm recomp_fast_xmm_mem(uintptr_t p) { RecompXmm r; __builtin_memcpy(&r, (const void *)p, 16); return r; }
static inline void recomp_fast_xmm_store(uintptr_t p, RecompXmm v) { __builtin_memcpy((void *)p, &v, 16); }
static inline void recomp_fast_xmm_load_half(RecompXmm *dst, uintptr_t p, int high) { __builtin_memcpy(&dst->u[high * 2], (const void *)p, 8); }
static inline void recomp_fast_xmm_store_half(uintptr_t p, RecompXmm src, int high) { __builtin_memcpy((void *)p, &src.u[high * 2], 8); }
/* The packed arithmetic and lane moves the fast functions use, on GCC vector types: the translator's
 * forms are lane-by-lane C over the union, which both compilers turned into integer moves through the
 * stack (the hottest SSE function, a 4x4 matrix product of 75 instructions, became 441 on the desktop).
 * The same IEEE operation per lane (multiply, add, subtract: each lane rounded once, no contraction
 * in ISO C mode; the host's flush and NaN settings apply to vector and scalar instructions alike on
 * x86-64 SSE and AArch64), and the same bits moved for the shuffles. */
typedef float recomp_fast_v4f __attribute__((vector_size(16)));
typedef uint32_t recomp_fast_v4u __attribute__((vector_size(16)));
static inline recomp_fast_v4f recomp_fast_xmm_vf(RecompXmm x) { recomp_fast_v4f v; __builtin_memcpy(&v, &x, 16); return v; }
static inline recomp_fast_v4u recomp_fast_xmm_vu(RecompXmm x) { recomp_fast_v4u v; __builtin_memcpy(&v, &x, 16); return v; }
static inline RecompXmm recomp_fast_xmm_of_f(recomp_fast_v4f v) { RecompXmm x; __builtin_memcpy(&x, &v, 16); return x; }
static inline RecompXmm recomp_fast_xmm_of_u(recomp_fast_v4u v) { RecompXmm x; __builtin_memcpy(&x, &v, 16); return x; }
static inline RecompXmm recomp_fast_xmm_add(RecompXmm a, RecompXmm b) { return recomp_fast_xmm_of_f(recomp_fast_xmm_vf(a) + recomp_fast_xmm_vf(b)); }
static inline RecompXmm recomp_fast_xmm_sub(RecompXmm a, RecompXmm b) { return recomp_fast_xmm_of_f(recomp_fast_xmm_vf(a) - recomp_fast_xmm_vf(b)); }
static inline RecompXmm recomp_fast_xmm_mul(RecompXmm a, RecompXmm b) { return recomp_fast_xmm_of_f(recomp_fast_xmm_vf(a) * recomp_fast_xmm_vf(b)); }
/* shufps: lanes 0-1 from a, 2-3 from b, two bits of imm each. */
static inline RecompXmm recomp_fast_xmm_shuffle(RecompXmm a, RecompXmm b, uint32_t imm) {
    const recomp_fast_v4u mask = {imm & 3u, (imm >> 2) & 3u, 4u + ((imm >> 4) & 3u), 4u + ((imm >> 6) & 3u)};
    return recomp_fast_xmm_of_u(__builtin_shuffle(recomp_fast_xmm_vu(a), recomp_fast_xmm_vu(b), mask));
}
/* unpcklps: a0 b0 a1 b1. */
static inline RecompXmm recomp_fast_xmm_unpack_low(RecompXmm a, RecompXmm b) {
    const recomp_fast_v4u mask = {0u, 4u, 1u, 5u};
    return recomp_fast_xmm_of_u(__builtin_shuffle(recomp_fast_xmm_vu(a), recomp_fast_xmm_vu(b), mask));
}
/* movss from memory: the float's bits in lane 0, the others zero. */
static inline RecompXmm recomp_fast_xmm_scalar(float v) {
    uint32_t bits; __builtin_memcpy(&bits, &v, 4);
    const recomp_fast_v4u r = {bits, 0u, 0u, 0u};
    return recomp_fast_xmm_of_u(r);
}
#define RECOMP_FAST_XMM_MEM(a) recomp_fast_xmm_mem(RECOMP_FAST_PTR(a))
#define RECOMP_FAST_XMM_STORE(a, v) recomp_fast_xmm_store(RECOMP_FAST_PTR(a), (v))
#define RECOMP_FAST_XMM_LOAD_LOW(dst, a) recomp_fast_xmm_load_half(&(dst), RECOMP_FAST_PTR(a), 0)
#define RECOMP_FAST_XMM_LOAD_HIGH(dst, a) recomp_fast_xmm_load_half(&(dst), RECOMP_FAST_PTR(a), 1)
#define RECOMP_FAST_XMM_STORE_LOW(a, src) recomp_fast_xmm_store_half(RECOMP_FAST_PTR(a), (src), 0)
#define RECOMP_FAST_XMM_STORE_HIGH(a, src) recomp_fast_xmm_store_half(RECOMP_FAST_PTR(a), (src), 1)
#define RECOMP_REGS_IN \
    const ptrdiff_t r_mem = g_xbox_mem_offset; (void)r_mem; \
    uint32_t r_eax = g_eax, r_ecx = g_ecx, r_edx = g_edx, r_esp = g_esp, r_ebx = g_ebx, r_esi = g_esi, r_edi = g_edi; \
    (void)r_eax; (void)r_ecx; (void)r_edx; (void)r_esp; (void)r_ebx; (void)r_esi; (void)r_edi; \
    PSYNX_PROFILE_HERE();
#define RECOMP_REGS_SAVE() \
    ((void)(g_eax = r_eax, g_ecx = r_ecx, g_edx = r_edx, g_esp = r_esp, g_ebx = r_ebx, g_esi = r_esi, g_edi = r_edi))
#define RECOMP_REGS_LOAD() \
    ((void)(r_eax = g_eax, r_ecx = g_ecx, r_edx = g_edx, r_esp = g_esp, r_ebx = g_ebx, r_esi = g_esi, r_edi = g_edi))

/* A call on the globals, with the check this build uses after a call: none, the stack pointer only
 * (the Switch's fast build, runtime/switch/stack_check/recomp_types.h), or the translator's full
 * ABI check. */
#if defined(RECOMP_ABI_CHECK) && defined(PSYNX_ABI_CHECK_STACK_ONLY)
#define RECOMP_ABI_CALL_GLOBALS(va, fn) do { \
    uint32_t _ap = g_esp; \
    (fn)(); \
    PSYNX_PROFILE_HERE(); \
    if (__builtin_expect(g_esp < _ap + 4, 0)) recomp_abi_violation_log((va), g_ebx, g_esi, g_edi, _ap); \
} while(0)
#elif defined(RECOMP_ABI_CHECK)
#define RECOMP_ABI_CALL_GLOBALS(va, fn) do { \
    uint32_t _ab = g_ebx, _as = g_esi, _ad = g_edi, _ap = g_esp; \
    (fn)(); \
    PSYNX_PROFILE_HERE(); \
    if (g_ebx != _ab || g_esi != _as || g_edi != _ad || g_esp < _ap + 4) \
        recomp_abi_violation_log((va), _ab, _as, _ad, _ap); \
} while(0)
#else
#define RECOMP_ABI_CALL_GLOBALS(va, fn) ((fn)(), PSYNX_PROFILE_HERE())
#endif
#define RECOMP_ABI_CALL_LOCALS(va, fn) do { \
    RECOMP_REGS_SAVE(); RECOMP_ABI_CALL_GLOBALS(va, fn); RECOMP_REGS_LOAD(); \
} while(0)
/* The translator's indirect calls on the globals between a save and a load (the same steps; the
 * arguments are evaluated where the translator's macros evaluate them). */
#define RECOMP_ICALL_LOCALS(xbox_va) do { \
    uint32_t _va = (uint32_t)(xbox_va); \
    RECOMP_REGS_SAVE(); \
    do { \
        RECOMP_ICALL_RECORD(_va); \
        if (!RECOMP_ICALL_IS_CODE(_va)) { recomp_icall_not_code_log(_va); g_esp += 4; g_eax = 0; break; } \
        recomp_func_t _fn = recomp_lookup_manual(_va); \
        if (!_fn) _fn = recomp_lookup(_va); \
        if (!_fn) _fn = recomp_lookup_kernel(_va); \
        if (_fn) { RECOMP_ICALL_OBSERVE(_va, RECOMP_ICALL_SEEN_RESOLVED); RECOMP_ABI_CALL_GLOBALS(_va, _fn); } \
        else { RECOMP_ICALL_OBSERVE(_va, RECOMP_ICALL_SEEN_UNRESOLVED); recomp_icall_fail_log(_va); g_esp += 4; g_eax = 0; } \
    } while (0); \
    RECOMP_REGS_LOAD(); \
} while(0)
#define RECOMP_ICALL_SAFE_LOCALS(xbox_va, saved_esp) do { \
    uint32_t _va = (uint32_t)(xbox_va); \
    RECOMP_REGS_SAVE(); \
    do { \
        RECOMP_ICALL_RECORD(_va); \
        if (!RECOMP_ICALL_IS_CODE(_va)) { recomp_icall_not_code_log(_va); g_esp = (saved_esp); g_eax = 0; break; } \
        recomp_func_t _fn = recomp_lookup_manual(_va); \
        if (!_fn) _fn = recomp_lookup(_va); \
        if (!_fn) _fn = recomp_lookup_kernel(_va); \
        if (_fn) { RECOMP_ICALL_OBSERVE(_va, RECOMP_ICALL_SEEN_RESOLVED); RECOMP_ABI_CALL_GLOBALS(_va, _fn); } \
        else { RECOMP_ICALL_OBSERVE(_va, RECOMP_ICALL_SEEN_UNRESOLVED); recomp_icall_fail_log(_va); g_esp = (saved_esp); g_eax = 0; } \
    } while (0); \
    RECOMP_REGS_LOAD(); \
} while(0)
#define RECOMP_ICALL_SAFE_AT_LOCALS(xbox_va, saved_esp, site) do { \
    uint32_t _va = (uint32_t)(xbox_va); \
    RECOMP_REGS_SAVE(); \
    do { \
        RECOMP_ICALL_RECORD(_va); \
        if (!RECOMP_ICALL_IS_CODE(_va)) { recomp_icall_not_code_log(_va); g_esp = (saved_esp); g_eax = 0; break; } \
        RECOMP_ICALL_OBSERVE_SITE((site), _va); \
        recomp_func_t _fn = recomp_lookup_manual(_va); \
        if (!_fn) _fn = recomp_lookup(_va); \
        if (!_fn) _fn = recomp_lookup_kernel(_va); \
        if (_fn) { RECOMP_ICALL_OBSERVE(_va, RECOMP_ICALL_SEEN_RESOLVED); RECOMP_ABI_CALL_GLOBALS(_va, _fn); } \
        else { RECOMP_ICALL_OBSERVE(_va, RECOMP_ICALL_SEEN_UNRESOLVED); recomp_icall_fail_log(_va); g_esp = (saved_esp); g_eax = 0; } \
    } while (0); \
    RECOMP_REGS_LOAD(); \
} while(0)
#define RECOMP_ITAIL_LOCALS(xbox_va) do { \
    uint32_t _va = (uint32_t)(xbox_va); \
    RECOMP_REGS_SAVE(); \
    recomp_func_t _fn = recomp_lookup_manual(_va); \
    if (!_fn) _fn = recomp_lookup(_va); \
    if (!_fn) _fn = recomp_lookup_kernel(_va); \
    if (_fn) { RECOMP_ICALL_OBSERVE(_va, RECOMP_ICALL_SEEN_RESOLVED); RECOMP_ABI_CALL_GLOBALS(_va, _fn); } \
    else { RECOMP_ICALL_OBSERVE(_va, RECOMP_ICALL_SEEN_UNRESOLVED); recomp_icall_fail_log(_va); g_esp += 4; g_eax = 0; } \
    RECOMP_REGS_LOAD(); \
} while(0)
#define RECOMP_TRACE_ENTER_LOCALS(name, va) (RECOMP_REGS_SAVE(), recomp_trace_enter((name), (va)))
#define RECOMP_TRACE_EXIT_LOCALS(name, va) (RECOMP_REGS_SAVE(), recomp_trace_exit((name), (va)))
#define RECOMP_TRACE_ESP_LOCALS(name, tag) (RECOMP_REGS_SAVE(), recomp_trace_esp((name), (tag)))
#endif

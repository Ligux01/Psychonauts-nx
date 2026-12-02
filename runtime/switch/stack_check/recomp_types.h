/* recomp_types.h for the Switch's fast build: the per-call ABI check reduced to the stack pointer.
 *
 * Found ahead of the translator's own header (tools/pipeline/arm64_audit.py, Switch target, unless
 * PSYNX_SWITCH_ABI_CHECK=full). The translator's check (RECOMP_ABI_CHECK) saves EBX, ESI, EDI and
 * ESP before every call and compares all four after it; on the console's CPU that was up to a
 * third of the instructions of call-heavy functions (2026-11-21). Here only the stack pointer is
 * compared, the commonest sign of a mistranslated call; a mismatch goes to the same report
 * (recomp_abi_violation_log) with the callee-saved registers as they are, so its accepted cases
 * (stack probes, a finished script coroutine) still pass and anything else still stops.
 * The checked build (tools/switch/build_game.py --full-abi-check), the desktop and the replay
 * keep the full check. */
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
#ifdef RECOMP_ABI_CHECK
#undef RECOMP_ABI_CALL
#define RECOMP_ABI_CALL(va, fn) do { \
    uint32_t _ap = g_esp; \
    (fn)(); \
    PSYNX_PROFILE_HERE(); \
    if (__builtin_expect(g_esp < _ap + 4, 0)) \
        recomp_abi_violation_log((va), g_ebx, g_esi, g_edi, _ap); \
} while(0)
#endif

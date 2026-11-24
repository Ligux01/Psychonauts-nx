/* No-op recording interface for programs that do not record: Switch diagnostics
 * and the standalone probes that include one fixture on its own. The real
 * implementation is record_fixture.h. */
#ifndef RECORD_STUBS_H
#define RECORD_STUBS_H
#include <stdint.h>
enum { REC_WHY_TOKEN = 0, REC_WHY_RDTSC = 2, REC_WHY_CPUID = 3 };
enum { REC_HOW_RETURN = 0 };
/* The sound DLLs' project routines record their own crossings (sound_dll_fixture.h). */
static inline void rec_in(uint32_t why, uint32_t address) { (void)why; (void)address; }
static inline void rec_out(uint32_t how, uint32_t target) { (void)how; (void)target; }
static inline void rec_start(uint32_t entry) { (void)entry; }
static inline void rec_stop(uint32_t reason, uint32_t target) { (void)reason; (void)target; }
/* Macros: some probes do not define recomp_func_t. */
#define rec_token(address, function) (function)
#define rec_callback(address, function) (function)
static inline void rec_instruction_begin(uint32_t why, uint32_t address) { (void)why; (void)address; }
static inline void rec_instruction_end(void) {}
static inline void rec_step(uint32_t address) { (void)address; }
static inline void rec_jump(uint32_t resume) { (void)resume; }
static inline void rec_switch_pending(void) {}
static inline void rec_switch_start(uint32_t start) { (void)start; }
static inline void rec_thread_returned(uint32_t address) { (void)address; }
static inline void rec_call_begin(uint32_t token, uint32_t return_address) { (void)token; (void)return_address; }
static inline void rec_call_end(uint32_t return_address) { (void)return_address; }
#include "guest_memory.h"
#define process_protect(va, size, protection) guest_memory_protect(process_arena, (va), (size), (protection))
#endif

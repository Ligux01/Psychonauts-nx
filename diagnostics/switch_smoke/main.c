/* Fixture only: original functions/dispatch are generated privately. The pinned
 * upstream recomp_types.h owns CPU operations, register layout and ABI checks. */
#include "recomp_funcs.h"
#include "smoke_cases.h"
#include <inttypes.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#ifdef __SWITCH__
#include <switch.h>
#endif

static struct {
    uint64_t before[8];
    unsigned char memory[0x20000];
    uint64_t after[8];
} arena __attribute__((aligned(64)));
static unsigned char expected_memory[sizeof arena.memory];
static jmp_buf failure_env;
static uint32_t active_entry,entries,exits;
static unsigned passed,failed;

static void stop_failure(const char *reason,uint32_t va) {
    printf("FAIL: %s at guest %08" PRIX32 "\n",reason,va);
    longjmp(failure_env,1);
}
void recomp_trace_enter(const char *name,uint32_t va) {
    (void)name;
    if(va!=active_entry || entries++)stop_failure("unexpected function entry",va);
}
void recomp_trace_exit(const char *name,uint32_t va) {
    (void)name;
    if(va!=active_entry || exits++)stop_failure("unexpected function exit",va);
}
void recomp_trace_esp(const char *name,const char *tag) {(void)name;(void)tag;}
void recomp_abi_violation_log(uint32_t va,uint32_t b,uint32_t s,uint32_t d,uint32_t p) {
    (void)b;(void)s;(void)d;(void)p;stop_failure("upstream ABI check",va);
}
recomp_func_t recomp_lookup_manual(uint32_t va) {(void)va;return NULL;}
recomp_func_t recomp_lookup_kernel(uint32_t va) {(void)va;return NULL;}
void recomp_icall_fail_log(uint32_t va) {stop_failure("unresolved call",va);}
void recomp_icall_not_code_log(uint32_t va) {stop_failure("non-code call",va);}

static void word(unsigned char *memory,uint32_t address,uint32_t value) {
    if(address>sizeof arena.memory-4)stop_failure("fixture address",address);
    memcpy(memory+address,&value,4);
}
static void run_case(const struct smoke_case *c) {
    active_entry=c->entry;entries=exits=0;
    if(setjmp(failure_env)) {failed++;return;}
    memset(&arena,0xA5,sizeof arena);
    uint32_t sp=c->initial[4];
    word(arena.memory,c->state,c->top);word(arena.memory,c->state+16,c->base);
    word(arena.memory,sp,SMOKE_RETURN);word(arena.memory,sp+4,c->state);
    if(c->indexed)word(arena.memory,sp+8,c->index);
    memcpy(expected_memory,arena.memory,sizeof expected_memory);
    word(expected_memory,sp-4,c->initial[5]);
    if(c->indexed)word(expected_memory,sp-8,c->expected[0]);
    g_xbox_mem_offset=(ptrdiff_t)arena.memory;
    g_xbox_code_lo=SMOKE_CODE_LO;g_xbox_code_hi=SMOKE_CODE_HI;
    g_eax=c->initial[0];g_ecx=c->initial[1];g_edx=c->initial[2];g_ebx=c->initial[3];
    g_esp=sp;g_ebp=c->initial[5];g_esi=c->initial[6];g_edi=c->initial[7];
    g_seh_ebp=g_ebp;g_df=(c->flags>>10)&1;g_fp_control_word=c->cw;
    recomp_func_t fn=recomp_lookup(c->entry);
    if(!fn)stop_failure("missing generated function",c->entry);
    RECOMP_ABI_CALL(c->entry,fn);
    uint32_t actual[8]={g_eax,g_ecx,g_edx,g_ebx,g_esp,g_ebp,g_esi,g_edi};
    int regs_ok=1;
    for(unsigned i=0;i<8;i++)if(i!=5 && actual[i]!=c->expected[i])regs_ok=0;
    int stack_ok=g_esp==sp+4;
    int memory_ok=!memcmp(arena.memory,expected_memory,sizeof expected_memory);
    int guards_ok=1;
    for(unsigned i=0;i<8;i++)
        if(arena.before[i]!=UINT64_C(0xA5A5A5A5A5A5A5A5) ||
           arena.after[i]!=UINT64_C(0xA5A5A5A5A5A5A5A5))guards_ok=0;
    int ok=regs_ok && stack_ok && memory_ok && guards_ok &&
        g_df==((c->flags>>10)&1) && entries==1 && exits==1;
    printf("%s %s\n  EAX=%08" PRIX32 " expected=%08" PRIX32 "\n",
        ok?"PASS":"FAIL",c->name,g_eax,c->expected[0]);
    printf("  ESP=%08" PRIX32 " regs:%s mem:%s guards:%s\n",g_esp,
        regs_ok&&stack_ok?"OK":"FAIL",memory_ok?"OK":"FAIL",guards_ok?"OK":"FAIL");
    if(ok)passed++;else failed++;
}

static int run_diagnostic(void) {
    printf("Psychonauts-NX / First Switch CPU Test\n");
    printf("SH2 patched xboxrecomp + matching runtime\n");
    printf("Build %s / %zu-bit host / 128 KiB guest arena\n",SMOKE_BUILD_ID,sizeof(void*)*8);
#if defined(__aarch64__)
    printf("ARM64 / 2 original x86 functions -> generated C\n");
#else
    printf("Linux host preflight / 2 generated x86 functions\n");
#endif
    printf("Expected values: prior contracts + original-x86 Unicorn\n\n");
    for(unsigned i=0;i<sizeof(smoke_cases)/sizeof(*smoke_cases);i++)run_case(smoke_cases+i);
    printf("\n%s: %u passed, %u failed\n",failed?"FAIL":"PASS",passed,failed);
    printf("EBP bridge/arithmetic EFLAGS not compared.\n");
    printf("CPU smoke test only; no game startup or renderer.\n");
    return failed?1:0;
}

int main(void) {
#ifdef __SWITCH__
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;padInitializeDefault(&pad);
    int result=run_diagnostic();
    printf("\nRecord this screen. Press + to exit.\n");
    while(appletMainLoop()) {
        padUpdate(&pad);
        if(padGetButtonsDown(&pad)&HidNpadButton_Plus)break;
        consoleUpdate(NULL);
    }
    consoleExit(NULL);
    return result;
#else
    return run_diagnostic();
#endif
}

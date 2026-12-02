#define _GNU_SOURCE
/* Original test I/O and trace glue; upstream generated functions do the work. */
#include "recomp_types.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "calls_config.h"
#if defined(SH2_WHOLE_GAME) && !defined(SH2_STARTUP_DIAGNOSTIC)
#include "whole_game_guards.h"
#else
#define GUEST_GUARD_AT(code, site) ((void)(site), exit(code))
#endif
#ifdef SH2_PROCESS_FIXTURE
#include "guest_process_fixture.h"
#endif
#ifndef EXPECTED_DEPTH
#define EXPECTED_DEPTH 2
#endif
#ifndef IS_CALLER_VA
#define IS_CALLER_VA(va) ((va)==CALLER_DIRECT || (va)==CALLER_INDIRECT)
#endif
#ifndef IS_CALLEE_VA
#define IS_CALLEE_VA(va) ((va)==CALLEE_CDECL || (va)==CALLEE_STDCALL)
#endif
#ifndef EXPECTED_CALLEE_ENTRIES
#define EXPECTED_CALLEE_ENTRIES 2
#endif
static uint32_t entered[4], depth, deepest;
#ifdef SH2_CAPTURE_GRAPH
/* Eight entry/exit events, 16 initialized words each. Overflow fails closed.
 * Architectural post-return EBP is deliberately not exported. */
static uint32_t graph_events[8][16], graph_count;
static void graph_event(uint32_t phase,uint32_t va) {
    if(graph_count==8)GUEST_GUARD_AT(89,va);
    uint32_t *e=graph_events[graph_count++];
    e[0]=phase;e[1]=va;e[2]=g_esp;
    e[3]=g_eax;e[4]=g_ecx;e[5]=g_edx;e[6]=g_ebx;e[7]=g_esi;e[8]=g_edi;
    e[9]=MEM32(g_esp);e[10]=MEM32(g_esp+4);e[11]=MEM32(g_esp+8);
    if(phase==0)e[12]=g_ebp;
}
#endif
#ifdef SH2_CAPTURE_FRAMES
static uint32_t frames[8];
#endif
void recomp_trace_enter(const char *name,uint32_t va) {
#ifdef SH2_CPP_AUTO
    cpp_function_trace(va,0);
#endif
    (void)name;
#ifdef SH2_STARTUP_DIAGNOSTIC
    startup_last_pc(va);
#endif
#ifdef SH2_SEH_FIXTURE
    if(va==CALLER_DIRECT){process_seh_frames[0]=va;process_seh_frames[1]=g_esp;}
    if(va==PROCESS_PROLOG || va==PROCESS_EPILOG){process_seh_frames[2]=g_esp;process_seh_frames[5]++;}
#endif
#ifdef SH2_ENTRY_HANDOFF
    if(va==CALLER_DIRECT){process_handoff_frames[1]=g_esp;process_handoff_frames[2]=g_ebp;}
    else if(va==PROCESS_COOKIE) {
        process_handoff_frames[3]=g_esp;process_handoff_frames[4]=g_ebp;
        process_handoff_frames[5]=MEM32(g_esp);
    }
#endif
#ifdef SH2_CAPTURE_GRAPH
    graph_event(0,va);
#endif
    if (IS_CALLER_VA(va)) entered[0]++;
    else if (IS_CALLEE_VA(va)) entered[1]++;
    else GUEST_GUARD_AT(80,va);
#ifdef SH2_CAPTURE_FRAMES
    if(va==CALLER_DIRECT) frames[0]=g_esp;
    else {
        frames[1]=g_esp;frames[2]=MEM32(g_esp+4);frames[3]=MEM32(g_esp+8);
        frames[4]=MEM32(g_esp);frames[5]=g_ebp;
    }
#endif
    depth++; if(depth>deepest) deepest=depth;
}
void recomp_trace_exit(const char *name,uint32_t va) {
#ifdef SH2_CPP_AUTO
    cpp_function_trace(va,1);
#endif
    (void)name;(void)va;
    if(!depth) GUEST_GUARD_AT(81,0);
#ifdef SH2_SEH_FIXTURE
    if(va==PROCESS_PROLOG || va==PROCESS_EPILOG) {
        process_seh_frames[3]=g_esp;process_seh_frames[4]=MEM32(g_esp);process_seh_frames[6]++;
    }
#endif
#ifdef SH2_ENTRY_HANDOFF
    if(va==PROCESS_COOKIE)process_handoff_frames[6]=g_esp;
#endif
#ifdef SH2_CAPTURE_GRAPH
    graph_event(1,va);
#endif
#ifdef SH2_CAPTURE_FRAMES
    if(va==CALLER_DIRECT)frames[7]=g_esp;
    else frames[6]=g_esp;
#endif
    depth--;
}
void recomp_trace_esp(const char *name,const char *tag) {
    (void)name;(void)tag;
#ifdef SH2_CRT_LOCK
    unsigned va;
#ifdef SH2_FIRST_INITIALIZER
    if(tag[0]=='u'&&sscanf(tag,"unresolved call 0x%x",&va)==1)lock_stop_at(9,va);
#endif
    /* Each format starts with a literal letter, which sscanf must match at the first byte:
     * testing it first is the same result without a sscanf on every traced call. */
    if(tag[0]=='b'&&sscanf(tag,"block 0x%x",&va)==1) {
#ifdef SH2_STARTUP_DIAGNOSTIC
        startup_last_pc(va);
#endif
#ifdef SH2_CPP_AUTO
        if(lock_block_count==CPP_BLOCK_BUDGET)GUEST_GUARD_AT(98,va);
        if(lock_block_count<64)lock_blocks[lock_block_count]=va;
        lock_block_count++;
        cpp_block_hash=(cpp_block_hash^va)*16777619u;
#else
        if(lock_block_count==64)GUEST_GUARD_AT(98,va);
        lock_blocks[lock_block_count++]=va;
#endif
#ifdef SH2_CRT_COMPLETE
        c_initialization_block(va);
#endif
    }
    if(tag[0]=='a'&&strncmp(tag,"after call",10)&&sscanf(tag,"after import return 0x%x",&va)==1) {
        if(lock_return_count==8)GUEST_GUARD_AT(98,va+6u);
        uint32_t *e=lock_returns[lock_return_count++];
        e[0]=va;e[1]=va+6u;e[2]=g_esp;e[3]=g_eax;e[4]=g_ecx;e[5]=g_edx;
        e[6]=g_ebx;e[7]=g_esi;e[8]=g_edi;e[9]=g_seh_ebp;e[10]=MEM32(g_fs_base);e[11]=1;
#ifndef SH2_CRT_CONTINUE
        if(va==0x6ed54fu)lock_stop_at(5,0x6ed555u);
#endif
    }
#endif
#ifdef SH2_CRT_STARTUP
    if(!strcmp(tag,"after import return 0x006ED498")) {
        if(process_startup_return[11]++)exit(96);
        uint32_t *e=process_startup_return;
        e[0]=0x6ed498u;e[1]=0x6ed49eu;e[2]=g_esp;e[3]=g_eax;e[4]=g_ecx;e[5]=g_edx;
        e[6]=g_ebx;e[7]=g_esi;e[8]=g_edi;e[9]=g_seh_ebp;e[10]=MEM32(g_fs_base);
    }
#endif
#ifdef SH2_ENTRY_HANDOFF
    if(!strcmp(tag,"tail 0x006ED480")) {
        process_handoff_frames[7]=g_esp;process_handoff_frames[11]++;
    }
#endif
}
#if defined(SH2_WHOLE_GAME) && defined(SH2_PROCESS_FIXTURE)
/* The compiler's stack-allocation helper (_alloca_probe) returns with ESP lowered by the
 * size in EAX, which the generic call check reports. It is recognised by its exact code,
 * and accepted only with the result that code gives: callee-saved registers unchanged, the
 * return address in EAX and just below the new stack top. `p` is ESP before the call. */
static int stack_probe_returned(uint32_t va,uint32_t b,uint32_t s,uint32_t d,uint32_t p) {
    static const uint8_t body[]={0x51,0x8d,0x4c,0x24,0x04,0x2b,0xc8,0x1b,0xc0,0xf7,0xd0,0x23,0xc8,0x8b,0xc4,0x25,
        0x00,0xf0,0xff,0xff,0x3b,0xc8,0x72,0x0a,0x8b,0xc1,0x59,0x94,0x8b,0x00,0x89,0x04,0x24,0xc3,0x2d,0x00,
        0x10,0x00,0x00,0x85,0x00,0xeb,0xe9};
    /* _alloca_probe_16 and _alloca_probe_8 (the sound DLLs' C runtime): round EAX so the new stack
       top is aligned, then jump to the probe; the same result follows. */
    static const uint8_t aligned[]={0x51,0x8d,0x4c,0x24,0x08,0x2b,0xc8,0x83,0xe1,0x0f,0x03,0xc1,0x1b,0xc9,0x0b,0xc1,0x59,0xe9};
    if(process_access(va,sizeof aligned+4u,1)){
        uint8_t code[sizeof aligned];memcpy(code,(const void *)XBOX_PTR(va),sizeof code);
        if(code[9]==0x07)code[9]=0x0f;
        if(!memcmp(code,aligned,sizeof aligned))va=va+(uint32_t)sizeof aligned+4u+MEM32(va+(uint32_t)sizeof aligned);
    }
    if(!process_access(va,sizeof body,1) || memcmp((const void *)XBOX_PTR(va),body,sizeof body))return 0;
    if(g_ebx!=b || g_esi!=s || g_edi!=d || g_esp>p+4u)return 0;
    if(!process_access(p,4,1) || !process_access(g_esp-4u,4,1))return 0;
    return g_eax==MEM32(p) && MEM32(g_esp-4u)==g_eax;
}
/* The VC8+ C runtime's __SEH_prolog4 and __SEH_epilog4 (statically linked in the sound DLLs, roadmap
 * M6) build and tear down their caller's exception frame, so they return with ESP moved and, for the
 * epilog, the callee-saved registers reloaded from that frame. Recognised by their exact code (the
 * prolog's handler and cookie addresses aside) and accepted only with the frame they leave: the
 * prolog with EBX/ESI/EDI unchanged and saved at the new stack top, the stack top recorded at
 * frame-0x18 and the frame's registration at the head of the SEH chain (frame = ESP at entry,
 * on the return address, + 8); the epilog with the stack above where it was. */
static int seh_helper_returned(uint32_t va,uint32_t b,uint32_t s,uint32_t d,uint32_t p) {
    static const uint8_t prolog[69]={0x68,0,0,0,0,0x64,0xff,0x35,0,0,0,0,0x8b,0x44,0x24,0x10,0x89,0x6c,0x24,0x10,0x8d,0x6c,0x24,0x10,
        0x2b,0xe0,0x53,0x56,0x57,0xa1,0,0,0,0,0x31,0x45,0xfc,0x33,0xc5,0x50,0x89,0x65,0xe8,0xff,0x75,0xf8,0x8b,0x45,0xfc,0xc7,0x45,0xfc,
        0xfe,0xff,0xff,0xff,0x89,0x45,0xf8,0x8d,0x45,0xf0,0x64,0xa3,0,0,0,0,0xc3};
    static const uint8_t epilog[20]={0x8b,0x4d,0xf0,0x64,0x89,0x0d,0,0,0,0,0x59,0x5f,0x5f,0x5e,0x5b,0x8b,0xe5,0x5d,0x51,0xc3};
    if(process_access(va,sizeof prolog,1)) {
        uint8_t code[sizeof prolog];memcpy(code,(const void *)XBOX_PTR(va),sizeof code);
        memset(code+1,0,4);memset(code+30,0,4);
        if(!memcmp(code,prolog,sizeof prolog)) {
            const uint32_t frame=p+8u; /* p is ESP at entry, on the return address */
            if(g_ebx!=b||g_esi!=s||g_edi!=d||g_esp>=p||!process_access(frame-0x18u,0x1cu,1)||!process_access(g_esp,16,1))return 0;
            return MEM32(frame-0x18u)==g_esp&&MEM32(g_esp+4u)==d&&MEM32(g_esp+8u)==s&&MEM32(g_esp+12u)==b&&
                   process_access(g_fs_base,4,1)&&MEM32(g_fs_base)==frame-0x10u;
        }
    }
    if(process_access(va,sizeof epilog,1)&&!memcmp((const void *)XBOX_PTR(va),epilog,sizeof epilog))return g_esp>p+4u;
    return 0;
}
#endif
__attribute__((noinline)) void recomp_abi_violation_log(uint32_t va,uint32_t b,uint32_t s,uint32_t d,uint32_t p) {
#if defined(SH2_WHOLE_GAME) && defined(SH2_PROCESS_FIXTURE)
    if(stack_probe_returned(va,b,s,d,p))return;
    if(seh_helper_returned(va,b,s,d,p))return;
    /* A finished script coroutine returning into the scheduler frame its saved frames were put
       back under (nonlocal_jump.h): the expected values are another scheduler call's native
       copy, so there is nothing to compare; the replay checks the registers. Only off the main
       guest stack, where such a return happens. */
    if(!NONLOCAL_ON_MAIN_STACK(g_esp) && nonlocal_frame_resumed((uintptr_t)__builtin_dwarf_cfa()))return;
#endif
    fprintf(stderr,"ABI violation VA=%08x expected EBX=%08x ESI=%08x EDI=%08x ESP=%08x observed EBX=%08x ESI=%08x EDI=%08x ESP=%08x\n",va,b,s,d,p,g_ebx,g_esi,g_edi,g_esp);exit(82);
}
recomp_func_t recomp_lookup_manual(uint32_t va) {
#ifdef SH2_CRT_LOCK
    return lock_manual_lookup(va);
#elif defined(SH2_ENTRY_HANDOFF)
    return process_manual_boundary(va);
#else
    (void)va;return NULL;
#endif
}
#ifdef __SWITCH__
/* Hardware profile (runtime/switch/switch_main.c): a host call is counted as "host" and its token
 * until the translated caller marks itself again after the call (PSYNX_PROFILE_HERE). */
const char psynx_profile_host[] = "host";
volatile uint32_t psynx_profile_token;
#endif
recomp_func_t recomp_lookup_kernel(uint32_t va) {
#ifdef SH2_PROCESS_FIXTURE
    const recomp_func_t host = process_lookup(va);
#if defined(__SWITCH__) && defined(PSYNX_PROFILE_MARKERS)
    if (host) {
        psynx_profile_token = va;
        psynx_profile_at = psynx_profile_host;
    }
#endif
    return host;
#else
    (void)va;return NULL;
#endif
}
#if defined(SH2_WHOLE_GAME) && defined(SH2_CRT_LOCK)
/* With the whole game linked, an indirect call to something that is not a proven function
 * entry or a host token is a recorded stop, like any other unsupported target. */
void recomp_icall_fail_log(uint32_t va) {lock_stop_at(9,va);}
#else
void recomp_icall_fail_log(uint32_t va) {(void)va;exit(83);}
#endif
#if defined(SH2_WHOLE_GAME) && defined(SH2_CRT_LOCK)
/* A recorded stop, so the replay can tell whether the original code goes there too. */
void recomp_icall_not_code_log(uint32_t va) {
    uint32_t ret = process_access(g_esp, 4, 1) ? MEM32(g_esp) : 0;
    fprintf(stderr,"indirect target %08X is not code; return=%08X esp=%08X ebp=%08X\n",va,ret,g_esp,g_ebp);
    lock_stop_at(9,va);
}
#else
void recomp_icall_not_code_log(uint32_t va) {fprintf(stderr,"indirect target %08X is not code; return=%08X esp=%08X ebp=%08X\n",va,MEM32(g_esp),g_esp,g_ebp);exit(84);}
#endif
#ifdef SH2_STARTUP_DIAGNOSTIC
int startup_fixture_execute(const uint32_t input[11]) {
#else
#ifdef __SWITCH__
/* Horizon: CPU exceptions go to libnx's handler (runtime/switch/switch_main.c), which logs
 * them to the SD card and ends the process. The program's entry is called from there too. */
static void sh2_fault_install(void){}
void psychonauts_stage(const char *text); /* runtime/switch/switch_main.c: stage.txt on the SD card */
/* Gives every guest mapping back before the program returns to the loader (guest_memory.h). */
uint32_t psychonauts_program_release(void){return guest_memory_release();}
#ifdef SH2_CRT_LOCK
/* The import answered last, for the progress line (switch_main.c); read from another thread. */
uint32_t psychonauts_progress_import(void){return process_crt_target;}
#else
uint32_t psychonauts_progress_import(void){return 0;}
#endif
int psychonauts_program_main(void) {
#else
#include <signal.h>
#include <unistd.h>
/* Diagnostic only: report a native fault in guest terms, then end the run as a failure. */
static void sh2_fault_report(int signal_number,siginfo_t *info,void *context){
    (void)context;
#ifdef SH2_WHOLE_GAME
    if (guest_fault_env)
        guest_fault_stop(92, (uintptr_t)info->si_addr);
#endif
    char text[256];uint32_t guest=0;
#ifdef SH2_PROCESS_FIXTURE
    /* Only the process fixture owns a guest arena; other configurations report guest=0. */
    const uintptr_t fault=(uintptr_t)info->si_addr,base=(uintptr_t)process_arena;
    if(fault>=base&&fault-base<(1ull<<32))guest=(uint32_t)(fault-base);
#endif
    int n=snprintf(text,sizeof text,"native fault sig=%d addr=%p guest=%08x eax=%08x ecx=%08x edx=%08x ebx=%08x esp=%08x ebp=%08x esi=%08x edi=%08x\n",
                   signal_number,info->si_addr,guest,g_eax,g_ecx,g_edx,g_ebx,g_esp,g_ebp,g_esi,g_edi);
    if(n>0&&write(2,text,(size_t)n)<0)_exit(98);
    _exit(92);
}
static void sh2_fault_install(void){
    static char stack[65536];stack_t alternate={.ss_sp=stack,.ss_size=sizeof stack,.ss_flags=0};
    struct sigaction action;memset(&action,0,sizeof action);action.sa_sigaction=sh2_fault_report;action.sa_flags=SA_SIGINFO|SA_ONSTACK;sigemptyset(&action.sa_mask);
    if(sigaltstack(&alternate,NULL)||sigaction(SIGSEGV,&action,NULL)||sigaction(SIGBUS,&action,NULL))exit(90);
}
int main(void) {
#endif
    sh2_fault_install();
    uint32_t input[11];
#endif
#if defined(SH2_CPP_AUTO)
    static uint32_t output[CPP_OUTPUT_WORDS]; /* zeroed; too large for the stack */
#elif defined(SH2_CRT_COMPLETE)
    uint32_t output[818]={0};
#elif defined(SH2_FIRST_INITIALIZER)
    uint32_t output[726]={0};
#elif defined(SH2_CRT_INITTERM)
    uint32_t output[660]={0};
#elif defined(SH2_INITTERM_PROBE)
    uint32_t output[322]={0};
#elif defined(SH2_CRT_LOCK)
    uint32_t output[392]={0};
#elif defined(SH2_CRT_STARTUP)
    uint32_t output[76]={0};
#elif defined(SH2_SEH_FIXTURE)
    uint32_t output[64]={0};
#elif defined(SH2_ENTRY_HANDOFF)
    uint32_t output[66]={0};
#elif defined(SH2_FILTER_FIXTURE)
    uint32_t output[56]={0};
#elif defined(SH2_PROCESS_FIXTURE)
    uint32_t output[54]={0};
#elif defined(SH2_CAPTURE_GRAPH)
    uint32_t output[142]={0};
#elif defined(SH2_CAPTURE_FRAMES)
    uint32_t output[21];
#else
    uint32_t output[13];
#endif
#ifndef SH2_STARTUP_DIAGNOSTIC
#ifdef SH2_GAME_PROGRAM
    /* The game program: starting registers from game_state.h, memory from game_loader.h. */
    memcpy(input,game_input,sizeof input);
#else
    if(fread(input,sizeof input,1,stdin)!=1)return 71;
#endif
#endif
#if defined(__SWITCH__) && defined(SH2_GAME_PROGRAM)
    psychonauts_stage("loading Psychonauts.exe and building guest memory");
#endif
#ifdef SH2_PROCESS_FIXTURE
    uint8_t *arena=process_create(stdin,input[4]);
#else
    uint8_t *arena=malloc(0x20000);
    if(!arena||fread(arena,0x20000,1,stdin)!=1)return 72;
#endif
    g_xbox_mem_offset=(ptrdiff_t)arena;
    g_xbox_code_lo=CODE_LO;g_xbox_code_hi=CODE_HI;
#if defined(SH2_WHOLE_GAME) && defined(SH2_CRT_LOCK)
    /* Host object methods are tokens at 0xFDxxxxxx. Let indirect calls reach the lookup with
     * them; a target that is neither a proven function nor a token still stops there. */
    g_xbox_code_hi=0xfe000000u;
#endif
    g_eax=input[0];g_ecx=input[1];g_edx=input[2];g_ebx=input[3];
    g_esp=input[4];g_ebp=input[5];g_esi=input[6];g_edi=input[7];
    g_df=(input[8]>>10)&1;g_fp_control_word=(uint16_t)input[9];
#ifdef SH2_CRT_COMPLETE
    c_initialization_setup();
#endif
#ifdef PROCESS_TIB
    g_fs_base=PROCESS_TIB;
#endif
#ifdef SH2_PROCESS_FIXTURE
    process_probe();
#ifdef SH2_SOUND_DLLS
    /* Resolve the sound IAT before the recorder snapshots and protects the DLL sections. */
    sound_dlls_bind();
#endif
    rec_start(input[10]);
#endif
    /* The binary-search and optional flat tables are both upstream output.
     * Select the entry after initialization so flat-mode entry lookup is tested. */
#ifdef SH2_GAME_PROGRAM
    /* The flat dispatch tables: an indirect call finds its function by one index instead of a
     * binary search over the start-up build's ~3,000 and the whole game's ~10,400 functions (the
     * generated dispatch.c: the same answers by construction; a failed allocation keeps the
     * search). Never set up before 2026-11-22: about 2% of the game thread's time. */
    {
        extern int bulk_dispatch_init(void);
        recomp_dispatch_init();
#ifdef SH2_WHOLE_GAME
        bulk_dispatch_init();
#endif
#ifdef SH2_SOUND_DLLS
        extern int sound_dispatch_init(void);
        sound_dispatch_init();
#endif
    }
#else
    if(getenv("PSYCHONAUTS_TEST_FLAT") && !recomp_dispatch_init())return 86;
#endif
    recomp_func_t selected=recomp_lookup(input[10]);
    if(!selected)return 85;
#if defined(__SWITCH__) && defined(SH2_GAME_PROGRAM)
    psychonauts_stage("guest memory ready; running the game's own start-up code");
#endif
    if(recomp_lookup(CODE_LO-1) || recomp_lookup(CODE_HI))return 87;
#ifdef SH2_SEH_FIXTURE
    g_seh_ebp=g_ebp;
#endif
#ifdef SH2_CRT_PREFIX
    if(setjmp(process_crt_env)==0) {
#ifdef GUEST_RUN
        GUEST_RUN(selected());
        lock_stop_at(0x160u, PROCESS_RETURN);
#else
        selected();
        return 96;
#endif
    }
#elif defined(SH2_ENTRY_HANDOFF)
    g_seh_ebp=g_ebp; /* coherent initial inherited-frame bridges */
    if(setjmp(process_boundary_env)==0) { selected();return 96; }
#else
    selected();
#endif
#if defined(SH2_PROCESS_FIXTURE) && !defined(SH2_ENTRY_HANDOFF) && !defined(SH2_SEH_FIXTURE)
    if(g_esp!=input[4]+4 || MEM32(input[4])!=PROCESS_RETURN)return 95;
#endif
#ifdef SH2_INITTERM_PROBE
    if(depth || entered[0]!=1 || entered[1]!=init_completed ||
       deepest!=(init_completed?2u:1u) || init_entered!=1 || !init_entry[6])return 96;
#elif defined(SH2_CRT_COMPLETE)
    if(entered[0]!=1 || process_count!=1 || !lock_stop[0])return 96;
#elif defined(SH2_FIRST_INITIALIZER)
    if(entered[0]!=1 || process_count!=1 || process_startup_return[11]!=1 ||
       !init_pending || !lock_stop[0])return 96;
#elif defined(SH2_CRT_INITTERM)
    if(entered[0]!=1 || entered[1]!=2 || depth!=2 || deepest!=2 || process_count!=1 ||
       process_startup_return[11]!=1 || lock_stop[0]!=7 || !init_pending || init_completed)return 96;
#elif defined(SH2_CRT_LOCK)
    if(entered[0]!=1 || entered[1]!=(lock_stop[0]<=3?2u:1u) ||
       depth!=(lock_stop[0]<=3?2u:1u) || deepest!=2 || process_count!=1 ||
       process_startup_return[11]!=1 || !lock_count || !lock_stop[0])return 96;
#elif defined(SH2_CRT_STARTUP)
    if(depth!=1 || entered[0]!=1 || entered[1]!=1 || deepest!=2 || process_count!=2 ||
       process_startup_return[11]!=1)return 96;
#elif defined(SH2_CRT_PREFIX)
    if(depth!=1 || entered[0]!=1 || entered[1]!=1 || deepest!=2 || process_count!=1)return 96;
#elif defined(SH2_ENTRY_HANDOFF)
    if(depth!=1 || entered[0]!=1 || entered[1]!=1 || deepest!=2 ||
       process_handoff_frames[10]!=1 || process_handoff_frames[11]!=1)return 96;
#elif defined(SH2_CAPTURE_GRAPH)
    if(depth || entered[0]!=1)return 88;
#else
    if(depth || entered[0]!=1 || entered[1]!=EXPECTED_CALLEE_ENTRIES || deepest!=EXPECTED_DEPTH)return 88;
#endif
    output[0]=g_eax;output[1]=g_ecx;output[2]=g_edx;output[3]=g_ebx;
    output[4]=g_esp;output[5]=g_ebp;output[6]=g_esi;output[7]=g_edi;
    output[8]=g_df;output[9]=entered[0];output[10]=entered[1];
    output[11]=deepest;output[12]=(uint32_t)g_icall_count;
#if defined(SH2_PROCESS_FIXTURE)
    output[13]=process_count;memcpy(output+14,process_events,sizeof process_events);
#ifdef SH2_SEH_FIXTURE
    output[54]=g_fs_base;output[55]=MEM32(g_fs_base);output[56]=g_seh_ebp;
    memcpy(output+57,process_seh_frames,sizeof process_seh_frames);
#ifdef SH2_CRT_STARTUP
    memcpy(output+64,process_startup_return,sizeof process_startup_return);
#endif
#endif
#ifdef SH2_FILTER_FIXTURE
    output[54]=process_registered_filter;output[55]=process_count;
#endif
#ifdef SH2_ENTRY_HANDOFF
    memcpy(output+54,process_handoff_frames,sizeof process_handoff_frames);
#endif
#elif defined(SH2_CAPTURE_GRAPH)
    output[13]=graph_count;memcpy(output+14,graph_events,sizeof graph_events);
#elif defined(SH2_CAPTURE_FRAMES)
    memcpy(output+13,frames,sizeof frames);
#endif
#ifdef SH2_CRT_LOCK
    output[76]=lock_count;output[77]=lock_return_count;output[78]=lock_block_count;output[79]=lock_sleeps;
    memcpy(output+80,lock_events,sizeof lock_events);memcpy(output+224,lock_returns,sizeof lock_returns);
    memcpy(output+320,lock_blocks,sizeof lock_blocks);memcpy(output+384,lock_stop,sizeof lock_stop);
#endif
#ifdef SH2_CRT_INITTERM
#ifdef SH2_CRT_COMPLETE
    if(cpp_entered)memcpy(output+392,completed_c_wire,sizeof completed_c_wire);
    else process_initterm_save_bounded(output+392,16u);
    c_initialization_save(output+726);
#ifdef SH2_CPP_AUTO
    cpp_save(output+CPP_TRACE_OFFSET);
#endif
#else
    process_initterm_save(output+392);
#endif
#ifdef SH2_FIRST_INITIALIZER
    output[660]=first_service_count;output[661]=g_fp_control_word;
    memcpy(output+662,first_service_events,sizeof first_service_events);
#endif
#elif defined(SH2_INITTERM_PROBE)
    process_initterm_save(output+54);
#endif
#ifdef SH2_STARTUP_DIAGNOSTIC
    startup_capture(output,sizeof output/sizeof *output,process_arena);
#ifndef __SWITCH__
    const char *snapshot=getenv("PSYCHONAUTS_STARTUP_SNAPSHOT");
    if(snapshot) {
        FILE *saved=fopen(snapshot,"wb");
        if(!saved || !process_save(saved))return 73;
        fclose(saved);
    }
#endif
#elif defined(__SWITCH__) && defined(SH2_GAME_PROGRAM)
    /* No test protocol on the console: the stop goes to the log (stderr, on the SD card). */
    (void)output;
#ifdef SH2_CRT_LOCK
#if defined(SH2_WHOLE_GAME) && defined(CPP_IMPORT_EXIT)
    if (lock_stop[0] == 13u && lock_stop[1] == CPP_IMPORT_EXIT) {
        fprintf(stderr, "psychonauts: game exited with status %u\n", cpp_exit_status);
        return (int)cpp_exit_status;
    }
#endif
    fprintf(stderr,"psychonauts: stopped, reason %u at %08X (esp %08X)\n",lock_stop[0],lock_stop[1],lock_stop[2]);
    /* The words at the stop's stack pointer (return address, then arguments) and the last
     * import answered, so a stop on the console can be placed without a debugger. */
    if(process_access(lock_stop[2],32,1))
        fprintf(stderr,"psychonauts: stack %08X %08X %08X %08X %08X %08X %08X %08X; last import %08X\n",
                MEM32(lock_stop[2]),MEM32(lock_stop[2]+4),MEM32(lock_stop[2]+8),MEM32(lock_stop[2]+12),
                MEM32(lock_stop[2]+16),MEM32(lock_stop[2]+20),MEM32(lock_stop[2]+24),MEM32(lock_stop[2]+28),process_crt_target);
    if(lock_stop_note)fprintf(stderr,"psychonauts: note: %s\n",lock_stop_note);
    fprintf(stderr,"psychonauts: stopped from host code at lock_stop_at%+lld (addr2line: lock_stop_at's address plus this)\n",
            (long long)((intptr_t)lock_stop_caller-(intptr_t)(void *)lock_stop_at));
    if (lock_stop[0] != 13u) return 1;
#endif
#else
    if(fwrite(output,sizeof output,1,stdout)!=1)return 73;
#ifdef SH2_PROCESS_FIXTURE
    if(!process_save(stdout))return 73;
#else
    if(fwrite(arena,0x20000,1,stdout)!=1)return 73;
    free(arena);
#endif
#endif /* console diagnostic versus binary test protocol */
#if defined(SH2_GAME_PROGRAM) && defined(SH2_WHOLE_GAME) && defined(CPP_IMPORT_EXIT) && defined(SH2_CRT_LOCK)
    if (lock_stop[0] == 13u && lock_stop[1] == CPP_IMPORT_EXIT) return (int)cpp_exit_status;
#endif
    return 0;
}

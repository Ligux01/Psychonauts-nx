/* Bounded CRT lock adapters; original locking/control flow stays generated. */
#ifndef RECORD_FIXTURE_H
#include "record_stubs.h"
#endif
#include "interlocked_fixture.h"
static uint32_t lock_events[12][12],lock_returns[8][12],lock_blocks[64];
static uint32_t lock_count,lock_return_count,lock_block_count,lock_sleeps;
static uint32_t lock_stop[8],lock_manual_target;
static uint32_t *lock_event(uint32_t kind,uint32_t ret) {
    if(lock_count==12)exit(98);
    uint32_t *e=lock_events[lock_count++];
    e[0]=kind;e[1]=g_esp;e[2]=ret;e[9]=g_seh_ebp;
    return e;
}
#ifdef SH2_WHOLE_GAME
recomp_func_t bulk_lookup(uint32_t va);
#ifdef SH2_SOUND_DLLS
/* The sound DLLs' functions (sound_dll_fixture.h) come after the whole-game build's. */
recomp_func_t sound_lookup(uint32_t va);
static recomp_func_t game_or_sound_lookup(uint32_t va){recomp_func_t f=bulk_lookup(va);return f?f:sound_lookup(va);}
#define bulk_lookup game_or_sound_lookup
#endif
/* Index of the guest thread this host thread runs (guest_threads.h); 0 is the main thread. */
#define GUEST_SELF_DEFINED 1
static __thread unsigned guest_self;
#endif
/* What the host code was working on, printed if the run stops there (a file name, say). */
static const char *lock_stop_note;
#define CPP_LOCK_STOP_NOTE 1 /* the files below may name what they handle when they stop */
/* The host code that called lock_stop_at, for the console's stop report (sh2_calls_host.c),
 * where addr2line on the ELF names the file and line. */
static void *lock_stop_caller;
__attribute__((noinline)) static _Noreturn void lock_stop_at(uint32_t reason,uint32_t target) {
    lock_stop_caller=__builtin_return_address(0);
    if(lock_stop_note)fprintf(stderr,"stopped while handling: %s\n",lock_stop_note);
#ifdef GUEST_RUN
    guest_fault_env = NULL;
#endif
#ifdef SH2_WHOLE_GAME
    if(guest_self) {
        /* The stop's return path belongs to the main thread; on another thread, record the
         * stop and end the process here. The recording is complete; the run ends. */
        rec_stop(reason,target);
        fprintf(stderr,"guest thread %u stopped: reason %u at %08X\n",guest_self,reason,target);
        fflush(NULL);
        _exit(100);
    }
#endif
    lock_stop[0]=reason;lock_stop[1]=target;lock_stop[2]=g_esp;lock_stop[3]=g_seh_ebp;
    lock_stop[4]=MEM32(0x796148u);lock_stop[5]=MEM32(0x796144u);
    lock_stop[6]=MEM32(0x795e00u);lock_stop[7]=lock_sleeps;
    rec_stop(reason,target);
    longjmp(process_crt_env,1);
}
#ifdef SH2_WHOLE_GAME
/* A call the whole-game build could not translate (an exception entry, an unproven target). */
_Noreturn void psychonauts_bulk_stop(uint32_t site,uint32_t target) {
    (void)site;
    lock_stop_at(9,target);
}
#endif
#ifdef SH2_CRT_INITTERM
#include "initterm_fixture.h"
#endif
#ifdef SH2_FIRST_INITIALIZER
#include "first_initializer_fixture.h"
#endif
#ifdef SH2_CRT_COMPLETE
#include "c_initialization_fixture.h"
#endif
#ifdef SH2_CPP_AUTO
#include "cpp_startup_fixture.h"
#endif
static void lock_cas(void) {
    if(!process_access(g_esp,16,1))exit(91);
    uint32_t ret=MEM32(g_esp),dest=MEM32(g_esp+4),val=MEM32(g_esp+8),cmp=MEM32(g_esp+12);
    const char *bad=getenv("PSYCHONAUTS_CAS_BAD_POINTER");
    if(bad){dest=(uint32_t)strtoul(bad,NULL,0);MEM32(g_esp+4)=dest;}
    if(ret!=0x6ed4c4u || dest!=0x796148u || val!=MEM32(g_fs_base+4) || cmp)exit(93);
    uint32_t old=process_cas_word(dest,val,cmp),*e=lock_event(1,ret);
    e[3]=dest;e[4]=val;e[5]=cmp;e[6]=old;e[7]=MEM32(dest);
    e[8]=g_esp+16;e[10]=(old==cmp);
    g_eax=old;g_esp+=16;
}
static void lock_sleep(void) {
    if(!process_access(g_esp,8,1))exit(91);
    uint32_t ret=MEM32(g_esp),ms=MEM32(g_esp+4);
#ifdef SH2_WHOLE_GAME
    /* Every other Sleep in the game (a fade waits 16 x 33 ms before loading a saved game, at
     * 0x501806): as the whole-game Sleep in cpp_startup_fixture.h, the next ready guest thread
     * runs; the virtual clock does not move (guest_timing_fixture.h). */
    if(ret!=0x6ed4deu){guest_threads_yield();g_esp+=8;return;}
#endif
    if(ret!=0x6ed4deu || ms!=1000u){fprintf(stderr,"Sleep(%u) from %08X is not modelled\n",ms,ret);exit(91);}
    uint32_t *e=lock_event(2,ret);e[3]=ms;e[4]=MEM32(0x796148u);e[5]=MEM32(0x796144u);
    e[11]=++lock_sleeps;
    if(lock_sleeps==4) { e[8]=g_esp;lock_stop_at(4,0xfe000080u); }
    e[8]=g_esp+8;g_esp+=8; /* deterministic yield; no other thread changes the lock */
}
static void lock_exchange(void) {
    if(!process_access(g_esp,12,1))exit(91);
    uint32_t ret=MEM32(g_esp),dest=MEM32(g_esp+4),value=MEM32(g_esp+8);
    if(ret!=0x6ed555u || dest!=0x796148u || value || (dest&3u) || !process_access(dest,4,3))exit(93);
    uint32_t old=__atomic_exchange_n((uint32_t *)XBOX_PTR(dest),value,__ATOMIC_SEQ_CST);
    uint32_t *e=lock_event(3,ret);
    e[3]=dest;e[4]=value;e[6]=old;e[7]=MEM32(dest);e[8]=g_esp+12;e[10]=1;
    g_eax=old;g_esp+=12;
}
static void lock_dependency(void) {
    uint32_t kind=process_crt_target==0xfe0000a0u?5u:process_crt_target==0xfe0000b0u?4u:6u;
    uint32_t bytes=kind==5u?8u:12u;
    if(!process_access(g_esp,bytes,1))exit(91);
    uint32_t ret=MEM32(g_esp),a=MEM32(g_esp+4),b=kind==5u?0u:MEM32(g_esp+8);
    if((kind==5u && (ret!=0x6ed4f3u || a!=31u)) ||
       (kind==4u && (ret!=0x6ed514u || a!=0x701ea4u || b!=0x701eb4u)) ||
       (kind==6u && (ret!=0x6ed53du || a!=0x7004dcu || b!=0x701ea0u)))exit(96);
    uint32_t *e=lock_event(kind,ret);e[3]=a;e[4]=b;e[5]=MEM32(0x796148u);
    e[6]=MEM32(0x796144u);e[8]=g_esp;
    lock_stop_at(kind==4u?1u:kind==5u?2u:3u,process_crt_target);
}
static void lock_manual_stop(void) {
    lock_stop_at(lock_manual_target==0x6ed555u?5u:6u,lock_manual_target);
}
#if defined(SH2_WHOLE_GAME) && defined(SH2_CRT_CONTINUE)
/* A whole-game function calling a host object method (a COM token, 0xFDxxxxxx) through a
 * register or a vtable slot. The generic indirect call has pushed the return address; the
 * COM handlers expect the state just before the call instruction, so take it off again.
 * They are given a nominal call site two bytes before the return address: the real
 * instruction length is not known here, and they use the site only to report a stop. */
void psychonauts_dinput_call(uint32_t site,uint32_t ret,uint32_t token);
static uint32_t lock_host_token;
static void lock_host_token_call(void) {
    const uint32_t token=lock_host_token;
    if(!process_access(g_esp,4,1))lock_stop_at(9,token);
    const uint32_t ret=MEM32(g_esp);
    g_esp+=4;
    psychonauts_dinput_call(ret-2u,ret,token);
}
#endif
/* PSYCHONAUTS_DISABLE_BOUNDARY, read once: the environment does not change while the program
 * runs, and these lookups happen on every indirect call (a getenv each was a fifth of start-up
 * time on the desktop and more on the Switch, 2026-11-20). */
static int lock_boundary_disabled(void) {
    static int disabled=-1;
    if(disabled<0)disabled=getenv("PSYCHONAUTS_DISABLE_BOUNDARY")!=NULL;
    return disabled;
}
static recomp_func_t lock_manual_lookup(uint32_t va) {
    if(lock_boundary_disabled())return NULL;
#ifdef SH2_CRT_INITTERM
#if defined(SH2_CPP_AUTO)
    /* The live walker enforces its non-NULL callback budget before lookup. */
#elif defined(SH2_CRT_COMPLETE)
    if(va==0x6ed435u)return process_cpp_boundary;
#elif defined(SH2_FIRST_INITIALIZER)
    if(va==0x6eda45u) {
        lock_manual_target=va;return process_init_boundary;
    }
#else
    if(va==0x6ed6beu)return process_init_boundary;
#endif
#endif
#ifdef SH2_CRT_CONTINUE
#ifdef SH2_WHOLE_GAME
    if((va&0xff000000u)==0xfd000000u) {
        lock_host_token=va;
        return lock_host_token_call;
    }
#ifdef SH2_SOUND_DLLS
    if((va&0xff000000u)==0xfc000000u)return sound_token(va); /* an import only a sound DLL has */
#endif
    /* Roadmap M2: a function the start-up build did not translate runs from the whole-game
     * build when that build proved and translated it; otherwise the run still stops. The
     * start-up build's own functions keep priority. */
    /* Found answers are kept by address: they depend only on the fixed function tables, and this
     * runs on every indirect call (a sixth of the game's time at the title, 2026-11-20). */
    /* `kept` 1: the answer is `function`, NULL for "not here" (a start-up build function, which the
     * caller's own lookup finds, or an import token, which the kernel lookup answers). */
    static struct {uint32_t va;recomp_func_t function;uint8_t kept;} found[4096];
    const unsigned key=(va>>2^va>>14)&4095u;
    if(found[key].kept&&found[key].va==va)return found[key].function;
    const int deferred=cpp_is_deferred(va);
    if(deferred || !recomp_lookup(va)) {
        recomp_func_t whole=bulk_lookup(va);
        if(whole){found[key].va=va;found[key].function=whole;found[key].kept=1;return whole;}
    }
    if(deferred){lock_manual_target=va;return cpp_deferred_stop;}
    found[key].va=va;found[key].function=NULL;found[key].kept=1;
    return NULL;
#endif
    if(cpp_is_deferred(va)){lock_manual_target=va;return cpp_deferred_stop;}
    return NULL;
#endif
    if(va!=0x6ed555u && va!=0x6ed64du)return NULL;
    lock_manual_target=va;return lock_manual_stop;
}
static recomp_func_t process_lookup_host_now(uint32_t va);
/* Every import call comes here. The answer depends only on the token (fixed tables, the
 * environment read once), so it is kept by token; the current token is set every time. */
static recomp_func_t process_lookup_host(uint32_t va) {
    process_crt_target=va;
    static struct {uint32_t va;recomp_func_t function;uint8_t kept;} known[1024];
    const unsigned key=(va>>4^va>>14)&1023u;
    if(known[key].kept&&known[key].va==va)return known[key].function;
    recomp_func_t function=process_lookup_host_now(va);
    known[key].va=va;known[key].function=function;known[key].kept=1;
    return function;
}
static recomp_func_t process_lookup_host_now(uint32_t va) {
#ifdef SH2_CPP_AUTO
    if(cpp_service_token(va))return cpp_service;
#endif
#ifdef SH2_CRT_COMPLETE
    if(va==0xfe000050u)return integrated_filter;
    if(va==0xfe0000c0u)return process_cpp_frontier;
#endif
#ifdef SH2_FIRST_INITIALIZER
    if(va>=0xfe000100u && va<=0xfe000170u && !(va&15u))return first_service;
#endif
    if(va==0xfe000060u)return process_startup_info;
    if(va==0xfe000070u)return lock_cas;
    if(va==0xfe000080u)return lock_sleep;
    if(va==0xfe000090u)return lock_exchange;
#ifdef SH2_CRT_INITTERM
    if(va==0xfe0000b0u)return process_initterm_e;
#endif
    if((va==0xfe0000a0u || va==0xfe0000b0u || va==0xfe0000c0u) &&
       !lock_boundary_disabled())return lock_dependency;
    return NULL;
}
/* Every host function reached through a token is recorded when recording is on. */
static recomp_func_t process_lookup(uint32_t va) {
    return rec_token(va,process_lookup_host(va));
}

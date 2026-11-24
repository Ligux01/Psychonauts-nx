/* Required bounded MSVCR90 import profile. No original game logic is replaced. */
#ifndef RECORD_FIXTURE_H
#include "record_stubs.h"
#endif
#ifndef INITTERM_MAX_SLOTS
#define INITTERM_MAX_SLOTS 16u
#endif
#define INITTERM_WIRE_WORDS (12u+16u*INITTERM_MAX_SLOTS)
#define INITTERM_CALLBACK_RETURN 0xfffffff0u
static uint32_t init_entry[8],init_events[INITTERM_MAX_SLOTS][16],init_visits,init_completed,init_entered,init_pending;
static uint32_t process_initterm_walk_mode(uint32_t begin,uint32_t end,int stop_on_error) {
    uint32_t range_limit=4u*INITTERM_MAX_SLOTS;
#ifdef SH2_CRT_COMPLETE
    if(begin==0x7004dcu && end==0x701ea0u)range_limit=end-begin;
#endif
    if((begin&3u) || (end&3u) || begin>end || (uint64_t)end-begin>range_limit ||
       (begin!=end && !process_access(begin,end-begin,1)))exit(94);
    for(uint32_t cursor=begin;cursor!=end;cursor+=4u) {
        if(init_visits==INITTERM_MAX_SLOTS)exit(98);
        uint32_t target=MEM32(cursor),sp=g_esp,*e=init_events[init_visits++];
        g_eax=target;
        e[0]=cursor;e[1]=target;
        if(!target) { e[2]=sp;e[12]=sp;continue; }
        if(!process_access(sp-4u,4,3))exit(93);
        PUSH32(g_esp,INITTERM_CALLBACK_RETURN);
        e[2]=g_esp;e[3]=MEM32(g_esp);e[4]=g_eax;e[5]=g_ecx;e[6]=g_edx;
        e[7]=g_ebx;e[8]=g_esi;e[9]=g_edi;e[10]=g_ebp;e[11]=2;init_pending=1;
#ifdef SH2_CPP_AUTO
        if(!stop_on_error && init_completed>=CPP_CALLBACK_LIMIT)lock_stop_at(10,target);
#endif
        if(!process_access(target,1,4))exit(84);
        recomp_func_t fn=recomp_lookup_manual(target);
        if(!fn)fn=recomp_lookup(target);
        if(!fn) {
#ifdef SH2_CPP_AUTO
            if(!stop_on_error)lock_stop_at(9,target);
#endif
            exit(83); /* no fallback, empty stub or invented success */
        }
#ifdef SH2_CRT_COMPLETE
        uint32_t caller_ebp=g_ebp,caller_seh=g_seh_ebp,caller_head=MEM32(g_fs_base);
#endif
        fn=rec_callback(target,fn);
        RECOMP_ABI_CALL(target,fn);
#ifdef SH2_CRT_COMPLETE
        if(MEM32(g_fs_base)!=caller_head)exit(97);
        /* The C caller publishes its frame again after a callee with a local
           EBP frame. These globals are bridges, not architectural EBP exports. */
        g_ebp=caller_ebp;g_seh_ebp=caller_seh;
#endif
        if(g_esp!=sp || MEM32(sp-4u)!=INITTERM_CALLBACK_RETURN)exit(97);
        e[11]=1;e[12]=g_esp;e[13]=g_eax;e[14]=g_ecx;e[15]=g_edx;
        init_completed++;init_pending=0;
        if(stop_on_error && g_eax)return g_eax; /* preserve the complete int return bit pattern */
    }
    return 0;
}
static uint32_t process_initterm_walk(uint32_t begin,uint32_t end) {
    return process_initterm_walk_mode(begin,end,1);
}
static void process_initterm_e(void) {
    if(init_entered++ || !process_access(g_esp,12,1))exit(91);
    uint32_t sp=g_esp,ret=MEM32(sp),begin=MEM32(sp+4),end=MEM32(sp+8);
    init_entry[0]=sp;init_entry[1]=ret;init_entry[2]=begin;init_entry[3]=end;init_entry[7]=g_ebp;
#ifdef SH2_CRT_INITTERM
    if(ret!=0x6ed514u || begin!=0x701ea4u || end!=0x701eb4u ||
       MEM32(begin)!=0 || MEM32(begin+4)!=0x6ed6beu ||
       MEM32(begin+8)!=0x6eda45u || MEM32(begin+12)!=0x6edc0cu)exit(94);
    uint32_t *event=lock_event(4,ret);
    event[3]=begin;event[4]=end;event[5]=MEM32(0x796148u);
    event[6]=MEM32(0x796144u);event[8]=sp;
#endif
    g_eax=process_initterm_walk(begin,end);
    g_esp=sp+4u; /* cdecl: pop only the return word, leave both arguments */
    init_entry[4]=g_esp;init_entry[5]=g_eax;init_entry[6]=1;
}
static void process_initterm_save_bounded(uint32_t *out,uint32_t slots) {
    if(slots>INITTERM_MAX_SLOTS || init_visits>slots)exit(98);
    memcpy(out,init_entry,sizeof init_entry);
    out[8]=init_visits;out[9]=init_completed;out[10]=init_entered;out[11]=init_pending;
    memcpy(out+12,init_events,16u*slots*sizeof(uint32_t));
}
static void process_initterm_save(uint32_t *out) {
    process_initterm_save_bounded(out,INITTERM_MAX_SLOTS);
}
#ifdef SH2_CRT_INITTERM
static void process_init_boundary(void) {
#ifdef SH2_FIRST_INITIALIZER
    if(!init_pending || init_completed!=1 || init_visits!=3 || g_eax!=0x6eda45u ||
       MEM32(g_esp)!=INITTERM_CALLBACK_RETURN)exit(96);
    lock_stop_at(7,0x6eda45u);
#else
    if(!init_pending || init_completed || init_visits!=2 || g_eax!=0x6ed6beu ||
       MEM32(g_esp)!=INITTERM_CALLBACK_RETURN)exit(96);
    lock_stop_at(7,0x6ed6beu); /* stop before any instruction of the unresolved initializer */
#endif
}
#endif

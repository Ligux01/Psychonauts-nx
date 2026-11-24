/* Normal ordered C startup; no substitute game functions. */
#ifndef RECORD_FIXTURE_H
#include "record_stubs.h"
#endif
static uint32_t cpu_flags,cpu_count,cpu_events[2][8],filter_count,registered_filter,filter_event[8];
static uint32_t completed_c_wire[268],cpp_entry_event[8];
static int cpp_entered;
static uint32_t c_return[4];
static void c_initialization_block(uint32_t va) {
    if(va==0x6ed514u) {
        c_return[0]++;c_return[1]=g_eax;c_return[2]=g_esp;c_return[3]=MEM32(g_fs_base);
    }
}
static void c_initialization_setup(void) {
    cpu_flags=MEM32(PROCESS_CRT+24);
    registered_filter=MEM32(PROCESS_CRT+0x30);
    memcpy(&g_xmm0,(const void *)XBOX_PTR(PROCESS_CRT+0x40),16);
    memcpy(&g_xmm1,(const void *)XBOX_PTR(PROCESS_CRT+0x50),16);
}
uint32_t psychonauts_probe_pushfd(uint32_t site) {
    const char *stage=getenv("PSYCHONAUTS_CRT_STAGE");
    if(stage && !strcmp(stage,"flags-boundary") && site==0x6ed9f8u)lock_stop_at(9,site);
    if(site==0x6ed9f8u) {
        /* Exact reviewed predecessor XOR EAX,EAX: defined arithmetic flags.
           AF is undefined and excluded from memory comparisons at PUSHFD slots. */
        return 0x246u|(cpu_flags&0x200000u)|((uint32_t)g_df<<10);
    }
    if(site!=0x6eda03u)GUEST_GUARD_AT(99,site);
    return cpu_flags; /* preceding POPFD restores the saved flags with ID toggled */
}
void psychonauts_probe_popfd(uint32_t flags,uint32_t site) {
    if(site!=0x6eda02u && site!=0x6eda0au)GUEST_GUARD_AT(99,site);
    cpu_flags=flags;g_df=(flags>>10)&1u;
}
static void psychonauts_cpu_leaf(uint32_t leaf) {
    if(leaf>1u)exit(99);
    if(!leaf){g_eax=4;g_ebx=0x756e6547u;g_ecx=0x6c65746eu;g_edx=0x49656e69u;}
    else {g_eax=0x663u;g_ebx=0x800u;g_ecx=0x80000001u;g_edx=0x0781abfdu;}
}
void recomp_cpuid(void) {
    if(cpu_count==2 || g_eax!=cpu_count)exit(99);
    uint32_t *e=cpu_events[cpu_count],leaf=g_eax;
    e[0]=leaf;e[1]=g_ecx;e[6]=g_esp;e[7]=g_ebp;
    /* Explicit Unicorn QEMU32 environment. Only the two executed leaves.
       Do not infer support for untested instructions from feature bits. */
    rec_instruction_begin(REC_WHY_CPUID,0);
    psychonauts_cpu_leaf(leaf);
    rec_instruction_end();
    e[2]=g_eax;e[3]=g_ebx;e[4]=g_ecx;e[5]=g_edx;cpu_count++;
}
static void integrated_filter(void) {
    if(filter_count || !process_access(g_esp,8,1))exit(91);
    uint32_t ret=MEM32(g_esp),arg=MEM32(g_esp+4),previous=registered_filter;
    if(ret!=0x6edc17u || arg!=0x6edbcau || !process_access(arg,1,4))exit(91);
    /* Same stdcall registration contract as the existing isolated filter test.
       The guest callback remains a pointer; it is never called here. */
    registered_filter=arg;filter_count++;
    uint32_t e[8]={0,g_esp,ret,arg,previous,registered_filter,0,g_ebp};
    memcpy(filter_event,e,sizeof e);
    g_eax=previous;g_esp+=8;
}
static void process_cpp_boundary(void) {
    if(!cpp_entered || init_visits!=2 || init_completed || !init_pending ||
       g_eax!=0x6ed435u || MEM32(g_esp)!=INITTERM_CALLBACK_RETURN)exit(96);
    lock_stop_at(10,0x6ed435u);
}
static void process_cpp_frontier(void) {
    if(cpp_entered++ || !process_access(g_esp,12,1) || !init_entry[6] || init_completed!=3)exit(96);
    uint32_t sp=g_esp,ret=MEM32(sp),begin=MEM32(sp+4),end=MEM32(sp+8);
    if(ret!=0x6ed53du || begin!=0x7004dcu || end!=0x701ea0u ||
       MEM32(begin) || MEM32(begin+4)!=0x6ed435u)exit(94);
    uint32_t *e=lock_event(6,ret);
    e[3]=begin;e[4]=end;e[5]=MEM32(0x796148u);e[6]=MEM32(0x796144u);e[8]=sp;
    uint32_t entry[8]={sp,ret,begin,end,MEM32(0x796148u),MEM32(0x796144u),MEM32(0x795e00u),g_seh_ebp};
    memcpy(cpp_entry_event,entry,sizeof entry);
    process_initterm_save_bounded(completed_c_wire,16u);
    memset(init_entry,0,sizeof init_entry);memset(init_events,0,sizeof init_events);
    init_visits=init_completed=init_pending=0;init_entered=1;
    init_entry[0]=sp;init_entry[1]=ret;init_entry[2]=begin;init_entry[3]=end;init_entry[7]=g_ebp;
    /* Reuse the existing live-slot dispatcher. Automatic callbacks execute
       generated originals; unresolved operations stop before effects. */
#ifdef SH2_CPP_AUTO
    process_initterm_walk_mode(begin,end,0);
#ifdef SH2_GUEST_TIMING
    if(CPP_CALLBACK_LIMIT==1648u && init_completed==1648u && init_visits==1649u && !init_pending) {
        g_eax=0;g_esp=sp+4;init_entry[4]=g_esp;init_entry[5]=0;init_entry[6]=1;
        return; /* genuine completed cdecl void walker return */
    }
#endif
#else
    process_initterm_walk(begin,end);
#endif
    exit(96);
}
static void c_initialization_save(uint32_t *out) {
    out[0]=cpu_count;out[1]=filter_count;out[2]=registered_filter;out[3]=cpu_flags;
    memcpy(out+4,cpu_events,sizeof cpu_events);memcpy(out+20,filter_event,sizeof filter_event);
    memcpy(out+28,cpp_entry_event,sizeof cpp_entry_event);
    memcpy(out+36,&g_xmm0,16);memcpy(out+40,&g_xmm1,16);memcpy(out+44,c_return,sizeof c_return);
    uint32_t wire[INITTERM_WIRE_WORDS];process_initterm_save(wire);memcpy(out+48,wire,
#ifdef SH2_CPP_AUTO
    INITTERM_WIRE_WORDS
#else
    44
#endif
    *sizeof(uint32_t));
}

/* Original WNDPROC callbacks, SH2 guest_call, real SDL-owned host window. */
#ifndef RECORD_FIXTURE_H
#include "record_stubs.h"
#endif
#include "window_host.h"
#include "sh2_window_crt.inc"
#include "sh2_window_kernel.inc"
static uint32_t cpp_window_wire[CPP_WINDOW_WIRE_WORDS],cpp_window_active;
static recomp_func_t rt_resolve(uint32_t va) {
    recomp_func_t fn=recomp_lookup(va);
    if(!fn || va!=CPP_WINDOW_PROC || !process_access(va,1,5))lock_stop_at(9,va);
    return rec_callback(va,fn);
}
#include "sh2_guest_call.inc"
#ifdef SH2_WHOLE_GAME
/* window_message_fixture.h: messages sent after the window exists. */
static unsigned cpp_message_depth;
static uint32_t cpp_message_default(uint32_t hwnd,uint32_t message,uint32_t wparam,uint32_t lparam);
#endif
static uint32_t cpp_def_window_proc(uint32_t hwnd,uint32_t msg,uint32_t wp,uint32_t lp) {
#ifdef SH2_WHOLE_GAME
    if(cpp_message_depth)return cpp_message_default(hwnd,msg,wp,lp);
#endif
    unsigned n=cpp_window_wire[3];uint32_t *e=cpp_window_wire+8+12*n;
    if(!cpp_window_active || n>=4 || hwnd!=0x10001 || msg!=e[0] || wp!=e[1] || lp!=e[2] ||
       MEM32(g_fs_base+0x24)!=cpp_window_wire[6] || !window_host_request(2,0,0,NULL))
        lock_stop_at(8,process_crt_target);
    uint32_t result=0;
    if(msg==0x81)result=1;
    else if(msg==0x83) {
        if(wp || !process_access(lp,16,3))exit(91);
        if(MEM32(lp)!=0 || MEM32(lp+4)!=0 || MEM32(lp+8)!=640 || MEM32(lp+12)!=480)lock_stop_at(8,process_crt_target);
        MEM32(lp)=8;MEM32(lp+4)=31;MEM32(lp+8)=632;MEM32(lp+12)=472;
    } else if(msg!=0x24 && msg!=1)lock_stop_at(8,process_crt_target);
    cpp_window_wire[7]++;return result;
}
static uint32_t cpp_create_window(const uint32_t *a) {
    const uint32_t outer_token=process_crt_target;
    if(cpp_window_wire[0] || cpp_class_wire[0]!=1 || cpp_class_wire[1]!=0xc001 ||
       cpp_class_wire[4]!=CPP_WINDOW_PROC || !cpp_desktop_live ||
       a[0] || a[3]!=0xc00000 || a[4] || a[5] || a[6]!=640 || a[7]!=480 ||
       a[8]!=0x0f070100 || a[9] || a[10]!=PROCESS_IMAGE_BASE || a[11])
        lock_stop_at(8,process_crt_target);
    if(strcmp(cpp_checked_string(a[1],240),(const char *)(cpp_class_wire+16)))lock_stop_at(8,process_crt_target);
    uint32_t profile=PROCESS_CRT+0xd00;
    if(MEM32(profile)!=0x57494e31 || MEM32(profile+4)!=8 || MEM32(profile+8)!=31 ||
       MEM32(profile+12)!=8 || MEM32(profile+16)!=8)lock_stop_at(8,process_crt_target);
    if(!window_host_request(1,624,441,cpp_checked_string(a[2],240)))lock_stop_at(8,process_crt_target);
    cpp_window_wire[0]=1;cpp_window_wire[4]=0x10001;cpp_window_wire[5]=CPP_WINDOW_PROC;
    cpp_window_wire[6]=MEM32(g_fs_base+0x24);
    uint32_t cs[12]={a[11],a[10],a[9],a[8],a[7],a[6],a[5],a[4],a[3],a[2],a[1],a[0]|0x100};
    memcpy((void *)XBOX_PTR(PROCESS_CRT+0xc00),cs,sizeof cs);
    memcpy((void *)XBOX_PTR(PROCESS_CRT+0xc40),(void *)XBOX_PTR(profile+20),40);
    uint32_t rect[]={0,0,640,480};memcpy((void *)XBOX_PTR(PROCESS_CRT+0xc80),rect,sizeof rect);
    static const uint32_t messages[]={0x24,0x81,0x83,1},payloads[]={0xc40,0xc00,0xc80,0xc00};
    for(unsigned n=0;n<4;n++) {
        uint32_t *e=cpp_window_wire+8+12*n,sp=g_esp,bp=g_ebp,seh=g_seh_ebp;
        uint32_t bx=g_ebx,si=g_esi,di=g_edi,fs=g_fs_base,head=MEM32(fs);
        int df=g_df,top=g_fp_top;uint16_t cw=g_fp_control_word;
        if(!process_access(sp-20,20,3))exit(91);
        uint32_t args[]={0x10001,messages[n],0,PROCESS_CRT+payloads[n]};
        e[0]=args[1];e[1]=args[2];e[2]=args[3];e[3]=sp-20;e[4]=0xfffffff0;
        e[5]=bx;e[6]=bp;e[7]=si;e[8]=di;cpp_window_wire[2]++;
        cpp_window_active=1;g_eax=CPP_WINDOW_PROC;
        uint32_t result=guest_call(CPP_WINDOW_PROC,4,args,1);
        process_crt_target=outer_token; /* unchanged SH2 call implementation */
        if(g_esp!=sp || g_ebx!=bx || g_esi!=si || g_edi!=di || g_fs_base!=fs ||
           MEM32(fs)!=head || g_df!=df || g_fp_top!=top || g_fp_control_word!=cw)exit(97);
        /* Architectural EBP is local to translated functions. Publish the caller
           bridge after the original stdcall RET/cleanup, as for existing calls. */
        g_ebp=bp;g_seh_ebp=seh;
        e[9]=g_esp;e[10]=result;e[11]=1;cpp_window_wire[3]++;cpp_window_active=0;
        if((n==1 && !result) || (n==3 && result==0xffffffffu)) {
            /* Failure cleanup messages are not silently omitted. Stop before
               claiming CreateWindowExA returned until that path is supported. */
            lock_stop_at(8,process_crt_target);
        }
    }
    if(!window_host_request(2,0,0,NULL))lock_stop_at(8,process_crt_target);
    cpp_window_wire[1]=1;return 0x10001;
}

static uint32_t cpp_ascii_strnicmp(uint32_t a,uint32_t b,uint32_t count) {
    if(count>260 || !process_access(a,1,1) || !process_access(b,1,1))lock_stop_at(8,process_crt_target);
    for(uint32_t i=0;i<count;i++) {
        if(!process_access(a+i,1,1) || !process_access(b+i,1,1))exit(91);
        unsigned x=MEM8(a+i),y=MEM8(b+i);
        if(x>=128 || y>=128)lock_stop_at(8,process_crt_target);
        unsigned lx=(x>='A'&&x<='Z')?x+32:x,ly=(y>='A'&&y<='Z')?y+32:y;
        if(!x || !y || lx!=ly)break;
    }
    return c_strnicmp(); /* unchanged local SH2 CRT implementation */
}

#include "cpp_indirect.inc"
void psychonauts_checked_indirect(uint32_t site,uint32_t table,uint32_t fn,uint32_t object) {
    for(unsigned i=0;i<sizeof cpp_indirect_edges/sizeof *cpp_indirect_edges;i++) {
        const uint32_t *e=cpp_indirect_edges[i];
        if(e[0]!=site)continue;
        if(table==e[1] && fn==e[3] && process_access(object,4,1) && MEM32(object)==table && MEM32(e[2])==fn)return;
#ifdef SH2_WHOLE_GAME
        /* With the whole game linked, the site is not limited to the class the start-up
           profile saw it call: like every other indirect call (roadmap M2), it may enter any
           proven function entry, and the replay checks the original code calls the same one. */
        if(recomp_lookup(fn) || bulk_lookup(fn))return;
#endif
        lock_stop_at(9,site);
    }
    lock_stop_at(9,site);
}

/* Dynamic guest function pointer: only admitted original code may be entered. */
void psychonauts_checked_function_pointer(uint32_t site,uint32_t target) {
#ifdef SH2_WHOLE_GAME
    if(!recomp_lookup(target) && !bulk_lookup(target))lock_stop_at(9,site);
#else
    if(!recomp_lookup(target))lock_stop_at(9,site);
#endif
}

/* A deliberately unsupported original instruction is never a no-op, even if
   optional trace logging is disabled. It cannot return to generated code. */
_Noreturn void psychonauts_instruction_stop(uint32_t site) {
    lock_stop_at(9,site);
    exit(99);
}

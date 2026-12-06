/* Original bounded test fixture; SH2 recomp_types.h owns instruction/guest ABI semantics.
 * Guest tokens resolve to native void(void) bridges, following SH2's architecture.
 * This does not copy SH2 first-party platform implementations. Linux test host only. */
#ifndef SH2_STARTUP_DIAGNOSTIC
#ifndef __SWITCH__
#include <sys/mman.h>
#include <sys/resource.h>
#endif
#include "guest_memory.h"
#else
#include "startup_platform.h"
#ifndef __SWITCH__
#include <sys/mman.h>
#endif
#endif
#include <stdint.h>
#include "process_config.h"
static uint32_t process_services[8], process_events[5][8], process_count, process_entry_esp;
static uint8_t *process_arena;
#ifdef SH2_SEH_FIXTURE
static uint32_t process_seh_frames[7];
#endif
#ifdef SH2_CRT_PREFIX
#include <setjmp.h>
static jmp_buf process_crt_env;
static uint32_t process_crt_target;
#ifdef SH2_CRT_STARTUP
static uint32_t process_startup_return[12];
#endif
#endif
#ifdef SH2_FILTER_FIXTURE
static uint32_t process_registered_filter;
#endif
#ifdef SH2_ENTRY_HANDOFF
#include <setjmp.h>
static jmp_buf process_boundary_env;
static uint32_t process_handoff_frames[12];
static void process_boundary_stop(void) {
    if(process_handoff_frames[0]!=PROCESS_HANDOFF || process_handoff_frames[11]!=1 ||
       g_esp!=process_entry_esp)exit(96);
    process_handoff_frames[8]=g_esp;process_handoff_frames[9]=g_seh_ebp;
    process_handoff_frames[10]++;
    longjmp(process_boundary_env,1);
}
static recomp_func_t process_manual_boundary(uint32_t va) {
    if(va!=PROCESS_HANDOFF || getenv("PSYCHONAUTS_DISABLE_BOUNDARY"))return NULL;
    process_handoff_frames[0]=va; /* actual generated tail-dispatch request */
    return process_boundary_stop;
}
#endif
#ifdef SH2_SOUND_DLLS
/* The sound DLLs' mapped images, section by section, with their permissions (sound_dll_fixture.h). */
static struct {uint32_t va,size,permissions;} process_dll_regions[48];
static unsigned process_dll_region_count;
#endif
/* Pages the guest committed in its own reservation; always read/write. */
static struct {uint32_t va,size;} process_commits[1024];
static unsigned process_commit_count;
/* Whether [va, va+size) is mapped with `permission` (1 read, 2 write, 4 execute): a fixed region,
 * a sound DLL section or the guest's own commits holding the range. The answer is the OR of those
 * tests and none has side effects, so the order of the tests does not change it; the regions and
 * commits that answered last are tried first, inline (this check runs about 60,000 times a game
 * frame; the out-of-line call and the scan in front of the commits were 3% of the desktop game
 * thread, 2026-12-05), and process_access_scan does the full search. */
static size_t process_last_region,process_prior_region;
static unsigned process_last_commit;
static int process_access_scan(uint32_t va,uint32_t size,uint32_t permission);
static inline int process_access(uint32_t va,uint32_t size,uint32_t permission) {
    const uint64_t end=(uint64_t)va+size;
    if(__builtin_expect(size!=0 && end<=0x100000000ull,1)) {
        if(va>=process_regions[process_last_region].va && end<=(uint64_t)process_regions[process_last_region].va+process_regions[process_last_region].size &&
           (process_regions[process_last_region].permissions&permission)==permission)return 1;
        if(va>=process_regions[process_prior_region].va && end<=(uint64_t)process_regions[process_prior_region].va+process_regions[process_prior_region].size &&
           (process_regions[process_prior_region].permissions&permission)==permission)return 1;
        if(!(permission&~3u) && process_last_commit<process_commit_count && va>=process_commits[process_last_commit].va &&
           end<=(uint64_t)process_commits[process_last_commit].va+process_commits[process_last_commit].size)return 1;
    }
    return process_access_scan(va,size,permission);
}
__attribute__((noinline)) static int process_access_scan(uint32_t va,uint32_t size,uint32_t permission) {
    if(!size || (uint64_t)va+size>0x100000000ull)return 0;
    /* The fixed regions first: most checks are there, and they never overlap the commits. They
     * never change, so the two that answered last are tried first (above). */
    for(size_t i=0;i<sizeof(process_regions)/sizeof(*process_regions);i++)
        if(va>=process_regions[i].va && (uint64_t)va+size<=(uint64_t)process_regions[i].va+process_regions[i].size &&
           (process_regions[i].permissions&permission)==permission) {
            if(i!=process_last_region){process_prior_region=process_last_region;process_last_region=i;}
            return 1;
        }
#ifdef SH2_SOUND_DLLS
    for(unsigned i=0;i<process_dll_region_count;i++)
        if(va>=process_dll_regions[i].va && (uint64_t)va+size<=(uint64_t)process_dll_regions[i].va+process_dll_regions[i].size &&
           (process_dll_regions[i].permissions&permission)==permission)return 1;
#endif
    /* The guest grows reservations in steps, so one buffer may cross adjacent commits. */
    if(!(permission&~3u)) {
        const uint64_t end=(uint64_t)va+size;uint64_t cursor=va;
        /* process_last_commit: the commit that held the start of the last range checked; most
         * ranges lie inside one commit (the game's heap). Whatever row it names now, the range is
         * checked against that row as it is (above). */
        for(unsigned step=0;step<=process_commit_count;step++) {
            int moved=0;
            for(unsigned i=0;i<process_commit_count;i++) {
                const uint64_t last=(uint64_t)process_commits[i].va+process_commits[i].size;
                if(cursor>=process_commits[i].va && cursor<last){if(cursor==va)process_last_commit=i;cursor=last;moved=1;break;}
            }
            if(cursor>=end)return 1;
            if(!moved)break;
        }
    }
    return 0;
}
#include "record_fixture.h"
#ifdef SH2_GAME_PROGRAM
#include "game_loader.h"
#endif
static uint8_t *process_create(FILE *input,uint32_t esp) {
#ifdef SH2_STARTUP_DIAGNOSTIC
    (void)input;
    process_arena=startup_load_image(process_services);
#elif defined(SH2_GAME_PROGRAM)
    (void)input;
    process_arena=game_create_process(process_services);
#else
    struct rlimit no_core={0,0};setrlimit(RLIMIT_CORE,&no_core);
    process_arena=mmap(NULL,1ull<<32,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    if(process_arena==MAP_FAILED)exit(90);
    if(mprotect(process_arena+PROCESS_IMAGE_BASE,PROCESS_IMAGE_SIZE,PROT_READ|PROT_WRITE) ||
       mprotect(process_arena+PROCESS_STACK,PROCESS_STACK_SIZE,PROT_READ|PROT_WRITE))exit(90);
    #ifdef PROCESS_TIB
    if(mprotect(process_arena+PROCESS_TIB,4096,PROT_READ|PROT_WRITE))exit(90);
#endif
#ifdef PROCESS_CRT
    if(mprotect(process_arena+PROCESS_CRT,4096,PROT_READ|PROT_WRITE))exit(90);
#endif
#ifdef PROCESS_HEAP
    if(mprotect(process_arena+PROCESS_HEAP,PROCESS_HEAP_SIZE,PROT_READ|PROT_WRITE))exit(90);
#endif
    if(fread(process_services,sizeof process_services,1,input)!=1 ||
       fread(process_arena+PROCESS_IMAGE_BASE,PROCESS_IMAGE_SIZE,1,input)!=1 ||
       fread(process_arena+PROCESS_STACK,PROCESS_STACK_SIZE,1,input)!=1)exit(72);
    #ifdef PROCESS_TIB
    if(fread(process_arena+PROCESS_TIB,4096,1,input)!=1)exit(72);
#endif
#ifdef PROCESS_CRT
    if(fread(process_arena+PROCESS_CRT,4096,1,input)!=1)exit(72);
#endif
#ifdef PROCESS_HEAP
    if(fread(process_arena+PROCESS_HEAP,PROCESS_HEAP_SIZE,1,input)!=1)exit(72);
#endif
    if(mprotect(process_arena+PROCESS_IMAGE_BASE,PROCESS_IMAGE_SIZE,PROT_NONE))exit(90);
    for(size_t i=0;i<sizeof(process_regions)/sizeof(*process_regions);i++) {
        unsigned p=process_regions[i].permissions;
        int prot=((p&1)?PROT_READ:0)|((p&2)?PROT_WRITE:0)|((p&4)?PROT_EXEC:0);
        if(mprotect(process_arena+process_regions[i].va,process_regions[i].size,prot))exit(90);
    }
#endif
    if(esp<PROCESS_STACK+48 || (uint64_t)esp+4>PROCESS_STACK+PROCESS_STACK_SIZE)exit(92);
    uint32_t return_va;memcpy(&return_va,process_arena+esp,4);
    if(return_va!=PROCESS_RETURN)exit(95);
#ifdef SH2_FILTER_FIXTURE
    process_registered_filter=process_services[0];
#endif
    process_entry_esp=esp;
    return process_arena;
}
#ifndef __SWITCH__
static int process_save(FILE *output) {
    size_t size=PROCESS_IMAGE_SIZE+PROCESS_STACK_SIZE;
#ifdef PROCESS_TIB
    size+=4096;
#endif
#ifdef PROCESS_CRT
    size+=4096;
#endif
#ifdef PROCESS_HEAP
    size+=PROCESS_HEAP_SIZE;
#endif
    uint8_t *snapshot=calloc(1,size);
    if(!snapshot)return 0;
    for(size_t i=0;i<sizeof(process_regions)/sizeof(*process_regions);i++) {
        uint32_t va=process_regions[i].va,n=process_regions[i].size;
        size_t offset=va==PROCESS_STACK?PROCESS_IMAGE_SIZE:va-PROCESS_IMAGE_BASE;
#ifdef PROCESS_TIB
        if(va==PROCESS_TIB)offset=PROCESS_IMAGE_SIZE+PROCESS_STACK_SIZE;
#endif
#ifdef PROCESS_CRT
        if(va==PROCESS_CRT)offset=PROCESS_IMAGE_SIZE+PROCESS_STACK_SIZE+4096;
#endif
#ifdef PROCESS_HEAP
        if(va==PROCESS_HEAP)offset=PROCESS_IMAGE_SIZE+PROCESS_STACK_SIZE+8192;
#endif
        memcpy(snapshot+offset,process_arena+va,n);
    }
    int ok=fwrite(snapshot,size,1,output)==1;
    free(snapshot);munmap(process_arena,1ull<<32);return ok;
}
#endif /* binary snapshot protocol is Linux-test-only */
#if defined(SH2_INITTERM_PROBE)
#include "initterm_fixture.h"
static recomp_func_t process_lookup(uint32_t va) {
    return va==process_tokens[0]?process_initterm_e:NULL;
}
#elif defined(SH2_CAS_PROBE)
#include "interlocked_fixture.h"
static void process_cas_probe(void) {
    if(process_count || !process_access(g_esp,16,1))exit(91);
    uint32_t ret=MEM32(g_esp),dest=MEM32(g_esp+4),value=MEM32(g_esp+8),comparand=MEM32(g_esp+12);
    if(ret!=process_call_returns[0])exit(91);
    uint32_t old=process_cas_word(dest,value,comparand);
    uint32_t *e=process_events[process_count++];
    e[0]=1;e[1]=g_esp;e[2]=ret;e[3]=dest;e[4]=value;e[5]=comparand;e[6]=old;e[7]=MEM32(dest);
    g_eax=old;g_esp+=16;
}
static recomp_func_t process_lookup(uint32_t va) {
    return va==process_tokens[0]?process_cas_probe:NULL;
}
#elif defined(SH2_CRT_STARTUP)
static void process_startup_info(void) {
    if(process_count || !process_access(g_esp,8,1))exit(91);
    uint32_t ret=MEM32(g_esp),arg=MEM32(g_esp+4);
    const char *bad=getenv("PSYCHONAUTS_STARTUP_BAD_POINTER");
    if(bad){arg=(uint32_t)strtoul(bad,NULL,0);MEM32(g_esp+4)=arg;}
    if(ret!=process_call_returns[0] || arg!=process_entry_esp-108u || !process_access(arg,68,3))exit(93);
    uint32_t flags=process_services[0],show=process_services[1];
    if((flags&~0x101u) || show>0xffffu)exit(91);
    /* Selected headless startup environment: no strings, geometry, fill,
       inherited CRT descriptor blob, or handles unless explicitly supplied.
       DWORD/WORD guest wire values, never native pointers or native Win32 structs. */
    uint32_t wire[17]={68u,0,0,0,0,0,0,0,0,0,0,flags,show,0,
                      (flags&0x100u)?process_services[2]:0u,
                      (flags&0x100u)?process_services[3]:0u,
                      (flags&0x100u)?process_services[4]:0u};
    memcpy((void *)XBOX_PTR(arg),wire,68);
    uint32_t *event=process_events[process_count++];
    event[0]=0;event[1]=g_esp;event[2]=ret;event[3]=arg;
    event[4]=process_services[5];event[5]=flags;event[6]=show;event[7]=g_seh_ebp;
    g_eax=process_services[5];g_ecx=process_services[6];g_edx=process_services[7];
    g_esp+=8; /* stdcall return word plus one pointer argument */
}
#ifdef SH2_CRT_LOCK
#include "crt_lock_fixture.h"
#else
static void process_cas_boundary(void) {
    if(process_crt_target!=process_tokens[1] || process_count!=1 || !process_access(g_esp,16,1))exit(96);
    uint32_t ret=MEM32(g_esp),dest=MEM32(g_esp+4),value=MEM32(g_esp+8),comparand=MEM32(g_esp+12);
    if(ret!=process_call_returns[1] || dest!=0x796148u || !process_access(dest,4,3) ||
       value!=MEM32(g_fs_base+4) || comparand!=0)exit(96);
    uint32_t *event=process_events[process_count++];
    event[0]=1;event[1]=g_esp;event[2]=ret;event[3]=dest;
    event[4]=value;event[5]=comparand;event[6]=process_crt_target;event[7]=g_seh_ebp;
    longjmp(process_crt_env,1); /* first CAS entry: no lock read-modify-write/return */
}
static recomp_func_t process_lookup(uint32_t va) {
    process_crt_target=va;
    if(va==process_tokens[0])return process_startup_info;
    if(va==process_tokens[1] && !getenv("PSYCHONAUTS_DISABLE_BOUNDARY"))return process_cas_boundary;
    return NULL;
}
#endif /* Phase 10 CAS boundary versus Phase 11 continuation */
#elif defined(SH2_CRT_PREFIX)
static void process_crt_boundary(void) {
    if(process_crt_target!=process_tokens[0] || process_count || !process_access(g_esp,8,1))exit(96);
    uint32_t ret=MEM32(g_esp),arg=MEM32(g_esp+4);
    if(ret!=process_call_returns[0] || !process_access(arg,68,3))exit(96);
    uint32_t *event=process_events[process_count++];
    event[0]=0;event[1]=g_esp;event[2]=ret;event[3]=arg;event[7]=g_seh_ebp;
    longjmp(process_crt_env,1); /* breakpoint at API entry: no API behavior/return */
}
static recomp_func_t process_lookup(uint32_t va) {
    if(va!=process_tokens[0] || getenv("PSYCHONAUTS_DISABLE_BOUNDARY"))return NULL;
    process_crt_target=va;return process_crt_boundary;
}
#elif defined(SH2_THREAD_FIXTURE) || defined(SH2_SEH_FIXTURE)
static recomp_func_t process_lookup(uint32_t va) {(void)va;return NULL;}
#elif defined(SH2_FILTER_FIXTURE)
static void process_filter_bridge(void) {
    if(process_count || g_esp!=process_entry_esp-8 || !process_access(g_esp,8,1))exit(91);
    uint32_t ret=MEM32(g_esp),arg=MEM32(g_esp+4);
    if(ret!=process_call_returns[0] || arg!=PROCESS_FILTER_CALLBACK || !process_access(arg,1,4))exit(91);
    uint32_t previous=process_registered_filter;
    process_registered_filter=arg;
    uint32_t *e=process_events[process_count++];
    e[0]=0;e[1]=g_esp;e[2]=ret;e[3]=arg;e[4]=previous;e[5]=process_registered_filter;e[6]=0;e[7]=g_ebp;
    g_eax=previous;g_esp+=8;
}
static recomp_func_t process_lookup(uint32_t va) {
    return va==process_tokens[0]?process_filter_bridge:NULL;
}
#else
static void process_bridge(unsigned index) {
    if(index!=process_count || index>=5 || !process_access(g_esp,4,1))exit(91);
    unsigned argc=(index==0 || index==4);
    if(!process_access(g_esp,4+4*argc,1))exit(91);
    uint32_t ret=MEM32(g_esp),arg=argc?MEM32(g_esp+4):0;
    if(ret!=process_call_returns[index])exit(91);
    uint32_t lo=0,hi=0,value;
    if(argc) {
        if(!process_access(arg,8,3) || arg<PROCESS_STACK ||
           (uint64_t)arg+8>process_entry_esp)exit(93);
        lo=process_services[index==0?0:5];hi=process_services[index==0?1:6];
        MEM32(arg)=lo;MEM32(arg+4)=hi;
    }
    value=index==0?process_services[7]:index==4?1:process_services[index+1];
    uint32_t *event=process_events[process_count++];
    event[0]=index;event[1]=g_esp;event[2]=ret;event[3]=arg;
    event[4]=value;event[5]=lo;event[6]=hi;event[7]=g_ebp;
    g_eax=value;g_esp+=4+4*argc; /* stdcall, including true guest return slot */
}
static void process_api0(void){process_bridge(0);}
static void process_api1(void){process_bridge(1);}
static void process_api2(void){process_bridge(2);}
static void process_api3(void){process_bridge(3);}
static void process_api4(void){process_bridge(4);}
static recomp_func_t process_lookup(uint32_t va) {
    static const recomp_func_t functions[]={process_api0,process_api1,process_api2,process_api3,process_api4};
    for(unsigned i=0;i<5;i++)if(va==process_tokens[i])return functions[i];
    return NULL;
}
#endif
static void process_probe(void) {
    const char *probe=getenv("PSYCHONAUTS_PROCESS_PROBE");
    if(!probe)return;
    uint32_t va=(uint32_t)strtoul(probe+2,NULL,0);
    if(probe[0]=='w')MEM32(va)=0;
    else if(probe[0]=='r'){volatile uint32_t value=MEM32(va);(void)value;}
    else exit(94);
}

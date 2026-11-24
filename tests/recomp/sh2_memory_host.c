/* Tests the real adapted SH2 arena block and real Horizon audit with modeled
   kernel operations. This verifies ordering/fail-closed policy, not Horizon. */
#define _GNU_SOURCE
#include "startup_platform.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <sys/mman.h>
typedef uint32_t Result;
typedef uint32_t Handle;
typedef void VirtmemReservation;
typedef uint64_t u64;
typedef uint32_t u32;
enum {Perm_None=0,Perm_R=1,Perm_Rw=3,MemState_Type=255,
      MemType_Unmapped=0,MemType_ModuleCodeStatic=8,MemType_ModuleCodeMutable=9,MemType_ProcessMem=15,Module_Libnx=345};
typedef struct {uint64_t addr,size;uint32_t type,attr,perm;} MemoryInfo;
#define MAKERESULT(m,d) ((m)|((d)<<9))
#define R_SUCCEEDED(rc) (!(rc))
#define R_FAILED(rc) (!!(rc))
struct startup_result startup_result;
static jmp_buf stopped;
static uint8_t *arena;
static void *reserved;
static int requested=1,legacy,fail_op,events[16],count,fatal,code_reserve;
static MemoryInfo mappings[8];static unsigned map_count;
static void event(int id) {if(count==16)abort();events[count++]=id;}
_Noreturn void startup_abort(int status) {fatal=status;longjmp(stopped,1);}
_Noreturn void rt_fatal(const char *format,...) {(void)format;startup_abort(90);}
static void fail(const char *text) {(void)text;startup_abort(90);}
int startup_legacy_probe_mode(void) {return legacy;}
uint32_t startup_commit_permission(uint32_t va,uint32_t size) {(void)va;(void)size;return (uint32_t)requested;}
void startup_prepare_backing(uint32_t va,uint32_t size,void *p) {
    (void)va;if(!size || ((uint8_t *)p)[0])abort();event(10);((uint8_t *)p)[0]=0xa5;
}
void startup_mapping_event(uint32_t va,uint32_t size,const void *back,const void *shadow,
                           const void *guest,uint32_t op,uint32_t rc,uint32_t perm) {
    (void)va;(void)size;(void)back;(void)shadow;(void)guest;(void)op;(void)rc;(void)perm;
}
static void virtmemLock(void) {}
static void virtmemUnlock(void) {}
static void virtmemRemoveReservation(VirtmemReservation *r) {(void)r;}
static Result svcUnmapProcessMemory(void *a,Handle h,u64 b,u64 n){(void)a;(void)h;(void)b;(void)n;return 0;}
static Result svcUnmapProcessCodeMemory(Handle h,u64 a,u64 b,u64 n){(void)h;(void)a;(void)b;(void)n;return 0;}
void startup_cleanup_event(uint32_t a,uint32_t n,uint32_t op,uint32_t rc){(void)a;(void)n;(void)op;(void)rc;}
static void *virtmemAddReservation(void *p,size_t size) {(void)size;return p;}
static void *virtmemFindAslr(size_t size,size_t align) {(void)size;(void)align;return reserved;}
static void *virtmemFindCodeMemory(size_t size,size_t align) {
    (void)align;
    if(size==(1ull<<32)){code_reserve++;return reserved;}
    void *p=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(p==MAP_FAILED)abort();return p;
}
static void *memalign(size_t alignment,size_t size) {
    void *p=NULL;if(posix_memalign(&p,alignment,size))abort();return p;
}
static Handle envGetOwnProcessHandle(void) {return 42;}
static Result svcMapProcessCodeMemory(Handle owner,u64 target,u64 backing,u64 size) {
    if(owner!=42 || *(uint8_t *)(uintptr_t)backing!=0xa5)abort();event(0x77);
    if(fail_op==0x77)return 0xd401;
    mappings[map_count++]=(MemoryInfo){target,size,8,0,0};return 0;
}
static Result svcSetProcessMemoryPermission(Handle owner,u64 address,u64 size,u32 perm) {
    if(owner!=42)abort();event(0x73);
    if(fail_op==0x73)return 0xd401;
    for(unsigned i=0;i<map_count;i++)if(mappings[i].addr==address && mappings[i].size==size) {
        /* Matches the SDK's distinction. A model is not physical evidence. */
        if(mappings[i].type==15)return 0xd401;
        mappings[i].perm=perm;return 0;
    }
    return 0xd401;
}
static Result svcMapProcessMemory(void *dest,Handle owner,u64 source,u64 size) {
    if(owner!=42 || !source)abort();event(0x74);
    if(fail_op==0x74)return 0xd401;
    mappings[map_count++]=(MemoryInfo){(uintptr_t)dest,size,15,0,3};return 0;
}
static Result memory_query(const char *role,uint32_t va,uint32_t size,const void *host,
                           uint32_t syscall,uint32_t operation_rc,uint32_t wanted,MemoryInfo *out) {
    (void)role;(void)va;(void)size;(void)syscall;(void)operation_rc;(void)wanted;
    for(unsigned i=0;i<map_count;i++)if((uintptr_t)host>=mappings[i].addr &&
       (uintptr_t)host<mappings[i].addr+mappings[i].size){*out=mappings[i];return 0;}
    memset(out,0,sizeof *out);return 0xd401;
}
#include "sh2_arena_test.inc"
#include "horizon_audit_test.inc"
int main(int argc,char **argv) {
    if(argc!=5)return 1;
    requested=atoi(argv[1]);legacy=atoi(argv[2]);fail_op=atoi(argv[3]);int corrupt=atoi(argv[4]);
    reserved=mmap(NULL,1ull<<32,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    if(reserved==MAP_FAILED)return 2;
    arena=host_arena_reserve();
    if(setjmp(stopped)==0) {
        host_arena_commit(0x400000,4096);
        if(corrupt) {
            mappings[0].type=15;mappings[0].perm=3;
        }
        protect(0x400000,4096,requested==3?3:5);
    }
    printf("fatal=%d code_reserve=%d events=",fatal,code_reserve);
    for(int i=0;i<count;i++)printf("%s%x",i?",":"",events[i]);
    printf("\n");
    return 0;
}

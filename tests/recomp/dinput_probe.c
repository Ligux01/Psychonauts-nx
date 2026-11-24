/* Contract-only native probe: the real startup/SDL path is tested separately. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
static unsigned char arena[0x800000];
#define XBOX_PTR(a) (arena+(uint32_t)(a))
#define MEM32(a) (*(uint32_t *)XBOX_PTR(a))
#define MEM8(a) (*XBOX_PTR(a))
#define PROCESS_IMAGE_BASE 0x400000u
#define CPP_SERVICE_CAPACITY 128
#define CPP_DINPUT_CALLS {0x402a35u,5,4,0}
static uint32_t g_esp=0x10000,g_eax,g_fs_base=0x50000,process_crt_target=0xfe000100;
static uint32_t cpp_services[CPP_SERVICE_CAPACITY][8],cpp_service_count,cpp_window_wire[56];
static uint32_t heap=0x100000,stopped,target;
static jmp_buf stop_env;
static int process_access(uint32_t a,uint32_t n,unsigned flags){(void)flags;return a && (uint64_t)a+n<=sizeof arena;}
static uint32_t galloc(uint32_t n){uint32_t p=heap;heap+=(n+31)&~31u;if(heap>sizeof arena)exit(98);memset(XBOX_PTR(p),0,n);return p;}
static void lock_stop_at(uint32_t why,uint32_t where){stopped=why;target=where;longjmp(stop_env,1);}
/* No SDL success is supplied by this unit probe; all device calls fail closed. */
static uint32_t window_host_request(unsigned op,uint32_t w,uint32_t h,const char *title){(void)op;(void)w;(void)h;(void)title;return 0;}
#include "../../runtime/guest/dinput_fixture.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"contract assertion line %d\n",__LINE__);return 91;}}while(0)
static uint32_t factory(unsigned version,uint32_t out,uint32_t outer,int bad_iid){
    g_esp=0x10000;MEM32(g_esp)=0x1111;MEM32(g_esp+4)=PROCESS_IMAGE_BASE;MEM32(g_esp+8)=version;
    MEM32(g_esp+12)=0x20000;MEM32(g_esp+16)=out;MEM32(g_esp+20)=outer;
    memcpy(XBOX_PTR(0x20000),cpp_di_iid,16);if(bad_iid)memset(XBOX_PTR(0x20000),0,16);
    return cpp_dinput_factory(g_esp);
}
static uint32_t call(uint32_t obj,unsigned slot,uint32_t iid,uint32_t out){
    g_esp=0x10000;MEM32(g_esp)=obj;MEM32(g_esp+4)=iid;MEM32(g_esp+8)=out;
    uint32_t vt=MEM32(obj),token=MEM32(vt+4*slot);cpp_di_iunknown(0x2000,0x2002,token);return g_eax;
}
int main(void){
    uint32_t out=0x20100;MEM32(out)=0x12345678;
    CHECK(factory(0x800,out,0,0)==0);uint32_t obj=MEM32(out),unknown=cpp_di_issued[0].unknown;
    CHECK(obj && unknown && obj!=unknown && cpp_di_count==1 && cpp_di_owner(unknown)==0);
    uint32_t null_result=factory(0x800,0,0,0);CHECK(null_result==0x80004003u && MEM32(out)==obj);
    uint32_t version_result=factory(0x700,out,0,0);CHECK(version_result==0x80070481u && MEM32(out)==0);
    uint32_t iid_result=factory(0x800,out,0,1);CHECK(iid_result==0x80004002u && MEM32(out)==0);
    uint32_t aggregate_result=factory(0x800,out,obj,0);CHECK(aggregate_result==0 && MEM32(out)==0 && cpp_di_count==1 && cpp_di_issued[0].references==1);
    MEM32(out)=0x12345678;stopped=0;
    if(!setjmp(stop_env))factory(0x800,out,0x33333,0);
    CHECK(stopped==8 && MEM32(out)==0x12345678 && cpp_di_count==1);
    memcpy(XBOX_PTR(0x20200),cpp_di_iid,16);memcpy(XBOX_PTR(0x20220),cpp_di_unknown_iid,16);memset(XBOX_PTR(0x20240),0,16);
    CHECK(call(obj,1,0,0)==2);CHECK(call(obj,2,0,0)==1);
    CHECK(call(obj,0,0x20200,out)==0 && MEM32(out)==obj && cpp_di_issued[0].references==2);CHECK(call(obj,2,0,0)==1);
    CHECK(call(obj,0,0x20220,out)==0 && MEM32(out)==unknown && cpp_di_issued[0].references==2);
    CHECK(call(unknown,0,0x20220,out)==0 && MEM32(out)==unknown && cpp_di_issued[0].references==3);
    CHECK(call(unknown,0,0x20200,out)==0 && MEM32(out)==obj && cpp_di_issued[0].references==4);
    CHECK(call(obj,2,0,0)==3);CHECK(call(unknown,2,0,0)==2);CHECK(call(unknown,2,0,0)==1);
    MEM32(out)=0x12345678;CHECK(call(obj,0,0x20240,out)==0x80004002u && MEM32(out)==0 && cpp_di_issued[0].references==1);
    /* A copied guest vtable pointer is not provenance. */
    MEM32(0x20300)=MEM32(obj);g_esp=0x10000;MEM32(g_esp)=0x20300;stopped=0;
    if(!setjmp(stop_env))cpp_di_iunknown(0x2000,0x2002,0xfd100004);
    CHECK(stopped==9 && target==0x2000 && cpp_di_issued[0].references==1);
    uint32_t vt=MEM32(obj),saved=MEM32(vt+4);MEM32(vt+4)=0xfd100008;g_esp=0x10000;MEM32(g_esp)=obj;stopped=0;
    if(!setjmp(stop_env))cpp_di_iunknown(0x2000,0x2002,0xfd100004);
    CHECK(stopped==9 && cpp_di_issued[0].references==1);MEM32(vt+4)=saved;
    CHECK(call(obj,2,0,0)==0);stopped=0;g_esp=0x10000;g_eax=0xaabbccdd;MEM32(g_esp)=unknown;
    if(!setjmp(stop_env))cpp_di_iunknown(0x2000,0x2002,0xfd130004);
    CHECK(stopped==9 && g_esp==0x10000 && g_eax==0xaabbccdd && cpp_di_issued[0].references==0);
    printf("{\"null_output\":%u,\"unsupported_version\":%u,\"unsupported_iid\":%u,\"aggregation\":%u,\"canonical_identity\":true,\"stale_and_forged_rejected\":true}\n",null_result,version_result,iid_result,aggregate_result);return 0;
}

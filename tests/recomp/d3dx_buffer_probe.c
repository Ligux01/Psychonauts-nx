/* Standalone ID3DXBuffer guards with a minimal COM ledger; no game code or data. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CPP_DI_LIMIT 4
static uint8_t memory[65536];
#define MEM32(a) (*(uint32_t*)(memory+(a)))
static uint32_t g_esp,g_eax,cursor=64,stops,iunknowns;
static struct {uint32_t object,vtable,references,kind;} cpp_di_issued[CPP_DI_LIMIT];
static unsigned cpp_di_count;
static pthread_mutex_t cpp_device_lock=PTHREAD_MUTEX_INITIALIZER;
static int process_access(uint32_t va,uint32_t size,uint32_t p){(void)p;return va>=16&&(uint64_t)va+size<=sizeof memory;}
static uint32_t galloc(uint32_t n){uint32_t a=cursor;cursor+=(n+31)&~31u;return a;}
#include <setjmp.h>
static jmp_buf stop;
static void lock_stop_at(uint32_t r,uint32_t t){(void)r;(void)t;stops++;longjmp(stop,1);}
static void cpp_device_stop(uint32_t s){pthread_mutex_unlock(&cpp_device_lock);lock_stop_at(9,s);}
static int cpp_di_owner(uint32_t o){for(unsigned i=0;i<cpp_di_count;i++)if(cpp_di_issued[i].object==o)return (int)i;return -1;}
static uint32_t cpp_di_issue(unsigned kind){uint32_t vt=galloc(20),o=galloc(4);for(unsigned i=0;i<5;i++)MEM32(vt+4*i)=0xfd100000u+kind*0x10000u+4*i;MEM32(o)=vt;cpp_di_issued[cpp_di_count].object=o;cpp_di_issued[cpp_di_count].vtable=vt;cpp_di_issued[cpp_di_count].references=1;cpp_di_issued[cpp_di_count++].kind=kind;return o;}
static void cpp_di_return(uint32_t ret,uint32_t token,unsigned arity,uint32_t result){(void)token;MEM32(g_esp-4)=ret;g_eax=result;g_esp+=4*arity;}
static void cpp_di_iunknown(uint32_t site,uint32_t ret,uint32_t token){(void)site;(void)ret;(void)token;iunknowns++;}
#include "../../runtime/guest/d3dx_buffer_fixture.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
#define STOPS(x) do{uint32_t before=stops;if(!setjmp(stop)){x;fprintf(stderr,"no stop line %d\n",__LINE__);return 1;}CHECK(stops==before+1);}while(0)
int main(void){
 const uint32_t out=0x8000;
 CHECK(!cpp_d3dx_buffer_create(0x188,out,0x77));uint32_t object=MEM32(out);CHECK(object);
 g_esp=0x9000;MEM32(g_esp)=object;CHECK(cpp_d3dx_buffer_call(0x100,0x102,0xfd1f000cu));CHECK(g_eax==cpp_d3dx_buffer_storage[0]&&g_eax&&g_esp==0x9004&&MEM32(0x8ffc)==0x102);
 g_esp=0x9000;CHECK(cpp_d3dx_buffer_call(0x100,0x102,0xfd1f0010u));CHECK(g_eax==0x188&&g_esp==0x9004);
 g_esp=0x9000;CHECK(cpp_d3dx_buffer_call(0x100,0x102,0xfd1f0008u));CHECK(iunknowns==1);
 CHECK(!cpp_d3dx_buffer_call(0x100,0x102,0xfd1a0000u));
 STOPS(cpp_d3dx_buffer_create(0,out,0x77));
 STOPS(cpp_d3dx_buffer_create(1048577,out,0x77));
 STOPS(cpp_d3dx_buffer_create(16,0,0x77));
 g_esp=0x9000;STOPS(cpp_d3dx_buffer_call(0x100,0x103,0xfd1f000cu));
 g_esp=0x9000;STOPS(cpp_d3dx_buffer_call(0x100,0x102,0xfd1f0014u));
 g_esp=0x9000;STOPS(cpp_d3dx_buffer_call(0x100,0x102,0xfd1f000du));
 MEM32(0x9000)=0x4444;g_esp=0x9000;STOPS(cpp_d3dx_buffer_call(0x100,0x102,0xfd1f000cu));
 MEM32(0x9000)=object;cpp_di_issued[0].references=0;g_esp=0x9000;STOPS(cpp_d3dx_buffer_call(0x100,0x102,0xfd1f000cu));
 cpp_di_issued[0].references=1;cpp_di_issued[0].kind=10;g_esp=0x9000;STOPS(cpp_d3dx_buffer_call(0x100,0x102,0xfd1f000cu));
 cpp_di_count=CPP_DI_LIMIT;STOPS(cpp_d3dx_buffer_create(16,out,0x77));
 puts("d3dx buffer guards passed");return 0;
}

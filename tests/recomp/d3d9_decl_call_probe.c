/* Standalone vertex declaration guards with a minimal COM ledger; no game data. */
#include <pthread.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CPP_DI_LIMIT 4
static uint8_t memory[65536];
#define MEM32(a) (*(uint32_t*)(memory+(a)))
#define XBOX_PTR(a) (memory+(a))
static uint32_t g_esp,g_eax,cursor=64,stops,iunknowns;
static int cpp_device_parent=0;
static struct {uint32_t object,vtable,references,kind;} cpp_di_issued[CPP_DI_LIMIT];
static unsigned cpp_di_count;
static pthread_mutex_t cpp_device_lock=PTHREAD_MUTEX_INITIALIZER;
static jmp_buf stop;
static int process_access(uint32_t va,uint32_t size,uint32_t p){(void)p;return va>=16&&(uint64_t)va+size<=sizeof memory;}
static uint32_t galloc(uint32_t n){uint32_t a=cursor;cursor+=(n+31)&~31u;return a;}
static void lock_stop_at(uint32_t r,uint32_t t){(void)r;(void)t;stops++;longjmp(stop,1);}
static void cpp_device_stop(uint32_t s){pthread_mutex_unlock(&cpp_device_lock);lock_stop_at(9,s);}
static int cpp_di_owner(uint32_t o){for(unsigned i=0;i<cpp_di_count;i++)if(cpp_di_issued[i].object==o)return (int)i;return -1;}
static uint32_t window_host_request(unsigned op,uint32_t w,uint32_t h,const char *t){(void)op;(void)w;(void)h;(void)t;return 1;}
static uint32_t cpp_di_issue(unsigned kind){unsigned slots=kind==8?119:5;uint32_t vt=galloc(4*slots),o=galloc(4);for(unsigned i=0;i<slots;i++)MEM32(vt+4*i)=0xfd100000u+kind*0x10000u+4*i;MEM32(o)=vt;cpp_di_issued[cpp_di_count].object=o;cpp_di_issued[cpp_di_count].vtable=vt;cpp_di_issued[cpp_di_count].references=1;cpp_di_issued[cpp_di_count++].kind=kind;return o;}
static void cpp_di_return(uint32_t ret,uint32_t token,unsigned arity,uint32_t result){(void)token;MEM32(g_esp-4)=ret;g_eax=result;g_esp+=4*arity;}
static void cpp_di_iunknown(uint32_t site,uint32_t ret,uint32_t token){(void)site;(void)ret;(void)token;iunknowns++;}
#include "../../runtime/guest/d3d9_decl_fixture.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
#define STOPS(x) do{uint32_t before=stops;if(!setjmp(stop)){x;fprintf(stderr,"no stop line %d\n",__LINE__);return 1;}CHECK(stops==before+1);}while(0)
static uint32_t device;
static void put(uint32_t a,unsigned n,const uint32_t *w){memcpy(memory+a,w,n*8u);}
static void call(uint32_t elements,uint32_t out){g_esp=0x9000;MEM32(g_esp)=device;MEM32(g_esp+4)=elements;MEM32(g_esp+8)=out;cpp_d3d9_decl_call(0x100,0x102,0xfd180158u);}
int main(void){
 device=cpp_di_issue(8);const uint32_t list=0x7000,out=0x8000;
 static const uint32_t good[]={0,0x00000002u,12u<<16,0x00030002u,1,0x00050001u,255,17};
 put(list,4,good);call(list,out);CHECK(!g_eax&&g_esp==0x900c);uint32_t object=MEM32(out);CHECK(object&&cpp_di_issued[0].references==2);
 CHECK(cpp_di_issued[1].kind==16&&cpp_decl_parent[1]==0);
 uint32_t bad[8];
 #define BAD(index,value) do{memcpy(bad,good,sizeof bad);bad[index]=(value);put(list,4,bad);STOPS(call(list,out));}while(0)
 BAD(6,256u);BAD(7,16);BAD(1,17);BAD(1,0x00000702u);BAD(1,0x000e0002u);BAD(1,0x10000002u);BAD(0,16);BAD(3,0x00000002u);
 STOPS(call(0,out));put(list,4,good);STOPS(call(list,0));
 static const uint32_t only_end[]={255,17};put(list,1,only_end);STOPS(call(list,out));
 static uint32_t filler[2*66];for(unsigned i=0;i<65;i++){filler[2*i]=0;filler[2*i+1]=2u|(((i%14u))<<16)|((i%16u)<<24);}
 put(list,65,filler);STOPS(call(list,out));
 cpp_di_count=2;put(list,4,good);
 g_esp=0x9000;MEM32(g_esp)=object;STOPS(cpp_d3d9_decl_call(0x100,0x102,0xfd20000cu));
 g_esp=0x9000;MEM32(g_esp)=object;STOPS(cpp_d3d9_decl_call(0x100,0x103,0xfd200004u));
 g_esp=0x9000;MEM32(g_esp)=object;CHECK(cpp_d3d9_decl_call(0x100,0x102,0xfd200004u));CHECK(iunknowns==1);
 g_esp=0x9000;MEM32(g_esp)=object;CHECK(cpp_d3d9_decl_call(0x100,0x102,0xfd200008u));CHECK(iunknowns==2&&cpp_di_issued[0].references==1);
 CHECK(!cpp_d3d9_decl_call(0x100,0x102,0xfd1a0000u));
 puts("declaration guards passed");return 0;
}

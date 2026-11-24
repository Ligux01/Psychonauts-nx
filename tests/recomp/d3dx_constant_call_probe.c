/* Standalone ID3DXConstantTable guards with a minimal COM ledger; authored shaders only. */
#include <pthread.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ctab_shaders.h"
#define CPP_DI_LIMIT 8
static uint8_t memory[1<<18];
#define MEM32(a) (*(uint32_t*)(memory+(a)))
#define MEM8(a) (*(uint8_t*)(memory+(a)))
#define XBOX_PTR(a) (memory+(a))
static uint32_t g_esp,g_eax,cursor=64,stops,iunknowns;
static struct {uint32_t object,vtable,references,kind;} cpp_di_issued[CPP_DI_LIMIT];
static unsigned cpp_di_count;
static pthread_mutex_t cpp_device_lock=PTHREAD_MUTEX_INITIALIZER;
static jmp_buf stop;
static int process_access(uint32_t va,uint32_t size,uint32_t p){(void)p;return va>=16&&(uint64_t)va+size<=sizeof memory;}
static uint32_t galloc(uint32_t n){uint32_t a=cursor;cursor+=(n+31)&~31u;return a;}
static void lock_stop_at(uint32_t r,uint32_t t){(void)r;(void)t;stops++;longjmp(stop,1);}
static void cpp_device_stop(uint32_t s){pthread_mutex_unlock(&cpp_device_lock);lock_stop_at(9,s);}
static int cpp_di_owner(uint32_t o){for(unsigned i=0;i<cpp_di_count;i++)if(cpp_di_issued[i].object==o)return (int)i;return -1;}
static uint32_t cpp_di_issue(unsigned kind){uint32_t vt=galloc(4*27),o=galloc(4);for(unsigned i=0;i<27;i++)MEM32(vt+4*i)=0xfd100000u+kind*0x10000u+4*i;MEM32(o)=vt;cpp_di_issued[cpp_di_count].object=o;cpp_di_issued[cpp_di_count].vtable=vt;cpp_di_issued[cpp_di_count].references=1;cpp_di_issued[cpp_di_count++].kind=kind;return o;}
static void cpp_di_return(uint32_t ret,uint32_t token,unsigned arity,uint32_t result){(void)token;MEM32(g_esp-4)=ret;g_eax=result;g_esp+=4*arity;}
static void cpp_di_iunknown(uint32_t site,uint32_t ret,uint32_t token){(void)site;(void)ret;(void)token;iunknowns++;}
static uint32_t cpp_shader_operands(uint32_t version,uint32_t token){(void)version;return (token>>24)&15u;}
#include "../../runtime/guest/d3dx_constant_table_fixture.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
#define STOPS(x) do{uint32_t before=stops;if(!setjmp(stop)){x;fprintf(stderr,"no stop line %d\n",__LINE__);return 1;}CHECK(stops==before+1);}while(0)
static void put(uint32_t a,const uint32_t *w,size_t bytes){memcpy(memory+a,w,bytes);}
int main(void){
 const uint32_t code=0x10000,out=0x8000,desc=0x8100;
 put(code,plain,sizeof plain);MEM32(out)=0x1234;CHECK(cpp_d3dx_constant_table_create(code,out,7)==0x88760b59u&&MEM32(out)==0);
 put(code,good,sizeof good);CHECK(!cpp_d3dx_constant_table_create(code,out,7));uint32_t object=MEM32(out);CHECK(object);
 memset(memory+code,0,sizeof good); /* the table must be a private copy */
 g_esp=0x9000;MEM32(g_esp)=object;MEM32(g_esp+4)=desc;CHECK(cpp_d3dx_constant_call(0x100,0x102,0xfd230014u));
 CHECK(!g_eax&&g_esp==0x9008&&MEM32(desc+4)==0xfffe0200u&&MEM32(desc+8)==2);CHECK(!strcmp((const char*)XBOX_PTR(MEM32(desc)),"authored"));
 uint32_t handles[3];
 for(uint32_t i=0;i<3;i++){g_esp=0x9000;MEM32(g_esp)=object;MEM32(g_esp+4)=0;MEM32(g_esp+8)=i;CHECK(cpp_d3dx_constant_call(0x100,0x102,0xfd230020u));handles[i]=g_eax;CHECK(g_esp==0x900c);}
 CHECK(handles[0]&&handles[1]&&handles[0]!=handles[1]&&!handles[2]);
 g_esp=0x9000;MEM32(g_esp)=object;CHECK(cpp_d3dx_constant_call(0x100,0x102,0xfd230008u));CHECK(iunknowns==1);
 g_esp=0x9000;MEM32(g_esp)=object;MEM32(g_esp+4)=handles[0];MEM32(g_esp+8)=0;STOPS(cpp_d3dx_constant_call(0x100,0x102,0xfd230020u));
 g_esp=0x9000;MEM32(g_esp)=object;STOPS(cpp_d3dx_constant_call(0x100,0x102,0xfd230024u));
 g_esp=0x9000;MEM32(g_esp)=object;STOPS(cpp_d3dx_constant_call(0x100,0x103,0xfd230014u));
 CHECK(!cpp_d3dx_constant_call(0x100,0x102,0xfd1a0000u));
 put(code,bad_table,sizeof bad_table);STOPS(cpp_d3dx_constant_table_create(code,out,7));
 uint32_t wrong[]={0xfffe0300u,0xffffu};put(code,wrong,sizeof wrong);STOPS(cpp_d3dx_constant_table_create(code,out,7));
 uint32_t open[]={0xfffe0200u,0x0200001fu};memset(memory+code,0,1<<16);put(code,open,sizeof open);STOPS(cpp_d3dx_constant_table_create(code,out,7));
 put(code,good,sizeof good);STOPS(cpp_d3dx_constant_table_create(code,0,7));
 memset(memory+code,0,1<<16);put(code,empty,sizeof empty);CHECK(!cpp_d3dx_constant_table_create(code,out,7));object=MEM32(out);CHECK(object);
 g_esp=0x9000;MEM32(g_esp)=object;MEM32(g_esp+4)=desc;CHECK(cpp_d3dx_constant_call(0x100,0x102,0xfd230014u));CHECK(!g_eax&&MEM32(desc+8)==0&&MEM32(desc+4)==0xfffe0200u);
 g_esp=0x9000;MEM32(g_esp)=object;MEM32(g_esp+4)=0;MEM32(g_esp+8)=0;CHECK(cpp_d3dx_constant_call(0x100,0x102,0xfd230020u));CHECK(!g_eax);
 puts("constant table guards passed");return 0;
}

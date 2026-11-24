#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#ifdef TEST_DYNAMIC_TEX
#define TEST_DYNAMIC_SIZE 64736u
#define TEST_DYNAMIC_FVF 0x100u
#elif defined(TEST_DYNAMIC_NORMAL)
#define TEST_DYNAMIC_SIZE 194208u
#define TEST_DYNAMIC_FVF 0x12u
#else
#define TEST_DYNAMIC_SIZE 393216u
#define TEST_DYNAMIC_FVF 0x142u
#endif
#undef SH2_D3D9_DEVICE
#undef SH2_D3D9_TEXTURES
static unsigned char arena[0x800000];
#define XBOX_PTR(a) (arena+(uint32_t)(a))
#define MEM32(a) (*(uint32_t*)XBOX_PTR(a))
#define MEM8(a) (*XBOX_PTR(a))
#define PROCESS_IMAGE_BASE 0x400000u
#define CPP_SERVICE_CAPACITY 256
#define CPP_DINPUT_CALLS {0x402a35u,5,4,0}
static _Thread_local uint32_t g_esp=0x10000,g_eax,g_fs_base=0x50000,process_crt_target=0xfe000100;
static uint32_t cpp_services[CPP_SERVICE_CAPACITY][8],cpp_service_count,cpp_window_wire[56];
static uint32_t heap=0x100000,stopped,target;
static jmp_buf stop_env;
static int process_access(uint32_t a,uint32_t n,unsigned flags){(void)flags;return a&&(uint64_t)a+n<=sizeof arena;}
static uint32_t galloc(uint32_t n){uint32_t p=heap;heap+=(n+31)&~31u;if(heap>sizeof arena)exit(98);memset(XBOX_PTR(p),0,n);return p;}
static void lock_stop_at(uint32_t why,uint32_t where){stopped=why;target=where;longjmp(stop_env,1);}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"device assertion line %d\n",__LINE__);return 91;}}while(0)
static uint32_t backend_live,backend_calls,backend_fail,query_live,texture_live;
static uint32_t window_host_request(unsigned op,uint32_t w,uint32_t h,const char*t){
 (void)t;++backend_calls;
 if(op==6&&!backend_fail&&!backend_live&&w==640&&h==480)return backend_live=1;
 if(op==10&&backend_live)return 2;
 if(op==8&&backend_live&&!query_live)return query_live=17;
 if(op==9&&backend_live&&w==query_live&&query_live){query_live=0;return 1;}
 if(op==11&&backend_live&&!texture_live&&w==640&&h==480)return texture_live=23;
#ifdef TEST_MANAGED_TEXTURE
 if(op==14&&backend_live&&w==texture_live&&h==0x37)return 1;
 if(op==15&&backend_live&&!texture_live&&w==1&&h==1)return texture_live=30;
 if(op==17&&backend_live&&!texture_live&&w==64&&h==64)return texture_live=31;
 if(op==16&&backend_live&&w==texture_live&&h==0x80402010u)return 1;
 if(op==13&&backend_live&&!texture_live&&w==1&&h==1)return texture_live=29;
#endif
#ifdef TEST_DYNAMIC_BUFFER
 if(op==21&&backend_live&&!texture_live&&w==TEST_DYNAMIC_SIZE&&h==2)return texture_live=34;
#endif
#ifdef TEST_INDEX_BUFFER
 if(op==21&&backend_live&&!texture_live&&w==26208&&h==1)return texture_live=33;
#endif
 if(op==12&&backend_live&&w==texture_live&&texture_live){texture_live=0;return 1;}
 if(op==7&&backend_live){backend_live=0;return 1;}return 0;
}

#ifdef TEST_MANAGED_ARGB
static uint32_t window_host_upload(uint32_t handle,uint32_t level,const void *data,size_t bytes){
 return handle==texture_live&&level==5&&bytes==4&&((const unsigned char*)data)[0]==1&&((const unsigned char*)data)[3]==4;
}
#endif

#if defined(TEST_INDEX_BUFFER)||defined(TEST_DYNAMIC_BUFFER)
static uint32_t window_host_buffer_upload(uint32_t h,uint32_t offset,const void*data,size_t bytes){
 if(h!=texture_live||offset||bytes!=
#ifdef TEST_DYNAMIC_BUFFER
 TEST_DYNAMIC_SIZE
#else
 26208
#endif
 )return 0;
 for(unsigned i=0;i<bytes;i++)if(((const unsigned char*)data)[i]!=(unsigned char)(i*7))return 0;
 return 1;
}
#endif
#include "../../runtime/guest/dinput_fixture.h"
static _Thread_local uint16_t g_fp_control_word=0x127f;static _Thread_local int g_fp_top=3;static _Thread_local double g_fp_stack[8]={1,2,3,4,5,6,7,8};
#include "../../runtime/guest/d3d9_device_fixture.h"
#if defined(TEST_INDEX_BUFFER)||defined(TEST_DYNAMIC_BUFFER)
#include "../../runtime/guest/d3d9_buffer_fixture.h"
#endif
#ifdef TEST_TEXTURE
#include "../../runtime/guest/d3d9_texture_fixture.h"
#endif
static const uint32_t params[14]={640,480,21,0,0,0,2,0,0,1,75,0,60,0};
static void setup(uint32_t a,uint32_t flags,uint32_t adapter){
 g_esp=0x10000;uint32_t args[]={a,adapter,1,0x10001,flags,0x24000,0x25000};memcpy(XBOX_PTR(g_esp),args,sizeof args);memcpy(XBOX_PTR(0x24000),params,56);MEM32(0x25000)=0x12345678;
}
static uint32_t thread_object;
static void* refs_thread(void *arg){
 uint32_t sp=0x30000+(uint32_t)(uintptr_t)arg*0x100;MEM32(sp)=thread_object;
 for(unsigned k=0;k<40;k++){
  g_esp=sp;if(!cpp_d3d9_device_call(0x1230,0x1232,0xfd180004))return (void*)1;
  g_esp=sp;if(!cpp_d3d9_device_call(0x1230,0x1232,0xfd180008))return (void*)1;
 }
 return NULL;
}
int main(void){
 uint32_t parent=cpp_di_issue(7);double before[8];memcpy(before,g_fp_stack,sizeof before);
#ifdef TEST_CAPS_MISMATCH
 setup(parent,0x46,0);uint32_t saved_heap=heap;stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x67bd50,0x67bd52,0xfd170040);
 CHECK(stopped==9&&backend_calls==0&&heap==saved_heap&&MEM32(0x25000)==0x12345678&&!memcmp(XBOX_PTR(0x24000),params,56));puts("caps-consistency guard passed");return 0;
#endif
 for(int i=0;i<3;i++){setup(parent,i==1?0:i==2?0x66:0x46,i==0?0xffffffff:0);CHECK(cpp_d3d9_device_call(0x67bd50,0x67bd52,0xfd170040));CHECK(g_eax==0x8876086cu&&MEM32(0x25000)==0&&backend_calls==0&&!memcmp(XBOX_PTR(0x24000),params,56)&&cpp_di_count==1);}
 setup(parent,0x46,0);backend_fail=1;uint32_t oldheap=heap;stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x67bd50,0x67bd52,0xfd170040);CHECK(stopped==9&&MEM32(0x25000)==0x12345678&&heap==oldheap&&cpp_di_count==1);backend_fail=0;
 setup(parent,0x46,0);MEM32(g_esp+24)=0;unsigned calls=backend_calls;stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x67bd50,0x67bd52,0xfd170040);CHECK(stopped==9&&backend_calls==calls);
 setup(parent,0x46,0);CHECK(cpp_d3d9_device_call(0x67bd50,0x67bd52,0xfd170040));uint32_t obj=MEM32(0x25000);CHECK(obj&&backend_live&&g_eax==0&&g_esp==0x1001c&&MEM32(0x2400c)==1&&cpp_di_issued[0].references==2&&cpp_di_issued[1].kind==8&&MEM32(cpp_di_issued[1].vtable+118*4)==0xfd1801d8u);

#ifdef TEST_DYNAMIC_BUFFER
 uint32_t da[]={obj,TEST_DYNAMIC_SIZE,0x208,TEST_DYNAMIC_FVF,0,0x28000,0};g_esp=0x10000;memcpy(XBOX_PTR(g_esp),da,sizeof da);CHECK(cpp_d3d9_buffer_call(0x683583,0x683585,0xfd180068));uint32_t dynamic_buffer=MEM32(0x28000);CHECK(!g_eax&&dynamic_buffer&&g_esp==0x1001c&&cpp_di_issued[2].kind==13&&cpp_di_issued[1].references==2);
 g_esp=0x10000;MEM32(g_esp)=dynamic_buffer;MEM32(g_esp+4)=0x29000;CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1d0034));const uint32_t ddesc[]={100,6,0x208,0,TEST_DYNAMIC_SIZE,TEST_DYNAMIC_FVF};CHECK(!g_eax&&g_esp==0x10008&&!memcmp(XBOX_PTR(0x29000),ddesc,24));
 uint32_t dl[]={dynamic_buffer,0,0,0x28004,0};g_esp=0x10000;memcpy(XBOX_PTR(g_esp),dl,sizeof dl);CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1d002c));CHECK(!g_eax&&g_esp==0x10014);for(unsigned i=0;i<TEST_DYNAMIC_SIZE;i++)MEM8(MEM32(0x28004)+i)=(unsigned char)(i*7);
 g_esp=0x10000;MEM32(g_esp)=dynamic_buffer;CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1d0030));CHECK(!g_eax&&g_esp==0x10004);
 g_esp=0x10000;MEM32(g_esp)=dynamic_buffer;CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1d0008));CHECK(!g_eax&&!texture_live&&cpp_di_issued[1].references==1);
 CHECK(g_fp_control_word==0x127f&&g_fp_top==3&&!memcmp(before,g_fp_stack,sizeof before));
#endif

#ifdef TEST_INDEX_BUFFER
 uint32_t ia[]={obj,0,8,101,1,0x28000,0};g_esp=0x10000;memcpy(XBOX_PTR(g_esp),ia,sizeof ia);MEM32(0x28000)=0x12345678;unsigned ib_calls=backend_calls;CHECK(cpp_d3d9_buffer_call(0x682dc2,0x682dc4,0xfd18006c));CHECK(g_eax==0x8876086cu&&!MEM32(0x28000)&&backend_calls==ib_calls);
 ia[1]=26208;g_esp=0x10000;memcpy(XBOX_PTR(g_esp),ia,sizeof ia);
 CHECK(cpp_d3d9_buffer_call(0x682dc2,0x682dc4,0xfd18006c));uint32_t ib=MEM32(0x28000);CHECK(!g_eax&&ib&&g_esp==0x1001c&&cpp_di_issued[2].kind==14&&cpp_di_issued[1].references==2);
 g_esp=0x10000;MEM32(g_esp)=ib;MEM32(g_esp+4)=0x29000;memset(XBOX_PTR(0x29000),0xa5,24);CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e0034));const uint32_t idesc[]={101,7,8,1,26208};CHECK(!g_eax&&g_esp==0x10008&&!memcmp(XBOX_PTR(0x29000),idesc,20)&&MEM32(0x29014)==0xa5a5a5a5);
 uint32_t la[]={ib,0,0,0x28004,0};g_esp=0x10000;memcpy(XBOX_PTR(g_esp),la,sizeof la);CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e002c));CHECK(!g_eax&&g_esp==0x10014);uint32_t storage=MEM32(0x28004);for(unsigned i=0;i<26208;i++)MEM8(storage+i)=(unsigned char)(i*7);
 g_esp=0x10000;MEM32(g_esp)=ib;CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e0030));CHECK(!g_eax&&g_esp==0x10004);
 g_esp=0x10000;MEM32(g_esp)=ib;stopped=0;if(!setjmp(stop_env))cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e0030);CHECK(stopped==9);
 g_esp=0x10000;MEM32(g_esp)=ib;MEM32(g_esp+4)=0x29000;MEM32(g_esp+8)=0x28008;memcpy(XBOX_PTR(0x29000),cpp_d3d9_index_iid,16);CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e0000));CHECK(!g_eax&&MEM32(0x28008)==ib&&g_esp==0x1000c);
 g_esp=0x10000;MEM32(g_esp)=ib;CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e0008));CHECK(g_eax==1);g_esp=0x10000;CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e0008));CHECK(!g_eax&&!texture_live&&cpp_di_issued[1].references==1);
 g_esp=0x10000;MEM32(g_esp)=ib;stopped=0;if(!setjmp(stop_env))cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e0004);CHECK(stopped==9);
 g_esp=0x10000;ia[0]=ib;memcpy(XBOX_PTR(g_esp),ia,sizeof ia);ib_calls=backend_calls;stopped=0;if(!setjmp(stop_env))cpp_d3d9_buffer_call(0x682dc2,0x682dc4,0xfd18006c);CHECK(stopped==9&&backend_calls==ib_calls);
 CHECK(g_fp_control_word==0x127f&&g_fp_top==3&&!memcmp(before,g_fp_stack,sizeof before));
#endif

#ifdef TEST_QUERY
 g_esp=0x10000;MEM32(g_esp)=obj;MEM32(g_esp+4)=9;MEM32(g_esp+8)=0x28000;MEM32(0x28000)=0x12345678;
 CHECK(cpp_d3d9_device_call(0x67d704,0x67d706,0xfd1801d8));uint32_t query=MEM32(0x28000);CHECK(g_eax==0&&query&&query_live==17&&g_esp==0x1000c&&cpp_di_issued[1].references==2);
 g_esp=0x10000;MEM32(g_esp)=obj;MEM32(g_esp+4)=0xffffffff;MEM32(g_esp+8)=0x28000;MEM32(0x28000)=0x12345678;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd1801d8));CHECK(g_eax==0x8876086a&&MEM32(0x28000)==0x12345678);
 g_esp=0x10000;MEM32(g_esp)=obj;MEM32(g_esp+4)=9;MEM32(g_esp+8)=0;unsigned count=cpp_di_count;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd1801d8));CHECK(!g_eax&&cpp_di_count==count);
 g_esp=0x10000;MEM32(g_esp)=query;MEM32(g_esp+4)=0x26000;MEM32(g_esp+8)=0x27000;memcpy(XBOX_PTR(0x26000),cpp_d3d9_query_iid,16);CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd190000));CHECK(g_eax==0&&MEM32(0x27000)==query);
 g_esp=0x10000;MEM32(g_esp+4)=0x26000;MEM32(g_esp+8)=0x27000;memcpy(XBOX_PTR(0x26000),cpp_di_unknown_iid,16);CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd190000));CHECK(g_eax==0&&MEM32(0x27000)==query);
 g_esp=0x10000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd190008));CHECK(g_eax==2);
 g_esp=0x10000;MEM32(g_esp+4)=1;unsigned previous_calls=backend_calls;stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x1230,0x1232,0xfd190018);CHECK(stopped==9&&backend_calls==previous_calls&&query_live==17);
 g_esp=0x10000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd190008));CHECK(g_eax==1);
 g_esp=0x10000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd190008));CHECK(g_eax==0&&!query_live&&backend_live&&cpp_di_issued[1].references==1);
 g_esp=0x10000;stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x1230,0x1232,0xfd190004);CHECK(stopped==9);
 CHECK(g_fp_control_word==0x127f&&g_fp_top==3&&!memcmp(before,g_fp_stack,sizeof before));
#endif

#ifdef TEST_TEXTURE
 uint32_t ta[]={obj,640,480,1,1,21,0,0x28000,0};
 for(unsigned k=0;k<3;k++){
  memcpy(XBOX_PTR(0x10000),ta,sizeof ta);g_esp=0x10000;MEM32(g_esp+(k==0?4:k==1?20:24))=k==2?2:0;MEM32(0x28000)=0x12345678;unsigned calls=backend_calls;
  CHECK(cpp_d3d9_texture_call(0x67be6a,0x67be6c,0xfd18005c));CHECK(g_eax==0x8876086c&&MEM32(0x28000)==0&&calls==backend_calls);
 }
 memcpy(XBOX_PTR(0x10000),ta,sizeof ta);g_esp=0x10000;MEM32(g_esp+28)=0;calls=backend_calls;stopped=0;if(!setjmp(stop_env))cpp_d3d9_texture_call(0x67be6a,0x67be6c,0xfd18005c);CHECK(stopped==9&&calls==backend_calls);
 memcpy(XBOX_PTR(0x10000),ta,sizeof ta);g_esp=0x10000;CHECK(cpp_d3d9_texture_call(0x67be6a,0x67be6c,0xfd18005c));uint32_t texture=MEM32(0x28000);CHECK(texture&&texture_live==23&&!g_eax&&g_esp==0x10024&&cpp_di_issued[1].references==2);
 g_esp=0x10000;MEM32(g_esp)=texture;MEM32(g_esp+4)=0x26000;MEM32(g_esp+8)=0x27000;memcpy(XBOX_PTR(0x26000),cpp_d3d9_texture_iid,16);CHECK(cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0000));CHECK(!g_eax&&MEM32(0x27000)==texture);
 g_esp=0x10000;CHECK(cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0008));CHECK(g_eax==1);
 g_esp=0x10000;stopped=0;calls=backend_calls;if(!setjmp(stop_env))cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0048);CHECK(stopped==9&&calls==backend_calls&&texture_live==23);
 g_esp=0x10000;CHECK(cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0008));CHECK(!g_eax&&!texture_live&&backend_live&&cpp_di_issued[1].references==1);
 g_esp=0x10000;stopped=0;if(!setjmp(stop_env))cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0004);CHECK(stopped==9);
#ifdef TEST_MANAGED_TEXTURE
 uint32_t ma[]={obj,1,1,1,0,50,1,0x28000,0};memcpy(XBOX_PTR(0x10000),ma,sizeof ma);g_esp=0x10000;
 CHECK(cpp_d3d9_texture_call(0x684785,0x684787,0xfd18005c));uint32_t mt=MEM32(0x28000);CHECK(mt&&texture_live==29&&!g_eax&&g_esp==0x10024);
 g_esp=0x10000;MEM32(g_esp)=mt;CHECK(cpp_d3d9_texture_call(0x685c52,0x685c54,0xfd1a0034));CHECK(g_eax==1&&g_esp==0x10004);
 g_esp=0x10000;MEM32(g_esp)=mt;MEM32(g_esp+4)=0;MEM32(g_esp+8)=0x29000;memset(XBOX_PTR(0x29000),0xa5,36);
 CHECK(cpp_d3d9_texture_call(0x6894ae,0x6894b0,0xfd1a0044));CHECK(!g_eax&&g_esp==0x1000c&&MEM32(0x29000)==50&&MEM32(0x29004)==1&&MEM32(0x2901c)==1&&MEM32(0x29020)==0xa5a5a5a5);
 g_esp=0x10000;MEM32(g_esp+4)=1;memset(XBOX_PTR(0x29000),0xa5,32);CHECK(cpp_d3d9_texture_call(0x6894ae,0x6894b0,0xfd1a0044));CHECK(g_eax==0x8876086cu&&MEM32(0x29000)==0xa5a5a5a5);
 int mn=cpp_di_owner(mt);CHECK(mn>=0&&cpp_texture_managed[mn]&&process_access(cpp_texture_storage[mn],4,3)&&cpp_di_issued[1].references==2);
 g_esp=0x10000;MEM32(g_esp)=mt;MEM32(g_esp+4)=0;MEM32(g_esp+8)=0x29000;MEM32(g_esp+12)=0;MEM32(g_esp+16)=0;
 CHECK(cpp_d3d9_texture_call(0x684f4d,0x684f4f,0xfd1a004c));CHECK(!g_eax&&g_esp==0x10014&&MEM32(0x29000)==4&&MEM32(0x29004)==cpp_texture_storage[mn]);
 MEM32(cpp_texture_storage[mn])=0xccbbaa37u;g_esp=0x10000;CHECK(cpp_d3d9_texture_call(0x685174,0x685176,0xfd1a0050));CHECK(!g_eax&&g_esp==0x10008&&!cpp_texture_locked[mn]&&MEM32(cpp_texture_storage[mn])==0xccbbaa37u);
 g_esp=0x10000;MEM32(g_esp)=mt;CHECK(cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0008));CHECK(!g_eax&&!texture_live&&cpp_di_issued[1].references==1);
 g_esp=0x10000;stopped=0;if(!setjmp(stop_env))cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0004);CHECK(stopped==9);
 CHECK(g_fp_control_word==0x127f&&g_fp_top==3&&!memcmp(before,g_fp_stack,sizeof before));
#endif

#ifdef TEST_MANAGED_ARGB
 uint32_t mip_args[]={obj,64,64,0,0,50,1,0x28000,0};memcpy(XBOX_PTR(0x10000),mip_args,sizeof mip_args);g_esp=0x10000;
 CHECK(cpp_d3d9_texture_call(0x684785,0x684787,0xfd18005c));uint32_t mip_object=MEM32(0x28000);CHECK(mip_object&&!g_eax&&texture_live==31);
 int mip_index=cpp_di_owner(mip_object);CHECK(cpp_texture_levels[mip_index]==7&&cpp_texture_pitches[mip_index][5]==4);
 g_esp=0x10000;MEM32(g_esp)=mip_object;CHECK(cpp_d3d9_texture_call(0x685c52,0x685c54,0xfd1a0034));CHECK(g_eax==7);
 g_esp=0x10000;MEM32(g_esp)=mip_object;MEM32(g_esp+4)=5;MEM32(g_esp+8)=0x29000;MEM32(g_esp+12)=0;MEM32(g_esp+16)=0;
 CHECK(cpp_d3d9_texture_call(0x684f4d,0x684f4f,0xfd1a004c));CHECK(!g_eax&&MEM32(0x29000)==4);
 MEM32(cpp_texture_buffers[mip_index][5])=0xbbaa0201u;MEM32(cpp_texture_buffers[mip_index][5]+4)=0xddcc0403u;
 g_esp=0x10000;CHECK(cpp_d3d9_texture_call(0x685174,0x685176,0xfd1a0050));CHECK(!g_eax&&!cpp_texture_locked[mip_index]);
 g_esp=0x10000;CHECK(cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0008));CHECK(!g_eax&&!texture_live);
#endif

#endif

#ifdef TEST_GAMMA
 uint32_t ga[]={obj,0,1,0x28000};memset(XBOX_PTR(0x28000),0xa5,1536);memcpy(XBOX_PTR(0x10000),ga,sizeof ga);g_esp=0x10000;g_eax=0x13579bdf;unsigned gamma_calls=backend_calls;
#ifdef TEST_GAMMA_CAPS
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x67d0d3,0x67d0d5,0xfd180054);CHECK(stopped==9&&g_eax==0x13579bdf&&g_esp==0x10000&&backend_calls==gamma_calls);puts("Gamma-cap-enabled path guarded; unit backend stub only");return 0;
#endif
 CHECK(cpp_d3d9_device_call(0x67d0d3,0x67d0d5,0xfd180054));CHECK(g_eax==0x13579bdf&&g_esp==0x10010&&backend_calls==gamma_calls);for(unsigned n=0;n<1536;n++)CHECK(MEM8(0x28000+n)==0xa5);
 for(unsigned k=0;k<3;k++){
  memcpy(XBOX_PTR(0x10000),ga,sizeof ga);g_esp=0x10000;MEM32(g_esp+(k==0?4:k==1?8:12))=k==2?0:2;g_eax=0x13579bdf;stopped=0;
  if(!setjmp(stop_env))cpp_d3d9_device_call(0x67d0d3,0x67d0d5,0xfd180054);CHECK(stopped==9&&g_eax==0x13579bdf&&g_esp==0x10000&&backend_calls==gamma_calls);
 }
 g_esp=0x10000;MEM32(g_esp)=obj;MEM32(g_esp+4)=0x28000;CHECK(cpp_d3d9_device_call(0x67dda9,0x67ddab,0xfd18001c));static const uint32_t expected_caps[76]={CPP_D3D9_CAPS_WORDS};CHECK(!g_eax&&g_esp==0x10008&&!memcmp(XBOX_PTR(0x28000),expected_caps,304)&&backend_calls==gamma_calls);
 g_esp=0x10000;MEM32(g_esp)=obj;MEM32(g_esp+4)=0;stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x67dda9,0x67ddab,0xfd18001c);CHECK(stopped==9&&backend_calls==gamma_calls);
 CHECK(g_fp_control_word==0x127f&&g_fp_top==3&&!memcmp(before,g_fp_stack,sizeof before));
#endif
 thread_object=obj;pthread_t threads[2];void *results[2];
 for(uintptr_t k=0;k<2;k++)CHECK(!pthread_create(&threads[k],NULL,refs_thread,(void*)k));
 for(int k=0;k<2;k++)CHECK(!pthread_join(threads[k],&results[k])&&!results[k]);
 CHECK(cpp_di_issued[1].references==1&&backend_live);
 CHECK(g_fp_control_word==0x127f&&g_fp_top==3&&!memcmp(before,g_fp_stack,sizeof before));
 g_esp=0x10000;MEM32(g_esp)=obj;MEM32(g_esp+4)=0x26000;MEM32(g_esp+8)=0x27000;memcpy(XBOX_PTR(0x26000),cpp_d3d9_device_iid,16);CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180000));CHECK(g_eax==0&&MEM32(0x27000)==obj);
 g_esp=0x10000;MEM32(g_esp)=obj;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180008));CHECK(g_eax==1&&backend_live);
 memcpy(XBOX_PTR(0x26000),cpp_di_unknown_iid,16);g_esp=0x10000;MEM32(g_esp+4)=0x26000;MEM32(g_esp+8)=0x27000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180000));CHECK(g_eax==0&&MEM32(0x27000)==obj);g_esp=0x10000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180008));CHECK(g_eax==1);
 memset(XBOX_PTR(0x26000),0xa5,16);g_esp=0x10000;MEM32(g_esp+4)=0x26000;MEM32(g_esp+8)=0x27000;stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x1230,0x1232,0xfd180000);CHECK(stopped==9);
 g_esp=0x10000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180004));CHECK(g_eax==2);
 g_esp=0x10000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180008));g_esp=0x10000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180008));CHECK(g_eax==0&&!backend_live&&cpp_di_issued[0].references==1);
 g_esp=0x10000;stopped=0;if(!setjmp(stop_env))cpp_d3d9_device_call(0x1230,0x1232,0xfd180004);CHECK(stopped==9);

#ifdef TEST_QUERY
 /* The query's strong reference must keep the GL context alive after the
  * caller releases its device, and trigger teardown on the final query release. */
 setup(parent,0x46,0);CHECK(cpp_d3d9_device_call(0x67bd50,0x67bd52,0xfd170040));uint32_t last_device=MEM32(0x25000);
 g_esp=0x10000;MEM32(g_esp)=last_device;MEM32(g_esp+4)=9;MEM32(g_esp+8)=0x28000;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd1801d8));uint32_t last_query=MEM32(0x28000);
 g_esp=0x10000;MEM32(g_esp)=last_device;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180008));CHECK(g_eax==1&&backend_live);
 g_esp=0x10000;MEM32(g_esp)=last_query;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd190008));CHECK(!g_eax&&!backend_live&&!query_live&&cpp_di_issued[0].references==1);
#endif

#ifdef TEST_TEXTURE
 setup(parent,0x46,0);CHECK(cpp_d3d9_device_call(0x67bd50,0x67bd52,0xfd170040));uint32_t ld=MEM32(0x25000);ta[0]=ld;memcpy(XBOX_PTR(0x10000),ta,sizeof ta);g_esp=0x10000;CHECK(cpp_d3d9_texture_call(0x67be6a,0x67be6c,0xfd18005c));uint32_t lt=MEM32(0x28000);
 g_esp=0x10000;MEM32(g_esp)=ld;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180008));CHECK(g_eax==1&&backend_live);
 g_esp=0x10000;MEM32(g_esp)=lt;CHECK(cpp_d3d9_texture_call(0x1230,0x1232,0xfd1a0008));CHECK(!g_eax&&!backend_live&&!texture_live&&cpp_di_issued[0].references==1);
 CHECK(g_fp_control_word==0x127f&&g_fp_top==3&&!memcmp(before,g_fp_stack,sizeof before));
#endif
#ifdef TEST_INDEX_BUFFER
 setup(parent,0x46,0);CHECK(cpp_d3d9_device_call(0x67bd50,0x67bd52,0xfd170040));uint32_t index_device=MEM32(0x25000);ia[0]=index_device;g_esp=0x10000;memcpy(XBOX_PTR(g_esp),ia,sizeof ia);CHECK(cpp_d3d9_buffer_call(0x682dc2,0x682dc4,0xfd18006c));uint32_t retained_index=MEM32(0x28000);
 g_esp=0x10000;MEM32(g_esp)=index_device;CHECK(cpp_d3d9_device_call(0x1230,0x1232,0xfd180008));CHECK(g_eax==1&&backend_live);
 g_esp=0x10000;MEM32(g_esp)=retained_index;CHECK(cpp_d3d9_buffer_call(0x1230,0x1232,0xfd1e0008));CHECK(!g_eax&&!backend_live&&!texture_live&&cpp_di_issued[0].references==1);
 CHECK(g_fp_control_word==0x127f&&g_fp_top==3&&!memcmp(before,g_fp_stack,sizeof before));
#endif
 puts("Device ABI/FPU/identity/negative/transaction/lifetime guards passed; unit backend stub only");return 0;
}

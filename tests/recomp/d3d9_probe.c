#define _GNU_SOURCE
#define main old_probe_main
#include "dinput_probe.c"
#undef main
#define PROCESS_TIB 0x50000u
#define CPP_IMPORT_DELETECRITICALSECTION 0xfe000da0u
#include "../../runtime/guest/d3d9_fixture.h"
#include "../../runtime/guest/d3d9_identifier_fixture.h"
int main(void){
 uint32_t a=cpp_d3d9_factory(32),b=cpp_d3d9_factory(31);CHECK(a&&b&&a!=b);CHECK(cpp_di_issued[0].kind==7);CHECK(cpp_d3d9_factory(0)==0&&cpp_d3d9_factory(33)==0&&cpp_di_count==2);
 memcpy(XBOX_PTR(0x20200),cpp_d3d9_iid,16);memcpy(XBOX_PTR(0x20220),cpp_di_unknown_iid,16);memset(XBOX_PTR(0x20240),0,16);
 CHECK(call(a,1,0,0)==2);CHECK(call(a,2,0,0)==1);CHECK(call(a,0,0x20200,0x21000)==0&&MEM32(0x21000)==a);CHECK(call(a,2,0,0)==1);CHECK(call(a,0,0x20220,0x21000)==0&&MEM32(0x21000)==a);CHECK(call(a,2,0,0)==1);MEM32(0x21000)=0x1234;CHECK(call(a,0,0x20240,0x21000)==0x80004002u&&MEM32(0x21000)==0);
 g_esp=0x10000;MEM32(g_esp)=a;MEM32(g_esp+4)=0;MEM32(g_esp+8)=0;MEM32(g_esp+12)=0x24000;CHECK(cpp_d3d9_identifier_call(0x67d3b0,0x67d3b2,0xfd170014));CHECK(!strcmp((char*)XBOX_PTR(0x24000),"psychonauts-nx-d3d9")&&MEM32(0x24000+1064)==0&&MEM32(0x24000+1096)==0);
 g_esp=0x10000;MEM32(g_esp+4)=0xffffffffu;memset(XBOX_PTR(0x24000),0xa5,1100);CHECK(cpp_d3d9_identifier_call(0x67d3b0,0x67d3b2,0xfd170014));CHECK(g_eax==0x8876086cu&&MEM32(0x24000)==0xa5a5a5a5);
 stopped=0;if(!setjmp(stop_env))cpp_di_iunknown(0x2000,0x2002,0xfd170014);CHECK(stopped==9);
 CHECK(call(a,2,0,0)==0);stopped=0;if(!setjmp(stop_env))call(a,1,0,0);CHECK(stopped==9);
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_factory(2);CHECK(stopped==8&&cpp_di_count==2);
 memset(XBOX_PTR(0x23000),0xa5,24);cpp_d3d9_initialize_cs(0x23000);CHECK(MEM32(0x23000)==0xffffffffu&&MEM32(0x23004)==0xffffffffu&&MEM32(0x23008)==0&&MEM32(0x23014)==0);
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_initialize_cs(0x23000);CHECK(stopped==8&&cpp_d3d9_cs_count==1);
 cpp_d3d9_cs_operation(0x23000,PROCESS_TIB,1);cpp_d3d9_cs_operation(0x23000,PROCESS_TIB,1);CHECK(cpp_d3d9_cs[0].depth==2);
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_cs_operation(0x23000,PROCESS_TIB+0x100,1);CHECK(stopped==8&&cpp_d3d9_cs[0].depth==2);
 cpp_d3d9_cs_operation(0x23000,PROCESS_TIB,0);cpp_d3d9_cs_operation(0x23000,PROCESS_TIB,0);CHECK(!cpp_d3d9_cs[0].owner&&!cpp_d3d9_cs[0].depth);
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_cs_operation(0x23000,PROCESS_TIB,0);CHECK(stopped==8);
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_cs_operation(0x23100,PROCESS_TIB,1);CHECK(stopped==8);
 cpp_d3d9_initialize_cs(0x23100);
 cpp_d3d9_cs_operation(0x23000,PROCESS_TIB,1);
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_delete_cs(0x23000);CHECK(stopped==8);
 cpp_d3d9_cs_operation(0x23000,PROCESS_TIB,0);
 cpp_d3d9_delete_cs(0x23000);
 for(unsigned i=0;i<6;i++)CHECK(MEM32(0x23000+4*i)==0);
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_delete_cs(0x23000);CHECK(stopped==8);
 cpp_d3d9_initialize_cs(0x23000);CHECK(cpp_d3d9_cs_count==2);
 cpp_d3d9_cs_operation(0x23100,PROCESS_TIB,1);
 cpp_d3d9_cs_operation(0x23100,PROCESS_TIB,0);
 cpp_d3d9_delete_cs(0x23100);
 cpp_d3d9_delete_cs(0x23000);
 puts("D3D9 issued identity/lifetime, SDK guards and critical-section initialization passed");return 0;
}

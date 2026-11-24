#define main previous_contract_main
#include "dinput_probe.c"
#undef main
#define MEM16(a) (*(uint16_t *)XBOX_PTR(a))
static uint32_t freed;
static void gfree(uint32_t a){freed=a;}
#define CPP_DXDIAG_CALLS {0x4069c7,2,3,4},{0x4069f4,2,4,4},{0x406a18,3,5,5},{0x406a46,3,8,6}
#include "../../runtime/guest/ole_fixture.h"
#include "../../runtime/guest/dxdiag_fixture.h"
static uint32_t dx(uint32_t obj,uint32_t site,unsigned slot,uint32_t a,uint32_t b){g_esp=0x10000;MEM32(g_esp)=obj;MEM32(g_esp+4)=a;MEM32(g_esp+8)=b;cpp_dxdiag_call(site,site+2,MEM32(MEM32(obj)+4*slot));return g_eax;}
static void wide_string(uint32_t a,const char *s){do{MEM16(a)=*s;a+=2;}while(*s++);}
int main(void){
 uint32_t p=cpp_di_issue(4);MEM32(0x20000)=16;MEM32(0x20004)=111;
 MEM32(0x21000)=0x12345678;CHECK(dx(p,0x4069f4,4,0x21000,0)==0x800401f0u && MEM32(0x21000)==0x12345678);
 CHECK(dx(p,0x4069c7,3,0x20000,0)==0);CHECK(dx(p,0x4069c7,3,0x20000,0)==0);
 MEM32(0x20004)=110;CHECK(dx(p,0x4069c7,3,0x20000,0)==0x80070057u);MEM32(0x20004)=111;MEM32(0x20000)=12;CHECK(dx(p,0x4069c7,3,0x20000,0)==0x80070057u);MEM32(0x20000)=16;
 MEM32(0x20008)=1;stopped=0;if(!setjmp(stop_env))dx(p,0x4069c7,3,0x20000,0);CHECK(stopped==9);MEM32(0x20008)=0;
 CHECK(dx(p,0x4069f4,4,0x21000,0)==0);uint32_t root=MEM32(0x21000);CHECK(dx(p,0x4069f4,4,0x21000,0)==0 && MEM32(0x21000)!=root);
 wide_string(0x22000,"DxDiag_SystemInfo");CHECK(dx(root,0x406a18,5,0x22000,0x21000)==0);uint32_t sys=MEM32(0x21000);
 wide_string(0x22000,"szDirectXVersionLetter");memset(XBOX_PTR(0x23000),0xa5,16);cpp_ole_variant_init(0x23000);CHECK(MEM32(0x23000)==0 && MEM32(0x2300c)==0);
 CHECK(dx(sys,0x406a46,8,0x22000,0x23000)==0);uint32_t bstr=MEM32(0x23008);CHECK(MEM16(0x23000)==8 && MEM32(bstr-4)==2 && MEM16(bstr)=='c' && MEM16(bstr+2)==0);
 CHECK(cpp_ole_variant_clear(0x23000)==0 && freed==bstr-4 && MEM16(0x23000)==0 && MEM32(0x23008)==bstr && cpp_ole_bstr_index(bstr)==-1);
 wide_string(0x22000,"unadmitted");MEM32(0x23000)=0;MEM32(0x23008)=0xa5a5a5a5;stopped=0;if(!setjmp(stop_env))dx(sys,0x406a46,8,0x22000,0x23000);CHECK(stopped==9 && MEM32(0x23008)==0xa5a5a5a5);
 CHECK(call(sys,2,0,0)==0);stopped=0;if(!setjmp(stop_env))dx(sys,0x406a46,8,0x22000,0x23000);CHECK(stopped==9);
 puts("DxDiag state/provenance and OLE ownership passed");return 0;
}

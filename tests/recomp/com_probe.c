#define main phase28_contract_main
#include "dinput_probe.c"
#undef main
#include "../../runtime/guest/com_fixture.h"
int main(void) {
    CHECK(phase28_contract_main()==0);
    CHECK(cpp_com_initialize(0x50000,2)==0);CHECK(cpp_com_initialize(0x50000,2)==1);
    CHECK(cpp_com_initialize(0x50000,0)==0x80010106u);cpp_com_uninitialize(0x50000);
    CHECK(cpp_com_initialize(0x50000,0)==0x80010106u);cpp_com_uninitialize(0x50000);
    CHECK(cpp_com_initialize(0x50000,0)==0);CHECK(cpp_com_initialize(0x50000,2)==0x80010106u);
    CHECK(cpp_com_initialize(0x50010,2)==0);cpp_com_uninitialize(0x50010);cpp_com_uninitialize(0x50000);cpp_com_uninitialize(0x50000);
    static const unsigned char clsid[16]={0x71,0x80,0x5b,0xa6,0xfe,0x3b,0x13,0x42,0x9a,0x5b,0x49,0x1d,0xa4,0x46,0x1c,0xa7};
    memcpy(XBOX_PTR(0x21000),clsid,16);memcpy(XBOX_PTR(0x21020),cpp_dxdiag_iid,16);
    g_esp=0x10000;MEM32(g_esp)=0x406980;MEM32(g_esp+4)=0x21000;MEM32(g_esp+8)=0;MEM32(g_esp+12)=1;MEM32(g_esp+16)=0x21020;MEM32(g_esp+20)=0x21100;MEM32(0x21100)=0x12345678;
    stopped=0;if(!setjmp(stop_env))cpp_com_activate(g_esp);
    CHECK(stopped==8 && MEM32(0x21100)==0x12345678);
    CHECK(cpp_com_initialize(g_fs_base,2)==0);CHECK(cpp_com_activate(g_esp)==0);
    uint32_t obj=MEM32(0x21100);CHECK(cpp_di_issued[1].kind==4 && cpp_di_issued[1].unknown==obj);
    CHECK(call(obj,1,0,0)==2);CHECK(call(obj,2,0,0)==1);
    CHECK(call(obj,0,0x20220,0x21100)==0 && MEM32(0x21100)==obj);CHECK(call(obj,2,0,0)==1);
    CHECK(call(obj,0,0x21020,0x21100)==0 && MEM32(0x21100)==obj);CHECK(call(obj,2,0,0)==1);
    CHECK(call(obj,2,0,0)==0);cpp_com_uninitialize(g_fs_base);
    for(unsigned i=0;i<16;i++)CHECK(cpp_com_initialize(0x51000+i*16,2)==0);
    stopped=0;if(!setjmp(stop_env))cpp_com_initialize(0x52000,2);CHECK(stopped==8);
    cpp_com_uninitialize(0x51000);CHECK(cpp_com_initialize(0x52000,2)==0);
    puts("COM apartments and issued DxDiag identity passed");return 0;
}

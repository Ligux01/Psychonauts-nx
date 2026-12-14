#define _GNU_SOURCE
#define main factory_probe_main
#include "dinput_probe.c"
#undef main
#define PROCESS_TIB 0x50000u
#include "../../runtime/guest/d3d9_fixture.h"
int main(void){
 uint32_t a=cpp_d3d9_factory(32);g_esp=0x10000;MEM32(g_esp)=a;MEM32(g_esp+4)=0;MEM32(g_esp+8)=1;MEM32(g_esp+12)=0x24000;
 memset(XBOX_PTR(0x24000),0xa5,304);CHECK(cpp_d3d9_caps_call(0x67d435,0x67d437,0xfd170038));CHECK(g_eax==0&&g_esp==0x10010);
 static const uint32_t expected[76]={CPP_D3D9_CAPS_WORDS};CHECK(!memcmp(XBOX_PTR(0x24000),expected,304));
 for(int invalid=0;invalid<4;invalid++){
  g_esp=0x10000;MEM32(g_esp)=invalid==0?0x22000:a;MEM32(g_esp+4)=invalid==1?1:0;MEM32(g_esp+8)=invalid==2?2:1;MEM32(g_esp+12)=invalid==3?0:0x24000;
  memset(XBOX_PTR(0x24000),0xa5,304);stopped=0;if(!setjmp(stop_env))cpp_d3d9_caps_call(0x67d435,0x67d437,0xfd170038);CHECK(stopped==9&&MEM32(0x24000)==0xa5a5a5a5&&g_esp==0x10000);
 }
 for(uint32_t ms=2;ms<=4;ms++)for(uint32_t win=0;win<=1;win++){
  g_esp=0x10000;MEM32(g_esp)=a;MEM32(g_esp+4)=0;MEM32(g_esp+8)=1;MEM32(g_esp+12)=21;MEM32(g_esp+16)=win;MEM32(g_esp+20)=ms;MEM32(g_esp+24)=0;
  CHECK(cpp_d3d9_caps_call(win?0x67d691:0x67d634,win?0x67d693:0x67d636,0xfd17002c));CHECK(g_eax==0x8876086au&&g_esp==0x1001c);
 }
 g_esp=0x10000;MEM32(g_esp)=a;MEM32(g_esp+4)=0;MEM32(g_esp+8)=22;
 CHECK(cpp_d3d9_caps_call(0x67c916,0x67c918,0xfd170018));CHECK(g_eax==1&&g_esp==0x1000c);
 /* Graphics Settings uses different call sites from startup. */
 g_esp = 0x10000;
 CHECK(cpp_d3d9_caps_call(0x6680b8,0x6680ba,0xfd170018));
 CHECK(g_eax == 1 && g_esp == 0x1000c);
 const uint32_t sites[]={0x67c96b,0x67ca41,0x67cb0c,0x668107};
 for(unsigned i=0;i<sizeof sites/sizeof sites[0];i++){
  g_esp=0x10000;MEM32(g_esp)=a;MEM32(g_esp+4)=0;MEM32(g_esp+8)=22;MEM32(g_esp+12)=0;MEM32(g_esp+16)=0x24000;
  CHECK(cpp_d3d9_caps_call(sites[i],sites[i]+2,0xfd17001c));CHECK(g_eax==0&&g_esp==0x10014&&MEM32(0x24000)==640&&MEM32(0x24004)==480&&MEM32(0x24008)==60&&MEM32(0x2400c)==22);
 }
 g_esp=0x10000;MEM32(g_esp+12)=1;memset(XBOX_PTR(0x24000),0xa5,16);stopped=0;
 if(!setjmp(stop_env))cpp_d3d9_caps_call(0x67c96b,0x67c96d,0xfd17001c);CHECK(stopped==9&&MEM32(0x24000)==0xa5a5a5a5&&g_esp==0x10000);
 MEM32(g_esp + 8) = 21;
 stopped = 0;
 if (!setjmp(stop_env)) cpp_d3d9_caps_call(0x6680b8,0x6680ba,0xfd170018);
 CHECK(stopped == 9 && g_esp == 0x10000);
 CHECK(call(a,2,0,0)==0);g_esp=0x10000;MEM32(g_esp)=a;MEM32(g_esp+4)=0;MEM32(g_esp+8)=1;MEM32(g_esp+12)=0x24000;
 stopped=0;if(!setjmp(stop_env))cpp_d3d9_caps_call(0x67d435,0x67d437,0xfd170038);CHECK(stopped==9);
 puts("D3D9 conservative caps, ABI, provenance, no MSAA passed");return 0;
}

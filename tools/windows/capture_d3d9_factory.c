#define COBJMACROS
#include <windows.h>
#include <d3d9.h>
#include <stddef.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char output[65536];static unsigned used;
static void str(const char*s){while(*s)output[used++]=*s++;}
static void hex(const char*k,unsigned v){static const char d[]="0123456789ABCDEF";str("\"");str(k);str("\":\"");for(int i=7;i>=0;i--)output[used++]=d[(v>>(4*i))&15];str("\",");}
static const GUID own={0x81bdcbca,0x64d4,0x426d,{0xae,0x8d,0xad,0x01,0x47,0xf4,0x27,0x5c}};
static const GUID unknown={0,0,0,{0xc0,0,0,0,0,0,0,0x46}},zero={0};
#ifdef DEVICE_REFERENCE
#ifdef QUERY_REFERENCE
#include "d3d9_query_reference.h"
#endif
#ifdef TEXTURE_REFERENCE
#include "d3d9_texture_reference.h"
#endif
#ifdef GAMMA_REFERENCE
#include "d3d9_gamma_reference.h"
#endif
#include "d3d9_device_reference.h"
#endif
void probe_entry(void){
 CRITICAL_SECTION cs;memset(&cs,0xa5,sizeof cs);InitializeCriticalSection(&cs);
 str("{");hex("cs_bytes",sizeof cs);hex("cs_debug_kind",cs.DebugInfo==0?0:cs.DebugInfo==(void*)-1?1:2);hex("cs_lock",cs.LockCount);hex("cs_recursion",cs.RecursionCount);hex("cs_owner",(unsigned)(ULONG_PTR)cs.OwningThread);hex("cs_semaphore",(unsigned)(ULONG_PTR)cs.LockSemaphore);hex("cs_spin",cs.SpinCount);DeleteCriticalSection(&cs);hex("pointer_bytes",sizeof(void*));IDirect3D9 *d=Direct3DCreate9(32);hex("sdk32_nonnull",d!=0);if(!d)ExitProcess(91);
 D3DADAPTER_IDENTIFIER9 id;memset(&id,0xa5,sizeof id);hex("identifier_size",sizeof id);hex("identifier_version_offset",offsetof(D3DADAPTER_IDENTIFIER9,DriverVersion));hex("identifier_guid_offset",offsetof(D3DADAPTER_IDENTIFIER9,DeviceIdentifier));hex("identifier_whql_offset",offsetof(D3DADAPTER_IDENTIFIER9,WHQLLevel));hex("identifier_success",IDirect3D9_GetAdapterIdentifier(d,0,0,&id));memset(&id,0xa5,sizeof id);hex("identifier_bad_adapter",IDirect3D9_GetAdapterIdentifier(d,0xffffffff,0,&id));unsigned unchanged=1;for(unsigned i=0;i<sizeof id;i++)if(((unsigned char*)&id)[i]!=0xa5)unchanged=0;hex("identifier_bad_unchanged",unchanged);
 #ifdef DEVICE_REFERENCE
 capture_device(d);
 #endif
 hex("caps_bytes",sizeof(D3DCAPS9));hex("present_bytes",sizeof(D3DPRESENT_PARAMETERS));hex("mode_bytes",sizeof(D3DDISPLAYMODE));
 hex("caps_vs_offset",offsetof(D3DCAPS9,VertexShaderVersion));hex("caps_ps_offset",offsetof(D3DCAPS9,PixelShaderVersion));hex("caps_stages_offset",offsetof(D3DCAPS9,MaxTextureBlendStages));hex("caps_textures_offset",offsetof(D3DCAPS9,MaxSimultaneousTextures));hex("caps_rt_offset",offsetof(D3DCAPS9,NumSimultaneousRTs));
 hex("present_window_offset",offsetof(D3DPRESENT_PARAMETERS,hDeviceWindow));hex("present_windowed_offset",offsetof(D3DPRESENT_PARAMETERS,Windowed));hex("present_interval_offset",offsetof(D3DPRESENT_PARAMETERS,PresentationInterval));
 hex("addref",IDirect3D9_AddRef(d));hex("release_extra",IDirect3D9_Release(d));void *p=0;
 hex("query_own",IDirect3D9_QueryInterface(d,&own,&p));hex("own_identity",p==d);if(p)IDirect3D9_Release((IDirect3D9*)p);
 p=0;hex("query_unknown",IDirect3D9_QueryInterface(d,&unknown,&p));hex("unknown_identity",p==d);if(p)IDirect3D9_Release((IDirect3D9*)p);
 p=(void*)0x12345678;hex("query_unsupported",IDirect3D9_QueryInterface(d,&zero,&p));hex("unsupported_null",p==0);hex("final_release",IDirect3D9_Release(d));
 unsigned versions[]={0,31,33};const char*keys[]={"sdk0_nonnull","sdk31_nonnull","sdk33_nonnull"};for(unsigned i=0;i<3;i++){d=Direct3DCreate9(versions[i]);hex(keys[i],d!=0);if(d)IDirect3D9_Release(d);}
 str("\"complete\":true}");DWORD wrote;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&wrote,0);ExitProcess(0);
}

#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <objbase.h>
#include <dinput.h>
#include <dxdiag.h>
void *memcpy(void *d,const void *s,size_t n){unsigned char *a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void *d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static const GUID di8={0xbf798030,0x483a,0x4da2,{0xaa,0x99,0x5d,0x64,0xed,0x36,0x97,0}};
static char output[4096];static unsigned used;
static void str(const char*s){while(*s)output[used++]=*s++;}
static void hex(const char *key,unsigned value){static const char digits[]="0123456789ABCDEF";str("\"");str(key);str("\":\"");for(int n=7;n>=0;n--)output[used++]=digits[(value>>(4*n))&15];str("\",");}
static int CALLBACK count_device(const DIDEVICEINSTANCEA *i,void *p){(void)i;(*(unsigned*)p)++;return DIENUM_CONTINUE;}
static DIOBJECTDATAFORMAT key_objects[256],mouse_objects[7];
static const void *rebase(HMODULE m,const void *p){unsigned a=(unsigned)p;return a>=0x400000&&a<0xc00000?(const unsigned char*)m+a-0x400000:p;}
static DIDATAFORMAT format(HMODULE m,unsigned rva,DIOBJECTDATAFORMAT *objects){DIDATAFORMAT f=*(DIDATAFORMAT*)((unsigned char*)m+rva);const DIOBJECTDATAFORMAT *src=rebase(m,f.rgodf);if(f.dwSize!=24||f.dwObjSize!=16||f.dwNumObjs!=(rva==0x37875c?256:7))ExitProcess(93);for(unsigned n=0;n<f.dwNumObjs;n++){objects[n]=src[n];objects[n].pguid=rebase(m,src[n].pguid);}f.rgodf=objects;return f;}
typedef HRESULT (WINAPI *apt_fn)(int*,int*);
static void apartment(const char *key){HMODULE o=GetModuleHandleA("ole32.dll");apt_fn fn=(apt_fn)GetProcAddress(o,"CoGetApartmentType");int a=-1,q=-1;HRESULT hr=fn?fn(&a,&q):E_NOTIMPL;hex(key,hr);char label[96];unsigned n=0;while(key[n]){label[n]=key[n];n++;}memcpy(label+n,"_type",6);hex(label,a);memcpy(label+n,"_qualifier",11);hex(label,q);}
#ifdef DXDIAG_EXTENDED_REFERENCE
#include "dxdiag_reference.h"
#endif
void probe_entry(void){
 str("{");hex("pointer_bytes",sizeof(void*));apartment("before_directinput");CoUninitialize();apartment("after_unmatched_cleanup");
 HMODULE module=LoadLibraryExA("\\\\wsl.localhost\\Ubuntu\\home\\ligux\\Documents\\psychonauts-nx\\game\\Psychonauts.exe",0,DONT_RESOLVE_DLL_REFERENCES);
 if(!module)ExitProcess(91);IDirectInput8A *di=0;HRESULT hr=DirectInput8Create(module,0x800,&di8,(void**)&di,0);hex("factory",hr);if(FAILED(hr)||!di)ExitProcess(92);
 unsigned count=0;hex("enum",IDirectInput8_EnumDevices(di,4,count_device,&count,1));hex("controllers",count);
 HMODULE x=LoadLibraryA("xinput1_3.dll");typedef DWORD(WINAPI *state_fn)(DWORD,void*);state_fn get=(state_fn)GetProcAddress(x,(LPCSTR)2);unsigned char state[16];memset(state,0xa5,16);hex("xinput",get?get(0,state):0xffffffff);
 IDirectInputDevice8A *keyboard=0,*mouse=0;
 hex("keyboard_create",IDirectInput8_CreateDevice(di,(GUID*)((unsigned char*)module+0x320014),&keyboard,0));
 HWND win=CreateWindowExA(0,"STATIC","Psychonauts COM reference",0,0,0,64,64,0,0,GetModuleHandleA(0),0);if(!keyboard||!win)ExitProcess(94);
 DIDATAFORMAT k=format(module,0x37875c,key_objects);hex("keyboard_format",IDirectInputDevice8_SetDataFormat(keyboard,&k));hex("keyboard_coop",IDirectInputDevice8_SetCooperativeLevel(keyboard,win,6));
 hex("mouse_create",IDirectInput8_CreateDevice(di,(GUID*)((unsigned char*)module+0x320004),&mouse,0));if(!mouse)ExitProcess(95);
 DIDATAFORMAT m=format(module,0x378554,mouse_objects);hex("mouse_format",IDirectInputDevice8_SetDataFormat(mouse,&m));hex("mouse_coop",IDirectInputDevice8_SetCooperativeLevel(mouse,win,5));
 DIPROPDWORD prop={{20,16,0,0},16};hex("mouse_property",IDirectInputDevice8_SetProperty(mouse,DIPROP_BUFFERSIZE,&prop.diph));hex("mouse_acquire",IDirectInputDevice8_Acquire(mouse));
 apartment("after_directinput");HRESULT first=CoInitialize(0);hex("coinitialize_first",first);
 void *diagnostic=(void*)0x12345678;HRESULT activation=CoCreateInstance((GUID*)((unsigned char*)module+0x3031b0),0,1,(GUID*)((unsigned char*)module+0x3031c0),&diagnostic);hex("dxdiag_activation",activation);hex("dxdiag_output",diagnostic?1:0);
 if(SUCCEEDED(activation)&&diagnostic){IDxDiagProvider *provider=(IDxDiagProvider*)diagnostic;
#ifdef DXDIAG_EXTENDED_REFERENCE
dxdiag_before_init(provider);
#endif
DXDIAG_INIT_PARAMS params={16,111,FALSE,0};hex("dxdiag_initialize",IDxDiagProvider_Initialize(provider,&params));
#ifdef DXDIAG_EXTENDED_REFERENCE
dxdiag_reference(provider);
#endif
 IUnknown *u=(IUnknown*)diagnostic;IUnknown *q=0;hex("dxdiag_addref",IUnknown_AddRef(u));hex("dxdiag_query",IUnknown_QueryInterface(u,(GUID*)((unsigned char*)module+0x3031c0),(void**)&q));hex("dxdiag_same_identity",q==u);GUID unknown={0,0,0,{0xc0,0,0,0,0,0,0,0x46}};IUnknown *canonical=0;hex("dxdiag_iunknown_query",IUnknown_QueryInterface(u,&unknown,(void**)&canonical));hex("dxdiag_iunknown_is_self",canonical==u);if(canonical)IUnknown_Release(canonical);if(q)IUnknown_Release(q);hex("dxdiag_release_extra",IUnknown_Release(u));hex("dxdiag_final_release",IUnknown_Release(u));}
hex("coinitialize_repeat",CoInitialize(0));hex("incompatible_mta",CoInitializeEx(0,COINIT_MULTITHREADED));apartment("after_coinitialize");
 if(SUCCEEDED(first)){CoUninitialize();CoUninitialize();}apartment("after_balanced_cleanup");hex("reinitialize_sta",CoInitialize(0));CoUninitialize();hex("first_mta",CoInitializeEx(0,COINIT_MULTITHREADED));hex("sta_while_mta",CoInitialize(0));CoUninitialize();
 IDirectInputDevice8_Release(mouse);IDirectInputDevice8_Release(keyboard);IDirectInput8_Release(di);DestroyWindow(win);FreeLibrary(module);if(x)FreeLibrary(x);
 str("\"complete\":true}\n");DWORD written;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&written,0);ExitProcess(written==used?0:96);
}

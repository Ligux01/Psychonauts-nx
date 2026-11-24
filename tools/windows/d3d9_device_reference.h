/* Reached factory contract; ordinary Windows x86, no driver/hardware IDs copied. */
static void device_stage(char x){DWORD n;WriteFile(GetStdHandle(STD_ERROR_HANDLE),&x,1,&n,0);}
static void capture_device(IDirect3D9 *d){
 device_stage('C');
 D3DCAPS9 caps;memset(&caps,0,sizeof caps);HRESULT ch=IDirect3D9_GetDeviceCaps(d,0,D3DDEVTYPE_HAL,&caps);
 hex("device_caps_hr",ch);hex("device_hw_tnl",!!(caps.DevCaps&D3DDEVCAPS_HWTRANSFORMANDLIGHT));hex("device_vtable_bytes",sizeof(IDirect3DDevice9Vtbl));
 device_stage('W');HWND w=CreateWindowExA(0,"STATIC","Psychonauts-NX reference",WS_OVERLAPPEDWINDOW,0,0,640,480,0,0,GetModuleHandleA(0),0);hex("device_window_valid",w!=0);if(!w)return;
 D3DPRESENT_PARAMETERS pp={640,480,D3DFMT_A8R8G8B8,0,D3DMULTISAMPLE_NONE,0,D3DSWAPEFFECT_FLIP,0,FALSE,TRUE,D3DFMT_D24S8,0,60,0};
 for(unsigned i=0;i<3;i++){
  device_stage('0'+i);D3DPRESENT_PARAMETERS p=pp;IDirect3DDevice9 *v=(void*)0x12345678;
  HRESULT h=IDirect3D9_CreateDevice(d,i==0?0xffffffff:0,D3DDEVTYPE_HAL,w,i==1?0:i==2?0x66:0x46,&p,i==3?0:&v);
  const char*keys[]={"device_bad_adapter_hr","device_missing_vp_hr","device_conflicting_vp_hr","device_null_output_hr"};const char*outs[]={"device_bad_adapter_out","device_missing_vp_out","device_conflicting_vp_out","device_null_output_unused"};hex(keys[i],h);hex(outs[i],(unsigned)(ULONG_PTR)v);
  if(SUCCEEDED(h)&&i!=3&&v)IDirect3DDevice9_Release(v);
 }
 device_stage('P');unsigned short cw0,cw1;__asm__ __volatile__("fnstcw %0":"=m"(cw0));IDirect3DDevice9*v=0;HRESULT hr=IDirect3D9_CreateDevice(d,0,D3DDEVTYPE_HAL,w,0x46,&pp,&v);__asm__ __volatile__("fnstcw %0":"=m"(cw1));hex("device_exact_hr",hr);hex("device_exact_nonnull",v!=0);hex("device_cw_before",cw0);hex("device_cw_after",cw1);hex("device_bbcount_after",pp.BackBufferCount);hex("device_window_after_is_focus",pp.hDeviceWindow==w);
 const char*ppkeys[]={"pp_width","pp_height","pp_format","pp_count","pp_ms","pp_quality","pp_swap","pp_window","pp_windowed","pp_autodepth","pp_depthformat","pp_flags","pp_refresh","pp_interval"};for(unsigned k=0;k<14;k++)hex(ppkeys[k],((unsigned*)&pp)[k]);
 if(SUCCEEDED(hr)&&v){
#ifdef QUERY_REFERENCE
 capture_queries(v);
#endif
#ifdef TEXTURE_REFERENCE
 capture_textures(v);
#endif
#ifdef GAMMA_REFERENCE
 hex("gamma_hal_fullscreen_supported",!!(caps.Caps2&D3DCAPS2_FULLSCREENGAMMA));capture_gamma(v,caps.Caps2);capture_reset_live_texture(v,w);
#endif
}
 if(SUCCEEDED(hr)&&v){static const GUID iid={0xd0223b96,0xbf7a,0x43fd,{0x92,0xbd,0xa4,0x3b,0x0d,0x82,0xb9,0xeb}};void*q=0;hex("device_qi_hr",IDirect3DDevice9_QueryInterface(v,&iid,&q));hex("device_qi_identity",q==v);if(q)IDirect3DDevice9_Release((IDirect3DDevice9*)q);hex("device_addref",IDirect3DDevice9_AddRef(v));hex("device_release_extra",IDirect3DDevice9_Release(v));hex("device_final_release",IDirect3DDevice9_Release(v));}
#ifdef GAMMA_REFERENCE
 capture_gamma_nullref(d,w);
#endif
 hex("device_destroy_window",DestroyWindow(w));
}

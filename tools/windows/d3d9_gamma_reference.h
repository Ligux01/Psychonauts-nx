/* Never alter the reference display when the driver advertises gamma support. */
static unsigned gamma_hash(const void*p,unsigned n){unsigned h=2166136261u;const unsigned char*b=p;while(n--)h=(h^*b++)*16777619u;return h;}
static void capture_gamma(IDirect3DDevice9*d,DWORD caps2){
 D3DCAPS9 device_caps;memset(&device_caps,0,sizeof device_caps);hex("gamma_device_caps_hr",IDirect3DDevice9_GetDeviceCaps(d,&device_caps));hex("gamma_caps2_consistent",device_caps.Caps2==caps2);hex("gamma_caps_bytes",sizeof device_caps);
 hex("gamma_ramp_bytes",sizeof(D3DGAMMARAMP));hex("gamma_fullscreen_supported",!!(caps2&D3DCAPS2_FULLSCREENGAMMA));
 if(caps2&D3DCAPS2_FULLSCREENGAMMA){hex("gamma_mutation_skipped",1);return;}
 static D3DGAMMARAMP before,after,input;memset(&before,0xa5,sizeof before);memset(&after,0xa5,sizeof after);
 for(unsigned c=0;c<3;c++)for(unsigned i=0;i<256;i++)((WORD*)&input)[c*256+i]=(WORD)((i*65535u)/256u);
 IDirect3DDevice9_GetGammaRamp(d,0,&before);IDirect3DDevice9_SetGammaRamp(d,0,D3DSGR_CALIBRATE,&input);IDirect3DDevice9_GetGammaRamp(d,0,&after);
 hex("gamma_before_hash",gamma_hash(&before,sizeof before));hex("gamma_after_hash",gamma_hash(&after,sizeof after));hex("gamma_input_hash",gamma_hash(&input,sizeof input));
 unsigned same=1;for(unsigned i=0;i<sizeof before;i++)if(((unsigned char*)&before)[i]!=((unsigned char*)&after)[i])same=0;hex("gamma_no_cap_unchanged",same);hex("gamma_mutation_skipped",0);
}

static void capture_gamma_nullref(IDirect3D9*d,HWND w){
 D3DCAPS9 caps;memset(&caps,0,sizeof caps);HRESULT hr=IDirect3D9_GetDeviceCaps(d,0,D3DDEVTYPE_NULLREF,&caps);hex("gamma_nullref_caps_hr",hr);if(FAILED(hr))return;
 D3DPRESENT_PARAMETERS pp={640,480,D3DFMT_A8R8G8B8,1,D3DMULTISAMPLE_NONE,0,D3DSWAPEFFECT_FLIP,0,FALSE,TRUE,D3DFMT_D24S8,0,60,0};IDirect3DDevice9*v=0;
 hr=IDirect3D9_CreateDevice(d,0,D3DDEVTYPE_NULLREF,w,0x26,&pp,&v);hex("gamma_nullref_create_hr",hr);if(FAILED(hr)||!v)return;
 hex("gamma_reference_device_type",D3DDEVTYPE_NULLREF);hex("gamma_reference_windowed",pp.Windowed);capture_gamma(v,caps.Caps2);IDirect3DDevice9_Release(v);
}

static void capture_reset_live_texture(IDirect3DDevice9*d,HWND w){
 IDirect3DTexture9*t=0;HRESULT hr=IDirect3DDevice9_CreateTexture(d,640,480,1,D3DUSAGE_RENDERTARGET,D3DFMT_A8R8G8B8,D3DPOOL_DEFAULT,&t,0);hex("reset_live_texture_hr",hr);if(FAILED(hr)||!t)return;
 D3DPRESENT_PARAMETERS pp={0,0,D3DFMT_UNKNOWN,0,D3DMULTISAMPLE_NONE,0,D3DSWAPEFFECT_DISCARD,w,TRUE,FALSE,D3DFMT_UNKNOWN,0,0,D3DPRESENT_INTERVAL_IMMEDIATE};D3DPRESENT_PARAMETERS before=pp;
 hex("reset_cooperative_before",IDirect3DDevice9_TestCooperativeLevel(d));hex("reset_with_live_default_hr",IDirect3DDevice9_Reset(d,&pp));hex("reset_cooperative_after",IDirect3DDevice9_TestCooperativeLevel(d));
 unsigned same=1;for(unsigned i=0;i<sizeof pp;i++)if(((unsigned char*)&before)[i]!=((unsigned char*)&pp)[i])same=0;hex("reset_parameters_unchanged",same);
 for(unsigned k=0;k<14;k++){if(k==7){hex("reset_after_window_is_focus",pp.hDeviceWindow==w);continue;}char key[]="reset_after_00";key[12]='0'+k/10;key[13]='0'+k%10;hex(key,((unsigned*)&pp)[k]);}
 hex("reset_live_texture_release",IDirect3DTexture9_Release(t));
}

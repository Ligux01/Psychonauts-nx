#include "d3d9_buffer_reference.h"
/* Authored reached cube contract: no game pixels or hardware-capability claim. */
static void capture_cube(IDirect3DDevice9*d){
 IDirect3DCubeTexture9*t=0;HRESULT hr=IDirect3DDevice9_CreateCubeTexture(d,256,1,0,D3DFMT_X8R8G8B8,D3DPOOL_MANAGED,&t,0);hex("cube_create_hr",hr);if(!t)return;
 hex("cube_levels",IDirect3DCubeTexture9_GetLevelCount(t));D3DSURFACE_DESC desc;memset(&desc,0xa5,sizeof desc);hex("cube_desc_hr",IDirect3DCubeTexture9_GetLevelDesc(t,0,&desc));hex("cube_format",desc.Format);hex("cube_type",desc.Type);hex("cube_width",desc.Width);hex("cube_height",desc.Height);
 for(unsigned face=0;face<6;face++){D3DLOCKED_RECT lock;hr=IDirect3DCubeTexture9_LockRect(t,(D3DCUBEMAP_FACES)face,0,&lock,0,0);char k[]="cube_lock0";k[9]='0'+face;hex(k,hr);if(SUCCEEDED(hr)){hex("cube_pitch",lock.Pitch);*(unsigned*)lock.pBits=0x12345678;IDirect3DCubeTexture9_UnlockRect(t,(D3DCUBEMAP_FACES)face,0);}}
 memset(&desc,0xa5,sizeof desc);hex("cube_bad_level_hr",IDirect3DCubeTexture9_GetLevelDesc(t,1,&desc));hex("cube_bad_level_effect",*(unsigned*)&desc);
 IDirect3DCubeTexture9*bad=(void*)0x12345678;hex("cube_bad_edge_hr",IDirect3DDevice9_CreateCubeTexture(d,0,1,0,D3DFMT_X8R8G8B8,D3DPOOL_MANAGED,&bad,0));hex("cube_bad_edge_output",(unsigned)(ULONG_PTR)bad);
 IDirect3DSurface9*surface=0,*again=0;hex("cube_surface_hr",IDirect3DCubeTexture9_GetCubeMapSurface(t,D3DCUBEMAP_FACE_POSITIVE_X,0,&surface));
 if(surface){hex("cube_parent_addref_surface",IDirect3DCubeTexture9_AddRef(t));hex("cube_parent_release_surface",IDirect3DCubeTexture9_Release(t));hex("cube_surface_again_hr",IDirect3DCubeTexture9_GetCubeMapSurface(t,D3DCUBEMAP_FACE_POSITIVE_X,0,&again));hex("cube_surface_same",surface==again);hex("cube_surface_desc_hr",IDirect3DSurface9_GetDesc(surface,&desc));hex("cube_surface_desc_format",desc.Format);if(again)hex("cube_surface_release_again",IDirect3DSurface9_Release(again));hex("cube_surface_final_release",IDirect3DSurface9_Release(surface));hex("cube_parent_after_surface",IDirect3DCubeTexture9_AddRef(t));IDirect3DCubeTexture9_Release(t);}
 hex("cube_final_release",IDirect3DCubeTexture9_Release(t));
}
static void capture_mip256(IDirect3DDevice9*d){
 typedef HRESULT(WINAPI *Filter)(IDirect3DBaseTexture9*,const PALETTEENTRY*,UINT,DWORD);
 IDirect3DTexture9*t=0;hex("mip256_create_hr",IDirect3DDevice9_CreateTexture(d,256,256,0,0,D3DFMT_L8,D3DPOOL_MANAGED,&t,0));if(!t)return;hex("mip256_levels",IDirect3DTexture9_GetLevelCount(t));
 D3DLOCKED_RECT lock;if(SUCCEEDED(IDirect3DTexture9_LockRect(t,0,&lock,0,0))){unsigned seed=0x12345678;hex("mip256_pitch",lock.Pitch);for(unsigned y=0;y<256;y++)for(unsigned x=0;x<256;x++){seed=1664525u*seed+1013904223u;((unsigned char*)lock.pBits)[y*lock.Pitch+x]=(unsigned char)(seed>>24);}IDirect3DTexture9_UnlockRect(t,0);}
 HMODULE library=LoadLibraryA("C:\\Windows\\SysWOW64\\d3dx9_40.dll");if(library){Filter filter=(Filter)GetProcAddress(library,"D3DXFilterTexture");if(filter){hex("mip256_box_hr",filter((IDirect3DBaseTexture9*)t,0,0,5));for(unsigned level=1;level<9;level++){if(FAILED(IDirect3DTexture9_LockRect(t,level,&lock,0,D3DLOCK_READONLY)))break;unsigned width=256>>level,hash=2166136261u;for(unsigned y=0;y<width;y++)for(unsigned x=0;x<width;x++){hash^=((unsigned char*)lock.pBits)[y*lock.Pitch+x];hash*=16777619u;}char key[]="mip256_hash0";key[11]='0'+level;hex(key,hash);IDirect3DTexture9_UnlockRect(t,level);}}FreeLibrary(library);}
 IDirect3DTexture9_Release(t);
}
/* Independent authored BOX mip semantics; all pixels below are generated here. */
static void capture_box_filter(IDirect3DDevice9*d){
 typedef HRESULT (WINAPI *Filter)(IDirect3DBaseTexture9*,const PALETTEENTRY*,UINT,DWORD);
 HMODULE library=LoadLibraryA("C:\\Windows\\SysWOW64\\d3dx9_40.dll");hex("box_library",library!=0);if(!library)return;
 Filter filter=(Filter)GetProcAddress(library,"D3DXFilterTexture");hex("box_export",filter!=0);if(!filter){FreeLibrary(library);return;}
 static const char digits[]="0123456789ABCDEF";
 for(unsigned pattern=0;pattern<5;pattern++){
  IDirect3DTexture9*t=0;HRESULT hr=IDirect3DDevice9_CreateTexture(d,64,64,0,0,D3DFMT_L8,D3DPOOL_MANAGED,&t,0);if(FAILED(hr)||!t)break;
  D3DLOCKED_RECT lock;hr=IDirect3DTexture9_LockRect(t,0,&lock,0,0);if(FAILED(hr)){IDirect3DTexture9_Release(t);break;}unsigned seed=0x12345678;
  for(unsigned y=0;y<64;y++)for(unsigned x=0;x<64;x++){
   seed=1664525u*seed+1013904223u;
   unsigned value=pattern==0?(x+y)&255:pattern==1?seed>>24:pattern==2?((x&1)&&(y&1)?2:0):pattern==3?((x==0&&y==0)?255:0):((x+3*y)&7);
   ((unsigned char*)lock.pBits)[y*lock.Pitch+x]=(unsigned char)value;
  }
  IDirect3DTexture9_UnlockRect(t,0);char key[]="box0_hr";key[3]='0'+pattern;hex(key,filter((IDirect3DBaseTexture9*)t,0,0,5));
  for(unsigned level=1;level<7;level++){
   hr=IDirect3DTexture9_LockRect(t,level,&lock,0,D3DLOCK_READONLY);if(FAILED(hr))break;
   char name[]="box0_level0";name[3]='0'+pattern;name[10]='0'+level;str("\"");str(name);str("\":\"");
   unsigned width=64>>level;for(unsigned y=0;y<width;y++)for(unsigned x=0;x<width;x++){unsigned v=((unsigned char*)lock.pBits)[y*lock.Pitch+x];output[used++]=digits[v>>4];output[used++]=digits[v&15];}
   str("\",");IDirect3DTexture9_UnlockRect(t,level);
  }
  IDirect3DTexture9_Release(t);
 }
 FreeLibrary(library);
 capture_mip256(d);
}
/* Authored bounded mip-chain probe for the reached 64x64 L8 request. */
static void capture_mip_managed(IDirect3DDevice9*d){
 IDirect3DTexture9*t=0;HRESULT hr=IDirect3DDevice9_CreateTexture(d,64,64,0,0,D3DFMT_L8,D3DPOOL_MANAGED,&t,0);hex("mip_create_hr",hr);if(FAILED(hr)||!t)return;
 hex("mip_levels",IDirect3DTexture9_GetLevelCount(t));
 for(unsigned level=0;level<7;level++){
  D3DSURFACE_DESC desc;hr=IDirect3DTexture9_GetLevelDesc(t,level,&desc);char a[]="mip0_desc_hr",b[]="mip0_width",c[]="mip0_height",e[]="mip0_pitch",f[]="mip0_lock_hr",g[]="mip0_unlock_hr";
  a[3]=b[3]=c[3]=e[3]=f[3]=g[3]='0'+level;hex(a,hr);if(FAILED(hr))break;hex(b,desc.Width);hex(c,desc.Height);
  D3DLOCKED_RECT lock;hr=IDirect3DTexture9_LockRect(t,level,&lock,0,0);hex(f,hr);if(FAILED(hr))break;hex(e,lock.Pitch);
  for(unsigned y=0;y<desc.Height;y++)for(unsigned x=0;x<desc.Width;x++)((unsigned char*)lock.pBits)[y*lock.Pitch+x]=(unsigned char)(x+y+level);
  hex(g,IDirect3DTexture9_UnlockRect(t,level));
 }
 hex("mip_release",IDirect3DTexture9_Release(t));
 capture_box_filter(d);
}
/* Authored native reference for the next reached 1x1 ARGB managed request. */
static void capture_argb_managed(IDirect3DDevice9*d){
 IDirect3DTexture9*t=(void*)0x12345678;
 HRESULT hr=IDirect3DDevice9_CreateTexture(d,1,1,1,0,D3DFMT_A8R8G8B8,D3DPOOL_MANAGED,&t,0);
 hex("argb_create_hr",hr);hex("argb_nonnull",SUCCEEDED(hr)&&t!=0);if(FAILED(hr)||!t)return;
 hex("argb_level_count",IDirect3DTexture9_GetLevelCount(t));
 D3DSURFACE_DESC desc;memset(&desc,0xa5,sizeof desc);hex("argb_desc_hr",IDirect3DTexture9_GetLevelDesc(t,0,&desc));
 const char*keys[]={"argb_format","argb_type","argb_usage","argb_pool","argb_ms","argb_quality","argb_width","argb_height"};
 for(unsigned i=0;i<8;i++)hex(keys[i],((unsigned*)&desc)[i]);
 D3DLOCKED_RECT rect;memset(&rect,0xa5,sizeof rect);hr=IDirect3DTexture9_LockRect(t,0,&rect,0,0);hex("argb_lock_hr",hr);
 if(SUCCEEDED(hr)){hex("argb_pitch",rect.Pitch);*(unsigned*)rect.pBits=0x80402010u;hex("argb_unlock_hr",IDirect3DTexture9_UnlockRect(t,0));
 hr=IDirect3DTexture9_LockRect(t,0,&rect,0,D3DLOCK_READONLY);hex("argb_read_lock_hr",hr);
 if(SUCCEEDED(hr)){hex("argb_read_value",*(unsigned*)rect.pBits);hex("argb_read_unlock_hr",IDirect3DTexture9_UnlockRect(t,0));}}
 hex("argb_release",IDirect3DTexture9_Release(t));
 capture_mip_managed(d);
}
/* Authored probe of the reached L8 MANAGED resource, no original game logic. */
static void capture_managed_texture(IDirect3DDevice9*d){
 capture_cube(d);capture_vertex_buffer(d);
 IDirect3DTexture9*t=(void*)0x12345678;
 HRESULT hr=IDirect3DDevice9_CreateTexture(d,1,1,1,0,D3DFMT_L8,D3DPOOL_MANAGED,&t,0);
 hex("l8_create_hr",hr);hex("l8_nonnull",SUCCEEDED(hr)&&t!=0);
 if(FAILED(hr)||!t)return;
 hex("l8_level_count",IDirect3DTexture9_GetLevelCount(t));
 D3DSURFACE_DESC desc;memset(&desc,0xa5,sizeof desc);
 hex("l8_desc_hr",IDirect3DTexture9_GetLevelDesc(t,0,&desc));
 const char*keys[]={"l8_format","l8_type","l8_usage","l8_pool","l8_ms","l8_quality","l8_width","l8_height"};
 for(unsigned i=0;i<8;i++)hex(keys[i],((unsigned*)&desc)[i]);
 D3DLOCKED_RECT rect;memset(&rect,0xa5,sizeof rect);
 hr=IDirect3DTexture9_LockRect(t,0,&rect,0,0);hex("l8_lock_hr",hr);
 if(SUCCEEDED(hr)){
  hex("l8_pitch",rect.Pitch);hex("l8_bits_nonnull",rect.pBits!=0);
  *(unsigned char*)rect.pBits=0x37;
  hex("l8_unlock_hr",IDirect3DTexture9_UnlockRect(t,0));
  memset(&rect,0xa5,sizeof rect);hr=IDirect3DTexture9_LockRect(t,0,&rect,0,D3DLOCK_READONLY);hex("l8_read_lock_hr",hr);
  if(SUCCEEDED(hr)){hex("l8_read_value",*(unsigned char*)rect.pBits);hex("l8_read_unlock_hr",IDirect3DTexture9_UnlockRect(t,0));}
 }
 memset(&desc,0xa5,sizeof desc);hex("l8_desc_bad_level_hr",IDirect3DTexture9_GetLevelDesc(t,1,&desc));hex("l8_desc_bad_level_first",*(unsigned*)&desc);
 hex("l8_unlock_unlocked_hr",IDirect3DTexture9_UnlockRect(t,0));
 hex("l8_final_release",IDirect3DTexture9_Release(t));
 capture_argb_managed(d);
}

#ifdef MANAGED_TEXTURE_REFERENCE
#include "d3d9_managed_texture_reference.h"
#endif
/* Ordinary native x86 capture of the reached render-target texture. */
static void capture_textures(IDirect3DDevice9*d){
 hex("texture_vtable_bytes",sizeof(IDirect3DTexture9Vtbl));hex("surface_vtable_bytes",sizeof(IDirect3DSurface9Vtbl));hex("surface_desc_bytes",sizeof(D3DSURFACE_DESC));
 for(unsigned i=0;i<3;i++){
  IDirect3DTexture9*t=(void*)0x12345678;HRESULT h=IDirect3DDevice9_CreateTexture(d,i==0?0:640,480,1,1,i==1?0:D3DFMT_A8R8G8B8,i==2?D3DPOOL_SYSTEMMEM:D3DPOOL_DEFAULT,&t,0);
  const char*keys[]={"texture_zero_width_hr","texture_bad_format_hr","texture_bad_pool_hr"};const char*outs[]={"texture_zero_width_out","texture_bad_format_out","texture_bad_pool_out"};hex(keys[i],h);hex(outs[i],(unsigned)(ULONG_PTR)t);if(SUCCEEDED(h)&&t)IDirect3DTexture9_Release(t);
 }
 hex("texture_device_before",IDirect3DDevice9_AddRef(d));IDirect3DDevice9_Release(d);
 IDirect3DTexture9*t=0;hex("texture_create_hr",IDirect3DDevice9_CreateTexture(d,640,480,1,D3DUSAGE_RENDERTARGET,D3DFMT_A8R8G8B8,D3DPOOL_DEFAULT,&t,0));hex("texture_nonnull",t!=0);if(!t)return;
 hex("texture_device_during",IDirect3DDevice9_AddRef(d));IDirect3DDevice9_Release(d);
 static const GUID iid={0x85c31227,0x3de5,0x4f00,{0x9b,0x3a,0xf1,0x1a,0xc3,0x8c,0x18,0xb5}};
 void*p=0;hex("texture_qi_hr",IDirect3DTexture9_QueryInterface(t,&iid,&p));hex("texture_qi_identity",p==t);if(p)IDirect3DTexture9_Release((IDirect3DTexture9*)p);
 hex("texture_levels",IDirect3DTexture9_GetLevelCount(t));D3DSURFACE_DESC desc;memset(&desc,0xa5,sizeof desc);hex("texture_desc_hr",IDirect3DTexture9_GetLevelDesc(t,0,&desc));const char*keys[]={"desc_format","desc_type","desc_usage","desc_pool","desc_ms","desc_quality","desc_width","desc_height"};for(unsigned i=0;i<8;i++)hex(keys[i],((unsigned*)&desc)[i]);
 IDirect3DSurface9*s=0,*s2=0;hex("texture_getsurface_hr",IDirect3DTexture9_GetSurfaceLevel(t,0,&s));hex("texture_getsurface2_hr",IDirect3DTexture9_GetSurfaceLevel(t,0,&s2));hex("surface_same",s==s2);if(s2)IDirect3DSurface9_Release(s2);
 hex("texture_refs_with_surface",IDirect3DTexture9_AddRef(t));IDirect3DTexture9_Release(t);
 if(s){void*c=0;hex("surface_container_hr",IDirect3DSurface9_GetContainer(s,&iid,&c));hex("surface_container_identity",c==t);if(c)IDirect3DTexture9_Release((IDirect3DTexture9*)c);hex("surface_release",IDirect3DSurface9_Release(s));}
 IDirect3DSurface9*bad=(void*)0x12345678;hex("surface_bad_level_hr",IDirect3DTexture9_GetSurfaceLevel(t,1,&bad));hex("surface_bad_level_out",(unsigned)(ULONG_PTR)bad);
 hex("texture_final_release",IDirect3DTexture9_Release(t));
#ifdef MANAGED_TEXTURE_REFERENCE
 capture_managed_texture(d);
#endif
}

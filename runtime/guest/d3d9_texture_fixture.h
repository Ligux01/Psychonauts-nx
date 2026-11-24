/* Opt-in reached texture slice, sharing the device lock and issued registry. */
static uint32_t cpp_texture_host[CPP_DI_LIMIT];
static int cpp_texture_parent[CPP_DI_LIMIT];
static uint32_t cpp_texture_storage[CPP_DI_LIMIT],cpp_texture_managed[CPP_DI_LIMIT],cpp_texture_locked[CPP_DI_LIMIT];
static uint32_t cpp_texture_bulk[CPP_DI_LIMIT];
/* D3DUSAGE and D3DPOOL the texture was created with. */
static uint32_t cpp_texture_usage[CPP_DI_LIMIT],cpp_texture_pool[CPP_DI_LIMIT];
static uint32_t cpp_texture_levels[CPP_DI_LIMIT],cpp_texture_width[CPP_DI_LIMIT],cpp_texture_height[CPP_DI_LIMIT];
static uint32_t cpp_texture_buffers[CPP_DI_LIMIT][12],cpp_texture_pitches[CPP_DI_LIMIT][12];
#define CPP_D3DFMT_V8U8 60u
#define CPP_FOURCC_DXT1 0x31545844u
#define CPP_FOURCC_DXT5 0x35545844u
#define CPP_FOURCC_DXT3 0x33545844u
#define CPP_IS_BLOCK_FORMAT(f) ((f)==CPP_FOURCC_DXT1||(f)==CPP_FOURCC_DXT3||(f)==CPP_FOURCC_DXT5)
#if defined(SH2_D3D9_DXT1) && !defined(SH2_D3D9_MANAGED_ARGB)
#error "DXT1 uploads require the managed binary transport"
#endif
/* Lockable rows: 4x4 blocks for DXT1, scanlines otherwise. */
static uint32_t cpp_texture_rows(uint32_t format,uint32_t height){if(!height)height=1;return CPP_IS_BLOCK_FORMAT(format)?(height+3u)/4u:height;}
static int cpp_texture_block_layout(uint32_t w,uint32_t h,uint32_t levels){
#ifdef PSYCH_D3D9_NATIVE
 const uint32_t max_size = 2048u;
#else
 const uint32_t max_size = 1024u;
#endif
 if(!w||!h||w>max_size||h>max_size||(w&(w-1u))||(h&(h-1u))||!levels)return 0;
 uint32_t largest=w>h?w:h,full=1;while(largest>1u){largest>>=1;full++;}
 return levels<=full;
}
/* Managed A8R8G8B8: any size up to 2048 (the device reports no power-of-two restriction)
   with a mip count inside the full chain. Same rule as argb_layout in d3d9_resources.c. */
static int cpp_texture_argb_layout(uint32_t w,uint32_t h,uint32_t levels){
 if(!w||!h||w>2048u||h>2048u||!levels)return 0;
 uint32_t largest=w>h?w:h,full=1;while(largest>1u){largest>>=1;full++;}
 return levels<=full;
}
#ifdef SH2_WHOLE_GAME
/* d3d9_surface_fixture.h: the texture is gone, so its level surfaces are too. */
static void cpp_level_surfaces_drop(int texture);
#endif
static int cpp_d3d9_texture_call(uint32_t site,uint32_t ret,uint32_t token){
 if(token!=0xfd18005cu&&(token&0xffff0000u)!=0xfd1a0000u)return 0;
 pthread_mutex_lock(&cpp_device_lock);uint32_t sp=g_esp;
 if(ret!=site+2||!process_access(sp-4,8,3))cpp_device_stop(site);
 int n=cpp_di_owner(MEM32(sp));if(n<0)cpp_device_stop(site);
 unsigned slot=(token&0xffffu)/4;
 if(token==0xfd18005cu){
  if(cpp_di_issued[n].kind!=8||MEM32(cpp_di_issued[n].vtable+4*slot)!=token||!process_access(sp,36,1))cpp_device_stop(site);
  uint32_t w=MEM32(sp+4),h=MEM32(sp+8),out=MEM32(sp+28),fmt=MEM32(sp+20),pool=MEM32(sp+24);
  /* D3D9: Levels=0 requests the full chain. */
  uint32_t resolved=MEM32(sp+12);if(!resolved)for(uint32_t largest=w>h?w:h;largest;largest>>=1)resolved++;
  int l8=0,argb=0,mip=0,bulk=0;
#ifdef SH2_D3D9_DXT1
  bulk=((CPP_IS_BLOCK_FORMAT(fmt)&&cpp_texture_block_layout(w,h,resolved))||(fmt==21&&!(w==1&&h==1&&MEM32(sp+12)==1)&&cpp_texture_argb_layout(w,h,resolved)))&&MEM32(sp+16)==0&&pool==1;
  /* Dynamic 32-bit textures (D3DUSAGE_DYNAMIC, default pool), A8R8G8B8 or X8R8G8B8: the same storage, locked and uploaded the same way. */
  if(!bulk&&(fmt==21||fmt==22)&&MEM32(sp+16)==0x200u&&pool==0&&cpp_texture_argb_layout(w,h,resolved))bulk=1;
#ifdef PSYCH_D3D9_NATIVE
  if (fmt == CPP_D3DFMT_V8U8 && !MEM32(sp+16) && pool == 1u && cpp_texture_argb_layout(w,h,resolved)) bulk = 1;
#endif
#endif
#ifdef SH2_D3D9_MANAGED_ARGB
  mip=(w==64||w==256)&&h==w&&MEM32(sp+12)==0&&MEM32(sp+16)==0&&fmt==50&&pool==1;
  argb=w==1&&h==1&&MEM32(sp+12)==1&&MEM32(sp+16)==0&&fmt==21&&pool==1;
#endif
#ifdef SH2_D3D9_MANAGED_TEXTURES
  l8=w==1&&h==1&&MEM32(sp+12)==1&&MEM32(sp+16)==0&&fmt==50&&pool==1;
#endif
  if(!process_access(out,4,3)||(!mip&&!bulk&&MEM32(sp+12)!=1)||(!(l8||argb||mip||bulk)&&MEM32(sp+16)!=1)||MEM32(sp+32))cpp_device_stop(site);
  if((w==0&&h==480&&fmt==21&&pool==0)||(w==640&&h==480&&((fmt==0&&pool==0)||(fmt==21&&pool==2)))){
   MEM32(out)=0;cpp_di_return(ret,token,9,0x8876086cu);pthread_mutex_unlock(&cpp_device_lock);return 1;
  }
  /* Otherwise a render target: A8R8G8B8, one level, default pool, up to 2048 on a side. */
  if((!(l8||argb||mip||bulk)&&(!w||!h||w>2048u||h>2048u||fmt!=21||pool))||cpp_di_full(10)||cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);
  unsigned operation = l8 ? 13u : argb ? 15u : mip ? 17u : 11u;
  if (bulk) {
   switch (fmt) {
   case CPP_FOURCC_DXT1: operation = 23u; break;
   case CPP_FOURCC_DXT5: operation = 24u; break;
   case CPP_FOURCC_DXT3: operation = 26u; break;
   case 22u: operation = 34u; break;
#ifdef PSYCH_D3D9_NATIVE
   case CPP_D3DFMT_V8U8: operation = PSYCH_D9_OP_V8U8_CREATE; break;
#endif
   default: operation = 25u; break;
   }
  }
  uint32_t handle = window_host_request(operation,w,bulk?h|(resolved<<16):h,NULL);
  if (!handle) cpp_device_stop(site);
  uint32_t object=cpp_di_issue(10);unsigned row=cpp_di_last_row;cpp_texture_host[row]=handle;cpp_texture_parent[row]=n;cpp_texture_managed[row]=(l8||argb||mip||bulk)?fmt:0;cpp_texture_bulk[row]=(uint32_t)bulk;cpp_texture_usage[row]=MEM32(sp+16);cpp_texture_pool[row]=pool;
  cpp_texture_width[row]=w;cpp_texture_height[row]=h;cpp_texture_levels[row]=mip?(w==64?7:9):bulk?resolved:1;
  if(l8||argb||mip||bulk)for(unsigned level=0;level<cpp_texture_levels[row];level++){
   uint32_t width=w>>level,height=h>>level;if(!width)width=1;if(!height)height=1;
   cpp_texture_pitches[row][level]=CPP_IS_BLOCK_FORMAT(fmt)?((width+3u)/4u)*(fmt==CPP_FOURCC_DXT1?8u:16u):(width*(fmt==50?1:fmt==CPP_D3DFMT_V8U8?2:4)+3)&~3u;cpp_texture_buffers[row][level]=galloc(cpp_texture_pitches[row][level]*cpp_texture_rows(fmt,height));
  }
  cpp_texture_storage[row]=cpp_texture_buffers[row][0];++cpp_di_issued[n].references;
  MEM32(out)=object;cpp_di_return(ret,token,9,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
#ifdef SH2_D3D9_MANAGED_TEXTURES
 if(slot==20&&cpp_texture_managed[n]){
  if(cpp_di_issued[n].kind!=10||token&3||MEM32(cpp_di_issued[n].vtable+4*slot)!=token||!process_access(sp,8,1))cpp_device_stop(site);
  uint32_t level=MEM32(sp+4);if(level>=cpp_texture_levels[n]||!(cpp_texture_locked[n]&(1u<<level)))cpp_device_stop(site);
  uint32_t storage=cpp_texture_buffers[n][level],pitch=cpp_texture_pitches[n][level],height=cpp_texture_height[n]>>level;if(!height)height=1;
  if(!process_access(storage,pitch*cpp_texture_rows(cpp_texture_managed[n],height),1))cpp_device_stop(site);
#ifdef SH2_D3D9_DXT1
  if(cpp_texture_bulk[n]){
   const uint32_t fmt = cpp_texture_managed[n];
   const uint32_t rows = cpp_texture_rows(fmt,height);
   uint32_t row_bytes = pitch;
   if (fmt == CPP_D3DFMT_V8U8) {
    const uint32_t width = cpp_texture_width[n] >> level;
    row_bytes = (width ? width : 1u) * 2u;
   }
   const size_t size = (size_t)row_bytes * rows;
#ifdef PSYCH_D3D9_NATIVE
   if (size > PSYCH_D9_TEXTURE_BYTES) cpp_device_stop(site);
#else
   if (size > ((fmt == 21 || fmt == 22) ? 16777216u : 1048576u)) cpp_device_stop(site);
#endif
   unsigned char *upload = malloc(size);
   if (!upload) cpp_device_stop(site);
   if (row_bytes == pitch) {
    memcpy(upload,XBOX_PTR(storage),size);
   } else {
    for (uint32_t y = 0; y < rows; ++y)
     memcpy(upload + y * row_bytes,XBOX_PTR(storage + y * pitch),row_bytes);
   }
   const int sent = window_host_upload(cpp_texture_host[n],level,upload,size);
   free(upload);
   if (!sent) cpp_device_stop(site);
  }else
#endif
  if(cpp_texture_levels[n]==1){uint32_t value=cpp_texture_managed[n]==50?*(const unsigned char*)XBOX_PTR(storage):MEM32(storage);
   if(!window_host_request(cpp_texture_managed[n]==50?14:16,cpp_texture_host[n],value,NULL))cpp_device_stop(site);
  }else{
#ifdef SH2_D3D9_MANAGED_ARGB
   uint32_t width=cpp_texture_width[n]>>level;if(!width)width=1;if(width*height>65536)cpp_device_stop(site);unsigned char *bounce=malloc(65536);if(!bounce)cpp_device_stop(site);
   for(uint32_t y=0;y<height;y++)memcpy(bounce+y*width,XBOX_PTR(storage+y*pitch),width);
   int uploaded=window_host_upload(cpp_texture_host[n],level,bounce,width*height);free(bounce);if(!uploaded)cpp_device_stop(site);
#else
   cpp_device_stop(site);
#endif
  }
  cpp_texture_locked[n]&=~(1u<<level);cpp_di_return(ret,token,2,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(slot==19&&cpp_texture_managed[n]){
  if(cpp_di_issued[n].kind!=10||token&3||MEM32(cpp_di_issued[n].vtable+4*slot)!=token||!process_access(sp,20,1))cpp_device_stop(site);
  uint32_t out=MEM32(sp+8),level=MEM32(sp+4);if(level>=cpp_texture_levels[n])cpp_device_stop(site);
  uint32_t storage=cpp_texture_buffers[n][level],height=cpp_texture_height[n]>>level;if(!height)height=1;uint32_t bytes=cpp_texture_pitches[n][level]*cpp_texture_rows(cpp_texture_managed[n],height);
  /* The whole level; no flags, or D3DLOCK_DISCARD on a dynamic texture. */
  if(MEM32(sp+12)||(MEM32(sp+16)&&!(MEM32(sp+16)==0x2000u&&cpp_texture_usage[n]==0x200u))||(cpp_texture_locked[n]&(1u<<level))||!process_access(out,8,3)||!process_access(storage,bytes,3))cpp_device_stop(site);
  if((uint64_t)out<((uint64_t)storage+bytes)&&(uint64_t)storage<((uint64_t)out+8))cpp_device_stop(site);
  MEM32(out)=cpp_texture_pitches[n][level];MEM32(out+4)=storage;cpp_texture_locked[n]|=1u<<level;
  cpp_di_return(ret,token,5,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(slot==17){ /* GetLevelDesc: managed textures and render targets (usage 1, default pool). */
  if(cpp_di_issued[n].kind!=10||token&3||MEM32(cpp_di_issued[n].vtable+4*slot)!=token||!process_access(sp,12,1)||!process_access(MEM32(sp+8),32,3))cpp_device_stop(site);
  uint32_t level=MEM32(sp+4),hr=0;
  if(level>=cpp_texture_levels[n])hr=0x8876086cu;
  else {uint32_t width=cpp_texture_width[n]>>level,height=cpp_texture_height[n]>>level;if(!width)width=1;if(!height)height=1;const uint32_t managed=cpp_texture_managed[n];const uint32_t desc[8]={managed?managed:21u,1,cpp_texture_usage[n],cpp_texture_pool[n],0,0,width,height};memcpy(XBOX_PTR(MEM32(sp+8)),desc,sizeof desc);}
  cpp_di_return(ret,token,3,hr);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(slot==13){ /* GetLevelCount */
  if(cpp_di_issued[n].kind!=10||token&3||MEM32(cpp_di_issued[n].vtable+4*slot)!=token||!process_access(sp,4,1))cpp_device_stop(site);
  cpp_di_return(ret,token,1,cpp_texture_levels[n]);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
#endif
 if(cpp_di_issued[n].kind!=10||slot>2||token&3||MEM32(cpp_di_issued[n].vtable+4*slot)!=token||!process_access(sp,slot?4:12,1))cpp_device_stop(site);
 if(slot!=2&&cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);
 if(slot==0){
  uint32_t iid=MEM32(sp+4),out=MEM32(sp+8);static const unsigned char zero[16]={0};
  if(!process_access(iid,16,1)||!process_access(out,4,3))cpp_device_stop(site);
  if(memcmp(XBOX_PTR(iid),cpp_di_unknown_iid,16)&&memcmp(XBOX_PTR(iid),cpp_d3d9_texture_iid,16)&&memcmp(XBOX_PTR(iid),zero,16))cpp_device_stop(site);
 }
 if(slot==2&&cpp_di_issued[n].references==1){
  int parent=cpp_texture_parent[n];if(parent<0||cpp_di_issued[parent].kind!=8||cpp_di_owner(cpp_di_issued[parent].object)!=parent||MEM32(cpp_di_issued[parent].vtable+8)!=0xfd180008u)cpp_device_stop(site);
  if(!window_host_request(12,cpp_texture_host[n],0,NULL))cpp_device_stop(site);
  if(cpp_di_issued[parent].references==1){if(cpp_device_parent<0||!window_host_request(7,0,0,NULL))cpp_device_stop(site);--cpp_di_issued[cpp_device_parent].references;cpp_device_parent=-1;}
  --cpp_di_issued[parent].references;cpp_texture_host[n]=0;
#ifdef SH2_WHOLE_GAME
  cpp_level_surfaces_drop(n);
#endif
 }
 cpp_di_iunknown(site,ret,token);pthread_mutex_unlock(&cpp_device_lock);return 1;
}

#ifdef SH2_D3DX_BOX
#include "../d3d9/d3d9_box_filter.h"
static _Noreturn void cpp_box_stop(void){pthread_mutex_unlock(&cpp_device_lock);lock_stop_at(8,process_crt_target);exit(91);}
static uint32_t cpp_d3dx_box(uint32_t obj,uint32_t palette,uint32_t source,uint32_t mode){
 pthread_mutex_lock(&cpp_device_lock);int n=cpp_di_owner(obj);
 if(n<0||cpp_di_issued[n].kind!=10||MEM32(cpp_di_issued[n].vtable+52)!=0xfd1a0034u||palette||source||mode!=5||cpp_texture_managed[n]!=50||(cpp_texture_width[n]!=64&&cpp_texture_width[n]!=256)||cpp_texture_height[n]!=cpp_texture_width[n]||cpp_texture_levels[n]!=(cpp_texture_width[n]==64?7u:9u)||cpp_texture_locked[n])cpp_box_stop();
 for(unsigned level=0;level<cpp_texture_levels[n];level++)if(!process_access(cpp_texture_buffers[n][level],cpp_texture_pitches[n][level]*(cpp_texture_width[n]>>level),3))cpp_box_stop();
 unsigned char *bounce=malloc(16384);if(!bounce)cpp_box_stop();
 for(unsigned level=1;level<cpp_texture_levels[n];level++){
  unsigned width=cpp_texture_width[n]>>(level-1),pitch=cpp_texture_pitches[n][level],height=width/2;
  if(psych_d9_l8_box_level(XBOX_PTR(cpp_texture_buffers[n][level-1]),width,width,cpp_texture_pitches[n][level-1],cpp_texture_pitches[n][level-1]*width,XBOX_PTR(cpp_texture_buffers[n][level]),pitch,pitch*height)){free(bounce);cpp_box_stop();}
  for(unsigned y=0;y<height;y++)memcpy(bounce+y*height,XBOX_PTR(cpp_texture_buffers[n][level]+y*pitch),height);
  if(!window_host_upload(cpp_texture_host[n],level,bounce,height*height)){free(bounce);cpp_box_stop();}
 }
 free(bounce);pthread_mutex_unlock(&cpp_device_lock);return 0;
}
#endif

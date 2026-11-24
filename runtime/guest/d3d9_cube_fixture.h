/* Reached cube methods share device serialization and issued COM provenance. */
static uint32_t cpp_cube_host[CPP_DI_LIMIT],cpp_cube_storage[CPP_DI_LIMIT][6],cpp_cube_locks[CPP_DI_LIMIT];
static int cpp_cube_parent[CPP_DI_LIMIT];
static uint32_t cpp_cube_surfaces[CPP_DI_LIMIT][6];
static int cpp_surface_parent[CPP_DI_LIMIT];
static uint32_t cpp_cube_size[CPP_DI_LIMIT],cpp_cube_format[CPP_DI_LIMIT],cpp_cube_pitch[CPP_DI_LIMIT],cpp_cube_bytes[CPP_DI_LIMIT];
/* Host operation for an admitted managed block cube, or 0. */
static uint32_t cpp_cube_block_op(uint32_t fmt,uint32_t size){
#ifdef SH2_D3D9_DXT1
 if(!size||size>512u||(size&(size-1u)))return 0;
 return fmt==0x31545844u?27u:fmt==0x33545844u?28u:fmt==0x35545844u?29u:0u;
#else
 (void)fmt;(void)size;return 0;
#endif
}
static void cpp_cube_final(int n,uint32_t site){
 int parent=cpp_cube_parent[n];if(parent<0||cpp_di_owner(cpp_di_issued[parent].object)!=parent||!window_host_request(12,cpp_cube_host[n],0,NULL))cpp_device_stop(site);
 if(cpp_di_issued[parent].references==1){if(cpp_device_parent<0||!window_host_request(7,0,0,NULL))cpp_device_stop(site);--cpp_di_issued[cpp_device_parent].references;cpp_device_parent=-1;}
 --cpp_di_issued[parent].references;cpp_cube_host[n]=0;
}
static int cpp_d3d9_cube_call(uint32_t site,uint32_t ret,uint32_t token){
 if(token!=0xfd180064u&&(token&0xffff0000u)!=0xfd1b0000u&&(token&0xffff0000u)!=0xfd1c0000u)return 0;
 pthread_mutex_lock(&cpp_device_lock);uint32_t sp=g_esp;unsigned slot=(token&65535)/4;
 if(ret!=site+2||((token&0xffff0000u)==0xfd1b0000u&&slot>=22)||((token&0xffff0000u)==0xfd1c0000u&&slot>=17)||!process_access(sp-4,8,3))cpp_device_stop(site);
 int n=cpp_di_owner(MEM32(sp));if(n<0||token&3||MEM32(cpp_di_issued[n].vtable+4*slot)!=token)cpp_device_stop(site);
 if(token==0xfd180064u){
  if(cpp_di_issued[n].kind!=8||!process_access(sp,32,1)||!process_access(MEM32(sp+24),4,3))cpp_device_stop(site);
  uint32_t size=MEM32(sp+4),out=MEM32(sp+24),fmt=MEM32(sp+16),op=cpp_cube_block_op(fmt,size);
  if(MEM32(sp+8)!=1||MEM32(sp+12)||MEM32(sp+20)!=1||MEM32(sp+28))cpp_device_stop(site);
  if(!size&&fmt==22){MEM32(out)=0;cpp_di_return(ret,token,8,0x8876086cu);pthread_mutex_unlock(&cpp_device_lock);return 1;}
  const int compressed = op != 0;
  if (!op && fmt == 22u && size == 256u) op = 19u;
#ifdef PSYCH_D3D9_NATIVE
  if (!op && fmt == 21u && size && size <= 256u && !(size & (size - 1u))) op = PSYCH_D9_OP_ARGB_CUBE_CREATE;
#endif
  if (!op || cpp_di_full(11) || cpp_di_issued[n].references == UINT32_MAX) cpp_device_stop(site);
  uint32_t handle = window_host_request(op,size,size,NULL);
  if (!handle) cpp_device_stop(site);
  uint32_t obj=cpp_di_issue(11);unsigned row=cpp_di_last_row;cpp_cube_host[row]=handle;cpp_cube_parent[row]=n;
  const uint32_t blocks = (size + 3u) / 4u;
  const uint32_t pitch = compressed ? blocks * (op == 27u ? 8u : 16u) : size * 4u;
  const uint32_t total = pitch * (compressed ? blocks : size);
  cpp_cube_size[row]=size;cpp_cube_format[row]=fmt;cpp_cube_pitch[row]=pitch;cpp_cube_bytes[row]=total;
  for(unsigned face=0;face<6;face++)cpp_cube_storage[row][face]=galloc(total);
  ++cpp_di_issued[n].references;MEM32(out)=obj;cpp_di_return(ret,token,8,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(cpp_di_issued[n].kind==12){
  if(slot==12){if(!process_access(sp,8,1)||!process_access(MEM32(sp+4),32,3))cpp_device_stop(site);int parent=cpp_surface_parent[n];if(parent<0||cpp_di_owner(cpp_di_issued[parent].object)!=parent)cpp_device_stop(site);const uint32_t desc[]={cpp_cube_format[parent],1,0,1,0,0,cpp_cube_size[parent],cpp_cube_size[parent]};memcpy(XBOX_PTR(MEM32(sp+4)),desc,sizeof desc);cpp_di_return(ret,token,2,0);}
  else if(slot<=2){
   if(slot==2&&cpp_di_issued[n].references==1){int parent=cpp_surface_parent[n];if(cpp_di_owner(cpp_di_issued[parent].object)!=parent)cpp_device_stop(site);if(cpp_di_issued[parent].references==1)cpp_cube_final(parent,site);--cpp_di_issued[parent].references;}
   cpp_di_iunknown(site,ret,token);
  }else cpp_device_stop(site);
  pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(cpp_di_issued[n].kind!=11)cpp_device_stop(site);
 uint32_t result=0;unsigned arity=1;
 if(slot==13)result=1;
 else if(slot==17){
  arity=3;if(!process_access(sp,12,1)||!process_access(MEM32(sp+8),32,3))cpp_device_stop(site);
  if(MEM32(sp+4))result=0x8876086cu;
  else{const uint32_t desc[]={cpp_cube_format[n],1,0,1,0,0,cpp_cube_size[n],cpp_cube_size[n]};memcpy(XBOX_PTR(MEM32(sp+8)),desc,sizeof desc);}
 }else if(slot==18){
  arity=4;if(!process_access(sp,16,1)||!process_access(MEM32(sp+12),4,3)||MEM32(sp+4)>=6||MEM32(sp+8))cpp_device_stop(site);
  unsigned face=MEM32(sp+4);uint32_t obj=cpp_cube_surfaces[n][face];
  if(!obj){if(cpp_di_count>=CPP_DI_LIMIT||cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);unsigned row=cpp_di_count;obj=cpp_di_issue(12);cpp_surface_parent[row]=n;cpp_cube_surfaces[n][face]=obj;++cpp_di_issued[n].references;}
  else{int owner=-1;for(unsigned i=0;i<cpp_di_count;i++)if(cpp_di_issued[i].object==obj)owner=(int)i;if(owner<0||MEM32(obj)!=cpp_di_issued[owner].vtable||cpp_di_issued[owner].references>=UINT32_MAX-1u)cpp_device_stop(site);if(!cpp_di_issued[owner].references){if(cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);++cpp_di_issued[n].references;}++cpp_di_issued[owner].references;}
  MEM32(MEM32(sp+12))=obj;
 }else if(slot==19){
  arity=6;if(!process_access(sp,24,1))cpp_device_stop(site);
  uint32_t face=MEM32(sp+4),out=MEM32(sp+12);
  if(face>=6||MEM32(sp+8)||MEM32(sp+16)||MEM32(sp+20)||(cpp_cube_locks[n]&(1u<<face))||!process_access(out,8,3))cpp_device_stop(site);
  uint32_t storage=cpp_cube_storage[n][face];if(!process_access(storage,cpp_cube_bytes[n],3)||((uint64_t)out<((uint64_t)storage+cpp_cube_bytes[n])&&(uint64_t)storage<((uint64_t)out+8)))cpp_device_stop(site);
  MEM32(out)=cpp_cube_pitch[n];MEM32(out+4)=storage;cpp_cube_locks[n]|=1u<<face;
 }else if(slot==20){
  arity=3;if(!process_access(sp,12,1))cpp_device_stop(site);uint32_t face=MEM32(sp+4);
  if(face>=6||MEM32(sp+8)||!(cpp_cube_locks[n]&(1u<<face))||!process_access(cpp_cube_storage[n][face],cpp_cube_bytes[n],1))cpp_device_stop(site);
  if(!window_host_cube_upload(cpp_cube_host[n],face,XBOX_PTR(cpp_cube_storage[n][face]),cpp_cube_bytes[n]))cpp_device_stop(site);cpp_cube_locks[n]&=~(1u<<face);
 }else if(slot<=2){
  if(slot==2&&cpp_di_issued[n].references==1){
   cpp_cube_final(n,site);
  }
  cpp_di_iunknown(site,ret,token);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }else cpp_device_stop(site);
 if(!process_access(sp,4*arity,1))cpp_device_stop(site);
 cpp_di_return(ret,token,arity,result);pthread_mutex_unlock(&cpp_device_lock);return 1;
}

/* Reached managed/default vertex and16-bit index buffers; shared COM lifetime. */
static uint32_t cpp_buffer_host[CPP_DI_LIMIT],cpp_buffer_storage[CPP_DI_LIMIT],cpp_buffer_locked[CPP_DI_LIMIT];
static uint8_t cpp_buffer_readonly[CPP_DI_LIMIT];
static uint32_t cpp_buffer_size[CPP_DI_LIMIT],cpp_buffer_fvf[CPP_DI_LIMIT],cpp_buffer_index[CPP_DI_LIMIT],cpp_buffer_usage[CPP_DI_LIMIT],cpp_buffer_pool[CPP_DI_LIMIT];
static int cpp_buffer_parent[CPP_DI_LIMIT];
static int cpp_d3d9_buffer_call(uint32_t site,uint32_t ret,uint32_t token){
 int factory=token==0xfd180068u||token==0xfd18006cu;
 if(!factory&&(token&0xffff0000u)!=0xfd1d0000u&&(token&0xffff0000u)!=0xfd1e0000u)return 0;
 pthread_mutex_lock(&cpp_device_lock);uint32_t sp=g_esp;unsigned slot=(token&65535)/4;
 if(ret!=site+2||token&3||(!factory&&slot>=14)||!process_access(sp-4,8,3))cpp_device_stop(site);
 int n=cpp_di_owner(MEM32(sp));if(n<0)cpp_device_stop(site);
 if(cpp_di_issued[n].kind!=(factory?8u:((token&0xffff0000u)==0xfd1e0000u?14u:13u)))cpp_device_stop(site);
 if(!process_access(cpp_di_issued[n].vtable+4*slot,4,1)||MEM32(cpp_di_issued[n].vtable+4*slot)!=token)cpp_device_stop(site);
 if(factory){
  int index=token==0xfd18006cu;
  if(cpp_di_issued[n].kind!=8||!process_access(sp,28,1)||!process_access(MEM32(sp+20),4,3))cpp_device_stop(site);
  uint32_t size=MEM32(sp+4),out=MEM32(sp+20);
  int dynamic=!index&&MEM32(sp+8)==0x208u&&MEM32(sp+16)==0;
  if((!dynamic&&(MEM32(sp+8)!=(index?8u:0u)||MEM32(sp+16)!=1))||MEM32(sp+24))cpp_device_stop(site);
  uint32_t format=MEM32(sp+12);
  int any_fvf=0;
#ifdef SH2_D3D9_DXT1
  any_fvf=!dynamic&&format<=0xfffu&&!(format&1u)&&(format>>8)<=8u;
#endif
  if(index?format!=101:(!any_fvf&&format!=0x142&&format!=0x12&&format!=0&&format!=0x42&&format!=0x100))cpp_device_stop(site);
  if(!size){if((dynamic&&format!=0x12)||(!dynamic&&!index&&format!=0x142))cpp_device_stop(site);MEM32(out)=0;cpp_di_return(ret,token,7,0x8876086cu);pthread_mutex_unlock(&cpp_device_lock);return 1;}
  int legacy=(size==72&&format==0x142)||((size==144||size==864)&&format==0x12)||((size==196608||size==65536)&&format==0)||(size==56000&&format==0x42),general=0,general_index=0;
#ifdef SH2_D3D9_DXT1
  general=!index&&!dynamic&&!legacy&&size<=393216u;
  general_index=index&&size!=26208&&size<=393216u&&!(size&1u);
#endif
  if(index?(size!=26208&&!general_index):dynamic?(size>393216||(format!=0x142&&format!=0x12&&format!=0x100)||size%(format==0x100?8u:24u)):!(legacy||general))cpp_device_stop(site);
  if(cpp_di_full(index?14:13)||cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);
  uint32_t handle=window_host_request(21,size,dynamic?2u:general?3u:general_index?4u:(uint32_t)index,NULL);if(!handle)cpp_device_stop(site);uint32_t obj=cpp_di_issue(index?14:13);unsigned row=cpp_di_last_row;
  cpp_buffer_host[row]=handle;cpp_buffer_storage[row]=galloc(size);cpp_buffer_size[row]=size;cpp_buffer_fvf[row]=format;cpp_buffer_index[row]=(uint32_t)index;cpp_buffer_usage[row]=MEM32(sp+8);cpp_buffer_pool[row]=MEM32(sp+16);cpp_buffer_parent[row]=n;++cpp_di_issued[n].references;MEM32(out)=obj;cpp_di_return(ret,token,7,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(cpp_di_issued[n].kind!=13&&cpp_di_issued[n].kind!=14)cpp_device_stop(site);unsigned arity=1;uint32_t result=0;
 if(slot==11){
  arity=5;if(!process_access(sp,20,1))cpp_device_stop(site);
  /* Lock(offset, size, out, flags): any range inside the buffer (size 0 is the rest of it) with
     the flags Direct3D 9 defines for buffers (READONLY 0x10, NOSYSLOCK 0x800, NOOVERWRITE 0x1000,
     DISCARD 0x2000, NO_DIRTY_UPDATE 0x8000). The guest keeps the whole store, so the pointer is
     store + offset and Unlock uploads all of it, unless the lock was read-only. */
  const uint32_t offset=MEM32(sp+4),bytes=MEM32(sp+8),flags=MEM32(sp+16);
  if(offset>cpp_buffer_size[n]||(uint64_t)offset+bytes>cpp_buffer_size[n]||(flags&~0xb810u)||
     cpp_buffer_locked[n]||!process_access(MEM32(sp+12),4,3))cpp_device_stop(site);
  uint32_t out=MEM32(sp+12),storage=cpp_buffer_storage[n];if(!process_access(storage,cpp_buffer_size[n],3)||((uint64_t)out<((uint64_t)storage+cpp_buffer_size[n])&&(uint64_t)storage<((uint64_t)out+4)))cpp_device_stop(site);
  MEM32(out)=storage+offset;cpp_buffer_locked[n]=1;cpp_buffer_readonly[n]=(flags&0x10u)!=0;
 }else if(slot==12){
  if(!cpp_buffer_locked[n]||!process_access(cpp_buffer_storage[n],cpp_buffer_size[n],1))cpp_device_stop(site);
  if(!cpp_buffer_readonly[n]&&!window_host_buffer_upload(cpp_buffer_host[n],0,XBOX_PTR(cpp_buffer_storage[n]),cpp_buffer_size[n]))cpp_device_stop(site);
  cpp_buffer_locked[n]=0;cpp_buffer_readonly[n]=0;
 }else if(slot==13){
  arity=2;if(!process_access(sp,8,1)||!process_access(MEM32(sp+4),cpp_buffer_index[n]?20:24,3))cpp_device_stop(site);const uint32_t desc[]={cpp_buffer_index[n]?101u:100u,cpp_buffer_index[n]?7u:6u,cpp_buffer_usage[n],cpp_buffer_pool[n],cpp_buffer_size[n],cpp_buffer_fvf[n]};memcpy(XBOX_PTR(MEM32(sp+4)),desc,cpp_buffer_index[n]?20:24);
 }else if(slot<=2){
  if(slot==2&&cpp_di_issued[n].references==1){int parent=cpp_buffer_parent[n];if(cpp_di_owner(cpp_di_issued[parent].object)!=parent||!window_host_request(12,cpp_buffer_host[n],0,NULL))cpp_device_stop(site);if(cpp_di_issued[parent].references==1){if(cpp_device_parent<0||!window_host_request(7,0,0,NULL))cpp_device_stop(site);--cpp_di_issued[cpp_device_parent].references;cpp_device_parent=-1;}--cpp_di_issued[parent].references;cpp_buffer_host[n]=0;}
  cpp_di_iunknown(site,ret,token);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }else cpp_device_stop(site);
 cpp_di_return(ret,token,arity,result);pthread_mutex_unlock(&cpp_device_lock);return 1;
}

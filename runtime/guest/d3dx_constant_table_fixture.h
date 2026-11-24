/* ID3DXConstantTable as reached: CTAB parsing, GetDesc, top-level GetConstant and (whole game) SetVectorArray. */
#ifdef SH2_WHOLE_GAME
static void cpp_d3dx_shader_constants(int pixel,uint32_t start,uint32_t data,uint32_t count,uint32_t site); /* d3d9_state_fixture.h */
#endif
static uint32_t cpp_ctab_storage[CPP_DI_LIMIT],cpp_ctab_creator[CPP_DI_LIMIT],cpp_ctab_version[CPP_DI_LIMIT],cpp_ctab_count[CPP_DI_LIMIT],cpp_ctab_info[CPP_DI_LIMIT];
/* 1 with payload/bytes/version set, 0 when no CTAB exists, -1 when outside the contract. */
static int cpp_ctab_find(uint32_t base,uint32_t *payload,uint32_t *bytes,uint32_t *version){
 if(!process_access(base,4,1))return -1;
 *version=MEM32(base);if(*version!=0xfffe0200u&&*version!=0xffff0200u&&*version!=0xffff0101u)return -1;
 uint32_t index=1;int found=0;
 while(index<16384u){
  uint64_t address=(uint64_t)base+4u*index;
  if(address+4u>UINT32_MAX||!process_access((uint32_t)address,4,1))return -1;
  uint32_t token=MEM32((uint32_t)address);
  if(token==0xffffu)return found;
  if((token&0xffffu)==0xfffeu){
   uint32_t length=(token>>16)&0x7fffu;
   if(length&&!found){
    if((uint64_t)address+4u+4u*length>UINT32_MAX||!process_access((uint32_t)address+4u,4u*length,1))return -1;
    if(MEM32((uint32_t)address+4u)==0x42415443u){*payload=(uint32_t)address+8u;*bytes=4u*(length-1u);found=1;}
   }
   index+=1u+length;
  }else{
   const uint32_t operands=cpp_shader_operands(*version,token);if(operands==UINT32_MAX)return -1;
   index+=1u+operands;
  }
 }
 return -1;
}
static int cpp_ctab_string(uint32_t payload,uint32_t bytes,uint32_t offset){
 if(!offset||offset>=bytes)return 0;
 for(uint32_t i=offset;i<bytes;i++)if(!MEM8(payload+i))return 1;
 return 0;
}
static uint32_t cpp_d3dx_constant_table_create(uint32_t function,uint32_t out,uint32_t token){
 uint32_t payload=0,bytes=0,version=0;
 if(!process_access(out,4,3)){fprintf(stderr,"ctab refused %d\n",1);lock_stop_at(8,token);}
 int found=cpp_ctab_find(function,&payload,&bytes,&version);
 if(found<0){fprintf(stderr,"ctab refused %d\n",2);lock_stop_at(8,token);}
 if(!found){MEM32(out)=0;return 0x88760b59u;}
 if(bytes<28u||MEM32(payload)!=28u||MEM32(payload+8)!=version){fprintf(stderr,"ctab refused %d\n",3);lock_stop_at(8,token);}
 const uint32_t creator=MEM32(payload+4),count=MEM32(payload+12),info=MEM32(payload+16),target=MEM32(payload+24);
 if((count&&info<28u)||(uint64_t)info+20u*(uint64_t)count>bytes||!cpp_ctab_string(payload,bytes,creator)||!cpp_ctab_string(payload,bytes,target)){fprintf(stderr,"ctab refused %d\n",4);lock_stop_at(8,token);}
 for(uint32_t i=0;i<count;i++)if(!cpp_ctab_string(payload,bytes,MEM32(payload+info+20u*i))){fprintf(stderr,"ctab refused %d\n",5);lock_stop_at(8,token);}
 if(cpp_di_count>=CPP_DI_LIMIT){fprintf(stderr,"ctab refused %d\n",6);lock_stop_at(8,token);}
 unsigned row=cpp_di_count;uint32_t object=cpp_di_issue(19),storage=galloc(bytes);if(!storage)exit(91);
 memcpy((void*)XBOX_PTR(storage),(const void*)XBOX_PTR(payload),bytes);
 cpp_ctab_storage[row]=storage;cpp_ctab_creator[row]=creator;cpp_ctab_version[row]=version;cpp_ctab_count[row]=count;cpp_ctab_info[row]=info;
 MEM32(out)=object;return 0;
}
static int cpp_d3dx_constant_call(uint32_t site,uint32_t ret,uint32_t token){
 if((token&0xffff0000u)!=0xfd230000u)return 0;
 pthread_mutex_lock(&cpp_device_lock);uint32_t sp=g_esp;unsigned slot=(token&65535u)/4u;
 if(ret!=site+2||(token&3u)||slot>=27u||!process_access(sp-4,8,3))cpp_device_stop(site);
 int n=cpp_di_owner(MEM32(sp));
 if(n<0||cpp_di_issued[n].kind!=19u||!cpp_di_issued[n].references||MEM32(cpp_di_issued[n].vtable+4u*slot)!=token)cpp_device_stop(site);
 if(slot<=2u){cpp_di_iunknown(site,ret,token);pthread_mutex_unlock(&cpp_device_lock);return 1;}
 if(slot==5u){
  if(!process_access(sp,8,1)||!process_access(MEM32(sp+4),12,3))cpp_device_stop(site);
  const uint32_t desc=MEM32(sp+4);MEM32(desc)=cpp_ctab_storage[n]+cpp_ctab_creator[n];MEM32(desc+4)=cpp_ctab_version[n];MEM32(desc+8)=cpp_ctab_count[n];
  cpp_di_return(ret,token,2,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(slot==8u){
  if(!process_access(sp,12,1)||MEM32(sp+4))cpp_device_stop(site);
  const uint32_t index=MEM32(sp+8);
  cpp_di_return(ret,token,3,index<cpp_ctab_count[n]?cpp_ctab_storage[n]+cpp_ctab_info[n]+20u*index:0u);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
#ifdef SH2_WHOLE_GAME
 if(slot==20u){
  /* SetVectorArray(device, constant, vectors, count) for a float4 constant of one register (the
     game's ConstantAlphaBlit, 0x67D307). Measured on d3dx9_40.dll
     (manifests/windows/d3dx_set_vector_windows_reference.json): the DLL calls the device's
     SetPixelShaderConstantF for a pixel shader's table (SetVertexShaderConstantF for a vertex
     shader's) at the constant's register with min(count, 1) registers, also for count 0, and
     returns D3D_OK. Other constants, and a device that is not the game's, stop. */
  if(!process_access(sp,20,1))cpp_device_stop(site);
  const uint32_t device=MEM32(sp+4),handle=MEM32(sp+8),vectors=MEM32(sp+12),count=MEM32(sp+16);
  const uint32_t first=cpp_ctab_storage[n]+cpp_ctab_info[n];
  if(handle<first||handle>=first+20u*cpp_ctab_count[n]||(handle-first)%20u||!process_access(handle,20,1))cpp_device_stop(site);
  const uint32_t type=cpp_ctab_storage[n]+MEM32(handle+12);
  if(!process_access(type,16,1)||(MEM32(handle+4)&0xffffu)!=2u||(MEM32(handle+8)&0xffffu)!=1u||
     MEM32(type)!=0x00030001u||MEM32(type+4)!=0x00040001u||(MEM32(type+8)&0xffffu)!=1u)cpp_device_stop(site);
  const int owner=cpp_di_owner(device);if(owner<0||cpp_di_issued[owner].kind!=8u)cpp_device_stop(site);
  const uint32_t written=count?1u:0u;
  if(written&&!process_access(vectors,16,1))cpp_device_stop(site);
  cpp_d3dx_shader_constants((cpp_ctab_version[n]>>16)==0xffffu,MEM32(handle+4)>>16,vectors,written,site);
  cpp_di_return(ret,token,5,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
#endif
#ifdef SH2_WHOLE_GAME
 /* Diagnostic: the method and, for a handle into this table, the constant it names. */
 {
  const uint32_t first=cpp_ctab_storage[n]+cpp_ctab_info[n],handle=process_access(sp+8,4,1)?MEM32(sp+8):0u;
  fprintf(stderr,"ID3DXConstantTable method %u refused (table version %08X, %u constants)",slot,cpp_ctab_version[n],cpp_ctab_count[n]);
  if(handle>=first&&handle<first+20u*cpp_ctab_count[n]&&!((handle-first)%20u)&&process_access(handle,20,1)){
   const uint32_t type=cpp_ctab_storage[n]+MEM32(handle+12);
   fprintf(stderr,": constant %s, register set %u index %u count %u",cpp_checked_string(cpp_ctab_storage[n]+MEM32(handle),260),
           MEM32(handle+4)&0xffffu,MEM32(handle+4)>>16,MEM32(handle+8)&0xffffu);
   if(process_access(type,16,1))fprintf(stderr,", class %u type %u rows %u columns %u elements %u",MEM32(type)&0xffffu,MEM32(type)>>16,
           MEM32(type+4)&0xffffu,MEM32(type+4)>>16,MEM32(type+8)&0xffffu);
  }
  fputc('\n',stderr);
 }
#endif
 cpp_device_stop(site);return 1;
}

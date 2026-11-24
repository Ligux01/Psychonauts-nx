/* Guest vertex and pixel shaders: token-walked bytecode into the guarded SM2 translator. */
static int cpp_shader_parent[CPP_DI_LIMIT];
static uint32_t cpp_shader_host[CPP_DI_LIMIT],cpp_shader_size[CPP_DI_LIMIT];
static uint8_t *cpp_shader_code[CPP_DI_LIMIT];
/* Operands after an instruction token, or UINT32_MAX when ps_1_1 has no reviewed length. */
static uint32_t cpp_shader_operands(uint32_t version,uint32_t token){
 if(version!=0xffff0101u)return (token>>24)&15u;
 if((token>>16)&~0x4000u)return UINT32_MAX;
 switch(token&0xffffu){
 case 0x42u:return 1;case 0x43u:case 0x47u:case 0x48u:case 0x49u:case 0x4du:case 0x01u:return 2;case 0x02u:case 0x03u:case 0x05u:case 0x08u:return 3;
 case 0x04u:case 0x12u:case 0x50u:return 4;case 0x51u:return 5;default:return UINT32_MAX;
 }
}
/* Dword count through END, or 0 outside the admitted layout. */
static uint32_t cpp_shader_dwords(uint32_t base,int pixel){
 if(!process_access(base,4,1))return 0;
 const uint32_t version=MEM32(base);
 if(pixel?(version!=0xffff0200u&&version!=0xffff0101u):version!=0xfffe0200u)return 0;
 uint32_t index=1;
 while(index<16384u){
  uint64_t address=(uint64_t)base+4u*index;
  if(address+4u>UINT32_MAX||!process_access((uint32_t)address,4,1))return 0;
  uint32_t token=MEM32((uint32_t)address);
  if(token==0xffffu)return index+1u;
  if((token&0xffffu)==0xfffeu){index+=1u+((token>>16)&0x7fffu);continue;}
  const uint32_t operands=cpp_shader_operands(version,token);if(operands==UINT32_MAX)return 0;
  index+=1u+operands;
 }
 return 0;
}
static int cpp_d3d9_shader_call(uint32_t site,uint32_t ret,uint32_t token){
 int factory=token==0xfd18016cu||token==0xfd1801a8u;uint32_t family=token&0xffff0000u;
 if(!factory&&family!=0xfd210000u&&family!=0xfd220000u)return 0;
 pthread_mutex_lock(&cpp_device_lock);uint32_t sp=g_esp;unsigned slot=(token&65535u)/4u;
 if(ret!=site+2||(token&3u)||(!factory&&slot>=5u)||!process_access(sp-4,8,3))cpp_device_stop(site);
 int n=cpp_di_owner(MEM32(sp));unsigned kind=factory?8u:family==0xfd220000u?18u:17u;
 if(n<0||cpp_di_issued[n].kind!=kind||!cpp_di_issued[n].references||MEM32(cpp_di_issued[n].vtable+4u*slot)!=token)cpp_device_stop(site);
 if(factory){
  int pixel=token==0xfd1801a8u;
  if(!process_access(sp,12,1))cpp_device_stop(site);
  uint32_t function=MEM32(sp+4),out=MEM32(sp+8),dwords=cpp_shader_dwords(function,pixel);
  if(!dwords||!process_access(out,4,3)||cpp_di_count>=CPP_DI_LIMIT||cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);
  uint32_t handle=window_host_shader_create(XBOX_PTR(function),4u*dwords);if(!handle)cpp_device_stop(site);
  unsigned row=cpp_di_count;uint32_t object=cpp_di_issue(pixel?18:17);uint8_t *code=malloc(4u*dwords);if(!code)exit(91);memcpy(code,XBOX_PTR(function),4u*dwords);cpp_shader_code[row]=code;cpp_shader_size[row]=4u*dwords;cpp_shader_parent[row]=n;cpp_shader_host[row]=handle;++cpp_di_issued[n].references;MEM32(out)=object;
  cpp_di_return(ret,token,3,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(slot==4u){
  if(!process_access(sp,12,1)||!cpp_shader_code[n])cpp_device_stop(site);
  uint32_t data=MEM32(sp+4),size_pointer=MEM32(sp+8),bytes=cpp_shader_size[n];
  if(!process_access(size_pointer,4,3))cpp_device_stop(site);
  if(!data)MEM32(size_pointer)=bytes;
  else{
   if(MEM32(size_pointer)!=bytes||!process_access(data,bytes,3)||((uint64_t)data<(uint64_t)size_pointer+4u&&(uint64_t)size_pointer<(uint64_t)data+bytes))cpp_device_stop(site);
   memcpy((void*)XBOX_PTR(data),cpp_shader_code[n],bytes);
  }
  cpp_di_return(ret,token,3,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(slot>2u)cpp_device_stop(site);
 if(slot==2u&&cpp_di_issued[n].references==1u){
  int parent=cpp_shader_parent[n];
  if(parent<0||cpp_di_issued[parent].kind!=8u||cpp_di_owner(cpp_di_issued[parent].object)!=parent||!window_host_request(31,cpp_shader_host[n],0,NULL))cpp_device_stop(site);
  if(cpp_di_issued[parent].references==1u){if(cpp_device_parent<0||!window_host_request(7,0,0,NULL))cpp_device_stop(site);--cpp_di_issued[cpp_device_parent].references;cpp_device_parent=-1;}
  --cpp_di_issued[parent].references;cpp_shader_host[n]=0;free(cpp_shader_code[n]);cpp_shader_code[n]=NULL;
 }
 cpp_di_iunknown(site,ret,token);pthread_mutex_unlock(&cpp_device_lock);return 1;
}

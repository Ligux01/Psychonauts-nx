/* Reached vertex declarations: structural validation; draws map attributes. */
static int cpp_decl_parent[CPP_DI_LIMIT];
/* The elements of each declaration (D3DVERTEXELEMENT9, 8 bytes each, without the end marker),
   copied when it is created: draws read them. */
static uint8_t *cpp_decl_elements[CPP_DI_LIMIT];
static uint32_t cpp_decl_count[CPP_DI_LIMIT];
static void cpp_decl_remember(unsigned row,uint32_t base){
 uint32_t count=0;
 while(count<64u&&(MEM32(base+8u*count)&0xffffu)!=255u)count++;
 cpp_decl_elements[row]=malloc(8u*count+1u);
 if(!cpp_decl_elements[row])exit(91);
 memcpy(cpp_decl_elements[row],(const void*)XBOX_PTR(base),8u*count);
 cpp_decl_count[row]=count;
}
static int cpp_decl_valid(uint32_t base){
 uint32_t seen[14]={0};
 for(uint32_t n=0;n<65u;n++){
  uint64_t address=(uint64_t)base+8u*n;
  if(address+8u>UINT32_MAX||!process_access((uint32_t)address,8,1))return 0;
  uint32_t first=MEM32((uint32_t)address),second=MEM32((uint32_t)address+4u);
  uint32_t stream=first&0xffffu,offset=first>>16,type=second&255u,method=(second>>8)&255u,usage=(second>>16)&255u,index=second>>24;
  if(stream==255u)return n&&!offset&&type==17u&&!method&&!usage&&!index;
  if(n==64u||stream>=16u||type>=17u||method>6u||usage>13u||index>=16u||(seen[usage]&(1u<<index)))return 0;
  seen[usage]|=1u<<index;
 }
 return 0;
}
static int cpp_d3d9_decl_call(uint32_t site,uint32_t ret,uint32_t token){
 int factory=token==0xfd180158u;
 if(!factory&&(token&0xffff0000u)!=0xfd200000u)return 0;
 pthread_mutex_lock(&cpp_device_lock);uint32_t sp=g_esp;unsigned slot=(token&65535u)/4u;
 if(ret!=site+2||(token&3u)||(!factory&&slot>=5u)||!process_access(sp-4,8,3))cpp_device_stop(site);
 int n=cpp_di_owner(MEM32(sp));
 if(n<0||cpp_di_issued[n].kind!=(factory?8u:16u)||!cpp_di_issued[n].references||MEM32(cpp_di_issued[n].vtable+4u*slot)!=token)cpp_device_stop(site);
 if(factory){
  if(!process_access(sp,12,1))cpp_device_stop(site);
  uint32_t elements=MEM32(sp+4),out=MEM32(sp+8);
  if(!process_access(out,4,3)||!cpp_decl_valid(elements)||cpp_di_count>=CPP_DI_LIMIT||cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);
  unsigned row=cpp_di_count;uint32_t object=cpp_di_issue(16);cpp_decl_parent[row]=n;cpp_decl_remember(row,elements);++cpp_di_issued[n].references;MEM32(out)=object;
  cpp_di_return(ret,token,3,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(slot>2u)cpp_device_stop(site);
 if(slot==2u&&cpp_di_issued[n].references==1u){
  int parent=cpp_decl_parent[n];
  if(parent<0||cpp_di_issued[parent].kind!=8u||cpp_di_owner(cpp_di_issued[parent].object)!=parent)cpp_device_stop(site);
  if(cpp_di_issued[parent].references==1u){if(cpp_device_parent<0||!window_host_request(7,0,0,NULL))cpp_device_stop(site);--cpp_di_issued[cpp_device_parent].references;cpp_device_parent=-1;}
  --cpp_di_issued[parent].references;
 }
 cpp_di_iunknown(site,ret,token);pthread_mutex_unlock(&cpp_device_lock);return 1;
}

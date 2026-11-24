/* ID3DXBuffer as reached: bounded guest storage with pointer and size accessors. */
static uint32_t cpp_d3dx_buffer_storage[CPP_DI_LIMIT],cpp_d3dx_buffer_size[CPP_DI_LIMIT];
static uint32_t cpp_d3dx_buffer_create(uint32_t size,uint32_t out,uint32_t token){
 if(!size||size>1048576u||!process_access(out,4,3)||cpp_di_count>=CPP_DI_LIMIT)lock_stop_at(8,token);
 unsigned row=cpp_di_count;uint32_t object=cpp_di_issue(15),storage=galloc(size);if(!storage)exit(91);
 cpp_d3dx_buffer_storage[row]=storage;cpp_d3dx_buffer_size[row]=size;MEM32(out)=object;return 0;
}
static int cpp_d3dx_buffer_call(uint32_t site,uint32_t ret,uint32_t token){
 if((token&0xffff0000u)!=0xfd1f0000u)return 0;
 pthread_mutex_lock(&cpp_device_lock);uint32_t sp=g_esp;unsigned slot=(token&65535u)/4u;
 if(ret!=site+2||(token&3u)||slot>=5u||!process_access(sp-4,8,3))cpp_device_stop(site);
 int n=cpp_di_owner(MEM32(sp));
 if(n<0||cpp_di_issued[n].kind!=15u||!cpp_di_issued[n].references||MEM32(cpp_di_issued[n].vtable+4u*slot)!=token)cpp_device_stop(site);
 if(slot<=2u){cpp_di_iunknown(site,ret,token);pthread_mutex_unlock(&cpp_device_lock);return 1;}
 cpp_di_return(ret,token,1,slot==3u?cpp_d3dx_buffer_storage[n]:cpp_d3dx_buffer_size[n]);
 pthread_mutex_unlock(&cpp_device_lock);return 1;
}

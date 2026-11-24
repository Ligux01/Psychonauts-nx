#ifdef SH2_SOUND_DLLS
#include "openal_bridge.h"
#endif
/* Silent OpenAL; see tools/contracts/guest_openal.py (with the sound DLLs, the host's OpenAL: openal_bridge.h). A device exists because the game treats a failed
 * open as fatal. No audio is produced. */
/* The exports' tokens: outside the host objects' kind families (0xFD100000 + kind * 0x10000; kind
 * 20, plain surfaces, is 0xFD240000, where these were until the game first called OpenAL, M6). */
#define CPP_OPENAL_TOKENS 0xfdf00000u
static const char *const cpp_openal_exports[]={"alcGetString","alcOpenDevice","alcCloseDevice","alcCreateContext","alcDestroyContext","alcMakeContextCurrent","alIsExtensionPresent","alGenSources","alDeleteSources","alGetError"};
static int cpp_openal_device,cpp_openal_context;
static uint32_t cpp_openal_next_source=1,cpp_openal_name;
static int cpp_openal_call(uint32_t site,uint32_t ret,uint32_t token){
 if((token&0xffff0000u)!=CPP_OPENAL_TOKENS)return 0;
 pthread_mutex_lock(&cpp_device_lock);const uint32_t sp=g_esp,slot=(token&0xffffu)/4u;uint32_t result=0;
 if(ret!=site+2||(token&3u)||slot>=10u||!process_access(sp-4,4,3)||!process_access(sp,8,1))cpp_device_stop(site);
 const uint32_t first=MEM32(sp),second=MEM32(sp+4);
#ifdef SH2_SOUND_DLLS
 /* With the sound DLLs: the host's OpenAL (openal_bridge.h). */
 if(slot==0u)result=al_bridge_get_string(first,second);
 else if(slot==1u)result=al_bridge_open(first);
 else if(slot==2u)result=al_bridge_close(first);
 else if(slot==3u)result=al_bridge_create_context(first,second);
 else if(slot==4u)result=al_bridge_destroy_context(first);
 else if(slot==5u)result=al_bridge_make_current(first);
 else if(slot==6u)result=alIsExtensionPresent(cpp_checked_string(first,240));
 else if(slot==7u||slot==8u){
  if(!first||first>256u||!process_access(second,4u*first,slot==7u?3:1))cpp_device_stop(site);
  ALuint names[256];
  if(slot==7u){alGenSources((ALsizei)first,names);for(uint32_t i=0;i<first;i++)MEM32(second+4u*i)=names[i];}
  else{for(uint32_t i=0;i<first;i++)names[i]=MEM32(second+4u*i);alDeleteSources((ALsizei)first,names);}
 }
 else result=(uint32_t)alGetError();
 cpp_di_return(ret,token,0,result);pthread_mutex_unlock(&cpp_device_lock);return 1;
#endif
 if(slot==0u){
  if(!first){if(second!=0x1004u&&second!=0x1005u)cpp_device_stop(site);}
  else{if(first!=0x0f050100u||!cpp_openal_device||second!=0x1005u)cpp_device_stop(site);result=cpp_openal_name;}
 }
 else if(slot==1u){
  if(cpp_openal_device||(first&&strcmp(cpp_checked_string(first,64),"DirectSound3D")&&strcmp(cpp_checked_string(first,64),"DirectSound")))cpp_device_stop(site);
  cpp_openal_device=1;result=0x0f050100u;
  if(!cpp_openal_name){cpp_openal_name=galloc(14);if(!cpp_openal_name)exit(91);memcpy((void*)XBOX_PTR(cpp_openal_name),"DirectSound3D",14);}
 }else if(slot==2u){if(first!=0x0f050100u||!cpp_openal_device||cpp_openal_context)cpp_device_stop(site);cpp_openal_device=0;result=1;}
 else if(slot==3u){if(first!=0x0f050100u||!cpp_openal_device||second||cpp_openal_context)cpp_device_stop(site);cpp_openal_context=1;result=0x0f050200u;}
 else if(slot==4u){if(first!=0x0f050200u||!cpp_openal_context)cpp_device_stop(site);cpp_openal_context=0;}
 else if(slot==5u){if(first&&(first!=0x0f050200u||!cpp_openal_context))cpp_device_stop(site);result=1;}
 else if(slot==6u){if(!first)cpp_device_stop(site);(void)cpp_checked_string(first,240);}
 else if(slot==7u||slot==8u){
  if(!first||first>64u||!process_access(second,4u*first,slot==7u?3:1))cpp_device_stop(site);
  for(uint32_t i=0;i<first;i++){
   if(slot==7u)MEM32(second+4u*i)=cpp_openal_next_source++;
   else if(!MEM32(second+4u*i)||MEM32(second+4u*i)>=cpp_openal_next_source)cpp_device_stop(site);
  }
 }
 cpp_di_return(ret,token,0,result);pthread_mutex_unlock(&cpp_device_lock);return 1;
}

#include <pthread.h>
static pthread_mutex_t cpp_device_lock=PTHREAD_MUTEX_INITIALIZER;
static int cpp_device_parent=-1;
static uint32_t cpp_query_host[CPP_DI_LIMIT];
static int cpp_query_parent[CPP_DI_LIMIT];
#ifdef SH2_WHOLE_GAME
static void cpp_state_report(FILE *out); /* d3d9_state_fixture.h */
#endif
/* A Direct3D call the runtime does not accept: say which, with its stack arguments. */
#ifndef CPP_DEVICE_TOKEN
#define CPP_DEVICE_TOKEN 1
static uint32_t cpp_device_token; /* the host-object method being answered (dinput_fixture.h sets it) */
#endif
static void cpp_device_stop(uint32_t site){
 fprintf(stderr,"Direct3D call refused near %08X (method token %08X):",site,cpp_device_token);
 for(unsigned i=0;i<10&&process_access(g_esp+4u*i,4,1);i++)fprintf(stderr," %08X",MEM32(g_esp+4u*i));
#ifdef PSYCH_D3D9_NATIVE
 fprintf(stderr," (graphics host: %s)",psych_d9_host_error());
#endif
 fputc('\n',stderr);
#ifdef SH2_WHOLE_GAME
 {
  /* The device state goes to a file beside the recording: the run's error output is cut short. */
  char path[4096];
  const char *folder=getenv("PSYCHONAUTS_RECORD_DIR");
  FILE *report=folder&&snprintf(path,sizeof path,"%s/d3d9-refused.txt",folder)<(int)sizeof path?fopen(path,"w"):NULL;
  cpp_state_report(report?report:stderr);
  if(report)fclose(report);
 }
#endif
 pthread_mutex_unlock(&cpp_device_lock);lock_stop_at(9,site);
}
static int cpp_d3d9_device_call(uint32_t site,uint32_t ret,uint32_t token){
 if(site!=0x67bd50&&(token&0xffff0000u)!=0xfd180000u
#ifdef SH2_D3D9_QUERIES
 &&(token&0xffff0000u)!=0xfd190000u
#endif
 )return 0;
 pthread_mutex_lock(&cpp_device_lock);uint32_t sp=g_esp;
 if(ret!=site+2||!process_access(sp-4,8,3))cpp_device_stop(site);
 int n=cpp_di_owner(MEM32(sp));if(n<0)cpp_device_stop(site);
 if((token&0xffff0000u)==0xfd180000u||(token&0xffff0000u)==0xfd190000u){
  unsigned slot=(token&0xffffu)/4;
  unsigned query=(token&0xffff0000u)==0xfd190000u;
  if(cpp_di_issued[n].kind!=(query?9:8)||token&3||slot>=(query?8:119)||!process_access(cpp_di_issued[n].vtable+4*slot,4,1)||MEM32(cpp_di_issued[n].vtable+4*slot)!=token)cpp_device_stop(site);
#ifdef SH2_D3D9_QUERIES
#ifdef PSYCH_D3D9_NATIVE
  if(query&&slot==6){
   if(!process_access(sp,8,1)||!window_host_request(PSYCH_D9_OP_QUERY_ISSUE,cpp_query_host[n],MEM32(sp+4),NULL))cpp_device_stop(site);
   cpp_di_return(ret,token,2,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
  }
  if(query&&slot==7){
   if(!process_access(sp,16,1))cpp_device_stop(site);
   uint32_t out=MEM32(sp+4),samples;
   if(out?(MEM32(sp+8)!=4||!process_access(out,4,3)):MEM32(sp+8)!=0)cpp_device_stop(site);
   int ready=psych_d9_host_query_data(cpp_query_host[n],MEM32(sp+12),out?&samples:NULL);
   if(ready<0)cpp_device_stop(site);
   if(ready&&out)MEM32(out)=samples;
   cpp_di_return(ret,token,4,ready?0:1);pthread_mutex_unlock(&cpp_device_lock);return 1;
  }
#endif
  if(!query&&slot==118){
   if(!process_access(sp,12,1))cpp_device_stop(site);
   uint32_t type=MEM32(sp+4),out=MEM32(sp+8),hr=0;
   if(type==0||type==UINT32_MAX)hr=0x8876086au;
   else {
    if(type!=9||(out&&!process_access(out,4,3)))cpp_device_stop(site);
    uint32_t supported=window_host_request(10,0,0,NULL);if(supported!=1&&supported!=2)cpp_device_stop(site);
    if(supported==1)hr=0x8876086au;
    else if(out){
     if(cpp_di_count>=CPP_DI_LIMIT||cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);
     uint32_t handle=window_host_request(8,0,0,NULL);if(!handle)cpp_device_stop(site);
     unsigned q=cpp_di_count;uint32_t object=cpp_di_issue(9);cpp_query_host[q]=handle;cpp_query_parent[q]=n;++cpp_di_issued[n].references;MEM32(out)=object;
    }
   }
   cpp_di_return(ret,token,3,hr);pthread_mutex_unlock(&cpp_device_lock);return 1;
  }
#endif
#ifdef SH2_D3D9_GAMMA_NOCAP
  if(!query&&slot==7){
   static const uint32_t caps[76]={CPP_D3D9_CAPS_WORDS};
   if(!process_access(sp,8,1)||!process_access(MEM32(sp+4),sizeof caps,3))cpp_device_stop(site);
   memcpy(XBOX_PTR(MEM32(sp+4)),caps,sizeof caps);cpp_di_return(ret,token,2,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
  }
  if(!query&&slot==21){
   static const uint32_t gamma_caps[76]={CPP_D3D9_CAPS_WORDS};
   if(gamma_caps[3]&0x20000u||!process_access(sp,16,1)||MEM32(sp+4)||MEM32(sp+8)!=1||!process_access(MEM32(sp+12),1536,1))cpp_device_stop(site);
   uint32_t saved_eax=g_eax;cpp_di_return(ret,token,4,saved_eax);pthread_mutex_unlock(&cpp_device_lock);return 1;
  }
#endif
#ifdef SH2_WHOLE_GAME
  /* EvictManagedResources(this): the game calls it before loading a level (0x67D12F). Windows
   * drops managed resources' video-memory copies and returns D3D_OK; they stay valid, so for
   * the graphics host, which keeps one copy, there is nothing to do. */
  if(!query&&slot==5){
   if(!process_access(sp,4,1))cpp_device_stop(site);
   cpp_di_return(ret,token,1,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
  }
#endif
  if(slot>2)cpp_device_stop(site);
  if(!process_access(sp,slot?4:12,1)||(slot!=2&&cpp_di_issued[n].references==UINT32_MAX))cpp_device_stop(site);
  if(slot==0){
   uint32_t guid=MEM32(sp+4),out=MEM32(sp+8);static const unsigned char zero[16]={0};
   if(!process_access(guid,16,1)||!process_access(out,4,3))cpp_device_stop(site);
   if(memcmp(XBOX_PTR(guid),cpp_di_unknown_iid,16)&&memcmp(XBOX_PTR(guid),query?cpp_d3d9_query_iid:cpp_d3d9_device_iid,16)&&memcmp(XBOX_PTR(guid),zero,16))cpp_device_stop(site);
  }
  if(slot==2&&cpp_di_issued[n].references==1){
   if(query){
    int parent=cpp_query_parent[n];if(parent<0||cpp_di_issued[parent].kind!=8||cpp_di_owner(cpp_di_issued[parent].object)!=parent||MEM32(cpp_di_issued[parent].vtable+8)!=0xfd180008u)cpp_device_stop(site);
    if(!window_host_request(9,cpp_query_host[n],0,NULL))cpp_device_stop(site);
    if(cpp_di_issued[parent].references==1){if(!window_host_request(7,0,0,NULL)||cpp_device_parent<0)cpp_device_stop(site);--cpp_di_issued[cpp_device_parent].references;cpp_device_parent=-1;}
    --cpp_di_issued[parent].references;cpp_query_host[n]=0;
   }else{if(!window_host_request(7,0,0,NULL)||cpp_device_parent<0)cpp_device_stop(site);--cpp_di_issued[cpp_device_parent].references;cpp_device_parent=-1;}
  }
  cpp_di_iunknown(site,ret,token);pthread_mutex_unlock(&cpp_device_lock);return 1;
 }
 if(token!=0xfd170040u||cpp_di_issued[n].kind!=7||!process_access(sp,28,1)||!process_access(cpp_di_issued[n].vtable+64,4,1)||MEM32(cpp_di_issued[n].vtable+64)!=token)cpp_device_stop(site);
 uint32_t pp=MEM32(sp+20),out=MEM32(sp+24);
 if(!process_access(pp,56,3)||!process_access(out,4,3))cpp_device_stop(site);
 static const uint32_t expected[14]={640,480,21,0,0,0,2,0,0,1,75,0,60,0};
 if(MEM32(sp+8)!=1||MEM32(sp+12)!=0x10001||memcmp(XBOX_PTR(pp),expected,56))cpp_device_stop(site);
 if((MEM32(sp+4)==0xffffffffu&&MEM32(sp+16)==0x46)||(!MEM32(sp+4)&&(MEM32(sp+16)==0||MEM32(sp+16)==0x66))){MEM32(out)=0;cpp_di_return(ret,token,7,0x8876086cu);pthread_mutex_unlock(&cpp_device_lock);return 1;}
 static const uint32_t caps[76]={CPP_D3D9_CAPS_WORDS};if(!(caps[7]&0x10000))cpp_device_stop(site);
 if(MEM32(sp+4)||MEM32(sp+8)!=1||MEM32(sp+12)!=0x10001||MEM32(sp+16)!=0x46||memcmp(XBOX_PTR(pp),expected,56)||cpp_di_count>=CPP_DI_LIMIT||cpp_device_parent>=0||cpp_di_issued[n].references==UINT32_MAX)cpp_device_stop(site);
 if(!window_host_request(6,640,480,NULL))cpp_device_stop(site);
 uint32_t obj=cpp_di_issue(8);cpp_device_parent=n;++cpp_di_issued[n].references;MEM32(pp+12)=1;MEM32(out)=obj;cpp_di_return(ret,token,7,0);pthread_mutex_unlock(&cpp_device_lock);return 1;
}

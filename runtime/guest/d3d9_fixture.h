#include <pthread.h>
/* 256: the sound DLLs' C runtimes add their locks to the game's (roadmap M6). */
static struct {uint32_t address,owner,depth;pthread_mutex_t mutex;} cpp_d3d9_cs[256];
static unsigned cpp_d3d9_cs_count;
static void cpp_d3d9_initialize_cs(uint32_t address) {
    if (!address || !process_access(address, 24, 3)) lock_stop_at(8, process_crt_target);
    unsigned slot = cpp_d3d9_cs_count;
    for (unsigned i = 0; i < cpp_d3d9_cs_count; i++) {
        if (cpp_d3d9_cs[i].address == address) lock_stop_at(8, process_crt_target);
        if (!cpp_d3d9_cs[i].address && slot == cpp_d3d9_cs_count) slot = i;
    }
    if (slot == sizeof cpp_d3d9_cs / sizeof *cpp_d3d9_cs) lock_stop_at(8, process_crt_target);
    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) || pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) ||
        pthread_mutex_init(&cpp_d3d9_cs[slot].mutex, &attr) || pthread_mutexattr_destroy(&attr)) exit(91);
    cpp_d3d9_cs[slot].address = address;
    if (slot == cpp_d3d9_cs_count) cpp_d3d9_cs_count++;
    MEM32(address) = MEM32(address + 4) = 0xffffffffu;
    for (unsigned i = 2; i < 6; i++) MEM32(address + 4 * i) = 0;
}

#ifdef CPP_IMPORT_DELETECRITICALSECTION
static void cpp_d3d9_delete_cs(uint32_t address) {
    if (!address || !process_access(address, 24, 3)) lock_stop_at(8, process_crt_target);
    unsigned slot = 0;
    while (slot < cpp_d3d9_cs_count && cpp_d3d9_cs[slot].address != address) slot++;
    if (slot == cpp_d3d9_cs_count || cpp_d3d9_cs[slot].depth || cpp_d3d9_cs[slot].owner)
        lock_stop_at(8, process_crt_target);
    if (pthread_mutex_destroy(&cpp_d3d9_cs[slot].mutex)) exit(91);
    cpp_d3d9_cs[slot].address = 0;
    memset((void *)XBOX_PTR(address), 0, 24);
}
#endif

/* Guest thread creation remains guarded. Contention between distinct guest TIBs
   requires a scheduler contract; reject it before blocking or effects. */
static void cpp_d3d9_cs_operation(uint32_t a,uint32_t tib,int enter){
 unsigned i=0;while(i<cpp_d3d9_cs_count&&cpp_d3d9_cs[i].address!=a)i++;
 if(!a||!tib||i==cpp_d3d9_cs_count||!process_access(a,24,3))lock_stop_at(8,process_crt_target);
 if(enter){
#ifdef SH2_WHOLE_GAME
  /* Owned by another guest thread: wait for it through the scheduler (guest_threads.h). */
  if(cpp_d3d9_cs[i].owner&&cpp_d3d9_cs[i].owner!=tib)guest_threads_wait_for(a,cpp_cs_owned_by_other);
#endif
  if((cpp_d3d9_cs[i].owner&&cpp_d3d9_cs[i].owner!=tib)||cpp_d3d9_cs[i].depth==0xffffffffu)lock_stop_at(8,process_crt_target);
  if(pthread_mutex_lock(&cpp_d3d9_cs[i].mutex))exit(91);
  cpp_d3d9_cs[i].owner=tib;cpp_d3d9_cs[i].depth++;
 }else{
  if(cpp_d3d9_cs[i].owner!=tib||!cpp_d3d9_cs[i].depth)lock_stop_at(8,process_crt_target);
  if(pthread_mutex_unlock(&cpp_d3d9_cs[i].mutex))exit(91);
  if(!--cpp_d3d9_cs[i].depth) {
   cpp_d3d9_cs[i].owner=0;
#ifdef SH2_WHOLE_GAME
   guest_threads_release(a);
#endif
  }
 }
}
#ifdef SH2_WHOLE_GAME
static int cpp_cs_owned_by_other(uint32_t address){
 for(unsigned i=0;i<cpp_d3d9_cs_count;i++)
  if(cpp_d3d9_cs[i].address==address)return cpp_d3d9_cs[i].owner&&cpp_d3d9_cs[i].owner!=g_fs_base;
 return 0;
}
#endif
static uint32_t cpp_d3d9_factory(uint32_t v){if(v==0||v==33)return 0;if(v==31||v==32)return cpp_di_issue(7);lock_stop_at(8,process_crt_target);return 0;}

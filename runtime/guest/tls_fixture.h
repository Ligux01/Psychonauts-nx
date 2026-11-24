/* Windows API TLS state belongs to the guest process and guest TIB identity.
 * Host pointers are private bookkeeping only. No host pointer enters guest RAM.
 * The API layer does not yet expose direct TEB TLS-array access or CreateThread.
 */
#include <pthread.h>
struct cpp_tls_thread {uint32_t tib,values[1088];struct cpp_tls_thread *next;};
static struct cpp_tls_thread *cpp_tls_threads;
static unsigned char cpp_tls_used[1088];
static pthread_mutex_t cpp_tls_mutex=PTHREAD_MUTEX_INITIALIZER;
static uint32_t cpp_tls_call(unsigned op,uint32_t index,uint32_t value) {
    if(!g_fs_base || !process_access(g_fs_base+0x34,4,3))exit(91);
    pthread_mutex_lock(&cpp_tls_mutex);
    struct cpp_tls_thread *t=cpp_tls_threads;
    while(t && t->tib!=g_fs_base)t=t->next;
    if(!t){t=calloc(1,sizeof *t);if(!t)exit(91);t->tib=g_fs_base;t->next=cpp_tls_threads;cpp_tls_threads=t;}
    uint32_t result=0,error=0;int set_error=0;
    if(op==0){
        for(index=0;index<1088 && cpp_tls_used[index];index++);
        if(index==1088){result=0xffffffffu;error=8;set_error=1;}
        else {cpp_tls_used[index]=1;t->values[index]=0;result=index;}
    } else if(op==4){error=index;set_error=1;}
    else if(index>=1088){error=87;set_error=1;}
    else if(op==1){if(!cpp_tls_used[index]){error=87;set_error=1;}else{cpp_tls_used[index]=0;for(struct cpp_tls_thread *p=cpp_tls_threads;p;p=p->next)p->values[index]=0;result=1;}}
    else if(op==2){result=t->values[index];set_error=1;}
    else if(op==3){t->values[index]=value;result=1;}
    else exit(91);
    if(set_error)MEM32(g_fs_base+0x34)=error;
    pthread_mutex_unlock(&cpp_tls_mutex);return result;
}

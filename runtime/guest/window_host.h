/* The game program (desktop and Switch): the native graphics host. Earlier Switch diagnostics:
 * SH2's SDL backend. The Linux harness: the Python provider over a socket. */
#if defined(PSYCH_D3D9_NATIVE)
/* The game program: the graphics host is linked in (runtime/d3d9/d3d9_host.c). */
#include "../d3d9/d3d9_host.h"
static uint32_t window_host_request(unsigned op,uint32_t w,uint32_t h,const char *title) {
    return psych_d9_host_request(op,w,h,title);
}
#ifdef SH2_D3D9_MANAGED_ARGB
static uint32_t window_host_transfer(unsigned op,uint32_t handle,uint32_t level,const void *data,size_t size) {
    return psych_d9_host_transfer(op,handle,level,data,size);
}
#endif
#elif defined(__SWITCH__)
/* Earlier Switch diagnostics: SH2's SDL window backend. */
uint32_t sh2_window_create(const char *,uint32_t,uint32_t);
uint32_t sh2_window_alive(uint32_t);
uint32_t sh2_window_destroy(uint32_t);
int32_t sh2_input_count(void);
int32_t sh2_window_input_focus(uint32_t);
static uint32_t window_host_request(unsigned op,uint32_t w,uint32_t h,const char *title) {
    static uint32_t id;
    if(op==5){int32_t n=sh2_window_input_focus(id);return n<0?0:(uint32_t)n+1;}
    if(op==4){int32_t n=sh2_input_count();return n<0?0:(uint32_t)n+1;}
    if(op==1)return id=sh2_window_create(title,w,h);
    if(op==2)return sh2_window_alive(id);
    if(op==3){uint32_t r=sh2_window_destroy(id);id=0;return r;}
    return 0;
}
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
static int window_transport_fd=-1;
static uint32_t window_host_request(unsigned op,uint32_t w,uint32_t h,const char *title) {
    uint32_t packet[64]={op,w,h,0},reply[4];
    if(window_transport_fd<0) {
        const char *path=getenv("PSYCHONAUTS_WINDOW_SOCKET");
        struct sockaddr_un address={0};address.sun_family=AF_UNIX;
        if(!path || strlen(path)>=sizeof address.sun_path)return 0;
        strcpy(address.sun_path,path);window_transport_fd=socket(AF_UNIX,SOCK_STREAM,0);
        if(window_transport_fd<0)return 0;
        if(connect(window_transport_fd,(struct sockaddr *)&address,sizeof address)){close(window_transport_fd);window_transport_fd=-1;return 0;}
    }
    if(title){if(strlen(title)>239)return 0;memcpy((char *)packet+16,title,strlen(title)+1);}
    size_t offset=0;
    while(offset<sizeof packet) {ssize_t n=send(window_transport_fd,(char *)packet+offset,sizeof packet-offset,MSG_NOSIGNAL);if(n<=0)return 0;offset+=(size_t)n;}
    offset=0;
    while(offset<sizeof reply) {ssize_t n=read(window_transport_fd,(char *)reply+offset,sizeof reply-offset);if(n<=0)return 0;offset+=(size_t)n;}
    return reply[0]?0:op==3?1:reply[1];
}
#ifdef SH2_D3D9_MANAGED_ARGB
static uint32_t window_host_transfer(unsigned op,uint32_t handle,uint32_t level,const void *data,size_t size){
 if(window_transport_fd<0||!data||!size||size>(op==30?65536u:op==20?262144u:op==22?393216u:1048576u))return 0;
 uint32_t packet[64]={op,handle,level,(uint32_t)size},reply[4];
 const void *sources[2]={packet,data};size_t sizes[2]={sizeof packet,size};
 for(unsigned i=0;i<2;i++){size_t offset=0;while(offset<sizes[i]){ssize_t n=send(window_transport_fd,(const char*)sources[i]+offset,sizes[i]-offset,MSG_NOSIGNAL);if(n<=0)return 0;offset+=(size_t)n;}}
 size_t offset=0;while(offset<sizeof reply){ssize_t n=read(window_transport_fd,(char*)reply+offset,sizeof reply-offset);if(n<=0)return 0;offset+=(size_t)n;}
 return reply[0]||(op!=30&&reply[1]!=1)?0:reply[1];
}
#endif
#endif
#if (defined(PSYCH_D3D9_NATIVE) || !defined(__SWITCH__)) && defined(SH2_D3D9_MANAGED_ARGB)
static uint32_t window_host_shader_create(const void*d,size_t n){return window_host_transfer(30,0,0,d,n);}
static uint32_t window_host_upload(uint32_t h,uint32_t l,const void*d,size_t n){return window_host_transfer(18,h,l,d,n);}
#ifdef SH2_D3D9_CUBES
#ifdef SH2_D3D9_BUFFERS
static uint32_t window_host_buffer_upload(uint32_t h,uint32_t o,const void*d,size_t n){return window_host_transfer(22,h,o,d,n);}
#endif
static uint32_t window_host_cube_upload(uint32_t h,uint32_t f,const void*d,size_t n){return window_host_transfer(20,h,f,d,n);}
#endif
#endif

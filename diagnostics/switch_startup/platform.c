#define _GNU_SOURCE
#include "startup_platform.h"
#include "startup_profile.h"
#include "process_config.h"
#include "startup_limits.h"
#include "host.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <setjmp.h>
#ifdef __SWITCH__
#include <switch.h>
#ifdef SH2_APPLICATION_DIAGNOSTIC
#include <SDL2/SDL.h>
extern SDL_Window *rt_window;
uint32_t sh2_window_destroy(uint32_t);
#endif
#else
#include <sys/mman.h>
#include <sys/socket.h>
#include <linux/if_alg.h>
#include <unistd.h>
#include <errno.h>
#endif
struct startup_result startup_result;
static _Thread_local jmp_buf failure;
static _Thread_local int can_abort;
static uint8_t *arena;
static const uint8_t *loading_pe;
static size_t loading_size;
static uint32_t loading_headers;
#ifdef __SWITCH__
static FILE *memory_log;
#endif
extern ptrdiff_t g_xbox_mem_offset;
static void fail(const char *message) {
    snprintf(startup_result.error,sizeof startup_result.error,"%s",message);
    startup_abort(90);
}
_Noreturn void startup_abort(int status) {
    startup_result.status=(unsigned)status;
    if(can_abort)longjmp(failure,1);
    /* Failure before a worker recovery frame is unrecoverable, never PASS. */
    _Exit(status?status:99);
}
/* SH2 host.c reports mapping/thread failures through this runtime hook. */
_Noreturn void rt_fatal(const char *format,...) {
    va_list ap;va_start(ap,format);
    vsnprintf(startup_result.error,sizeof startup_result.error,format,ap);va_end(ap);
    startup_abort(90);
}
void rt_log(const char *format,...) {
    va_list ap;va_start(ap,format);vfprintf(stderr,format,ap);fputc('\n',stderr);va_end(ap);
}
static void startup_native_crash(uintptr_t address) {
    /* SH2 supplies exception/signal capture. Never longjmp from a CPU exception
       stack whose ownership is not established. Preserve its crash log. */
    can_abort=0;
    fprintf(stderr,"Native fault at %llX; last original block/function %08X\n",
        (unsigned long long)address,atomic_load(&startup_result.last_pc));
    fflush(stderr);
    startup_abort(90);
}
void startup_install_crash_handlers(void) {host_crash_handlers(startup_native_crash);}
void startup_last_pc(uint32_t pc) {atomic_store_explicit(&startup_result.last_pc,pc,memory_order_relaxed);}
static uint16_t read_le16(const uint8_t *p) {return p[0]|((uint16_t)p[1]<<8);}
static uint32_t read_le32(const uint8_t *p) {return read_le16(p)|((uint32_t)read_le16(p+2)<<16);}
static int span(size_t size,uint64_t offset,uint64_t count) {return offset<=size && count<=size-offset;}
static void digest(const uint8_t *data,size_t size,uint8_t out[32]) {
#ifdef __SWITCH__
    sha256CalculateHash(out,data,size);
#else
    /* Installed Linux kernel SHA256, also available through QEMU user syscalls.
       No ARM64 libcrypto or C++ cross compiler is installed. */
    int provider=socket(AF_ALG,SOCK_SEQPACKET,0),operation=-1;
    struct sockaddr_alg alg={0};alg.salg_family=AF_ALG;
    strcpy((char *)alg.salg_type,"hash");strcpy((char *)alg.salg_name,"sha256");
    if(provider<0 || bind(provider,(struct sockaddr *)&alg,sizeof alg) ||
       (operation=accept(provider,NULL,NULL))<0)fail("Kernel SHA256 provider unavailable");
    for(size_t offset=0;offset<size;) {
        size_t chunk=size-offset;if(chunk>65536)chunk=65536;
        ssize_t n=send(operation,data+offset,chunk,MSG_MORE);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)fail("Kernel SHA256 input failed");
        offset+=(size_t)n;
    }
    if(send(operation,"",0,0)<0)fail("Kernel SHA256 finalization failed");
    size_t offset=0;
    while(offset<32) {
        ssize_t n=read(operation,out+offset,32-offset);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)fail("Kernel SHA256 output failed");
        offset+=(size_t)n;
    }
    close(operation);close(provider);
#endif
}
int startup_legacy_probe_mode(void) {return atomic_load(&startup_result.memory_mode)==1;}
uint32_t startup_commit_permission(uint32_t va,uint32_t size) {
    for(unsigned i=0;i<sizeof process_regions/sizeof *process_regions;i++)
        if(va==process_regions[i].va && size==process_regions[i].size)
            return (process_regions[i].permissions&2)?3u:1u;
    fail("SH2 commit does not match a declared guest region");
    return 0;
}
void startup_prepare_backing(uint32_t va,uint32_t size,void *mapping) {
    (void)startup_commit_permission(va,size);
    if(!loading_pe || !mapping)fail("Guest initialization outside verified PE load");
    uint8_t *dest=mapping;
    /* SH2 zeroes the backing before this hook. Linux mmap is initially zero too. */
    if(va==PROCESS_IMAGE_BASE)memcpy(dest,loading_pe,loading_headers);
    else if(va>=PROCESS_IMAGE_BASE && va<PROCESS_IMAGE_BASE+PROCESS_IMAGE_SIZE) {
        int found=0;
        for(unsigned i=0;i<STARTUP_SECTION_COUNT;i++) {
            if(va!=PROCESS_IMAGE_BASE+startup_sections[i].rva)continue;
            if(startup_sections[i].raw_size>size ||
               !span(loading_size,startup_sections[i].raw_offset,startup_sections[i].raw_size))fail("PE backing copy outside section");
            memcpy(dest,loading_pe+startup_sections[i].raw_offset,startup_sections[i].raw_size);found=1;break;
        }
        if(!found)fail("Image commit is not a declared PE section");
    } else if(va==PROCESS_TIB)memcpy(dest,startup_tib,sizeof startup_tib);
    else if(va==PROCESS_CRT)memcpy(dest,startup_crt,sizeof startup_crt);
    else if(va==PROCESS_STACK) {
        if(startup_input[4]<va || (uint64_t)startup_input[4]+4>va+size)fail("Initial stack pointer outside backing");
        uint32_t ret=PROCESS_RETURN;memcpy(dest+startup_input[4]-va,&ret,4);
    } else if(va!=PROCESS_HEAP)fail("Unknown guest backing initialization");
    if(va>=PROCESS_IMAGE_BASE && va<PROCESS_IMAGE_BASE+PROCESS_IMAGE_SIZE) {
        for(unsigned i=0;i<STARTUP_PATCH_COUNT;i++) {
            uint32_t address=startup_patches[i].va,value=startup_patches[i].value;
            if(address<PROCESS_IMAGE_BASE || (uint64_t)address+4>PROCESS_IMAGE_BASE+PROCESS_IMAGE_SIZE)
                fail("Patch outside image");
            if(address>=va && (uint64_t)address+4<=va+size)memcpy(dest+address-va,&value,4);
        }
    }
}
#ifdef __SWITCH__
static const char *syscall_name(uint32_t id) {
    switch(id) {
    case 0x73:return "svcSetProcessMemoryPermission";
    case 0x74:return "svcMapProcessMemory";
    case 0x77:return "svcMapProcessCodeMemory";
    case 0x06:return "svcQueryMemory";
    default:return "audit";
    }
}
static void memory_log_flush(void) {
    if(!memory_log || ferror(memory_log) || fflush(memory_log))fail("Cannot persist memory diagnostic log");
}
static Result memory_query(const char *role,uint32_t va,uint32_t size,const void *host,
                           uint32_t syscall,uint32_t operation_rc,uint32_t requested,MemoryInfo *out) {
    u32 page=0;memset(out,0,sizeof *out);
    Result query_rc=svcQueryMemory(out,&page,(u64)host);
    fprintf(memory_log,
        "role=%s guest=%08X bytes=%X host=%016llX op=%s(0x%02X) rc=%08X module=%u desc=%u requested=%X "
        "query_rc=%08X base=%016llX span=%016llX state=%08X type=%02X attr=%08X perm=%X "
        "can_set=%u can_set_process=%u ipc_refs=%u device_refs=%u page=%08X\n",
        role,va,size,(unsigned long long)(uintptr_t)host,syscall_name(syscall),syscall,operation_rc,
        R_MODULE(operation_rc),R_DESCRIPTION(operation_rc),requested,query_rc,
        (unsigned long long)out->addr,(unsigned long long)out->size,out->type,out->type&MemState_Type,
        out->attr,out->perm,!!(out->type&MemState_PermChangeAllowed),
        !!(out->type&MemState_ProcessPermChangeAllowed),out->ipc_refcount,out->device_refcount,page);
    if(!strcmp(role,"guest") || !strcmp(role,"guard")) {
        atomic_store(&startup_result.guest_va,va);atomic_store(&startup_result.map_size,size);
        atomic_store(&startup_result.host_va,(uint64_t)(uintptr_t)host);
        atomic_store(&startup_result.query_valid,R_SUCCEEDED(query_rc));
        atomic_store(&startup_result.query_rc,query_rc);
        atomic_store(&startup_result.map_state,out->type);atomic_store(&startup_result.map_attr,out->attr);
        atomic_store(&startup_result.map_perm,out->perm);atomic_store(&startup_result.requested_perm,requested);
        atomic_store(&startup_result.syscall_id,syscall);atomic_store(&startup_result.syscall_rc,operation_rc);
    }
    memory_log_flush();return query_rc;
}
static void memory_report_begin(void) {
#ifdef SH2_APPLICATION_DIAGNOSTIC
#ifdef PSYCHONAUTS_ENGINE_DIAGNOSTIC
    const char *path="sdmc:/switch/psychonauts-nx/engine-startup.log";
#else
    const char *path="sdmc:/switch/psychonauts-nx/application-startup.log";
#endif
#else
    const char *path=startup_legacy_probe_mode()?
        "sdmc:/switch/psychonauts-nx/memory-alias-probe.log":
        "sdmc:/switch/psychonauts-nx/memory-fixed.log";
#endif
    memory_log=fopen(path,"w");
    if(!memory_log)fail("Cannot create SD memory diagnostic log");
#ifdef SH2_APPLICATION_DIAGNOSTIC
#ifdef PSYCHONAUTS_ENGINE_DIAGNOSTIC
    fprintf(memory_log,"Psychonauts-NX engine continuation v0.24.1; protected SH2 arena; controlled timing; absent Steam client; own_process=%08X\n",envGetOwnProcessHandle());
#else
    fprintf(memory_log,"Psychonauts-NX application diagnostic v0.21.1; protected SH2 arena; controlled timing; absent Steam client; own_process=%08X\n",envGetOwnProcessHandle());
#endif
#else
    fprintf(memory_log,"Psychonauts-NX memory diagnostic v0.2.1 mode=%s own_process=%08X\n",
        startup_legacy_probe_mode()?"legacy-alias-probe":"SH2-protected",envGetOwnProcessHandle());
#endif
    fprintf(memory_log,"svc hints: 06=%u 73=%u 74=%u 77=%u; expected alias ProcessMem=%02X\n",
        envIsSyscallHinted(0x06),envIsSyscallHinted(0x73),envIsSyscallHinted(0x74),envIsSyscallHinted(0x77),MemType_ProcessMem);
    u64 base=0,size=0;
    Result a=svcGetInfo(&base,InfoType_AslrRegionAddress,CUR_PROCESS_HANDLE,0);
    Result b=svcGetInfo(&size,InfoType_AslrRegionSize,CUR_PROCESS_HANDLE,0);
    fprintf(memory_log,"ASLR base=%016llX size=%016llX query_base=%08X query_size=%08X\n",
        (unsigned long long)base,(unsigned long long)size,a,b);memory_log_flush();
}
void startup_mapping_event(uint32_t va,uint32_t size,const void *backing,const void *shadow,
                           const void *guest,uint32_t syscall,uint32_t rc,uint32_t requested) {
    MemoryInfo info;
    memory_query("backing",va,size,backing,syscall,rc,requested,&info);
    if(shadow)memory_query("shadow",va,size,shadow,syscall,rc,requested,&info);
    memory_query("guest",va,size,guest,syscall,rc,requested,&info);
}
void startup_cleanup_event(uint32_t va,uint32_t size,uint32_t op,uint32_t rc) {
#ifdef PSYCHONAUTS_ENGINE_DIAGNOSTIC
    const char *path="sdmc:/switch/psychonauts-nx/engine-startup.log";
#else
    const char *path="sdmc:/switch/psychonauts-nx/arena-cleanup.log";
#endif
    FILE *f=fopen(path,"a");
    if(!f)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
    fprintf(f,"ARENA cleanup guest=%08X bytes=%X op=%02X rc=%08X complete=%u\n",va,size,op,rc,op==0 && rc==0);
    if(fclose(f))diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
}
static void legacy_alias_probe(uint32_t va,uint32_t size) {
    MemoryInfo before,after;
    if(R_FAILED(memory_query("guest",va,size,arena+va,0x06,0,Perm_R,&before)))fail("Legacy alias query failed");
    /* Exact old failing operation, on the same final mapping, and no guest execution. */
    Result rc=svcSetProcessMemoryPermission(envGetOwnProcessHandle(),(u64)(arena+va),size,Perm_R);
    memory_query("guest",va,size,arena+va,0x73,rc,Perm_R,&after);
    snprintf(startup_result.error,sizeof startup_result.error,
        "Legacy alias svcSetProcessMemoryPermission(73): %08X; state=%08X attr=%X perm=%X; log on SD",
        rc,before.type,before.attr,before.perm);
    startup_abort(R_FAILED(rc)?90:91); /* Success also stops: this is only a diagnostic probe. */
}
static void protect(uint32_t va,uint32_t size,unsigned flags) {
    uint32_t wanted=(flags&2)?Perm_Rw:Perm_R;
    uintptr_t cursor=(uintptr_t)(arena+va),end=cursor+size;
    while(cursor<end) {
        MemoryInfo info;
        if(R_FAILED(memory_query("guest",va,size,(void *)cursor,0x06,0,wanted,&info)))fail("Guest mapping audit query failed");
        uint64_t limit=info.addr+info.size;
        uint32_t type=info.type&MemState_Type;
        if(!info.size || limit<info.addr || info.addr>cursor || limit<=cursor ||
           info.perm!=wanted || (wanted==Perm_R && type!=MemType_ModuleCodeStatic && type!=MemType_ModuleCodeMutable) ||
           (wanted==Perm_Rw && type!=MemType_ProcessMem)) {
            snprintf(startup_result.error,sizeof startup_result.error,
                "Guest audit %08X+%X state=%08X attr=%X perm=%X expected=%X; see memory-fixed.log",
                va,size,info.type,info.attr,info.perm,wanted);
            startup_abort(90);
        }
        cursor=limit<end?(uintptr_t)limit:end;
    }
}
static int region_contains(uint32_t va) {
    for(unsigned i=0;i<sizeof process_regions/sizeof *process_regions;i++)
        if(va>=process_regions[i].va && (uint64_t)va<(uint64_t)process_regions[i].va+process_regions[i].size)return 1;
    return 0;
}
static void verify_guards(void) {
    for(unsigned i=0;i<sizeof process_regions/sizeof *process_regions;i++) {
        uint64_t candidates[2]={process_regions[i].va>=4096?process_regions[i].va-4096:0x100000000ull,
            (uint64_t)process_regions[i].va+process_regions[i].size};
        for(unsigned j=0;j<2;j++) {
            if(candidates[j]>=0x100000000ull || region_contains((uint32_t)candidates[j]))continue;
            uint32_t va=(uint32_t)candidates[j];MemoryInfo info;
            if(R_FAILED(memory_query("guard",va,4096,arena+va,0x06,0,Perm_None,&info)) ||
               (info.type&MemState_Type)!=MemType_Unmapped || info.perm!=Perm_None)fail("Unmapped guest guard audit failed");
        }
    }
}
#else
static void protect(uint32_t va,uint32_t size,unsigned flags) {
    if(mprotect(arena+va,size,PROT_READ|((flags&2)?PROT_WRITE:0)))fail("Guest page protection failed");
}
#endif
uint8_t *startup_load_image(uint32_t services[8]) {
    const char *path=getenv("PSYCHONAUTS_STARTUP_EXE");
#ifdef __SWITCH__
    if(!path)path="sdmc:/switch/psychonauts-nx/Psychonauts.exe";
#else
    if(!path)path="game/Psychonauts.exe";
#endif
    FILE *f=fopen(path,"rb");
    if(!f)fail("Cannot open owned Psychonauts.exe");
    if(fseek(f,0,SEEK_END))fail("PE size query failed");
    long length=ftell(f);
    if(length<0x100 || length>32*1024*1024 || fseek(f,0,SEEK_SET))fail("PE file size invalid");
    uint8_t *data=malloc((size_t)length);
    if(!data || fread(data,(size_t)length,1,f)!=1){fclose(f);fail("PE read failed");}
    fclose(f);
    size_t size=(size_t)length;
    if(read_le16(data)!=0x5a4d)fail("PE DOS signature invalid");
    uint32_t nt=read_le32(data+0x3c);
    if(!span(size,nt,24) || read_le32(data+nt)!=0x4550 || read_le16(data+nt+4)!=0x14c)fail("Expected PE32 x86");
    uint32_t sections=read_le16(data+nt+6),optional=read_le16(data+nt+20),opt=nt+24;
    if(optional<224 || !span(size,opt,optional) || read_le16(data+opt)!=0x10b ||
       read_le32(data+opt+28)!=PROCESS_IMAGE_BASE || read_le32(data+opt+56)!=PROCESS_IMAGE_SIZE ||
       read_le32(data+opt+16)!=STARTUP_PE_ENTRY_RVA || read_le32(data+opt+32)!=4096 ||
       sections!=STARTUP_SECTION_COUNT || !span(size,opt+optional,40ull*sections))
        fail("Unsupported PE layout/base/entry");
    uint32_t headers=read_le32(data+opt+60);
    if(headers<opt+optional+40*sections || headers>4096 || !span(size,0,headers))fail("Invalid PE headers");
    for(unsigned i=0;i<sections;i++) {
        const uint8_t *s=data+opt+optional+40*i;
        uint32_t vs=read_le32(s+8),va=read_le32(s+12),raw=read_le32(s+16),offset=read_le32(s+20),flags=read_le32(s+36);
        uint64_t mapped=((uint64_t)(vs>raw?vs:raw)+4095)&~4095ull;
        if(!mapped || (va&4095) || va<4096 || !span(PROCESS_IMAGE_SIZE,va,mapped) ||
           !span(size,offset,raw) || (raw && offset<headers) ||
           va!=startup_sections[i].rva || vs!=startup_sections[i].virtual_size ||
           raw!=startup_sections[i].raw_size || offset!=startup_sections[i].raw_offset ||
           flags!=startup_sections[i].flags)fail("Invalid/unsupported PE section");
        for(unsigned j=0;j<i;j++) {
            const uint8_t *t=data+opt+optional+40*j;
            uint32_t tv=read_le32(t+8)>read_le32(t+16)?read_le32(t+8):read_le32(t+16);
            uint64_t end=(uint64_t)read_le32(t+12)+((tv+4095ull)&~4095ull);
            if(va<end && read_le32(t+12)<va+mapped)fail("Overlapping PE virtual sections");
            if(raw && read_le32(t+16) && offset<(uint64_t)read_le32(t+20)+read_le32(t+16) && read_le32(t+20)<(uint64_t)offset+raw)
                fail("Overlapping PE raw sections");
        }
    }
    uint8_t hash[32];digest(data,size,hash);
    if(memcmp(hash,startup_pe_sha256,32))fail("Owned PE SHA256 mismatch");
    loading_pe=data;loading_size=size;loading_headers=headers;
#ifdef __SWITCH__
    memory_report_begin();
#endif
    arena=host_arena_reserve();
    if(!arena)fail("SH2 guest reservation failed");
    g_xbox_mem_offset=(ptrdiff_t)arena; /* SH2 Linux commit uses the shared guest base. */
    memcpy(services,startup_services,8*4);
    for(unsigned i=0;i<sizeof process_regions/sizeof *process_regions;i++) {
        uint32_t va=process_regions[i].va,n=process_regions[i].size;
        host_arena_commit(va,n);
#ifndef __SWITCH__
        startup_prepare_backing(va,n,arena+va);
#else
        if(startup_legacy_probe_mode()) {
            startup_result.pe_loaded=1;legacy_alias_probe(va,n);
        }
#endif
    }
    loading_pe=NULL;loading_size=0;loading_headers=0;free(data);
    startup_result.pe_loaded=1;
    for(unsigned i=0;i<sizeof process_regions/sizeof *process_regions;i++)
        protect(process_regions[i].va,process_regions[i].size,process_regions[i].permissions);
#ifdef __SWITCH__
    verify_guards();
    fprintf(memory_log,"ALL regions and guards verified; beginning original CRT\n");
    memory_log_flush();
#endif
    startup_result.memory_ready=1;
    /* Same SH2 TIB/FS layout, with explicit owned addresses from the oracle. */
    uint32_t *tib=(uint32_t *)(arena+PROCESS_TIB);
    if(tib[0]!=0xffffffffu || tib[1]!=PROCESS_STACK+PROCESS_STACK_SIZE ||
       tib[2]!=PROCESS_STACK || tib[6]!=PROCESS_TIB || !tib[9])fail("Guest TIB ownership invalid");
    startup_result.thread_ready=1;
    return arena;
}
static uint32_t word(uint32_t va) {uint32_t n;memcpy(&n,arena+va,4);return n;}
void startup_capture(const uint32_t *out,size_t count,uint8_t *memory) {
    if(memory!=arena || count!=CPP_OUTPUT_WORDS)fail("Diagnostic output shape changed");
    startup_result.c_callbacks=out[392+9];
    startup_result.cpp_callbacks=out[774+9];
    startup_result.state=word(0x796144);
    startup_result.lock=word(0x796148);
    startup_result.stop_kind=out[384];startup_result.stop_target=out[385];
    for(unsigned i=0;i<CPP_FUNCTION_CAPACITY;i++) {
        startup_result.functions+=out[CPP_TRACE_OFFSET+2*i]!=0;
        startup_result.returns+=out[CPP_TRACE_OFFSET+2*i+1]!=0;
    }
#ifndef __SWITCH__
    const char *register_path=getenv("PSYCHONAUTS_STARTUP_REGISTERS");
    if(register_path) {
        FILE *f=fopen(register_path,"wb");
        if(!f || fwrite(out,9*sizeof(uint32_t),1,f)!=1)fail("Register preflight output failed");
        fclose(f);
    }
#endif
#ifdef SH2_APPLICATION_DIAGNOSTIC
    const uint32_t *window=out+count-CPP_FILE_WIRE_WORDS-CPP_WINDOW_WIRE_WORDS;
    const uint32_t *files=out+count-CPP_FILE_WIRE_WORDS;
    startup_result.file_opens=files[0];startup_result.file_failed_opens=files[1];
    startup_result.file_reads=files[3];startup_result.file_read_bytes=files[4];startup_result.file_seeks=files[6];
    const uint32_t *klass=window-80;
    startup_result.class_registered=klass[0]==1 && klass[1]!=0 && klass[4]==CPP_WINDOW_PROC;
    const uint32_t *services=out+CPP_TRACE_OFFSET+2*CPP_FUNCTION_CAPACITY;
    for(unsigned i=0;i<CPP_SERVICE_CAPACITY;i++) {
        const uint32_t *row=services+8*i;
        if(row[0]==STARTUP_STEAM_TOKEN && row[2]==0x53469bu && row[7]==row[1]+4) {
            startup_result.steam_returned=1;startup_result.steam_failed=row[6]==0;
        }
    }
    startup_result.window_created=window[1];startup_result.window_messages=window[2];
    startup_result.window_returns=window[3];startup_result.window_defaults=window[7];
    startup_result.window_handle=window[4];startup_result.window_proc=window[5];
    uint32_t actual_return=STARTUP_EXPECTED_RETURN?word(out[4]):0;
    startup_result.stop_site=STARTUP_EXPECTED_RETURN ?
        (actual_return==STARTUP_EXPECTED_RETURN?STARTUP_EXPECTED_SITE:0) :
        (startup_result.stop_kind==9 && startup_result.stop_target==STARTUP_EXPECTED_SITE?STARTUP_EXPECTED_SITE:0);
    startup_result.status=
        startup_result.c_callbacks==3 && startup_result.cpp_callbacks==1648 &&
        startup_result.state==2 && startup_result.lock==0 &&
        startup_result.class_registered && startup_result.steam_returned && startup_result.steam_failed &&
        startup_result.stop_kind==STARTUP_EXPECTED_KIND && startup_result.stop_target==STARTUP_EXPECTED_STOP &&
        startup_result.stop_site==STARTUP_EXPECTED_SITE && window[0]==1 && window[1]==1 &&
        window[2]==4 && window[3]==4 && window[4]==0x10001 && window[5]==CPP_WINDOW_PROC &&
        window[6]==word(PROCESS_TIB+0x24) &&
        !memcmp(files,startup_expected_files,sizeof startup_expected_files) ? 0:97;
#ifdef __SWITCH__
    fprintf(memory_log,"GUEST eax=%08X edx=%08X esp=%08X; boundary instruction not executed; native EFLAGS not exported\n",out[0],out[2],out[4]);
    fprintf(memory_log,"FILES read_only_opens=%u failed=%u closes=%u reads=%u bytes=%08X%08X seeks=%u size_queries=%u\n",
        files[0],files[1],files[2],files[3],files[5],files[4],files[6],files[7]);
    fprintf(memory_log,"FRONTEND SteamAPI_Init_returned=%u result_FALSE=%u class_registered=%u atom=%08X class_style=%08X instance=%08X icon=%08X small_icon=%08X\n",
        atomic_load(&startup_result.steam_returned),atomic_load(&startup_result.steam_failed),
        atomic_load(&startup_result.class_registered),klass[1],klass[3],klass[7],klass[8],klass[13]);
    fprintf(memory_log,"APPLICATION window_returned=%u hwnd=%08X proc=%08X messages=%u returns=%u defaults=%u actual_return=%08X stop_kind=%u target=%08X site=%08X\n",
        window[1],window[4],window[5],window[2],window[3],window[7],actual_return,
        atomic_load(&startup_result.stop_kind),atomic_load(&startup_result.stop_target),atomic_load(&startup_result.stop_site));
    for(unsigned i=0;i<window[3] && i<4;i++)
        fprintf(memory_log,"WNDPROC message=%X wparam=%08X lparam=%08X entry_sp=%08X return_sp=%08X result=%08X returned=%u\n",
            window[8+12*i],window[9+12*i],window[10+12*i],window[11+12*i],window[17+12*i],window[18+12*i],window[19+12*i]);
    memory_log_flush();
#endif
#else
    /* Pending external call is still on the original guest stack. */
    startup_result.stop_site=word(out[4])-6;
    startup_result.status=
        startup_result.c_callbacks==3 && startup_result.cpp_callbacks==1648 &&
        startup_result.state==2 && startup_result.lock==0 &&
        startup_result.stop_kind==8 && startup_result.stop_target==STARTUP_EXPECTED_STOP &&
        startup_result.stop_site==0x534695u ? 0:97;
#endif
}
void startup_worker(void *unused) {
    (void)unused;can_abort=1;
    if(setjmp(failure)==0) {
        int status;
#ifdef PSYCHONAUTS_ENGINE_DIAGNOSTIC
        if(atomic_load(&startup_result.memory_mode)==2) {
            uint32_t services[8];startup_load_image(services);status=0;startup_result.status=0;
#ifdef __SWITCH__
            fprintf(memory_log,"ARENA-ONLY control: guest code and SDL were not executed\n");
#endif
        } else
#endif
        status=startup_fixture_execute(startup_input);
        if(status)startup_result.status=(unsigned)status;
    }
#if defined(__SWITCH__) && defined(SH2_APPLICATION_DIAGNOSTIC)
    if(rt_window) {
        int w=0,h=0;SDL_GetWindowSize(rt_window,&w,&h);
        uint32_t id=SDL_GetWindowID(rt_window);
        startup_result.host_window=id;startup_result.host_width=(unsigned)w;startup_result.host_height=(unsigned)h;
        if(memory_log)fprintf(memory_log,"SDL owned_window=%u actual_width=%d actual_height=%d; diagnostic teardown\n",id,w,h);
        if(!sh2_window_destroy(id)) {
            snprintf(startup_result.error,sizeof startup_result.error,"Actual SDL window teardown failed");
            startup_result.status=90;
        }
    } else if(atomic_load(&startup_result.status) && memory_log)
        fprintf(memory_log,"SDL error (if creation was attempted): %s\n",SDL_GetError());
#endif
#ifdef __SWITCH__
    if(memory_log) {
        fprintf(memory_log,"FINISH status=%u C=%u CPP=%u last=%08X state=%u lock=%08X\n",
            atomic_load(&startup_result.status),atomic_load(&startup_result.c_callbacks),
            atomic_load(&startup_result.cpp_callbacks),atomic_load(&startup_result.last_pc),
            atomic_load(&startup_result.state),atomic_load(&startup_result.lock));
        fflush(memory_log);fclose(memory_log);memory_log=NULL;
    }
#endif
    can_abort=0;
    atomic_store_explicit(&startup_result.done,1,memory_order_release);
}

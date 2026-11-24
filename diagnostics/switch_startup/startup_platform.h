#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
struct startup_result {
    atomic_uint done,last_pc;
    atomic_uint pe_loaded,memory_ready,thread_ready,status,c_callbacks,cpp_callbacks;
    atomic_uint state,lock,stop_kind,stop_target,stop_site,functions,returns,clock_reads;
    atomic_uint memory_mode,query_valid,query_rc,map_state,map_attr,map_perm,requested_perm,syscall_id,syscall_rc,guest_va,map_size;
    _Atomic uint64_t host_va;
#ifdef SH2_APPLICATION_DIAGNOSTIC
    atomic_uint file_opens,file_failed_opens,file_reads,file_read_bytes,file_seeks;
    atomic_uint steam_returned,steam_failed,class_registered;
    atomic_uint window_created,window_messages,window_returns,window_defaults,window_handle,window_proc;
    atomic_uint host_window,host_width,host_height;
#endif
    char error[240];
};
extern struct startup_result startup_result;
uint8_t *startup_load_image(uint32_t services[8]);
void startup_capture(const uint32_t *,size_t,uint8_t *);
void startup_last_pc(uint32_t);
_Noreturn void startup_abort(int);
int startup_fixture_execute(const uint32_t [11]);

/* Adaptation hooks used only by the existing SH2 arena implementation. */
int startup_legacy_probe_mode(void);
uint32_t startup_commit_permission(uint32_t,uint32_t);
void startup_prepare_backing(uint32_t,uint32_t,void *);
void startup_mapping_event(uint32_t,uint32_t,const void *,const void *,const void *,uint32_t,uint32_t,uint32_t);

/* Horizon only: main thread, after a joined guest worker. */
uint32_t startup_release_guest_arena(void);
void startup_cleanup_event(uint32_t,uint32_t,uint32_t,uint32_t);

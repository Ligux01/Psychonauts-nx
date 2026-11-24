#define _POSIX_C_SOURCE 200809L
#include "startup_platform.h"
#include "host.h"
#include "clock.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#ifdef __SWITCH__
#include <switch.h>
#endif
extern void startup_worker(void *);
extern void startup_install_crash_handlers(void);
static void display(void) {
    printf("Psychonauts-NX CRT memory diagnostic v0.2.1\n");
    printf("Mode: %s\n",startup_legacy_probe_mode()?"legacy alias repro (no CRT)":"SH2 protected startup");
    printf("Controlled timing profile; not the full game.\n");
    printf("PE load: %s   guest memory: %s   TIB: %s\n",
        startup_result.pe_loaded?"PASS":"pending",
        startup_result.memory_ready?"PASS":"pending",
        startup_result.thread_ready?"PASS":"pending");
    if(atomic_load(&startup_result.query_valid)) {
        printf("Mapping guest=%08X host=%016llX size=%X\n",
            atomic_load(&startup_result.guest_va),(unsigned long long)atomic_load(&startup_result.host_va),
            atomic_load(&startup_result.map_size));
        printf("state=%08X attr=%08X perm=%X requested=%X\n",
            atomic_load(&startup_result.map_state),atomic_load(&startup_result.map_attr),
            atomic_load(&startup_result.map_perm),atomic_load(&startup_result.requested_perm));
    }
    printf("last SVC=%02X result=%08X query=%08X\n",
        atomic_load(&startup_result.syscall_id),atomic_load(&startup_result.syscall_rc),atomic_load(&startup_result.query_rc));
    printf("C callbacks: %u/3  C++ callbacks: %u/1648\n",startup_result.c_callbacks,startup_result.cpp_callbacks);
    printf("Original starts: %u  RET: %u\n",startup_result.functions,startup_result.returns);
    printf("Last original block/function: %08X\n",atomic_load(&startup_result.last_pc));
    printf("Startup state: %u  lock: %08X\n",startup_result.state,startup_result.lock);
    printf("Unresolved kind=%u target=%08X call=%08X\n",
        startup_result.stop_kind,startup_result.stop_target,startup_result.stop_site);
    if(atomic_load_explicit(&startup_result.done,memory_order_acquire)) {
        printf("CRT diagnostic: %s (status %u)\n",startup_result.status?"FAIL":"PASS",startup_result.status);
        if(startup_result.error[0])printf("Detail: %s\n",startup_result.error);
        if(startup_legacy_probe_mode())printf("Probe ends before CRT. Read memory-alias-probe.log on SD.\n");
        else printf("Expected stop: SteamAPI_Init, original CALL 00534695.\n");
        printf("Mapping details: memory-fixed.log / memory-alias-probe.log on SD.\n");
        printf("Application has not reached the engine or graphics.\n");
    }
}
int main(int argc,char **argv) {
    (void)argc;(void)argv;
#ifdef __SWITCH__
    consoleInit(NULL);
    PadState pad;padConfigureInput(1,HidNpadStyleSet_NpadStandard);padInitializeDefault(&pad);
    printf("Place your owned PE at:\nsdmc:/switch/psychonauts-nx/Psychonauts.exe\n");
#endif
    uint64_t q,t,ns;
    int clock_ok=startup_clock_read(&ns,&q,&t)==0;
    printf("Platform monotonic source: %s; QPC=1GHz TSC=2.4GHz\n",clock_ok?"available":"FAILED");
    printf("CRT uses finite shared deterministic inputs, not this clock.\n");
#ifdef __SWITCH__
    printf("\nA: protected startup (default SH2 RW + direct R pages)\n");
    printf("X: reproduce old header alias permission operation\n");
    printf("+: exit before starting\n");
    int selected_mode=0,selected=0;
    while(appletMainLoop()) {
        padUpdate(&pad);u64 down=padGetButtonsDown(&pad);
        if(down&HidNpadButton_Plus){consoleExit(NULL);return 0;}
        if(down&HidNpadButton_A){selected=1;selected_mode=0;break;}
        if(down&HidNpadButton_X){selected=1;selected_mode=1;break;}
        consoleUpdate(NULL);
    }
    if(!selected){consoleExit(NULL);return 0;}
    atomic_store(&startup_result.memory_mode,(unsigned)selected_mode);
#endif
    startup_result.status=99;
    startup_install_crash_handlers();
    if(!host_thread_start(startup_worker,NULL,4u*1024u*1024u))return 90;
#ifdef __SWITCH__
    unsigned frames=0;
    while(appletMainLoop()) {
        padUpdate(&pad);
        if((padGetButtonsDown(&pad)&HidNpadButton_Plus) &&
           atomic_load_explicit(&startup_result.done,memory_order_acquire))break;
        if(frames++%60==0) {consoleClear();display();printf("\nPress + after completion to exit.\n");}
        consoleUpdate(NULL);
    }
    while(!atomic_load_explicit(&startup_result.done,memory_order_acquire))svcSleepThread(1000000);
    consoleExit(NULL);
#else
    struct timespec wait={0,10000000};
    unsigned tries=0;
    while(!atomic_load_explicit(&startup_result.done,memory_order_acquire) && tries++<3000)nanosleep(&wait,NULL);
    if(!atomic_load(&startup_result.done)){fprintf(stderr,"Diagnostic host timeout\n");return 98;}
    display();
#endif
    return startup_result.status?1:0;
}

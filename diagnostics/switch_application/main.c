#define _POSIX_C_SOURCE 200809L
#include "startup_platform.h"
#include "host.h"
#include <stdio.h>
#include <time.h>
#ifdef __SWITCH__
#include <switch.h>

#endif
void startup_worker(void *);
void startup_install_crash_handlers(void);
#ifdef __SWITCH__
#include "display_lifecycle.h"
#endif
static void display(void) {
    printf("Psychonauts-NX application diagnostic v0.21.1\n");
    printf("Original code; controlled clock; absent-client Steam profile.\n");
    printf("PE=%s memory=%s TIB=%s\n",startup_result.pe_loaded?"PASS":"FAIL",
        startup_result.memory_ready?"PASS":"FAIL",startup_result.thread_ready?"PASS":"FAIL");
    printf("C=%u/3 CPP=%u/1648 state=%u lock=%08X\n",startup_result.c_callbacks,
        startup_result.cpp_callbacks,startup_result.state,startup_result.lock);
    printf("Original starts=%u RETs=%u last=%08X\n",startup_result.functions,startup_result.returns,
        atomic_load(&startup_result.last_pc));
    printf("SteamAPI_Init returned=%u FALSE=%u class_registered=%u\n",
        startup_result.steam_returned,startup_result.steam_failed,startup_result.class_registered);
    printf("CreateWindowExA returned=%u HWND=%08X WNDPROC=%08X\n",startup_result.window_created,
        startup_result.window_handle,startup_result.window_proc);
    printf("Creation messages=%u returns=%u DefWindowProc calls=%u\n",
        startup_result.window_messages,startup_result.window_returns,startup_result.window_defaults);
#ifdef __SWITCH__
    printf("Owned SDL window=%u size=%ux%u (diagnostic teardown complete)\n",
        startup_result.host_window,startup_result.host_width,startup_result.host_height);
#endif
    printf("Package opens=%u failed=%u reads=%u bytes=%u seeks=%u\n",
        startup_result.file_opens,startup_result.file_failed_opens,startup_result.file_reads,
        startup_result.file_read_bytes,startup_result.file_seeks);
    printf("Unresolved kind=%u target=%08X site=%08X\n",startup_result.stop_kind,
        startup_result.stop_target,startup_result.stop_site);
    printf("CRT diagnostic: %s (status %u)\n",startup_result.status?"FAIL":"PASS",startup_result.status);
    if(startup_result.error[0])printf("Detail: %s\n",startup_result.error);
    printf("PASS verifies the declared bounded frontier. No rendered frame is claimed.\n");
    printf("SD: switch/psychonauts-nx/application-startup.log\n");
}
int main(int argc,char **argv) {
    (void)argc;(void)argv;startup_result.status=99;
#ifdef __SWITCH__
    consoleInit(NULL);PadState pad;
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);padInitializeDefault(&pad);
    printf("Psychonauts-NX application diagnostic v0.21.1\n");
    printf("Owned PE: sdmc:/switch/psychonauts-nx/Psychonauts.exe\n");
    printf("A: run genuine startup and window creation. +: exit.\n");
    printf("Console closes while SDL owns the display, then returns.\n");
    printf("Results persist in application-startup.log.\n");
    int start=0;
    while(appletMainLoop()) {
        padUpdate(&pad);u64 down=padGetButtonsDown(&pad);
        if(down&HidNpadButton_Plus){consoleExit(NULL);return 0;}
        if(down&HidNpadButton_A){start=1;break;}consoleUpdate(NULL);
    }
    if(!start){consoleExit(NULL);return 0;}
    if(!freopen("sdmc:/switch/psychonauts-nx/application-stderr.log","w",stderr)){
        printf("Cannot create application-stderr.log\n");consoleUpdate(NULL);consoleExit(NULL);return 90;
    }
    setvbuf(stderr,NULL,_IONBF,0);
    consoleExit(NULL);
#endif
    startup_install_crash_handlers();
#ifdef __SWITCH__
    if(!host_thread_start(application_worker,NULL,4u*1024u*1024u))return 90;
#else
    if(!host_thread_start(startup_worker,NULL,4u*1024u*1024u))return 90;
#endif
#ifdef __SWITCH__
    while(!atomic_load_explicit(&startup_result.done,memory_order_acquire)) {
        appletMainLoop();svcSleepThread(1000000);
    }
    /* done publishes the result, not thread termination. Join before giving
       the default NWindow back to the framebuffer console. */
    application_restore_console();
    display();printf("Press + to exit.\n");
    while(appletMainLoop()){
        padUpdate(&pad);if(padGetButtonsDown(&pad)&HidNpadButton_Plus)break;
        consoleUpdate(NULL);application_console_frame();
    }
    application_display_event("exit-requested");consoleExit(NULL);
#else
    struct timespec wait={0,10000000};unsigned tries=0;
    while(!atomic_load_explicit(&startup_result.done,memory_order_acquire)&&tries++<3000)nanosleep(&wait,NULL);
    if(!atomic_load(&startup_result.done))return 98;
    display();
#endif
    return startup_result.status?1:0;
}

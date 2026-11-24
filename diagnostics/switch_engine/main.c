#define _POSIX_C_SOURCE 200809L
#include "startup_platform.h"
#include "host.h"
#include <stdio.h>
#include <time.h>
#ifdef __SWITCH__
#include <switch.h>
static Thread *worker_thread;
#endif
void startup_worker(void *);
void startup_install_crash_handlers(void);
static void display(void) {
    printf("Psychonauts-NX engine continuation v0.24.1\n");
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
    printf("SD: switch/psychonauts-nx/engine-startup.log\n");
}

#ifdef __SWITCH__
static void worker(void *arg){worker_thread=threadGetSelf();startup_worker(arg);}
static void event(const char *stage){
 FILE *f=fopen("sdmc:/switch/psychonauts-nx/engine-startup.log","a");
 if(!f)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
 fprintf(f,"ENGINE %s status=%u frontier=%08X memory_mode=%u\n",stage,startup_result.status,startup_result.stop_target,startup_result.memory_mode);
 if(fclose(f))diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
}
#endif
int main(int argc,char **argv){
 (void)argc;(void)argv;startup_result.status=99;
#ifdef __SWITCH__
 PrintConsole *con=consoleInit(NULL);if(!con||!con->consoleInitialised)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_BadGfxInit));
 PadState pad;padConfigureInput(1,HidNpadStyleSet_NpadStandard);padInitializeDefault(&pad);
 printf("Psychonauts-NX engine continuation v0.24.1\n");
 printf("A: run original engine to the declared bounded frontier.\nB: protected guest-arena control only (no original CPU / SDL).\n+: exit.\n");
 printf("This experiment closes the console before SDL.\nThe screen remains blank after completion.\nWait 30 seconds, then press + to return to Homebrew Menu.\n");
 printf("Results: switch/psychonauts-nx/engine-startup.log\nUse the separate display probe to investigate console reuse.\n");
 int start=0;while(appletMainLoop()){
  padUpdate(&pad);u64 down=padGetButtonsDown(&pad);
  if(down&HidNpadButton_Plus){consoleExit(NULL);return 0;}
  if(down&HidNpadButton_A){start=1;break;}
  if(down&HidNpadButton_B){startup_result.memory_mode=2;start=1;break;}consoleUpdate(NULL);
 }
 if(!start){consoleExit(NULL);return 0;}
 if(!freopen("sdmc:/switch/psychonauts-nx/engine-stderr.log","w",stderr)){consoleExit(NULL);return 90;}
 setvbuf(stderr,NULL,_IONBF,0);consoleExit(NULL);
#endif
 startup_install_crash_handlers();
#ifdef __SWITCH__
 if(!host_thread_start(worker,NULL,4u*1024u*1024u))return 90;
 while(!atomic_load_explicit(&startup_result.done,memory_order_acquire)){appletMainLoop();svcSleepThread(1000000);}
 Result rc=threadWaitForExit(worker_thread);if(R_FAILED(rc))diagAbortWithResult(rc);
 rc=threadClose(worker_thread);if(R_FAILED(rc))diagAbortWithResult(rc);
 event("worker-joined-log-only-completion");
 rc=startup_release_guest_arena();if(R_FAILED(rc))diagAbortWithResult(rc);
 event("guest-arena-released");
 while(appletMainLoop()){padUpdate(&pad);if(padGetButtonsDown(&pad)&HidNpadButton_Plus)break;svcSleepThread(16000000);}
 event("deliberate-exit");
#else
 if(!host_thread_start(startup_worker,NULL,4u*1024u*1024u))return 90;
 struct timespec wait={0,10000000};unsigned tries=0;
 while(!atomic_load_explicit(&startup_result.done,memory_order_acquire)&&tries++<3000)nanosleep(&wait,NULL);
 if(!atomic_load(&startup_result.done))return 98;display();
#endif
 return startup_result.status?1:0;
}

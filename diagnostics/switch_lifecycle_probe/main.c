/* Independent launches: no guest mappings and no console restoration after SDL. */
#include <switch.h>
#include <SDL2/SDL.h>
#include <EGL/egl.h>
#include <stdio.h>
#include <inttypes.h>
#include <stdatomic.h>
static Mutex log_lock;
static unsigned mode,frames;
static atomic_bool done,worker_active;
static Thread *owner_thread;
static unsigned status;
extern SDL_Window *rt_window;
uint32_t sh2_window_create(const char *,uint32_t,uint32_t);
static void record(const char *stage,uint32_t code) {
    mutexLock(&log_lock);
    /* Main may log threadStart/join failures while the owner is touching SDL.
       Only the owner samples native-window fields until a successful join. */
    int sample=!atomic_load_explicit(&worker_active,memory_order_acquire) || threadGetSelf()==owner_thread;
    NWindow *nw=sample?nwindowGetDefault():NULL;u64 tid=0;
    Result tr=svcGetThreadId(&tid,CUR_THREAD_HANDLE);
    FILE *f=fopen("sdmc:/switch/psychonauts-nx/lifecycle-probe.log","a");
    if(!f)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
    if(nw)fprintf(f,"LIFECYCLE v0.24.0 tick=%" PRIu64 " mode=%u tid=%" PRIX64 " tid_rc=%08X frames=%u stage=%s code=%08X binder=%d initialized=%u slots=%" PRIX64 " requested=%" PRIX64 " current=%d connected=%u size=%ux%u\n",
        armGetSystemTick(),mode,tid,tr,frames,stage,code,nw->bq.id,nw->bq.initialized,nw->slots_configured,nw->slots_requested,nw->cur_slot,nw->is_connected,nw->width,nw->height);
    else fprintf(f,"LIFECYCLE v0.24.0 tick=%" PRIu64 " mode=%u tid=%" PRIX64 " tid_rc=%08X frames=%u stage=%s code=%08X window_snapshot=deferred-to-owner\n",armGetSystemTick(),mode,tid,tr,frames,stage,code);
    if(fclose(f))diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
    mutexUnlock(&log_lock);
}
static void checked(const char *stage,Result rc){record(stage,rc);if(R_FAILED(rc))diagAbortWithResult(rc);}
Result __real_bqDisconnect(Binder *,s32);
Result __wrap_bqDisconnect(Binder *b,s32 api){Result rc=__real_bqDisconnect(b,api);record("bq-disconnect-result",rc);if(R_FAILED(rc))status=5;return rc;}
Result __real_nwindowDequeueBuffer(NWindow *,s32 *,NvMultiFence *);
Result __wrap_nwindowDequeueBuffer(NWindow *w,s32 *s,NvMultiFence *f){Result rc=__real_nwindowDequeueBuffer(w,s,f);if(R_FAILED(rc))record("dequeue-failed",rc);return rc;}
void __real_nwindowClose(NWindow *);
void __wrap_nwindowClose(NWindow *w){record("nwindow-close-begin",0);__real_nwindowClose(w);record("nwindow-close-complete",0);}
EGLBoolean __real_eglTerminate(EGLDisplay);
EGLBoolean __wrap_eglTerminate(EGLDisplay d){record("egl-terminate-begin",0);EGLBoolean ok=__real_eglTerminate(d);record("egl-terminate-result",ok?0:eglGetError());if(!ok)status=3;return ok;}
EGLBoolean __real_eglDestroySurface(EGLDisplay,EGLSurface);
EGLBoolean __wrap_eglDestroySurface(EGLDisplay d,EGLSurface s){record("egl-destroy-surface-begin",0);EGLBoolean ok=__real_eglDestroySurface(d,s);record("egl-destroy-surface-result",ok?0:eglGetError());if(!ok)status=4;return ok;}
static void experiment(void *unused){
    (void)unused;record("sdl-init-create-begin",0);
    uint32_t id=sh2_window_create("Psychonauts lifecycle experiment",624,441);
    if(!id){
        record("sdl-create-failed",1);status=1;
        FILE *f=fopen("sdmc:/switch/psychonauts-nx/lifecycle-probe.log","a");
        if(!f)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
        fprintf(f,"SDL create error: %s\n",SDL_GetError());
        if(fclose(f))diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
    }
    else {
        record("sdl-window-created",0);
        SDL_DestroyWindow(rt_window);rt_window=NULL;record("sdl-window-destroyed",0);
    }
    record("sdl-quit-begin",0);SDL_Quit();record("sdl-quit-complete",0);
    if(mode==4){
        record("owner-egl-release-after-quit-begin",0);
        EGLBoolean ok=eglReleaseThread();uint32_t error=ok?0:eglGetError();
        record("owner-egl-release-after-quit-result",error);if(!ok)status=2;
    }
    record("owner-experiment-complete",status);
    atomic_store_explicit(&done,true,memory_order_release);
}
int main(void){
    record("launch",0);
    PrintConsole *con=consoleInit(NULL);
    if(!con||!con->consoleInitialised)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_BadGfxInit));
    PadState pad;padConfigureInput(1,HidNpadStyleSet_NpadStandard);padInitializeDefault(&pad);
    printf("Psychonauts lifecycle probe v0.24.0\nOne mode per launch. No guest engine.\n\nA: console-only control\nB: SDL main thread, SDL-owned cleanup\nX: SDL worker, SDL-owned cleanup\nY: SDL worker, then EGL thread release after SDL_Quit\n+: exit\n\nSDL modes stay blank. Wait 30 seconds then press +.\nSD: switch/psychonauts-nx/lifecycle-probe.log\n");
    while(appletMainLoop()){
        padUpdate(&pad);u64 down=padGetButtonsDown(&pad);
        if(down&HidNpadButton_Plus){consoleExit(NULL);record("menu-exit",0);return 0;}
        if(down&HidNpadButton_A)mode=1;
        if(down&HidNpadButton_B)mode=2;
        if(down&HidNpadButton_X)mode=3;
        if(down&HidNpadButton_Y)mode=4;
        if(mode)break;consoleUpdate(NULL);
    }
    if(!mode){consoleExit(NULL);record("applet-exit-before-mode",0);return 0;}
    record("selected",0);
    if(mode>1){
        consoleExit(NULL);record("console-closed-permanently",0);
        if(mode==2)experiment(NULL);
        else {
            Thread worker;checked("worker-create",threadCreate(&worker,experiment,NULL,NULL,4*1024*1024,0x2c,-2));
            owner_thread=&worker;atomic_store_explicit(&worker_active,true,memory_order_release);
            Result start_rc=threadStart(&worker);
            if(R_FAILED(start_rc))atomic_store_explicit(&worker_active,false,memory_order_release);
            checked("worker-start",start_rc);
            while(!atomic_load_explicit(&done,memory_order_acquire)){appletMainLoop();svcSleepThread(1000000);}
            Result join_rc=threadWaitForExit(&worker);
            if(R_SUCCEEDED(join_rc))atomic_store_explicit(&worker_active,false,memory_order_release);
            checked("worker-join",join_rc);checked("worker-close",threadClose(&worker));owner_thread=NULL;
        }
        record("log-only-idle",status);
    }
    while(appletMainLoop()){
        padUpdate(&pad);if(padGetButtonsDown(&pad)&HidNpadButton_Plus)break;
        if(mode==1){consoleUpdate(NULL);++frames;if(frames==1||frames%600==0)record("console-presented",0);}
        else svcSleepThread(16000000);
    }
    record("exit-requested",status);
    if(mode==1){consoleExit(NULL);record("console-closed",0);}
    record("return-to-hbl-begin",status);
    return status?1:0;
}

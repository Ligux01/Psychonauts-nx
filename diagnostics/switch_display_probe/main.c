/* Isolated display investigation: no guest engine or generated CPU code. */
#include <switch.h>
#include <SDL2/SDL.h>
#include <EGL/egl.h>
#include <stdio.h>
#include <inttypes.h>
#include <stdatomic.h>
static NWindow fresh_window;
static NWindow *selected_window;
static ViDisplay fresh_display;
static ViLayer fresh_layer;
static Mutex log_lock;
static unsigned mode, frames;
static atomic_bool worker_done;
static int worker_status;
NWindow *__real_nwindowGetDefault(void);
NWindow *__wrap_nwindowGetDefault(void) {
    return selected_window ? selected_window : __real_nwindowGetDefault();
}
static void record(const char *stage, Result rc) {
    mutexLock(&log_lock);
    NWindow *nw=__wrap_nwindowGetDefault();
    FILE *f=fopen("sdmc:/switch/psychonauts-nx/display-probe.log","a");
    if (!f) diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
    fprintf(f,"PROBE v0.23.0 tick=%" PRIu64 " mode=%u frames=%u stage=%s rc=%08X binder=%d initialized=%u slots=%" PRIX64 " requested=%" PRIX64 " current=%d connected=%u size=%ux%u\n",
        armGetSystemTick(),mode,frames,stage,rc,nw->bq.id,nw->bq.initialized,nw->slots_configured,nw->slots_requested,nw->cur_slot,nw->is_connected,nw->width,nw->height);
    if(fclose(f))diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
    mutexUnlock(&log_lock);
}
static void checked(const char *stage,Result rc){record(stage,rc);if(R_FAILED(rc))diagAbortWithResult(rc);}
Result __real_nwindowDequeueBuffer(NWindow *,s32 *,NvMultiFence *);
Result __wrap_nwindowDequeueBuffer(NWindow *nw,s32 *slot,NvMultiFence *fence){
    Result rc=__real_nwindowDequeueBuffer(nw,slot,fence);
    if(R_FAILED(rc))record("dequeue-failed",rc);
    return rc; /* preserve the actual libnx failure and fatal path */
}
Result __real_bqDisconnect(Binder *,s32);
Result __wrap_bqDisconnect(Binder *b,s32 api){Result rc=__real_bqDisconnect(b,api);record("bq-disconnect",rc);return rc;}
uint32_t sh2_window_create(const char *,uint32_t,uint32_t);
uint32_t sh2_window_destroy(uint32_t);
static void worker(void *unused){
    (void)unused;char detail[256]={0};record("sdl-create-begin",0);
    uint32_t id=sh2_window_create("Psychonauts display probe",624,441);
    if(!id){worker_status=1;snprintf(detail,sizeof(detail),"%s",SDL_GetError());SDL_Quit();}
    else {
        record("sdl-window-created",0);
        if(!sh2_window_destroy(id)){worker_status=2;snprintf(detail,sizeof(detail),"SH2 window teardown failed (ownership or EGL release)");}
        record("sdl-destroy-egl-release-quit-complete",worker_status);
    }
    if(worker_status){FILE *f=fopen("sdmc:/switch/psychonauts-nx/display-probe.log","a");if(f){fprintf(f,"SDL failure=%d detail=%s\n",worker_status,detail);fclose(f);}}
    atomic_store_explicit(&worker_done,true,memory_order_release);
}
int main(void){
    PrintConsole *con=consoleInit(NULL);
    if(!con||!con->consoleInitialised)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_BadGfxInit));
    PadState pad;padConfigureInput(1,HidNpadStyleSet_NpadStandard);padInitializeDefault(&pad);
    printf("Psychonauts display probe v0.23.0 (no game execution)\n\n");
    printf("A: console only\nB: close/reopen console, no SDL\nX: SDL worker then reuse default console window\nY: SDL worker then reopen layer into a fresh NWindow\n+: exit\n\nRun one mode per launch; wait 60 seconds, then press +.\nLog appends: switch/psychonauts-nx/display-probe.log\n");
    while(appletMainLoop()){
        padUpdate(&pad);u64 down=padGetButtonsDown(&pad);
        if(down&HidNpadButton_Plus){consoleExit(NULL);return 0;}
        if(down&HidNpadButton_A)mode=1;
        if(down&HidNpadButton_B)mode=2;
        if(down&HidNpadButton_X)mode=3;
        if(down&HidNpadButton_Y)mode=4;
        if(mode)break;
        consoleUpdate(NULL);
    }
    if(!mode){consoleExit(NULL);return 0;}
    record("selected",0);
    if(mode>1){
        consoleExit(NULL);record("console-exited",0);
        if(mode>=3){
            Thread thread;checked("thread-create",threadCreate(&thread,worker,NULL,NULL,4*1024*1024,0x2c,-2));
            checked("thread-start",threadStart(&thread));
            while(!atomic_load_explicit(&worker_done,memory_order_acquire)){appletMainLoop();svcSleepThread(1000000);}
            checked("worker-joined",threadWaitForExit(&thread));checked("worker-closed",threadClose(&thread));
        }
        checked("buffers-released",nwindowReleaseBuffers(__real_nwindowGetDefault()));
        if(mode==4){
            checked("display-open",viOpenDefaultDisplay(&fresh_display));
            checked("layer-create",viCreateLayer(&fresh_display,&fresh_layer));
            /* viCreateLayer reopens __nx_vi_layer_id in managed applet mode.
               Keep this distinction explicit: a new client NWindow is not
               proof of a new remote BufferQueue. The Binder IDs identify it. */
            record(fresh_layer.igbp_binder_obj_id==(u32)__real_nwindowGetDefault()->bq.id?
                "reopened-same-remote-queue":"opened-different-remote-queue",0);
            checked("window-create",nwindowCreateFromLayer(&fresh_window,&fresh_layer));
            selected_window=&fresh_window;record("fresh-window-selected",0);
        }
        con=consoleInit(NULL);
        if(!con||!con->consoleInitialised)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_BadGfxInit));
        record("console-restored",0);
    }
    printf("Mode %u active; setup status %d.\n",mode,worker_status);
    printf("This is a display experiment, not a game or hardware PASS.\nWait at least 60 seconds. Press + to exit.\n");
    while(appletMainLoop()){
        padUpdate(&pad);if(padGetButtonsDown(&pad)&HidNpadButton_Plus)break;
        consoleUpdate(NULL);++frames;
        if(frames<=4||frames%600==0)record("frame-presented",0);
    }
    record("exit-requested",0);consoleExit(NULL);record("console-closed",0);
    if(selected_window){nwindowClose(&fresh_window);selected_window=NULL;checked("layer-close",viCloseLayer(&fresh_layer));checked("display-close",viCloseDisplay(&fresh_display));}
    record("return-to-hbl",worker_status);return worker_status?1:0;
}

/* Application-only display handoff; SH2's thread/runtime stays unchanged. */
#ifndef APPLICATION_DISPLAY_LIFECYCLE_H
#define APPLICATION_DISPLAY_LIFECYCLE_H
#include <switch.h>
#include <stdio.h>
#include <inttypes.h>
static Thread *application_worker_thread;
static unsigned application_console_frames;
static void application_display_event(const char *stage) {
    NWindow *nw=nwindowGetDefault();
    FILE *log=fopen("sdmc:/switch/psychonauts-nx/application-startup.log","a");
    if(!log)diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
    fprintf(log,"DISPLAY %s slots=%016" PRIX64 " requested=%016" PRIX64
        " current=%d connected=%u dimensions=%ux%u format=%u usage=%u\n",
        stage,nw->slots_configured,nw->slots_requested,nw->cur_slot,
        nw->is_connected,nw->width,nw->height,nw->format,nw->usage);
    if(fclose(log))diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_IoError));
}
static void application_worker(void *arg) {
    /* done's release/acquire pair publishes the public libnx thread object.
       SH2 keeps its HostThread private and does not reclaim this Thread. */
    application_worker_thread=threadGetSelf();
    startup_worker(arg);
}
static void application_restore_console(void) {
    Result rc=threadWaitForExit(application_worker_thread);
    if(R_FAILED(rc))diagAbortWithResult(rc);
    rc=threadClose(application_worker_thread);
    if(R_FAILED(rc))diagAbortWithResult(rc);
    application_display_event("worker-exited");
    /* Release the previous producer's buffer configuration before the
       console creates its own. The API also cancels any dequeued slot. */
    rc=nwindowReleaseBuffers(nwindowGetDefault());
    if(R_FAILED(rc))diagAbortWithResult(rc);
    application_display_event("buffers-released");
    PrintConsole *con=consoleInit(NULL);
    if(!con || !con->consoleInitialised)
        diagAbortWithResult(MAKERESULT(Module_Libnx,LibnxError_BadGfxInit));
    application_display_event("console-restored");
}
static void application_console_frame(void) {
    if(application_console_frames<4) {
        ++application_console_frames;
        application_display_event("console-frame-presented");
    }
}
#endif

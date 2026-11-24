/* Retain libnx's real dequeue and fatal behavior, recording the inner Result
 * that framebufferBegin otherwise replaces with BadGfxDequeueBuffer. */
#include <switch.h>
#include <stdio.h>
#include <inttypes.h>
Result __real_nwindowDequeueBuffer(NWindow *,s32 *,NvMultiFence *);
Result __wrap_nwindowDequeueBuffer(NWindow *nw,s32 *slot,NvMultiFence *fence) {
    Result rc=__real_nwindowDequeueBuffer(nw,slot,fence);
    if(R_FAILED(rc)) {
        FILE *log=fopen("sdmc:/switch/psychonauts-nx/application-startup.log","a");
        if(log) {
            fprintf(log,"DISPLAY dequeue-failed rc=%08X slots=%016" PRIX64
                " requested=%016" PRIX64 " current=%d connected=%u dimensions=%ux%u\n",
                rc,nw->slots_configured,nw->slots_requested,nw->cur_slot,
                nw->is_connected,nw->width,nw->height);
            fclose(log);
        }
        fprintf(stderr,"nwindowDequeueBuffer failed: %08X\n",rc);
        fflush(stderr);
    }
    return rc;
}

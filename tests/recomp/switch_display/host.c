/* Run the real application UI against a delayed worker-exit/display model.
 * This tests synchronization and input/failure behavior, not Horizon graphics. */
#include "switch.h"
#include "startup_platform.h"
#include "host.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
struct startup_result startup_result;
static NWindow nw={0};static PrintConsole console;
static unsigned init_count,frames,joined,released,cleanup_pending;
static int scenario;
#ifdef ENGINE_DISPLAY_TEST
static unsigned worker_started,idle_sleeps;
#endif
int application_main(int,char **);
_Noreturn void diagAbortWithResult(Result rc){fprintf(stderr,"abort=%u frames=%u joined=%u\n",rc,frames,joined);exit(70);}
PrintConsole *consoleInit(void *p){(void)p;++init_count;if(init_count==2 && (!joined||cleanup_pending||!released))abort();console.consoleInitialised=!(scenario==3 && init_count==2);return &console;}
void consoleExit(void *p){(void)p;console.consoleInitialised=false;}
void consoleUpdate(void *p){(void)p;
#ifdef ENGINE_DISPLAY_TEST
if(worker_started)abort();
#endif
if(init_count==2){if(cleanup_pending||!joined)abort();++frames;}}
void padConfigureInput(int a,int b){(void)a;(void)b;}
void padInitializeDefault(PadState *p){(void)p;}
void padUpdate(PadState *p){(void)p;}
u64 padGetButtonsDown(PadState *p){(void)p;
#ifdef ENGINE_DISPLAY_TEST
if(worker_started)return idle_sleeps>=120?HidNpadButton_Plus:0;
#endif
if(init_count<2)return scenario==1?HidNpadButton_Plus:scenario==6?HidNpadButton_B:HidNpadButton_A;return frames>=120?HidNpadButton_Plus:0;}
bool appletMainLoop(void){return true;}
void svcSleepThread(uint64_t n){(void)n;
#ifdef ENGINE_DISPLAY_TEST
if(n==16000000)++idle_sleeps;
#endif
}
static Thread worker={42};
Thread *threadGetSelf(void){return &worker;}
Result threadClose(Thread *t){return t!=&worker;}
Result threadWaitForExit(Thread *t){if(t!=&worker)abort();if(scenario==2)return 123;cleanup_pending=0;joined=1;return 0;}
Result nwindowReleaseBuffers(NWindow *p){(void)p;if(scenario==4)return 124;released=1;return 0;}
NWindow *nwindowGetDefault(void){return &nw;}
uint32_t startup_release_guest_arena(void){if(!joined||cleanup_pending)abort();return scenario==5?125:0;}
void startup_install_crash_handlers(void){}
void startup_worker(void *p){(void)p;startup_result.status=0;atomic_store_explicit(&startup_result.done,1,memory_order_release);}
HostThread *host_thread_start(void (*fn)(void *),void *arg,size_t stack){if(stack!=4u*1024u*1024u)abort();
#ifdef ENGINE_DISPLAY_TEST
worker_started=1;
#endif
fn(arg);cleanup_pending=1;return (HostThread *)1;}
int main(int argc,char **argv){scenario=argc>1?atoi(argv[1]):0;int rc=application_main(0,NULL);fprintf(stderr,"result=%d frames=%u joined=%u released=%u\n",rc,frames,joined,released);return rc;}

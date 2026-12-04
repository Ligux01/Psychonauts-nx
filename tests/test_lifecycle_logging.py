"""Execute the actual logger with a native window inaccessible to non-owner threads."""
import os,subprocess,unittest
from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
class LifecycleLogging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d=V.ROOT/'build/fixtures/phase24/lifecycle-logging';d.mkdir(parents=True,exist_ok=True);cls.work=d
        (d/'sdmc:/switch/psychonauts-nx').mkdir(parents=True,exist_ok=True)
        src=(V.ROOT/'diagnostics/switch_lifecycle_probe/main.c').read_text();a=src.index('static void record(');b=src.index('static void checked(',a)
        code=r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <sys/mman.h>
typedef uint64_t u64;typedef uint32_t Result;typedef int Mutex;
typedef struct {int id;}Thread;
typedef struct {struct {int id;unsigned initialized;}bq;uint64_t slots_configured,slots_requested;int cur_slot;unsigned is_connected,width,height;}NWindow;
static Mutex log_lock;static unsigned mode=3,frames;static atomic_bool worker_active;static Thread *owner_thread;
static Thread main_thread={1},worker_thread={2},*current=&main_thread;static NWindow *native_window;
static void mutexLock(Mutex *m){(void)m;}static void mutexUnlock(Mutex *m){(void)m;}
static Thread *threadGetSelf(void){return current;}
static NWindow *nwindowGetDefault(void){return native_window;}
static uint64_t armGetSystemTick(void){return 12345;}
static Result svcGetThreadId(u64 *id,uint32_t handle){(void)handle;*id=current->id;return 0;}
#define CUR_THREAD_HANDLE 0xffff8000u
#define Module_Libnx 345
#define LibnxError_IoError 10
#define MAKERESULT(m,d) ((m)|((d)<<9))
static void diagAbortWithResult(Result rc){(void)rc;abort();}
LOGGER
int main(void){
 remove("sdmc:/switch/psychonauts-nx/lifecycle-probe.log");
 native_window=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);if(native_window==MAP_FAILED)return 2;
 native_window->bq.id=17;native_window->bq.initialized=1;native_window->width=624;native_window->height=441;
 record("before-worker",0);owner_thread=&worker_thread;atomic_store(&worker_active,true);
 if(mprotect(native_window,4096,PROT_NONE))return 3;
 record("worker-start",0);record("failed-join",123);
 current=&worker_thread;if(mprotect(native_window,4096,PROT_READ|PROT_WRITE))return 3;
 record("owner",0);
 current=&main_thread;atomic_store(&worker_active,false);owner_thread=NULL;record("after-join",0);
 if(munmap(native_window,4096))return 3;
 return 0;
}
""".replace('LOGGER',src[a:b]);(d/'probe.c').write_text(code);cls.commands=[]
        for target in ('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',):
            cc,flags,ld,runner=target_settings(target)
            for opt in ('O0','O2'):
                exe=d/(target+'-'+opt);V.command([cc,*flags,'-std=c11','-'+opt,'-Wall','-Wextra','-Werror',d/'probe.c',*ld,'-o',exe],d);cls.commands.append([*map(str,runner),str(exe)])
    def test_non_owner_start_and_failed_join_never_read_a_live_native_window(self):
        for cmd in self.commands:
            r=subprocess.run(cmd,cwd=self.work,capture_output=True,text=True,timeout=5);self.assertEqual(r.returncode,0,r.stderr)
            rows=(self.work/'sdmc:/switch/psychonauts-nx/lifecycle-probe.log').read_text().splitlines();self.assertEqual(len(rows),5)
            for i in (1,2):self.assertIn('window_snapshot=deferred-to-owner',rows[i]);self.assertNotIn('binder=',rows[i])
            for i in (0,3,4):self.assertIn('binder=17',rows[i]);self.assertIn('size=624x441',rows[i])

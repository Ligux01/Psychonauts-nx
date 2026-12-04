"""Actual teardown helper versus independent kernel alias/backing ownership checks."""
import os,subprocess,unittest
from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
class ArenaCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d=V.ROOT/'build/fixtures/phase24/arena-tests';d.mkdir(parents=True,exist_ok=True)
        (d/'probe.c').write_text(r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint32_t Result;typedef uint64_t u64;typedef void VirtmemReservation;
#define R_FAILED(rc) ((rc)!=0)
static unsigned char *window=(void *)(uintptr_t)0x100000000ull;
static uint32_t proc(void){return 42;}
static void rt_fatal(const char *s){(void)s;abort();}
static int count,inject,freed,reservation=1;
static struct {u64 target,source,backing;unsigned alias,code,freed;} kernel[2];
static void virtmemLock(void){}static void virtmemUnlock(void){}
static void virtmemRemoveReservation(VirtmemReservation *r){if(r!=(void *)1||kernel[0].code||kernel[1].code||!reservation)abort();reservation=0;}
static void startup_cleanup_event(uint32_t va,uint32_t n,uint32_t op,uint32_t rc){(void)va;(void)n;(void)rc;printf("%02x,",op);}
static Result svcUnmapProcessMemory(void *dest,uint32_t owner,u64 src,u64 size){
 if(owner!=42||size!=4096)abort();
 for(int i=0;i<count;i++)if(kernel[i].target==(u64)dest){
  if(!kernel[i].alias||!kernel[i].code||kernel[i].source!=src)abort();
  if(inject==0x75){inject=0;return 123;}kernel[i].alias=0;return 0;}
 abort();}
static Result svcUnmapProcessCodeMemory(uint32_t owner,u64 dest,u64 src,u64 size){
 if(owner!=42||size!=4096)abort();
 for(int i=0;i<count;i++)if(kernel[i].source==dest){
  if(kernel[i].alias||!kernel[i].code||kernel[i].backing!=src)abort();
  if(inject==0x78){inject=0;return 124;}kernel[i].code=0;return 0;}
 abort();}
static void checked_free(void *p){
 for(int i=0;i<count;i++)if(kernel[i].backing==(u64)p){if(kernel[i].code||kernel[i].alias||kernel[i].freed)abort();kernel[i].freed=1;++freed;return;}abort();}
#define free checked_free
#include "horizon_arena_cleanup.h"
int main(int argc,char **argv){
 if(argc!=4)return 2;int kind=atoi(argv[1]);inject=atoi(argv[2]);int twice=atoi(argv[3]);count=kind==0?0:kind==1?1:2;
 startup_reservation=(void *)1;
 for(int i=0;i<count;i++){
  uint32_t va=0x400000+i*4096;void *back=(void *)(uintptr_t)(0x200000+i*4096);void *code=(void *)(uintptr_t)(i?0x800000:0x100400000ull);
  struct startup_chunk *c=startup_track_backing(va,4096,back);c->code=code;c->code_mapped=1;c->alias_mapped=i;
  kernel[i].target=(u64)(window+va);kernel[i].source=(u64)code;kernel[i].backing=(u64)back;kernel[i].code=1;kernel[i].alias=i;
 }
 if(kind==3){startup_chunks[0].code_mapped=0;kernel[0].code=0;}
 uint32_t rc=startup_release_guest_arena();printf("rc=%u freed=%d reserved=%d live=%u;",rc,freed,reservation,startup_chunk_count);
 if(twice){rc=startup_release_guest_arena();printf("retry=%u freed=%d reserved=%d live=%u",rc,freed,reservation,startup_chunk_count);}
 putchar('\n');return 0;}
""")
        cls.commands=[]
        for target in ('native','aarch64') if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1' else ('native',):
            cc,flags,ld,runner=target_settings(target)
            for opt in ('O0','O2'):
                exe=d/(target+'-'+opt);V.command([cc,*flags,'-std=c11','-'+opt,'-I',V.ROOT/'diagnostics/switch_startup',d/'probe.c',*ld,'-o',exe],d);cls.commands.append([*map(str,runner),str(exe)])
    def run_case(self,kind,failure=0,retry=0):
        results=[subprocess.check_output([*cmd,str(kind),str(failure),str(retry)],text=True)for cmd in self.commands]
        self.assertTrue(all(x==results[0]for x in results));return results[0].strip()
    def test_reverse_alias_code_free_and_reservation_release(self):
        self.assertEqual(self.run_case(2),'75,78,78,00,rc=0 freed=2 reserved=0 live=0;')
        self.assertEqual(self.run_case(1),'78,00,rc=0 freed=1 reserved=0 live=0;')
    def test_empty_and_partial_mapping_cleanup_are_safe_and_idempotent(self):
        self.assertEqual(self.run_case(0,retry=1),'00,rc=0 freed=0 reserved=0 live=0;00,retry=0 freed=0 reserved=0 live=0')
        self.assertEqual(self.run_case(3),'75,78,00,rc=0 freed=2 reserved=0 live=0;')
    def test_alias_unmap_failure_keeps_backing_owned_until_successful_retry(self):
        self.assertEqual(self.run_case(2,0x75,1),'75,rc=123 freed=0 reserved=1 live=2;75,78,78,00,retry=0 freed=2 reserved=0 live=0')
    def test_code_unmap_failure_never_frees_mapped_backing_or_repeats_alias_unmap(self):
        self.assertEqual(self.run_case(2,0x78,1),'75,78,rc=124 freed=0 reserved=1 live=2;78,78,00,retry=0 freed=2 reserved=0 live=0')

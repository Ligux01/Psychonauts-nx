"""Independent real Windows/x86 TLS API observations versus guest providers."""
import json,os,unittest
from tools.validation import validate_recomp as V
from tools.contracts.tls_contract import TLS
from tools.pipeline.arm64_audit import target_settings
REFERENCE=json.loads((V.ROOT/'tests/data/windows_tls.json').read_text())
class TLSContracts(unittest.TestCase):
 def test_model_matches_windows_x86(self):
  t=TLS();rows=[]
  def call(label,name,args=(),thread=1,normalize=False):
   v,e=t.invoke(name,args,thread);rows.append(dict(name=label,value=int(v!=0xffffffff)if normalize else v,error=1234 if e is None else e));return v
  i=call('alloc','TlsAlloc',normalize=True)
  call('null','TlsGetValue',[i]);call('set','TlsSetValue',[i,123]);call('get','TlsGetValue',[i]);call('thread_null','TlsGetValue',[i],2);call('thread_set','TlsSetValue',[i,456],2);call('isolated','TlsGetValue',[i]);call('free','TlsFree',[i]);call('free_again','TlsFree',[i]);call('freed_get','TlsGetValue',[i]);call('freed_set','TlsSetValue',[i,789])
  j,e=t.invoke('TlsAlloc',[],1);rows.append(dict(name='reuse',value=int(j==i),error=1234 if e is None else e));call('reuse_null','TlsGetValue',[j]);t.invoke('TlsFree',[j],1)
  for bad in (1088,0xffffffff):
   call('bad_get','TlsGetValue',[bad]);call('bad_set','TlsSetValue',[bad,0]);call('bad_free','TlsFree',[bad])
  for k in range(1088):self.assertEqual(t.invoke('TlsAlloc',[],1),(k,None))
  call('exhausted','TlsAlloc');self.assertEqual(rows,REFERENCE['rows'])
 def test_native_and_arm64_windows_contract_O0_O2(self):
  d=V.ROOT/'build/fixtures/phase27/tls-tests';d.mkdir(parents=True,exist_ok=True)
  source=r"""
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <pthread.h>
static uint32_t memory[4096];
static _Thread_local uint32_t g_fs_base=0x100;
#define MEM32(a) memory[(a)/4]
static int process_access(uint32_t a,uint32_t n,unsigned f){return a<sizeof memory && n<=sizeof memory-a;}
#include "tls_fixture.h"
static uint32_t row(const char *name,unsigned op,uint32_t i,uint32_t v,int normalize){MEM32(g_fs_base+0x34)=1234;uint32_t r=cpp_tls_call(op,i,v);printf("{\"name\":\"%s\",\"value\":%u,\"error\":%u}\n",name,normalize?(r!=0xffffffffu):r,MEM32(g_fs_base+0x34));return r;}
static void *other(void *p){g_fs_base=0x200;row("thread_null",2,0,0,0);row("thread_set",3,0,456,0);return NULL;}
int main(void){
 uint32_t i=row("alloc",0,0,0,1);row("null",2,i,0,0);row("set",3,i,123,0);row("get",2,i,0,0);
 pthread_t t;if(pthread_create(&t,NULL,other,NULL)||pthread_join(t,NULL))return 2;
 row("isolated",2,i,0,0);row("free",1,i,0,0);row("free_again",1,i,0,0);row("freed_get",2,i,0,0);row("freed_set",3,i,789,0);
 MEM32(g_fs_base+0x34)=1234;uint32_t j=cpp_tls_call(0,0,0);printf("{\"name\":\"reuse\",\"value\":%u,\"error\":%u}\n",j==i,MEM32(g_fs_base+0x34));row("reuse_null",2,j,0,0);cpp_tls_call(1,j,0);
 uint32_t bad[]={1088,0xffffffffu};for(unsigned k=0;k<2;k++){row("bad_get",2,bad[k],0,0);row("bad_set",3,bad[k],0,0);row("bad_free",1,bad[k],0,0);}
 for(unsigned k=0;k<1088;k++)if(cpp_tls_call(0,0,0)!=k)return 3;
 row("exhausted",0,0,0,0);
 /* Exact guest value width and per-TIB LastError; SetLastError is void. */
 cpp_tls_call(3,1087,0xffffffffu);if(cpp_tls_call(2,1087,0)!=0xffffffffu)return 4;
 cpp_tls_call(4,0xdeadbeef,0);if(MEM32(g_fs_base+0x34)!=0xdeadbeef)return 5;
 return 0;
}
"""
  (d/'driver.c').write_text(source)
  targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  for target in targets:
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    with self.subTest(target=target,opt=opt):
     binary=d/(target+'-'+opt);V.command([cc,*flags,'-'+opt,'-std=c11','-pthread','-I',V.ROOT/'tests/recomp','-I',V.ROOT/'runtime/guest',d/'driver.c',*ld,'-o',binary],d)
     output=V.command([*runner,binary],d);self.assertEqual([json.loads(line)for line in output.splitlines()],REFERENCE['rows'])

 def test_live_threads_free_and_reallocation_match_windows_x86(self):
  expected=json.loads((V.ROOT/'tests/data/windows_tls_lifetime.json').read_text())['rows']
  t=TLS();i,_=t.invoke('TlsAlloc',[],1);t.invoke('TlsSetValue',[i,111],1);t.invoke('TlsSetValue',[i,222],2);rows=[]
  def add(label,name,args,tid):
   v,e=t.invoke(name,args,tid);rows.append(dict(name=label,value=v,error=1234 if e is None else e));return v
  add('main_free','TlsFree',[i],1);add('other_after_free','TlsGetValue',[i],2);add('other_freed_set','TlsSetValue',[i,333],2);add('main_after_free','TlsGetValue',[i],1)
  j,e=t.invoke('TlsAlloc',[],1);rows.append(dict(name='same_index',value=int(i==j),error=1234 if e is None else e));add('main_after_realloc','TlsGetValue',[j],1);add('other_after_realloc','TlsGetValue',[i],2);self.assertEqual(rows,expected)
  d=V.ROOT/'build/fixtures/phase27/tls-lifetime';d.mkdir(parents=True,exist_ok=True)
  source=r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
static uint32_t memory[4096];static _Thread_local uint32_t g_fs_base=0x100;
#define MEM32(a) memory[(a)/4]
static int process_access(uint32_t a,uint32_t n,unsigned f){return a<sizeof memory&&n<=sizeof memory-a;}
#include "tls_fixture.h"
static pthread_barrier_t phase;
static uint32_t row(const char *n,unsigned op,uint32_t i,uint32_t v){MEM32(g_fs_base+0x34)=1234;uint32_t r=cpp_tls_call(op,i,v);printf("{\"name\":\"%s\",\"value\":%u,\"error\":%u}\n",n,r,MEM32(g_fs_base+0x34));return r;}
static void *other(void *p){g_fs_base=0x200;cpp_tls_call(3,0,222);pthread_barrier_wait(&phase);pthread_barrier_wait(&phase);row("other_after_free",2,0,0);row("other_freed_set",3,0,333);pthread_barrier_wait(&phase);pthread_barrier_wait(&phase);row("other_after_realloc",2,0,0);return NULL;}
int main(void){uint32_t i=cpp_tls_call(0,0,0);if(i)return 1;cpp_tls_call(3,i,111);if(pthread_barrier_init(&phase,NULL,2))return 2;pthread_t t;if(pthread_create(&t,NULL,other,NULL))return 3;pthread_barrier_wait(&phase);row("main_free",1,i,0);pthread_barrier_wait(&phase);pthread_barrier_wait(&phase);row("main_after_free",2,i,0);MEM32(g_fs_base+0x34)=1234;uint32_t j=cpp_tls_call(0,0,0);printf("{\"name\":\"same_index\",\"value\":%u,\"error\":%u}\n",i==j,MEM32(g_fs_base+0x34));row("main_after_realloc",2,j,0);pthread_barrier_wait(&phase);if(pthread_join(t,NULL))return 4;return pthread_barrier_destroy(&phase);}
"""
  (d/'driver.c').write_text(source)
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    with self.subTest(target=target,opt=opt):
     binary=d/(target+'-'+opt);V.command([cc,*flags,'-'+opt,'-std=c11','-pthread','-I',V.ROOT/'tests/recomp','-I',V.ROOT/'runtime/guest',d/'driver.c',*ld,'-o',binary],d);output=V.command([*runner,binary],d);self.assertEqual([json.loads(line)for line in output.splitlines()],expected)

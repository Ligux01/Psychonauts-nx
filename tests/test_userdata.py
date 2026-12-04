import json,os,struct,subprocess,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tools.contracts import userdata_contract as U;from tools.validation import validate_recomp as V;from tools.validation import validate_sh2_backend as S
from tools.pipeline.arm64_audit import target_settings
REFERENCE=json.loads((V.ROOT/'tests/data/windows_userdata.json').read_text())
class UserdataContracts(unittest.TestCase):
 def test_independent_oracle_matches_windows_x86(self):
  root=U.new_namespace();ref=SimpleNamespace(file_handles=[],file_totals=[0]*8);memory=bytearray(4096);memory[32:37]=b'ABCDE';memory[64:66]=b'xy'
  def put(a,values):struct.pack_into('<'+'I'*len(values),memory,a,*values)
  ref.userdata_write=lambda a,b:memory.__setitem__(slice(a,a+len(b)),b)
  def call(name,args):return U.invoke(ref,name,args,lambda a:b'C:\\Psychonauts\\migrated.txt',lambda a,n:bytes(memory[a:a+n]),put,lambda a,n,flags=3:0<a<=len(memory)-n)
  with patch.dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(root)):
   rows=[]
   def add(label,api,args,opened=False,count=False):
    value,error=call(api,args);rows.append(dict(name=label,result=int(value!=0xffffffff)if opened else value,error=1234 if error is None else error,count=struct.unpack_from('<I',memory,128)[0]if count else 0));return value
   h=add('new','CreateFileA',[1,0x40000000,0,0,2,0x80,0],True)
   add('write','WriteFile',[h,32,5,128,0],count=True);add('conflict','CreateFileA',[1,0x40000000,0,0,2,0x80,0],True)
   ref.file_handles[0]['file'].seek(2);rows.append(dict(name='seek',result=2,error=1234,count=0))
   add('overwrite','WriteFile',[h,64,2,128,0],count=True);add('truncate','SetEndOfFile',[h]);add('size','GetFileSize',[h,0]);add('read_denied','ReadFile',[h,192,3,128,0],count=True);add('flush','FlushFileBuffers',[h]);add('close','CloseHandle',[h])
   self.assertEqual(list((root/'migrated.txt').read_bytes()),REFERENCE['bytes_before_replace'])
   h=add('replace','CreateFileA',[1,0x40000000,0,0,2,0x80,0],True);call('CloseHandle',[h]);add('invalid_close','CloseHandle',[0x123]);self.assertEqual(rows,REFERENCE['rows']);self.assertEqual((root/'migrated.txt').stat().st_size,0)
 def test_namespace_rejects_escape_links_aliases_and_ambiguous_case(self):
  root=U.new_namespace()
  with patch.dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(root)):
   for name in (b'../game/a',b'D:\\a',b'/tmp/a',b'.nx-owner',b'CON.txt',b'a/b',b'a.',b'a '):
    with self.subTest(name=name),self.assertRaises(ValueError):U.resolve(name)
   (root/'link').symlink_to(V.ROOT/'game/Psychonauts.exe')
   with self.assertRaises(ValueError):U.resolve(b'link')
   (root/'case').write_bytes(b'a');(root/'CASE').write_bytes(b'b')
   with self.assertRaises(ValueError):U.resolve(b'CaSe')
  with patch.dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(V.ROOT/'game')):
   with self.assertRaises(ValueError):U.root_path()
 def test_written_files_are_case_insensitive_and_affected_enumerations_fail_closed(self):
  root=U.new_namespace();(root/'Marker.txt').write_bytes(b'persisted')
  with patch.dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(root)):
   path,exists=U.resolve(b'C:\\Psychonauts\\marker.TXT');self.assertTrue(exists);self.assertEqual(path.read_bytes(),b'persisted')
   U.guard_enumeration(b'Profiles/*')
   with self.assertRaisesRegex(ValueError,'typed Windows metadata'):U.guard_enumeration(b'*.txt')
 def test_reset_preserves_previous_files(self):
  first=U.new_namespace();(first/'save').write_bytes(b'owned prior save');second=U.new_namespace();self.assertNotEqual(first,second);self.assertEqual((first/'save').read_bytes(),b'owned prior save');self.assertFalse((second/'save').exists())
 def test_native_provider_windows_contract_both_architectures_and_negatives(self):
  d=V.ROOT/'build/test-work/userdata-tests';d.mkdir(exist_ok=True)
  kernel=(S.SH2/'src/win32/kernel32.c').read_text()
  for name,out in [('static int match_ci(','sh2_file_path.inc'),('size_t rt_fread(','sh2_file_read.inc')]:
   begin=kernel.index(name);end=kernel.index('\n}',begin)+2;body=kernel[begin:end]
   (d/out).write_text('#define GPTR(va) ((void *)XBOX_PTR(va))\n'+body+'\n#undef GPTR\n')
  directory=(V.ROOT/'runtime/guest/directory_fixture.h').read_text();begin=directory.index('static int cpp_find_path(');end=directory.index('\n}',begin)+2
  prefix=r"""#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <sys/stat.h>
#include <limits.h>
static unsigned char mem[1048576];
_Noreturn static void rt_fatal(const char *text,...){exit(89);}
static uint32_t g_fs_base=0x1000,process_crt_target=0;
#define PROCESS_CRT 0x2000u
#define PSYCHONAUTS_BUILD_ROOT BUILD_ROOT
#define XBOX_PTR(a) ((uintptr_t)(mem+(a)))
#define MEM32(a) (*(uint32_t *)(mem+(a)))
static int process_access(uint32_t a,uint32_t n,unsigned flags){return a<sizeof mem&&n<=sizeof mem-a;}
static const char *cpp_checked_string(uint32_t a,unsigned n){if(!process_access(a,n,1)||!memchr(mem+a,0,n))exit(91);return (char *)mem+a;}
_Noreturn static void lock_stop_at(unsigned a,unsigned b){exit(88);}
#define SH2_USERDATA_SERVICES 1
#include "file_fixture.h"
"""
  driver=r"""
static void row(const char *name,uint32_t result,int count){printf("{\"name\":\"%s\",\"result\":%u,\"error\":%u,\"count\":%u}\n",name,result,MEM32(g_fs_base+0x34),count?MEM32(0x5000):0);}
static void seed(void){MEM32(g_fs_base+0x34)=1234;}
int main(int argc,char **argv){
 strcpy((char *)mem+PROCESS_CRT+0x600,"C:\\Psychonauts");strcpy((char *)mem+0x3000,"C:\\Psychonauts\\migrated.txt");memcpy(mem+0x4000,"ABCDExy",7);
 uint32_t a[7]={0x3000,0x40000000,0,0,2,0x80,0};
 if(argc>1&&!strcmp(argv[1],"escape"))strcpy((char *)mem+0x3000,"../game/Psychonauts.exe");
 if(argc>1&&!strcmp(argv[1],"flags"))a[5]|=0x40000000;
 seed();uint32_t h=cpp_open_userdata(a);row("new",h!=0xffffffffu,0);
 uint32_t io[5]={h,0x4000,5,0x5000,0};if(argc>1&&!strcmp(argv[1],"pointer"))io[1]=sizeof mem-2;
 seed();row("write",cpp_userdata_io(io,1),1);
 seed();row("conflict",cpp_open_userdata(a)!=0xffffffffu,0);
 uint32_t seek[4]={h,2,0,0};seed();row("seek",cpp_seek_file(seek),0);
 io[1]=0x4005;io[2]=2;seed();row("overwrite",cpp_userdata_io(io,1),1);
 uint32_t one[2]={h,0};seed();row("truncate",cpp_userdata_service(1,one),0);
 seed();row("size",cpp_userdata_service(2,one),0);
 io[1]=0x6000;io[2]=3;seed();row("read_denied",cpp_userdata_io(io,0),1);
 seed();row("flush",cpp_userdata_service(0,one),0);seed();row("close",cpp_userdata_service(3,one),0);
 char path[1200];snprintf(path,sizeof path,"%s/migrated.txt",getenv("PSYCHONAUTS_USERDATA_ROOT"));FILE *f=fopen(path,"rb");unsigned char bytes[4];if(!f||fread(bytes,1,4,f)!=4||memcmp(bytes,"ABxy",4))return 82;fclose(f);
 seed();h=cpp_open_userdata(a);row("replace",h!=0xffffffffu,0);one[0]=h;cpp_userdata_service(3,one);
 one[0]=0x123;seed();row("invalid_close",cpp_userdata_service(3,one),0);
 return 0;}
"""
  (d/'driver.c').write_text(prefix+directory[begin:end]+driver)
  targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  for target in targets:
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    binary=d/(target+'-'+opt);V.command([cc,*flags,'-'+opt,'-std=c11','-DBUILD_ROOT='+json.dumps(str(V.ROOT/'build')),'-I',d,'-I',V.ROOT/'tests/recomp','-I',V.ROOT/'runtime/guest',d/'driver.c',*ld,'-o',binary],d)
    env=dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(U.new_namespace()));r=subprocess.run([*runner,str(binary)],env=env,text=True,capture_output=True)
    self.assertEqual(r.returncode,0,r.stderr+r.stdout);self.assertEqual([json.loads(x)for x in r.stdout.splitlines()],REFERENCE['rows'])
    fixed_epoch = 1767225600
    fixed_root = U.new_namespace()
    recorded_env = dict(env, PSYCHONAUTS_USERDATA_ROOT=str(fixed_root),
                        PSYCHONAUTS_RECORD_USERDATA_EPOCH=str(fixed_epoch))
    recorded = subprocess.run([*runner, str(binary)], env=recorded_env, text=True, capture_output=True)
    self.assertEqual(recorded.returncode, 0, recorded.stderr)
    self.assertEqual([json.loads(line) for line in recorded.stdout.splitlines()], REFERENCE['rows'])
    self.assertEqual((fixed_root / "migrated.txt").stat().st_mtime_ns, fixed_epoch * 1_000_000_000 + 400)
    for case,status in [('escape',88),('flags',88),('pointer',91)]:
     env['PSYCHONAUTS_USERDATA_ROOT']=str(U.new_namespace());r=subprocess.run([*runner,str(binary),case],env=env,capture_output=True);self.assertEqual(r.returncode,status,(target,opt,case,r.stderr))
    env['PSYCHONAUTS_USERDATA_ROOT']=str(V.ROOT/'game');r=subprocess.run([*runner,str(binary)],env=env,capture_output=True);self.assertEqual(r.returncode,88)

class EngineClockInputs(unittest.TestCase):
 def test_extended_engine_clock_preserves_calibration_and_remains_finite(self):
  from tools.contracts import guest_timing as T
  d=T.validate(T.profile('engine'));self.assertEqual(d['times_ns'][:4],T.profile('standard')['times_ns']);self.assertEqual(len(d['times_ns']),64)
  with self.assertRaisesRegex(ValueError,'clock_exhausted'):T.value(d,64,2)

"""Real Windows/x86 directory facts; independent oracle vs native/ARM providers."""
import json,os,struct,subprocess,unittest,shutil
from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
from tools.contracts.directory_contract import Search,emit,match,ascii_stricmp
class DirectoryContract(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.reference=json.loads((V.ROOT/'tests/data/windows_directory_x86.json').read_text())
  d=V.ROOT/'build/fixtures/phase25/directory-tests';d.mkdir(parents=True,exist_ok=True);cls.work=d;cls.root=d/'namespace';cls.root.mkdir(exist_ok=True)
  dirs=[]
  for path,index in [('',0),('Subfolder',14)]:
   entries=[]
   for event in cls.reference['results'][index]['events']:
    if not event['success']or'bytes'not in event:continue
    raw=bytes.fromhex(event['bytes']);name=raw[44:304].split(b'\0')[0].decode();alt=raw[304:318].split(b'\0')[0].decode()
    entries.append(dict(name=name,header=raw[:36].hex(),alternate=alt,data=event['bytes']))
    if name not in ('.','..'):
     f=cls.root/path/name
     if struct.unpack_from('<I',raw)[0]&16:f.mkdir(exist_ok=True)
     else:f.write_bytes(('owned directory contract fixture '+name).encode())
   dirs.append(dict(path=path,entries=entries))
  cls.snapshot=dict(directories=dirs);emit(cls.snapshot,d)
  code=r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <errno.h>
#include <ctype.h>
#include <sys/stat.h>
#include <setjmp.h>
static unsigned char memory[16384];static uintptr_t g_xbox_mem_offset;static uint32_t g_fs_base=0x3000,process_crt_target=0xfe000550;
static jmp_buf stopped;
#define PROCESS_CRT 0x1000u
#define XBOX_PTR(a) (g_xbox_mem_offset+(uint32_t)(a))
#define MEM8(a) (*(uint8_t *)XBOX_PTR(a))
#define MEM32(a) (*(uint32_t *)XBOX_PTR(a))
static void lock_stop_at(uint32_t k,uint32_t token){(void)token;longjmp(stopped,k);}
static int process_access(uint32_t a,uint32_t n,uint32_t flags){(void)flags;return a>=0x1000&&(uint64_t)a+n<=sizeof memory;}
static const char *cpp_checked_string(uint32_t a,uint32_t n){for(uint32_t i=0;i<n;i++){if(!process_access(a+i,1,1))longjmp(stopped,91);if(!MEM8(a+i))return (const char *)XBOX_PTR(a);}longjmp(stopped,91);return NULL;}
#define exit(n) longjmp(stopped,(n))
#include "directory_fixture.h"
int main(int argc,char **argv){if(argc!=2)return 2;setenv("PSYCHONAUTS_GAME_ROOT",argv[1],1);g_xbox_mem_offset=(uintptr_t)memory;
 uint32_t args[3],out[2];while(fread(args,4,3,stdin)==3){if(fread(memory,1,sizeof memory,stdin)!=sizeof memory)return 3;out[1]=0;out[0]=setjmp(stopped);if(!out[0])out[1]=args[0]==1?cpp_find_first(args[1],args[2]):args[0]==2?cpp_find_next(args[1],args[2]):args[0]==3?cpp_find_close(args[1]):cpp_ascii_stricmp(args[1],args[2]);fwrite(out,4,2,stdout);fwrite(memory,1,sizeof memory,stdout);}return 0;}
"""
  (d/'probe.c').write_text(code);cls.commands=[]
  for target in ('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    exe=d/(target+'-'+opt);V.command([cc,*flags,'-std=c11','-'+opt,'-I'+str(d),'-I'+str(V.ROOT/'tests/recomp'),'-I'+str(V.ROOT/'runtime/guest'),d/'probe.c',*ld,'-o',exe],d);cls.commands.append([*map(str,runner),str(exe)])
 def sequence(self,operations,root=None):
  oracle=Search(self.snapshot);m=bytearray([0xa5])*16384;m[0x1600:0x160f]=b'C:\\Psychonauts\0';struct.pack_into('<I',m,0x3034,1234);inputs=bytearray();expected=bytearray()
  for op,arg,override in operations:
   out=0x2400 if override is None else override
   if op==1:
    raw=arg.encode()+b'\0';m[0x2000:0x2000+len(raw)]=raw;value=0x2000
   else:value=arg
   m[0x2400:0x2540]=bytes([0xa5])*320
   inputs+=struct.pack('<III',op,value,out)+m;after=bytearray(m);stop=0;row=None;error=None;result=0
   try:
    if op in (1,2)and not(0x1000<=out<=16384-320):stop=91
    elif op==1:result,error,row=oracle.first(arg.encode())
    elif op==2:result,error,row=oracle.next(value)
    else:result,error=oracle.close(value)
   except ValueError:stop=8
   if root is not None and op in (1,2)and row is not None:stop=8;result=0;row=None;error=None
   if error is not None:struct.pack_into('<I',after,0x3034,error)
   if row is not None:
    for offset,raw in oracle.writes(row):after[out+offset:out+offset+len(raw)]=raw
   expected+=struct.pack('<II',stop,result)+after;m=after
  for cmd in self.commands:
   r=subprocess.run([*cmd,str(root or self.root)],input=inputs,capture_output=True,timeout=15);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(len(r.stdout),len(expected))
   if r.stdout!=expected:
    offset=next(i for i,(a,b)in enumerate(zip(r.stdout,expected))if a!=b);self.fail(f'{cmd[-1]} differs at operation {offset//16392}, byte {offset%16392}: {r.stdout[offset:offset+16].hex()} != {expected[offset:offset+16].hex()}')
 def test_windows_dos_patterns_case_alternates_and_defined_layout(self):
  for case in self.reference['results']:
   search=Search(self.snapshot);h,error,row=search.first(case['pattern'].encode());actual=[]
   if row:
    while row:
     actual.append(row);_,error,row=search.next(h)
   first=case['events'][0]
   self.assertEqual(first['success'],bool(actual),case['pattern'])
   self.assertEqual(first['last_error'],1234 if actual else error,case['pattern'])
   if actual:
    self.assertEqual(case['events'][-2]['last_error'],18)
    self.assertEqual(case['events'][-1]['last_error'],18)
    self.assertTrue(case['events'][-1]['success'])
   windows=[e for e in case['events']if e['success']and'bytes'in e]
   self.assertEqual({r['name']for r in actual},{bytes.fromhex(e['bytes'])[44:304].split(b'\0')[0].decode()for e in windows},case['pattern'])
   for row in actual:
    event=next(e for e in windows if bytes.fromhex(e['bytes'])[44:304].split(b'\0')[0].decode()==row['name']);want=bytearray([0xa5])*320
    for off,raw in Search.writes(row):want[off:off+len(raw)]=raw
    observed=bytearray.fromhex(event['bytes'])
    # dwReserved0/1 have undefined contents for non-reparse entries. Windows
    # writes unstable host data there; this provider preserves the guest bytes.
    observed[36:44]=want[36:44]
    self.assertEqual(want,observed,case['pattern']+row['name'])
   operations=[(1,case['pattern'],None)]+([(2,h,None)]*(len(actual)+1)+[(3,h,None)]if actual else[])
   self.sequence(operations)
 def test_absolute_relative_case_slashes_and_parent_resolution(self):
  for path in ('c:\\pSyChOnAuTs\\sUbFoLdEr\\*.*','Subfolder/../*.TXT','./*.*'):
   self.sequence([(1,path,None),(2,0x0f090100,None),(3,0x0f090100,None)])
 def test_handle_lifetime_stale_invalid_and_repeated_exhaustion(self):
  self.sequence([(1,'*.txt',None)]+[(2,0x0f090100,None)]*5+[(3,0x0f090100,None),(2,0x0f090100,None),(3,0x0f090100,None),(1,'a',None),(3,0x0f090110,None),(3,0xffffffff,None)])
 def test_bounded_capacity_and_output_permissions(self):
  self.sequence([(1,'*',None)]*9)
  for op,arg in ((1,'*'),(2,0x0f090100)):
   self.sequence([(1,'*',None),(op,arg,0xffffffff)])
 def test_escape_and_missing_expected_host_input_fail_closed(self):
  for pattern in ('../*','C:\\Other\\*','C:\\Psychonauts\\Subfolder:bad\\*'):
   self.sequence([(1,pattern,None)])
  self.sequence([(1,'*',None)],self.work/'missing-root')
  empty=self.work/'unavailable-entry';empty.mkdir(exist_ok=True)
  self.sequence([(1,'Alpha.TXT',None)],empty)
  extra=self.work/'unexpected-entry';shutil.copytree(self.root,extra,dirs_exist_ok=True);(extra/'Unexpected.TXT').write_text('owned negative namespace fixture')
  self.sequence([(1,'*',None)],extra)

 def test_real_vc90_stricmp_results_and_complete_memory(self):
  rows=json.loads((V.ROOT/'tests/data/vc90_stricmp_x86.json').read_text())['results'];data=bytearray();expected=bytearray()
  for row in rows:
   m=bytearray([0xa5])*16384;a=row['left'].encode();b=row['right'].encode();m[0x2000:0x2000+len(a)+1]=a+b'\0';m[0x2400:0x2400+len(b)+1]=b+b'\0'
   result=ascii_stricmp(a,b);self.assertEqual(result,row['result']&0xffffffff);self.assertEqual(row['errno'],1234)
   data+=struct.pack('<III',4,0x2000,0x2400)+m;expected+=struct.pack('<II',0,result)+m
  for cmd in self.commands:
   out=subprocess.run([*cmd,str(self.root)],input=data,capture_output=True,timeout=15);self.assertEqual(out.returncode,0,out.stderr);self.assertEqual(out.stdout,expected)

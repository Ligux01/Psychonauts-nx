"""Captured x86 VC90 _splitpath: defined bytes, optional outputs, negatives."""
import base64,json,os,struct,subprocess,unittest
from tools.contracts import path_contract as P;from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
REFERENCE=json.loads((V.ROOT/'tests/data/windows_splitpath.json').read_text())
class PathContracts(unittest.TestCase):
 def test_model_matches_full_captured_buffers(self):
  for row in REFERENCE['rows']:
   with self.subTest(path=row['path'],mask=row['mask']):
    memory=bytearray([165])*4096;raw=row['path'].encode('ascii')+b'\0';memory[32:32+len(raw)]=raw;args=[32,*[512+256*k if row['mask']&(1<<k)else 0 for k in range(4)]]
    result=P.invoke(args,lambda a:bytes(memory[a:]).split(b'\0')[0],lambda a,b:memory.__setitem__(slice(a,a+len(b)),b),lambda a,n:a+n<=len(memory));self.assertEqual(result,row['result'])
    for k,out in enumerate(row['outputs']):self.assertEqual(memory[512+256*k:768+256*k],base64.b64decode(out))
 def test_model_rejects_unreviewed_buffers_before_effects(self):
  for raw in (b'\xff',b'a'*260):
   with self.assertRaises(ValueError):P.splitpath(raw)
  for args in ([32,512,512,0,0],[32,32,0,0,0],[32,0,5000,0,0]):
   writes=[]
   with self.assertRaises(ValueError):P.invoke(args,lambda a:b'a/b.ini',lambda a,b:writes.append((a,b)),lambda a,n:a+n<4096)
   self.assertEqual(writes,[])
 def test_native_arm64_complete_windows_buffers_and_negative_controls(self):
  d=V.ROOT/'build/fixtures/phase27/path-tests';d.mkdir(parents=True,exist_ok=True)
  source=r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
static unsigned char memory[4096];static uint32_t process_crt_target;static jmp_buf stop;
#define XBOX_PTR(a) ((uintptr_t)(memory+(a)))
#define MEM8(a) memory[(a)]
static int process_access(uint32_t a,uint32_t n,unsigned p){return a<sizeof memory&&n<=sizeof memory-a;}
static void lock_stop_at(unsigned code,uint32_t target){longjmp(stop,1);}
static const char *cpp_checked_string(uint32_t a,unsigned n){if(!process_access(a,n,1)||!memchr(memory+a,0,n))longjmp(stop,1);return (char *)memory+a;}
#include "path_fixture.h"
int main(void){uint32_t args[5];while(fread(args,4,5,stdin)==5){if(fread(memory,1,4096,stdin)!=4096)return 3;uint32_t out[2];out[0]=setjmp(stop);out[1]=out[0]?0:cpp_splitpath(args);fwrite(out,4,2,stdout);fwrite(memory,1,4096,stdout);}return 0;}
"""
  (d/'driver.c').write_text(source);inputs=bytearray();expected=[]
  for row in REFERENCE['rows']:
   memory=bytearray([165])*4096;raw=row['path'].encode()+b'\0';memory[32:32+len(raw)]=raw;args=[32,*[512+256*k if row['mask']&(1<<k)else 0 for k in range(4)]];inputs.extend(struct.pack('<5I',*args)+memory)
   for k,b in enumerate(row['outputs']):memory[512+256*k:768+256*k]=base64.b64decode(b)
   expected.append((0,row['result'],memory))
  for mode in ('overlap','input-overlap','pointer','nonascii','unterminated'):
   memory=bytearray([165])*4096;memory[32:40]=b'a/b.ini\0';args=[32,512,768,1024,1280]
   if mode=='overlap':args[2]=512
   if mode=='input-overlap':args[1]=32
   if mode=='pointer':args[2]=4095
   if mode=='nonascii':memory[32]=255
   if mode=='unterminated':memory[32:292]=b'A'*260
   inputs.extend(struct.pack('<5I',*args)+memory);expected.append((1,0,memory))
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    with self.subTest(target=target,opt=opt):
     binary=d/(target+'-'+opt);V.command([cc,*flags,'-'+opt,'-I',V.ROOT/'tests/recomp','-I',V.ROOT/'runtime/guest',d/'driver.c',*ld,'-o',binary],d);p=subprocess.run([*map(str,runner),str(binary)],input=bytes(inputs),capture_output=True,check=True);self.assertEqual(len(p.stdout),4104*len(expected))
     for k,(stop,result,memory)in enumerate(expected):
      raw=p.stdout[4104*k:4104*(k+1)];self.assertEqual(struct.unpack('<2I',raw[:8]),(stop,result));self.assertEqual(raw[8:],memory)

 def test_vc90_C_locale_tolower_all_bytes_EOF_and_undefined_inputs(self):
  rows=json.loads((V.ROOT/'tests/data/windows_tolower.json').read_text())['rows']
  for row in rows:self.assertEqual(P.tolower(row['input']&0xffffffff),row['result']&0xffffffff);self.assertEqual((row['errno'],row['last_error']),(1234,1234))
  for value in (256,0xfffffffe):
   with self.assertRaises(ValueError):P.tolower(value)
  d=V.ROOT/'build/fixtures/phase27/path-lower';d.mkdir(parents=True,exist_ok=True)
  source=r"""
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
static unsigned char memory[1024];static uint32_t process_crt_target;
#define XBOX_PTR(a) ((uintptr_t)(memory+(a)))
#define MEM8(a) memory[(a)]
static int process_access(uint32_t a,uint32_t n,unsigned p){return a<sizeof memory&&n<=sizeof memory-a;}
static void lock_stop_at(unsigned code,uint32_t target){exit(88);}
static const char *cpp_checked_string(uint32_t a,unsigned n){exit(89);}
#include "path_fixture.h"
int main(int argc,char **argv){if(argc>1){cpp_tolower((uint32_t)strtoul(argv[1],NULL,0));return 1;}for(int i=-1;i<256;i++)printf("%u\n",cpp_tolower((uint32_t)i));return 0;}
"""
  (d/'driver.c').write_text(source)
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    with self.subTest(target=target,opt=opt):
     binary=d/(target+'-'+opt);V.command([cc,*flags,'-'+opt,'-I',V.ROOT/'tests/recomp','-I',V.ROOT/'runtime/guest',d/'driver.c',*ld,'-o',binary],d);self.assertEqual([int(s)for s in V.command([*runner,binary],d).splitlines()],[r['result']&0xffffffff for r in rows])
     for value in (256,0xfffffffe):self.assertEqual(subprocess.run([*map(str,runner),str(binary),str(value)],capture_output=True).returncode,88)

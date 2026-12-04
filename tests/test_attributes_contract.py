"""Original readonly metadata supplies DOS attrs, live namespace verifies them."""
import json,os,struct,subprocess,unittest
from tools.validation import validate_recomp as V
from tools.contracts.directory_contract import Search,emit
from tools.pipeline.arm64_audit import target_settings
class AttributesContracts(unittest.TestCase):
 def test_captured_attributes_paths_errors_and_changed_namespace(self):
  reference=json.loads((V.ROOT/'tests/data/windows_existing_attributes.json').read_text())['rows'];d=V.ROOT/'build/fixtures/phase27/attributes-contract';d.mkdir(parents=True,exist_ok=True);root=d/'namespace';root.mkdir(exist_ok=True);(root/'WorkResource').mkdir(exist_ok=True)
  for name in ('plain.bin','hidden.bin'):(root/name).write_bytes(b'X')
  attrs={r['path']:r['result']for r in reference if r['result']!=0xffffffff};entries=[]
  for name,attr in attrs.items():
   header=bytearray(36);struct.pack_into('<I',header,0,attr)
   if not attr&16:struct.pack_into('<I',header,32,1)
   entries.append(dict(name=name,header=header.hex(),alternate=''))
  snapshot=dict(directories=[dict(path='WorkResource',entries=[]),dict(path='',entries=entries)]);emit(snapshot,d)
  source=r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <ctype.h>
#include <setjmp.h>
static unsigned char memory[16384];static uintptr_t g_xbox_mem_offset;static uint32_t g_fs_base=0x3000,process_crt_target=1;static jmp_buf stopped;
#define PROCESS_CRT 0x1000u
#define XBOX_PTR(a) (g_xbox_mem_offset+(uint32_t)(a))
#define MEM8(a) (*(uint8_t *)XBOX_PTR(a))
#define MEM32(a) (*(uint32_t *)XBOX_PTR(a))
static void lock_stop_at(uint32_t n,uint32_t token){longjmp(stopped,n);}
static int process_access(uint32_t a,uint32_t n,uint32_t f){return a>=0x1000&&(uint64_t)a+n<=sizeof memory;}
static const char *cpp_checked_string(uint32_t a,uint32_t n){if(!process_access(a,n,1)||!memchr((void *)XBOX_PTR(a),0,n))longjmp(stopped,91);return (char *)XBOX_PTR(a);}
#define exit(n) longjmp(stopped,n)
#include "directory_fixture.h"
int main(int argc,char **argv){if(argc!=2)return 2;setenv("PSYCHONAUTS_GAME_ROOT",argv[1],1);g_xbox_mem_offset=(uintptr_t)memory;while(fread(memory,1,sizeof memory,stdin)==sizeof memory){uint32_t out[2]={0};out[0]=setjmp(stopped);if(!out[0])out[1]=cpp_attributes(0x2000);fwrite(out,4,2,stdout);fwrite(memory,1,sizeof memory,stdout);}return 0;}
"""
  (d/'driver.c').write_text(source);inputs=bytearray();expected=[];oracle=Search(snapshot)
  for row in reference:
   self.assertEqual(oracle.attributes(row['path'].encode()),(row['result'],row['error']if row['result']==0xffffffff else None))
   memory=bytearray([165])*16384;memory[0x1600:0x160f]=b'C:\\Psychonauts\0';raw=row['path'].encode()+b'\0';memory[0x2000:0x2000+len(raw)]=raw;struct.pack_into('<I',memory,0x3034,1234);inputs.extend(memory)
   if row['result']==0xffffffff:struct.pack_into('<I',memory,0x3034,row['error'])
   expected.append(struct.pack('<II',0,row['result'])+memory)
  for name in ('../plain.bin','plain.bin/../..','WorkResource/*','D:\\plain.bin','plain.bin.'):
   with self.assertRaises(ValueError):oracle.attributes(name.encode())
   memory=bytearray([165])*16384;memory[0x1600:0x160f]=b'C:\\Psychonauts\0';raw=name.encode()+b'\0';memory[0x2000:0x2000+len(raw)]=raw;inputs.extend(memory);expected.append(struct.pack('<II',8,0)+memory)
  mutated=d/'mutated';mutated.mkdir(exist_ok=True);(mutated/'WorkResource').mkdir(exist_ok=True)
  for name in ('plain.bin','hidden.bin','added.bin'):(mutated/name).write_bytes(b'X')
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    with self.subTest(target=target,opt=opt):
     binary=d/(target+'-'+opt);V.command([cc,*flags,'-'+opt,'-I',d,'-I',V.ROOT/'tests/recomp','-I',V.ROOT/'runtime/guest',d/'driver.c',*ld,'-o',binary],d);cmd=[*map(str,runner),str(binary)];p=subprocess.run([*cmd,str(root)],input=bytes(inputs),capture_output=True,check=True);self.assertEqual(p.stdout,b''.join(expected));negative=subprocess.run([*cmd,str(mutated)],input=bytes(inputs[:16384]),capture_output=True,check=True);self.assertEqual(struct.unpack('<II',negative.stdout[:8]),(8,0));self.assertEqual(negative.stdout[8:],inputs[:16384])

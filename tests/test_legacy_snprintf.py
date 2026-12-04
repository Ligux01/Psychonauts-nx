"""Real VC90 x86 captures versus independent Python and native/A64 implementations."""
import json,os,struct,subprocess,unittest
from tools.validation import validate_recomp as V;from tools.contracts import legacy_snprintf as F
from tools.pipeline.arm64_audit import target_settings
class LegacySnprintf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reference=json.loads((V.ROOT/'tests/data/vc90_snprintf.json').read_text())
        d=V.ROOT/'build/fixtures/phase24/format-tests';d.mkdir(parents=True,exist_ok=True)
        code=r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
static unsigned char memory[0x20000];static uintptr_t g_xbox_mem_offset;
static jmp_buf stopped;static unsigned readonly;
#define PROCESS_CRT 0x1000u
#define XBOX_PTR(a) (g_xbox_mem_offset+(uint32_t)(a))
#define MEM8(a) (*(uint8_t *)XBOX_PTR(a))
#define MEM32(a) (*(uint32_t *)XBOX_PTR(a))
static int process_access(uint32_t a,uint32_t n,int perm){return a>=0x1000 && (uint64_t)a+n<=sizeof memory && !(readonly==1 && (perm&2));}
static void lock_stop_at(unsigned kind,uint32_t token){(void)token;longjmp(stopped,kind);}
static void die(unsigned code){longjmp(stopped,code);}
#define exit die
static const char *cpp_checked_string(uint32_t a,uint32_t limit){for(uint32_t i=0;i<limit;i++){if((uint64_t)a+i>UINT32_MAX||!process_access(a+i,1,1))exit(91);if(!MEM8(a+i))return (const char *)XBOX_PTR(a);}exit(91);return NULL;}
#include "legacy_snprintf.h"
int main(int argc,char **argv){uint32_t cases=1;(void)argv;
 if(argc==2 && (fread(&cases,4,1,stdin)!=1||cases>64))return 2;
 for(uint32_t i=0;i<cases;i++){
  uint32_t a[4],out[2]={0};
  if(fread(a,4,4,stdin)!=4||fread(&readonly,4,1,stdin)!=1||fread(memory,1,sizeof memory,stdin)!=sizeof memory)return 2;
  g_xbox_mem_offset=(uintptr_t)memory;out[0]=setjmp(stopped);
  if(!out[0])out[1]=readonly==2?cpp_secure_vsprintf(a[0],a[1],a[2],a[3],1):cpp_legacy_snprintf(a[0],a[1],a[2],a[3],1);
  fwrite(out,4,2,stdout);fwrite(memory,1,sizeof memory,stdout);
 }return 0;}
"""
        (d/'probe.c').write_text(code);cls.commands=[]
        for target in ('native','aarch64') if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1' else ('native',):
            cc,flags,ld,runner=target_settings(target)
            for opt in ('O0','O2'):
                exe=d/(target+'-'+opt)
                V.command([cc,*flags,'-std=c11','-'+opt,'-fno-strict-aliasing','-I',V.ROOT/'tests/recomp','-I',V.ROOT/'runtime/guest',d/'probe.c',*ld,'-o',exe],d)
                cls.commands.append([*map(str,runner),str(exe)])
    def memory(self,fmt,args):
        m=bytearray([0xa5])*0x20000;struct.pack_into('<I',m,0x1f80,1234);m[0x1000:0x1000+len(fmt)+1]=fmt+b'\0'
        slots=[]
        for i,arg in enumerate(args):
            if isinstance(arg,str):
                pointer=0x3000+i*0x100;raw=arg.encode()+b'\0';m[pointer:pointer+len(raw)]=raw;slots.append(pointer)
            else:slots.append(arg)
        if slots:struct.pack_into('<%dI'%len(slots),m,0x2000,*slots)
        return m
    def native(self,m,count,dest=0x6008,fmt=0x1000,args=0x2000,ro=0):
        results=[]
        for command in self.commands:
            r=subprocess.run(command,input=struct.pack('<5I',dest,count,fmt,args,ro)+m,capture_output=True,timeout=5)
            self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(len(r.stdout),len(m)+8)
            results.append((struct.unpack_from('<II',r.stdout),r.stdout[8:]))
        self.assertTrue(all(x==results[0] for x in results));return results[0]
    def test_captured_real_windows_x86_vc90_all_bytes_and_return_values(self):
        self.assertEqual(self.reference['pointer_bits'],32)
        self.assertEqual(len(self.reference['sha256']),64)
        for row in self.reference['results']:
            with self.subTest(case=row['id']):
                args=[a['value']for a in row['args']];fmt=row['format'].encode();m=self.memory(fmt,args)
                cursor=iter(struct.unpack_from('<8I',m,0x2000))
                raw=F.render(fmt,lambda:next(cursor),lambda a:m[a]);ret,emitted=F.bounded(raw,row['count'])
                expected=bytearray(m);expected[0x6008:0x6008+len(emitted)]=emitted
                struct.pack_into('<I',expected,0x1f80,row['errno_after'])
                self.assertEqual(row['errno_after'],34 if len(raw)>=row['count'] else 1234)
                captured=bytes.fromhex(row['memory']);self.assertEqual(expected[0x6000:0x6060],captured)
                self.assertEqual(ret,row['result'])
                (stop,result),after=self.native(m,row['count']);self.assertEqual((stop,result),(0,ret&0xffffffff));self.assertEqual(after,expected)
    def test_precision_limits_reads_and_embedded_nul_char_is_a_real_byte(self):
        m=self.memory(b'%.3s/%c',[0x1fffd,0]);m[-3:]=b'xyz'
        (stop,result),after=self.native(m,16);self.assertEqual((stop,result),(0,5));expected=bytearray(m);expected[0x6008:0x600e]=b'xyz/\0\0';self.assertEqual(after,expected)
        m=self.memory(b'%.0s',[0xffffffff]);self.assertEqual(self.native(m,0)[0],(0,0))
    def test_unsupported_formats_stop_before_any_destination_effects(self):
        for fmt,args in ((b'prefix %n',[0x6000]),(b'prefix %.2f',[0,0]),(b'%ls',[0x3000]),(b'%I64d',[1,2]),(b'%5000d',[3]),(b'%',[1]),(b'%q',[1])):
            m=self.memory(fmt,args);(stop,_),after=self.native(m,64);self.assertEqual(stop,8);self.assertEqual(after,m)
            cursor=iter(args)
            with self.assertRaises(F.Unsupported):F.render(fmt,lambda:next(cursor),lambda a:0)
    def test_bad_pointers_readonly_and_count_budget_fail_before_effects(self):
        for dest,fmt,arg,ro,count,code in ((0,0x1000,0x2000,0,16,91),(0x6008,0,0x2000,0,16,91),(0x6008,0x1000,0xfffffffc,0,16,91),(0x6008,0x1000,0x2000,1,16,91),(0x6008,0x1000,0x2000,0,65537,8)):
            m=self.memory(b'%s',['abc']);(stop,_),after=self.native(m,count,dest,fmt,arg,ro);self.assertEqual(stop,code);self.assertEqual(after,m)
        m=self.memory(b'',[]);self.assertEqual(self.native(m,0,dest=0)[0],(0,0))
    def test_secure_va_list_success_matches_independent_windows_x86_capture(self):
        reference=json.loads((V.ROOT/'tests/data/vc90_vsprintf_s.json').read_text())
        for row in reference['results']:
            with self.subTest(case=row['id']):
                args=[a['value']for a in row['args']];fmt=row['format'].encode();m=self.memory(fmt,args)
                cursor=iter(struct.unpack_from('<8I',m,0x2000));raw=F.render(fmt,lambda:next(cursor),lambda a:m[a]);ret,emitted=F.secure(raw,row['count'])
                expected=bytearray(m);expected[0x6008:0x6008+len(emitted)]=emitted
                self.assertEqual(expected[0x6000:0x6060],bytes.fromhex(row['memory']));self.assertEqual(ret,row['result'])
                self.assertEqual(self.native(m,row['count'],ro=2),((0,ret),bytes(expected)))
    def test_secure_invalid_parameter_paths_stop_without_inventing_handler_behavior(self):
        for count in (0,1,3):
            m=self.memory(b'abc',[]);(stop,_),after=self.native(m,count,ro=2);self.assertEqual(stop,8);self.assertEqual(after,m)
            with self.assertRaises(F.Unsupported):F.secure(b'abc',count)
    def test_legacy_va_list_matches_all_independent_windows_x86_results(self):
        reference=json.loads((V.ROOT/'tests/data/vc90_vsnprintf.json').read_text())
        self.assertEqual(reference['results'],self.reference['results'])
        for row in reference['results']:
            m=self.memory(row['format'].encode(),[a['value']for a in row['args']])
            (stop,result),after=self.native(m,row['count']);self.assertEqual((stop,result),(0,row['result']&0xffffffff))
            self.assertEqual(after[0x6000:0x6060],bytes.fromhex(row['memory']))
            self.assertEqual(struct.unpack_from('<I',after,0x1f80)[0],row['errno_after'])
    def test_null_zero_count_is_a_sizing_query_and_preserves_errno_and_memory(self):
        reference=json.loads((V.ROOT/'tests/data/vc90_null_queries.json').read_text())
        self.assertEqual(reference['exports']['_snprintf'],reference['exports']['_vsnprintf'])
        for api,rows in reference['exports'].items():
            for row in rows:
                with self.subTest(api=api,case=row['id']):
                    m=self.memory(row['format'].encode(),[a['value']for a in row['args']])
                    values=iter(struct.unpack_from('<8I',m,0x2000));raw=F.render(row['format'].encode(),lambda:next(values),lambda a:m[a])
                    ret,emitted=F.bounded(raw,0,query=True)
                    self.assertEqual((ret,emitted),(row['result'],b''));self.assertEqual(row['errno_after'],1234)
                    self.assertEqual(row['invalid_parameter_calls'],0)
                    self.assertEqual(self.native(m,0,dest=0),((0,ret),bytes(m)))
    def test_broad_windows_format_matrix_in_bounded_batches_preserves_every_guest_byte(self):
        rows=json.loads((V.ROOT/'tests/data/vc90_format_matrix.json').read_text())['results']
        self.assertEqual(len(rows),1584)
        for start in range(0,len(rows),16):
            packets=[];expected=[]
            for row in rows[start:start+16]:
                m=self.memory(row['format'].encode(),[a['value']for a in row['args']]);values=iter(struct.unpack_from('<8I',m,0x2000))
                raw=F.render(row['format'].encode(),lambda:next(values),lambda a:m[a]);ret,emitted=F.bounded(raw,row['count'])
                want=bytearray(m);want[0x6008:0x6008+len(emitted)]=emitted
                struct.pack_into('<I',want,0x1f80,row['errno_after'])
                self.assertEqual(want[0x6000:0x6060],bytes.fromhex(row['memory']),row['format']);self.assertEqual(ret,row['result'])
                packets.append(struct.pack('<5I',0x6008,row['count'],0x1000,0x2000,0)+m);expected.append((ret&0xffffffff,bytes(want),row['format']))
            packet=struct.pack('<I',len(packets))+b''.join(packets);stride=0x20000+8
            for cmd in self.commands:
                result=subprocess.run([*cmd,'batch'],input=packet,capture_output=True,timeout=15)
                self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(len(result.stdout),stride*len(expected))
                for i,(ret,m,fmt)in enumerate(expected):
                    base=i*stride;self.assertEqual(struct.unpack_from('<II',result.stdout,base),(0,ret),fmt)
                    self.assertEqual(result.stdout[base+8:base+stride],m,fmt)

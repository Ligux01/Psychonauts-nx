"""Execute actual C service branches against independent byte-level contracts."""
import json,os,struct,subprocess,unittest
from tools.validation import validate_recomp as V;from tools.contracts import steam_dependency as D
from tools.pipeline.arm64_audit import target_settings
class EngineServices(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Compile the exact dispatcher bodies, rather than a rewritten model.
        source=(V.ROOT/'runtime/guest/cpp_startup_fixture.h').read_text()
        def body(marker):
            start=source.index(marker)+len(marker);depth=1;end=start
            while depth:
                depth+=(source[end]=='{')-(source[end]=='}');end+=1
            return source[start:end-1]
        register=body('if(token==CPP_IMPORT_STEAMAPI_REGISTERCALLBACK) {')
        strtok=body('if(token==CPP_IMPORT_STRTOK) {')
        code=r"""
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>
static unsigned char memory[0x4000];static uintptr_t g_xbox_mem_offset;
static uint32_t g_fs_base=0x3000;static char *cpp_strtok_state;
static int readonly;static jmp_buf stopped;
#define PROCESS_CRT 0x1000u
#define XBOX_PTR(a) (g_xbox_mem_offset+(uint32_t)(a))
#define MEM8(a) (*(uint8_t *)XBOX_PTR(a))
#define MEM32(a) (*(uint32_t *)XBOX_PTR(a))
static int process_access(uint32_t a,uint32_t n,int p){return a>=0x2000 && (uint64_t)a+n<=0x3000 && !(readonly && (p&2));}
static void lock_stop_at(int kind,uint32_t token){(void)token;longjmp(stopped,kind);}
static const char *cpp_checked_string(uint32_t a,uint32_t limit){
 for(uint32_t i=0;i<limit;i++){if((uint64_t)a+i>UINT32_MAX||!process_access(a+i,1,1))exit(91);if(!MEM8(a+i))return (const char *)XBOX_PTR(a);}exit(91);
}
static uint32_t invoke(uint32_t op,uint32_t a,uint32_t b){uint32_t sp=0x3800,token=1,result=0;MEM32(sp+4)=a;MEM32(sp+8)=b;
 if(op==1){REGISTER} else {TOKENIZER}return result;
}
int main(void){
 uint32_t count,ro;if(fread(&count,4,1,stdin)!=1||fread(&ro,4,1,stdin)!=1||count>32)return 2;
 if(fread(memory,1,sizeof memory,stdin)!=sizeof memory)return 3;
 g_xbox_mem_offset=(uintptr_t)memory;readonly=ro;
 for(unsigned i=0;i<count;i++){uint32_t args[3],out[2]={0};if(fread(args,4,3,stdin)!=3)return 4;out[0]=setjmp(stopped);if(!out[0])out[1]=invoke(args[0],args[1],args[2]);fwrite(out,4,2,stdout);}
 fwrite(memory,1,sizeof memory,stdout);return 0;
}
"""
        code=code.replace('REGISTER',register).replace('TOKENIZER',strtok)
        d=V.ROOT/'build/test-work/engine-services';d.mkdir(exist_ok=True);(d/'probe.c').write_text(code);cls.commands=[]
        for target in ('native','aarch64') if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1' else ('native',):
            cc,flags,ld,runner=target_settings(target)
            for opt in ('O0','O2'):
                exe=d/(target+'-'+opt);V.command([cc,*flags,'-std=c11','-'+opt,'-fno-strict-aliasing',d/'probe.c',*ld,'-o',exe],d);cls.commands.append([*map(str,runner),str(exe)])
    def memory(self):
        m=bytearray(0x4000);struct.pack_into('<4I',m,0x1760,0x53544d30,2,0,0);return m
    def run_steps(self,m,steps,ro=0,exit_code=0):
        packet=struct.pack('<II',len(steps),ro)+m+b''.join(struct.pack('<3I',*x)for x in steps)
        outputs=[]
        for cmd in self.commands:
            r=subprocess.run(cmd,input=packet,capture_output=True,timeout=5);self.assertEqual(r.returncode,exit_code,r.stderr)
            if not exit_code:
                self.assertEqual(len(r.stdout),8*len(steps)+len(m));outputs.append(([struct.unpack_from('<II',r.stdout,8*i)for i in range(len(steps))],r.stdout[8*len(steps):]))
        if outputs:self.assertTrue(all(x==outputs[0]for x in outputs));return outputs[0]
    def test_registration_updates_flags_id_and_owns_two_callbacks(self):
        m=self.memory();m[0x2804]=0xa0;m[0x2824]=2
        steps=[(1,0x2800,102),(1,0x2820,103)];rows,after=self.run_steps(m,steps)
        expected=bytearray(m);expected[0x2804]|=1;expected[0x2824]|=1
        struct.pack_into('<I',expected,0x2808,102);struct.pack_into('<I',expected,0x2828,103)
        struct.pack_into('<5I',expected,0x1e00,2,0x2800,102,0x2820,103)
        struct.pack_into('<2I',expected,0x3804,0x2820,103)
        self.assertEqual(rows,[(0,0),(0,0)]);self.assertEqual(after,expected)
    def test_registration_invalid_pointer_capacity_duplicate_and_unknown_provider_stop(self):
        cases=[]
        for pointer in (0,0x2801,0x2ffc,0xfffffffc):cases.append((self.memory(),pointer))
        m=self.memory();struct.pack_into('<I',m,0x1e00,32);cases.append((m,0x2800))
        m=self.memory();struct.pack_into('<II',m,0x1e00,1,0x2800);cases.append((m,0x2800))
        m=self.memory();m[0x1760]^=1;cases.append((m,0x2800))
        for m,pointer in cases:
            rows,after=self.run_steps(m,[(1,pointer,102)]);expected=bytearray(m);struct.pack_into('<2I',expected,0x3804,pointer,102)
            self.assertEqual(rows,[(8,0)]);self.assertEqual(after,expected)
    def test_tokenizer_continuation_changed_delimiters_reset_and_exact_memory(self):
        m=self.memory();m[0x2000:0x2013]=b';;alpha,,,beta;;\0\0\0';m[0x2100:0x2103]=b';,\0';m[0x2120:0x2122]=b',\0'
        steps=[(2,0x2000,0x2100),(2,0,0x2120),(2,0,0x2100),(2,0x2000,0x2100)]
        rows,after=self.run_steps(m,steps);expected=bytearray(m)
        expected[0x2007]=0;struct.pack_into('<2I',expected,0x3804,0x2000,0x2100)
        self.assertEqual(rows,[(0,0x2002),(0,0x200a),(0,0),(0,0x2002)]);self.assertEqual(after,expected)
    def test_tokenizer_null_empty_delimiter_and_readonly_errors(self):
        m=self.memory();m[0x2000:0x2006]=b'a b c\0';m[0x2100]=0
        rows,_=self.run_steps(m,[(2,0,0x2100),(2,0x2000,0x2100),(2,0,0x2100)])
        self.assertEqual(rows,[(0,0),(0,0x2000),(0,0)])
        self.run_steps(m,[(2,0x2000,0x2100)],ro=1,exit_code=91)
    @unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned Steam DLL')
    def test_original_dll_independently_establishes_no_client_callback_effects(self):
        result=D.observe(V.ROOT/'build/fixtures/phase20',callback_probe=True);self.assertTrue(result['verified_client_unavailable'])
        stages={r['stage']:r for r in result['results']};self.assertEqual(len(stages),7)
        self.assertEqual(stages['register-a']['callbacks'][0],'00000000a100000066000000')
        self.assertEqual(stages['register-b']['callbacks'][1],'00000000a100000067000000')
        self.assertEqual(stages['run-empty']['callbacks'],stages['register-b']['callbacks'])
        self.assertEqual(stages['unregister-a']['callbacks'][0],'00000000a000000066000000')
        self.assertTrue(all(r['stop'].get('returned') for r in stages.values()))

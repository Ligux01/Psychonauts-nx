"""Reached absent-file query: real namespace absence, no invented existing attributes."""
import os,struct,subprocess,unittest
from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
class MissingAttributes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        relative=getattr(cls,'relative_paths',False)
        d=V.ROOT/('build/fixtures/phase27/relative-attribute-tests'if relative else'build/fixtures/phase24/attribute-tests');d.mkdir(parents=True,exist_ok=True);cls.work=d
        cls.root=d/'namespace';cls.root.mkdir(exist_ok=True);(cls.root/'Existing.TXT').write_text('owned synthetic fixture')
        (cls.root/'Directory').mkdir(exist_ok=True)
        source=(V.ROOT/'runtime/guest/file_fixture.h').read_text();body=source[source.index('static uint32_t cpp_missing_file_attributes'):source.rindex('#endif')]
        code=r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <errno.h>
#include <setjmp.h>
static unsigned char memory[16384];static uintptr_t g_xbox_mem_offset;static uint32_t g_fs_base=0x3000;
static jmp_buf stopped;
#define PROCESS_CRT 0x1000u
#define XBOX_PTR(a) (g_xbox_mem_offset+(uint32_t)(a))
#define MEM8(a) (*(uint8_t *)XBOX_PTR(a))
#define MEM32(a) (*(uint32_t *)XBOX_PTR(a))
static void lock_stop_at(uint32_t k,uint32_t token){(void)token;longjmp(stopped,k);}
static const char *cpp_checked_string(uint32_t a,uint32_t n){for(uint32_t i=0;i<n;i++){if((uint64_t)a+i>=sizeof memory||a<0x1000)longjmp(stopped,91);if(!MEM8(a+i))return (const char *)XBOX_PTR(a);}longjmp(stopped,91);return NULL;}
BODY
int main(int argc,char **argv){if(argc!=2)return 2;setenv("PSYCHONAUTS_GAME_ROOT",argv[1],1);uint32_t pointer,out[2]={0};if(fread(&pointer,4,1,stdin)!=1||fread(memory,1,sizeof memory,stdin)!=sizeof memory)return 3;g_xbox_mem_offset=(uintptr_t)memory;out[0]=setjmp(stopped);if(!out[0])out[1]=cpp_missing_file_attributes(pointer,1);fwrite(out,4,2,stdout);fwrite(memory,1,sizeof memory,stdout);return 0;}
""".replace('BODY',body)
        (d/'probe.c').write_text(code);cls.commands=[]
        for target in ('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',):
            cc,flags,ld,runner=target_settings(target)
            for opt in ('O0','O2'):
                exe=d/(target+'-'+opt);V.command([cc,*flags,'-std=c11','-'+opt,d/'probe.c',*ld,'-o',exe],d);cls.commands.append([*map(str,runner),str(exe)])
    def run_case(self,name,code,pointer=0x2000,missing_root=False):
        m=bytearray([0xa5])*16384;m[0x1600:0x160f]=b'C:\\Psychonauts\0'
        raw=name.encode()+b'\0';m[0x2000:0x2000+len(raw)]=raw
        expected=bytearray(m)
        if code==0:struct.pack_into('<I',expected,0x3034,2)
        for cmd in self.commands:
            root=self.work/'absent-root'if missing_root else self.root
            r=subprocess.run([*cmd,str(root)],input=struct.pack('<I',pointer)+m,capture_output=True,timeout=5)
            self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(struct.unpack_from('<II',r.stdout),(code,0xffffffff if code==0 else 0));self.assertEqual(r.stdout[8:],expected)
    def test_actual_absence_sets_file_not_found_and_preserves_all_other_memory(self):
        self.run_case('C:\\Psychonauts\\migrated.txt',0)
        self.run_case('c:\\pSyChOnAuTs\\Missing.TXT',0)
    def test_existing_unknown_attributes_invalid_names_and_unavailable_root_stop(self):
        for name in ('C:\\Psychonauts\\existing.txt','C:\\Psychonauts\\Directory','migrated.txt','C:\\Other\\missing.txt','C:\\Psychonauts\\..','C:\\Psychonauts\\sub\\missing.txt','C:\\Psychonauts\\*'):
            self.run_case(name,8)
        self.run_case('C:\\Psychonauts\\missing.txt',8,missing_root=True)
        self.run_case('C:\\Psychonauts\\missing.txt',91,pointer=0xffffffff)

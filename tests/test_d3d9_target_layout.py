"""D3D9 RT data adapter, checked against actual SH2 resource-level sizing."""
import os,struct,subprocess,unittest
from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
class D3D9TargetLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d=V.ROOT/'build/fixtures/phase24/target-layout';d.mkdir(parents=True,exist_ok=True)
        src=(V.ROOT/'references/sh2-nx/src/d3d8/d3d8_res.c').read_text()
        begin=src.index('static void level_size(');end=src.index('\n}',begin)+2
        code=r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "d3d9_target_layout.h"
typedef struct {int bpp,block;} Fmt;
LEVEL_SIZE
int main(void){uint32_t a[7],pitch=0,bytes=0;if(fread(a,4,7,stdin)!=7)return 2;
 PsychD9TargetLayout out;memset(&out,0xa5,sizeof out);
 int result=psych_d9_target_layout(a[0],a[1],a[2],a[3],a[4],a[5],a[6],&out);
 if(!result){const Fmt fmt={4,0};level_size(&fmt,a[0],a[1],&pitch,&bytes);if(pitch!=out.row_pitch||bytes!=out.level_bytes)return 3;}
 fwrite(&result,4,1,stdout);fwrite(&out,1,sizeof out,stdout);return 0;}
""".replace('LEVEL_SIZE',src[begin:end]);(d/'probe.c').write_text(code);cls.commands=[]
        for target in ('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',):
            cc,flags,ld,runner=target_settings(target)
            for opt in ('O0','O2'):
                exe=d/(target+'-'+opt);V.command([cc,*flags,'-std=c11','-'+opt,'-Wall','-Wextra','-Werror','-I',V.ROOT/'runtime/d3d9',d/'probe.c',V.ROOT/'runtime/d3d9/d3d9_target_layout.c',*ld,'-o',exe],d);cls.commands.append([*map(str,runner),str(exe)])
    def run_case(self,args,status):
        rows=[]
        for cmd in self.commands:
            raw=subprocess.check_output(cmd,input=struct.pack('<7I',*args));self.assertEqual(len(raw),36);row=struct.unpack('<9I',raw);self.assertEqual(row[0],status)
            if status:self.assertEqual(raw[4:],bytes([0xa5])*32)
            rows.append(row)
        self.assertTrue(all(x==rows[0]for x in rows));return rows[0]
    def test_original_static_argb8_target_matches_sh2_byte_layout(self):
        self.assertEqual(self.run_case((640,480,1,1,21,0,0),0),(0,640,480,1,1,21,0,2560,1228800))
    def test_odd_and_boundary_dimensions_use_exact_original_sh2_pitch(self):
        for w,h in ((1,1),(3,7),(641,479),(8192,8192),(0x3fffffff,1)):
            row=self.run_case((w,h,1,1,21,0,0),0);self.assertEqual(row[-2:],(w*4,w*h*4))
    def test_zero_and_overflow_dimensions_do_not_publish_partial_data(self):
        for w,h in ((0,1),(1,0),(0x40000000,1),(0xffffffff,0xffffffff),(65536,65536)):
            self.run_case((w,h,1,1,21,0,0),1)
    def test_unreviewed_mips_formats_usage_pools_and_shared_handles_remain_unsupported(self):
        for index,value in ((2,0),(2,2),(3,0),(3,2),(3,0x400),(4,22),(4,0xffffffff),(5,1),(5,2),(6,1)):
            args=[640,480,1,1,21,0,0];args[index]=value;self.run_case(args,2)

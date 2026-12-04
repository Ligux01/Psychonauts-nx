"""Checked D3D9 declaration data bridge; no device/frame success is asserted."""
import os,struct,subprocess,unittest
from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
END=struct.pack('<HH4B',255,0,17,0,0,0)
def element(stream=0,offset=0,type=2,method=0,usage=0,index=0):return struct.pack('<HH4B',stream,offset,type,method,usage,index)
class D3D9Declaration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.programs=[];d=V.ROOT/'build/test-work/d3d9-declaration';d.mkdir(exist_ok=True)
        targets=('native','aarch64') if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1' else ('native',)
        for target in targets:
            cc,flags,ld,runner=target_settings(target)
            for opt in ('O0','O2'):
                exe=d/(target+'-'+opt)
                V.command([cc,*flags,'-std=c11','-'+opt,'-Wall','-Wextra','-Werror','-I',V.ROOT/'runtime/d3d9',V.ROOT/'runtime/d3d9/d3d9_vertex_decl.c',V.ROOT/'tests/recomp/d3d9_decl_host.c',*ld,'-o',exe],d)
                cls.programs.append([*map(str,runner),str(exe)])
    def check(self,data,rc):
        rows=[]
        for command in self.programs:
            row=list(map(int,subprocess.check_output(command,input=data).split()));self.assertEqual(row[0],rc)
            if rc:self.assertEqual(row[1],0x5a5a5a5a,'failure must not publish a partial layout')
            rows.append(row)
        self.assertTrue(all(r==rows[0] for r in rows));return rows[0]
    def test_position_normal_color_uv_map_to_actual_sh2_ffp_locations(self):
        row=self.check(element()+element(offset=12,usage=3)+element(offset=24,type=4,usage=10)+element(offset=28,type=1,usage=5)+END,0)
        self.assertEqual(row[1],4)
        for reg,off,typ in ((0,0,2),(3,12,2),(5,24,4),(7,28,1)):
            self.assertEqual(row[2+4*reg:5+4*reg],[0,off,typ])
        self.assertEqual(row[5],36)
    def test_multistream_nonpacked_offsets_and_all_existing_sh2_types(self):
        for typ,size in enumerate((4,8,12,16,4,4,4,8)):
            row=self.check(element(stream=2,offset=8,type=typ)+END,0)
            self.assertEqual(row[2:5],[2,8,typ]);self.assertEqual(row[5+8],8+size)
    def test_unsupported_backend_types_methods_and_semantics_fail_explicitly(self):
        for data in (element(type=8),element(type=16),element(method=1),element(usage=6),element(usage=9),element(usage=5,index=8)):
            self.check(data+END,2)
    def test_truncation_missing_end_duplicates_bad_fields_and_capacity(self):
        for data in (b'',END,element(),element()+END[:-1],element()+END+b'\0'*8,element()+element()+END,element(stream=16)+END,element(type=18)+END,element(method=7)+END,element(usage=14)+END,element(offset=65535)+END,b'\0'*528):
            self.check(data,1)
    def test_source_mapping_is_grounded_in_pinned_sh2_input_layout(self):
        text=(V.ROOT/'references/sh2-nx/src/d3d8/d3d8.h').read_text()
        self.assertIn('typedef struct VsInput { int stream, offset, type; } VsInput;',text)
        text=(V.ROOT/'references/sh2-nx/src/d3d8/d3d8.c').read_text()
        self.assertIn('case 4: a.size = GL_BGRA; a.type = GL_UNSIGNED_BYTE; a.norm = 1;',text)

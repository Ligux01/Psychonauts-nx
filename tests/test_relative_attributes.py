"""Relative-path regressions exercise the actual metadata-backed attribute provider."""
import json,os,struct
from tests import test_missing_attributes as A
from tools.validation import validate_recomp as V
from tools.contracts.directory_contract import emit
from tools.pipeline.arm64_audit import target_settings
class RelativeAttributes(A.MissingAttributes):
    relative_paths=True
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        reference=json.loads((V.ROOT/'tests/data/windows_existing_attributes.json').read_text())['rows']
        attrs={r['path']:r['result']for r in reference}
        (cls.root/'WorkResource').mkdir(exist_ok=True)
        entries=[]
        for name,attr in [('Existing.TXT',attrs['plain.bin']),('Directory',attrs['WorkResource']),('WorkResource',attrs['WorkResource'])]:
            h=bytearray(36);struct.pack_into('<I',h,0,attr)
            if not attr&16:struct.pack_into('<I',h,32,(cls.root/name).stat().st_size)
            entries.append(dict(name=name,header=h.hex(),alternate=''))
        emit(dict(directories=[dict(path='',entries=entries),dict(path='Directory',entries=[]),dict(path='WorkResource',entries=[])]),cls.work)
        code=(cls.work/'probe.c').read_text();begin=code.index('static uint32_t cpp_missing_file_attributes');end=code.index('int main(',begin)
        code=code[:begin]+'#include "directory_fixture.h"\n'+code[end:]
        code=code.replace('#include <setjmp.h>','#include <setjmp.h>\n#include <sys/stat.h>\n#include <ctype.h>\nstatic uint32_t process_crt_target;')
        code=code.replace('static const char *cpp_checked_string','static int process_access(uint32_t a,uint32_t n,unsigned f){return a>=0x1000&&(uint64_t)a+n<=sizeof memory;}\nstatic const char *cpp_checked_string')
        code=code.replace('cpp_missing_file_attributes(pointer,1)','cpp_attributes(pointer)');(cls.work/'relative.c').write_text(code);cls.commands=[]
        for target in ('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',):
            cc,flags,ld,runner=target_settings(target)
            for opt in ('O0','O2'):
                exe=cls.work/(target+'-relative-'+opt);V.command([cc,*flags,'-std=c11','-'+opt,'-I',cls.work,'-I',V.ROOT/'tests/recomp','-I',V.ROOT/'runtime/guest',cls.work/'relative.c',*ld,'-o',exe],cls.work);cls.commands.append([*map(str,runner),str(exe)])
    def test_actual_absence_sets_file_not_found_and_preserves_all_other_memory(self):
        reference=json.loads((V.ROOT/'tests/data/windows_attributes_path.json').read_text())
        for row in reference['rows']:
            self.assertEqual((row['result'],row['error']),(0xffffffff,2))
            self.run_case(row['path'],0)
        self.run_case('c:\\pSyChOnAuTs\\Directory\\..\\missing.ini',0)
        self.run_case('Directory/missing.ini',0)
    def test_existing_unknown_attributes_invalid_names_and_unavailable_root_stop(self):
        # Existing metadata is covered by AttributesContracts; these are unsupported paths.
        for name in ('../missing.ini','Directory/../../missing.ini','C:\\Other\\missing.ini','*'):
            self.run_case(name,8)
        self.run_case('missing.ini',8,missing_root=True)
        self.run_case('missing.ini',91,pointer=0xffffffff)

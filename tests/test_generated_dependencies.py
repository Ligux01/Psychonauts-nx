"""Projection must equal a fresh compiler scan, including invalidation controls."""
import json,os,shlex,subprocess,tempfile,unittest
from pathlib import Path
from tools.pipeline.generated_dependencies import scan
ROOT=Path(__file__).resolve().parents[1]
class GeneratedDependencyEquivalence(unittest.TestCase):
 def setUp(self):
  base=ROOT/'build/test-work/workflow-opt/negative-controls';base.mkdir(parents=True,exist_ok=True);self.root=Path(tempfile.mkdtemp(dir=base)).resolve();self.inc=self.root/'inc';self.inc.mkdir();self.later=self.root/'later';self.later.mkdir();self.prologue='#include "types.h"\n'
  (self.inc/'types.h').write_text('#include <feature.h>\n#include "nested.h"\n')
  (self.inc/'nested.h').write_text('typedef unsigned int word;\n');(self.later/'feature.h').write_text('#define FEATURE 1\n')
  self.sources=[]
  for n in range(4):
   p=self.root/('function-%08x.c'%n);p.with_suffix('.h').write_text(self.prologue+'void callee(void);\n');p.write_text('#define RECOMP_GENERATED_CODE\n#include "'+p.with_suffix('.h').name+'"\nvoid f'+str(n)+'(void){}\n');self.sources.append(p)
  self.flags=['-std=c11'];self.includes=['-I',str(self.inc),'-I',str(self.later)]
 def run_command(self,args,cwd):return subprocess.check_output(args,cwd=cwd,text=True,stderr=subprocess.STDOUT)
 def equivalent(self):
  commands=[];stats={};got=scan(self.sources,self.prologue,'gcc',self.flags,self.includes,self.root,self.run_command,commands,stats);expected={}
  for src in self.sources:
   out=self.run_command(['gcc',*self.flags,*self.includes,'-M',str(src)],self.root);name,_,data=out.replace('\\\n','').partition(':');expected[name.strip()]=shlex.split(data)
  norm=lambda rows:{k:sorted(set(str(Path(n).resolve())for n in v))for k,v in rows.items()}
  self.assertEqual(norm(got),norm(expected));return got,stats
 def test_projects_only_generated_headers_and_matches_fresh(self):
  _,s=self.equivalent();self.assertEqual(s['dependency_sources_projected'],3)
 def test_post_header_x87_macros_keep_identical_dependencies(self):
  for p in self.sources:p.write_text(p.read_text()+'#define fp_top() 1\n#undef fp_top\n')
  _,stats=self.equivalent();self.assertEqual(stats['dependency_sources_projected'],3)
 def test_transitive_header_content_and_new_include_are_seen(self):
  self.equivalent();(self.inc/'added.h').write_text('#define ADDED 1\n');(self.inc/'nested.h').write_text('#include "added.h"\ntypedef unsigned int word;\n');rows,_=self.equivalent();self.assertTrue(all(str(self.inc/'added.h')in d for d in rows.values()))
 def test_new_shadowing_header_changes_every_closure(self):
  self.equivalent();(self.inc/'feature.h').write_text('#define FEATURE 2\n');rows,_=self.equivalent();self.assertTrue(all(str(self.inc/'feature.h')in d and str(self.later/'feature.h')not in d for d in rows.values()))
 def test_flag_changes_select_the_new_dependency(self):
  (self.inc/'variant.h').write_text('');(self.inc/'nested.h').write_text('#ifdef VARIANT\n#include "variant.h"\n#endif\n');self.equivalent();self.flags+=['-DVARIANT=1'];rows,_=self.equivalent();self.assertTrue(all(str(self.inc/'variant.h')in d for d in rows.values()))
 def test_file_sensitive_and_macro_include_closures_fall_back(self):
  for text in('#define FILE_ID __BASE_FILE__\n','#define HEADER "feature.h"\n#include HEADER\n','#define HEADER "feature.h"\n#include/**/ HEADER\n'):
   (self.inc/'nested.h').write_text(text);_,s=self.equivalent();self.assertNotIn('dependency_sources_projected',s);self.assertEqual(s['dependency_projection_fallback'],1)
 def test_common_include_of_a_family_header_falls_back(self):
  self.includes+=['-I',str(self.root)]
  (self.inc/'nested.h').write_text('#ifndef FAMILY_SEEN\n#define FAMILY_SEEN\n#include/**/ "function-00000000.h"\n#endif\n')
  _,stats=self.equivalent();self.assertEqual(stats['dependency_projection_fallback'],1);self.assertNotIn('dependency_sources_projected',stats)
 def test_source_preprocessor_directive_uses_fresh_scan(self):
  p=self.sources[0];p.write_text(p.read_text()+'#include "extra.h"\n');(self.root/'extra.h').write_text('');rows,s=self.equivalent();self.assertIn(str(self.root/'extra.h'),rows[p.stem+'.o']);self.assertEqual(s['dependency_sources_projected'],2)

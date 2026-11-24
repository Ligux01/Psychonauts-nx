import hashlib,unittest
from tools.pipeline.guarded_layout import verify
class GuardedLayout(unittest.TestCase):
 def request(self,code,spans):return dict(size=len(code),sha256=hashlib.sha256(code).hexdigest(),spans=spans)
 def test_exact_opaque_island_with_calls_and_no_normal_entry(self):
  code=bytes.fromhex('eb 07 b8 01000000 ff d0 c3');r=self.request(code,[[0x10002,0x10009]])
  self.assertEqual(verify(code,0x10000,r),[0x10002,0x10007])
  for change in (dict(r,sha256='0'*64),dict(r,size=len(code)-1),dict(r,spans=[[0x10003,0x10009]]),dict(r,spans=[[0x10002,0x10007]]),dict(r,spans=[[0x10002,0x10009],[0x10007,0x10009]])):
   with self.subTest(change=change),self.assertRaises(ValueError):verify(code,0x10000,change)
  with self.assertRaisesRegex(ValueError,'reachable quarantine'):verify(code,0x10000,r,exception_entries=[0x10002])
 def test_reachable_branch_or_fallthrough_cannot_be_hidden(self):
  for code in (bytes.fromhex('74 07 b8 01000000 ff d0 c3'),bytes.fromhex('90 90 b8 01000000 ff d0 c3')):
   with self.assertRaisesRegex(ValueError,'reachable quarantine'):verify(code,0x10000,self.request(code,[[0x10002,0x10009]]))
 def test_internal_calls_unknown_jumps_and_truncated_bytes_reject(self):
  for code,spans in ((bytes.fromhex('e8 02000000 eb 02 90 90 c3'),[[0x10007,0x10009]]),(bytes.fromhex('eb 02 ff e0 c3'),[[0x10002,0x10004]]),(bytes.fromhex('eb 01 0f'),[[0x10002,0x10003]])):
   with self.subTest(code=code.hex()),self.assertRaises(ValueError):verify(code,0x10000,self.request(code,spans))

 def test_runtime_guard_set_must_match_independent_catalogue(self):
  from tools.pipeline.guarded_layout import require_runtime_guards
  from types import SimpleNamespace
  c={'functions':[{'guarded_instructions':[2,7]}]}
  require_runtime_guards(c,SimpleNamespace(instruction_stops={2:'quarantined_layout',7:'quarantined_layout',9:'seto'}))
  for stops in ({2:'quarantined_layout'},{2:'quarantined_layout',7:'quarantined_layout',8:'quarantined_layout'},{}):
   with self.assertRaises(ValueError):require_runtime_guards(c,SimpleNamespace(instruction_stops=stops))

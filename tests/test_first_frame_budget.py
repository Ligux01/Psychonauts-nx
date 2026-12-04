"""Default discovery limits remain strict; expanded startup remains bounded."""
import unittest
from pathlib import Path
from tools.pipeline import automatic_worklist as A;from tools.validation import validate_sh2_backend as S
ROOT=Path(__file__).resolve().parents[1]
class StartupBudgetGuards(unittest.TestCase):
 def test_default_and_expanded_discovery_reject_oversized_requests(self):
  for kwargs in (dict(max_instructions=32769),dict(max_bytes=131073),dict(expanded_budget=True,max_instructions=131073),dict(expanded_budget=True,max_bytes=524289),dict(expanded_budget='yes')):
   with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):A.discover([0x401000],destination=ROOT/'build/fixtures/phase49/invalid',**kwargs)
 def test_native_timeout_stays_finite_and_bounded(self):
  for timeout in (0,-1,121,float('inf'),float('nan'),'60'):
   with self.subTest(timeout=timeout),self.assertRaises(ValueError):S.native('unused',(),timeout=timeout)

 def test_expanded_roots_remain_bounded_and_default_limit_is_unchanged(self):
  from unittest.mock import patch
  from tools.pipeline import automatic_startup as B;from tools.pipeline import engine_feedback as E
  for expanded,count,accepted in ((False,256,True),(False,257,False),(True,4096,True),(True,4097,False)):
   with self.subTest(expanded=expanded,count=count),patch.object(B.M,'load',side_effect=RuntimeError('passed root validation')):
    if accepted:
     with self.assertRaisesRegex(RuntimeError,'passed root validation'):B.prepare(1648,timing_profile='engine',steam_profile='client-unavailable',continue_crt=True,advance_mul=True,window_profile='creation-v1',expanded_startup=expanded,extra_roots=tuple(range(1,count+1)))
    else:
     with self.assertRaisesRegex(ValueError,'Invalid incremental roots'):B.prepare(1648,timing_profile='engine',steam_profile='client-unavailable',continue_crt=True,advance_mul=True,window_profile='creation-v1',expanded_startup=expanded,extra_roots=tuple(range(1,count+1)))
  row=dict(address=0x401000,size=1,instructions=1,calls=[]);catalog={'functions':[row]};budgets=dict(max_functions=2048,max_bytes=131072,max_instructions=65536)
  self.assertEqual(E.direct_admission_batch(0x401000,catalog,{},budgets,256),[])
  budgets['expanded_startup']=True
  self.assertEqual(E.direct_admission_batch(0x401000,catalog,{},budgets,511),[0x401000])
  self.assertEqual(E.direct_admission_batch(0x401000,catalog,{},budgets,4096),[])

 def test_larger_buffer_heap_keeps_default_bounds_permissions_and_overlap_guards(self):
  from tools.contracts import guest_process as P
  original={'crt':0x2003000,'regions':[]};default=P.with_heap(original);expanded=P.with_heap(original,size=16<<20)
  self.assertEqual(default['heap_size'],8<<20);self.assertEqual(expanded['heap_size'],16<<20);self.assertEqual(original['regions'],[])
  for p in (default,expanded):
   row=p['regions'][-1];self.assertEqual(row['permissions'],P.R|P.W);self.assertTrue(P.accessible(p['regions'],p['heap']+p['heap_size']-1,1,P.R|P.W));self.assertFalse(P.accessible(p['regions'],p['heap']+p['heap_size'],1,P.R));self.assertFalse(P.accessible(p['regions'],p['heap'],1,P.X))
  overlap={'crt':0x2003000,'regions':[dict(address=0x10800000,size=4096,permissions=P.R|P.W)]}
  P.with_heap(overlap)
  with self.assertRaisesRegex(ValueError,'Heap overlap'):P.with_heap(overlap,size=16<<20)
  for size in (0,-1,True,'16',8388609,1<<32):
   with self.subTest(size=size),self.assertRaises(ValueError):P.with_heap(original,size=size)

 def test_expanded_function_limit_keeps_default_limit_and_rejects_overflow(self):
  from unittest.mock import patch
  from tools.validation import validate_recomp as V
  for expanded,count,accepted in ((False,2048,True),(False,2049,False),(True,4096,True),(True,4097,False)):
   with self.subTest(expanded=expanded,count=count),patch.object(V,'command',side_effect=RuntimeError('passed function validation')):
    with self.assertRaisesRegex(RuntimeError if accepted else ValueError,'passed function validation' if accepted else 'Invalid discovery budget'):
     A.discover([0x401000],destination=ROOT/'build/fixtures/phase53/budget-tests',expanded_budget=expanded,max_functions=count)

 def test_manifest_expansion_requires_the_active_expanded_contract(self):
  from unittest.mock import patch
  from tools.pipeline import function_manifest as M
  for expanded,count,accepted in ((False,2048,True),(False,2049,False),(True,4096,True),(True,4097,False),("yes",2049,False)):
   data=M.load();data['groups']={'test':{'validation_contract':'crt-cpp-auto-v1'}}
   # Invalid entries deliberately establish that size validation ran first.
   data['functions']={f'f{i}':{} for i in range(count)}
   with self.subTest(expanded=expanded,count=count),patch.dict(M.CONTRACTS,{'crt-cpp-auto-v1':{'expanded_startup':expanded}}):
    with self.assertRaisesRegex(M.ManifestError,'Invalid fields: f0' if accepted else 'Invalid function catalog size'):
     M.validate(data)

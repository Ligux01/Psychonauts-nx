"""Batching verified static edges cannot bypass bounds or admit indirect targets."""
import unittest
from tools.pipeline.engine_feedback import direct_admission_batch as batch
class DirectAdmission(unittest.TestCase):
 def sample(self):
  rows=[dict(address=2,size=10,instructions=3,calls=[dict(target=3),dict(target=4),dict(target=999)],tail_target=None),dict(address=3,size=10,instructions=3,calls=[dict(target=2)],tail_target=None),dict(address=4,size=10,instructions=3,calls=[],tail_target=5),dict(address=5,size=10,instructions=3,calls=[],tail_target=None)]
  return dict(functions=rows),{1:(10,3)},dict(max_functions=20,max_bytes=100,max_instructions=100)
 def test_verified_direct_closure_cycles_tails_and_batch_limit(self):
  c,k,b=self.sample();self.assertEqual(batch(2,c,k,b,0,8),[2,3,4,5]);self.assertEqual(batch(2,c,k,b,0,2),[2,3]);self.assertEqual(batch(999,c,k,b,0,8),[]);self.assertEqual(batch(1,c,k,b,0,8),[])
 def test_preparation_budgets_remain_hard_limits(self):
  c,k,b=self.sample()
  for field,value in [('max_functions',2),('max_bytes',25),('max_instructions',7)]:
   self.assertEqual(batch(2,c,k,dict(b,**{field:value}),0,8),[2])
  self.assertEqual(batch(2,c,k,b,255,8),[2]);self.assertEqual(batch(2,c,k,b,256,8),[])
  for limit in (0,33,True):
   with self.assertRaises(ValueError):batch(2,c,k,b,0,limit)

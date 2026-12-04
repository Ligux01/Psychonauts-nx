"""Fresh discovery setup must retain ambiguity/pointer checks and parser lifetime."""
import csv,struct,tempfile,unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock
from tools.pipeline import discover_sh2_functions as D
class DiscoverySetupContracts(unittest.TestCase):
 def fixture(self,rows):
  root=Path(tempfile.mkdtemp(dir=D.V.ROOT/'build/test-work/workflow-opt'));(root/'engine').mkdir()
  with (root/'engine/functions.csv').open('w')as f:
   w=csv.DictWriter(f,fieldnames=('name','address','size'));w.writeheader();w.writerows(dict(name=n,address=hex(a),size=1)for n,a in rows)
  return root
 def patches(self,root,pe=None):
  stack=ExitStack();stack.enter_context(mock.patch.object(D.R,'DECOMP',root));stack.enter_context(mock.patch.object(D.R,'verify_input',return_value=b'verified immutable fixture'))
  stack.enter_context(mock.patch.object(D.V,'command',side_effect=lambda a,*x,**k:D.R.MAP_REVISION if str(a[2])==str(root)else D.S.PIN))
  stack.enter_context(mock.patch.object(D.P,'prepare_file',return_value={'xbe_sha256':'fixture'}));stack.enter_context(mock.patch.object(D,'analyze',return_value={'functions':[],'abi':[]}))
  if pe is not None:factory=stack.enter_context(mock.patch('pefile.PE',return_value=pe));return stack,factory
  return stack,None
 def test_named_and_unnamed_duplicate_rows_are_still_rejected(self):
  for name in('known',''):
   root=self.fixture([(name,0x401000),(name,0x401000)]);stack,_=self.patches(root)
   with stack,self.assertRaisesRegex(ValueError,'boundary differs'):
    D.discover_real(audited={'known':(0x401000,1,'x')},mapping_names={'known':name},destination=root/'output')
 def test_one_read_only_parser_checks_every_pointer_and_closes_on_error(self):
  for wrong in(False,True):
   root=self.fixture([]);pe=mock.Mock();pe.OPTIONAL_HEADER.ImageBase=0x400000;pe.get_data.side_effect=[struct.pack('<I',0x401000),struct.pack('<I',0 if wrong else 0x401100)];stack,factory=self.patches(root,pe)
   with stack:
    call=lambda:D.discover_real(audited={'a':(0x401000,1,'x'),'b':(0x401100,1,'y')},recovered_entries={'a':0x405000,'b':0x405004},destination=root/'output')
    if wrong:
     with self.assertRaisesRegex(ValueError,'pointer source changed'):call()
    else:call()
    factory.assert_called_once();self.assertEqual(pe.get_data.call_args_list,[mock.call(0x5000,4),mock.call(0x5004,4)]);pe.close.assert_called_once()

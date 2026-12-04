"""Do not ship a directory diagnostic that silently prepares the old frontier."""
import unittest
from unittest.mock import patch
from tools.switch import prepare_switch_startup as S;from tools.switch import prepare_switch_engine25 as E
class SwitchDirectoryPreparation(unittest.TestCase):
 def test_directory_option_reaches_the_internal_preparer(self):
  with patch.object(S,'_prepare',return_value={})as inner,patch('tools.graphics.window_host.WindowHost'):
   S.prepare(destination=S.W.V.ROOT/'build/fixtures/phase25/forwarding-test',application_roots=(0x465fc0,),directory_services=True)
  self.assertIs(inner.call_args.args[-1],True)
 def test_old_frontier_is_rejected_before_sdk_build(self):
  with patch.object(S,'prepare',return_value={'oracle':{'blocker':{'name':'FindFirstFileA','site':'0x5358dd'}},'directory_events':[]}):
   with self.assertRaisesRegex(ValueError,'did not execute'):E.prepare()

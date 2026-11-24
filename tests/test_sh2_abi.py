"""Evidence-based spacing normalization around the existing upstream ABI heuristic."""
import importlib
from types import SimpleNamespace
import unittest
from tools.validation import validate_sh2_backend as S
from tools.pipeline.sh2_compat import estimate_parameters

class AbiSpacingTests(unittest.TestCase):
    def setUp(self):
        S.load_backend()
        module=importlib.import_module("_psychonauts_xboxrecomp.abi_analysis.analyzer")
        self.analyzer=module.AbiAnalyzer(None,[],{},verbose=False)

    def estimate(self,*operands,ret=None):
        instructions=[SimpleNamespace(op_str=text) for text in operands]
        return estimate_parameters(self.analyzer,instructions,ret,"cdecl")

    def test_original_spacing_bug_remains_reproducible(self):
        instructions=[SimpleNamespace(op_str="eax, dword ptr [ebp + 8]")]
        self.assertEqual(self.analyzer._estimate_params(instructions,None,"cdecl"),0)
        self.assertEqual(estimate_parameters(self.analyzer,instructions,None,"cdecl"),1)

    def test_space_variants_keep_the_same_existing_heuristic(self):
        for operand in ("eax,[ebp+8]","eax, [ebp + 8]","eax,[ebp+ 8]","eax,[ebp +8]"):
            with self.subTest(operand=operand):self.assertEqual(self.estimate(operand),1)

    def test_highest_decimal_or_hex_slot_is_estimated(self):
        self.assertEqual(self.estimate("eax,[ebp + 8]","edx,[ebp + 0xc]"),2)
        self.assertEqual(self.estimate("eax,[ebp + 16]"),3)

    def test_locals_return_address_and_esp_do_not_invent_parameters(self):
        self.assertEqual(self.estimate("eax,[ebp - 4]","eax,[ebp + 4]","eax,[esp + 8]"),0)

    def test_ret_cleanup_still_takes_precedence(self):
        self.assertEqual(self.estimate("eax,[ebp + 16]",ret=8),2)

    def test_instruction_metadata_is_not_mutated(self):
        ins=SimpleNamespace(op_str="eax,[ebp + 8]")
        estimate_parameters(self.analyzer,[ins],None,"cdecl")
        self.assertEqual(ins.op_str,"eax,[ebp + 8]")

if __name__=="__main__":unittest.main()

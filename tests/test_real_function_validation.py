"""Real integration requires explicit opt-in and a user-owned matching executable."""
import copy
import os
from pathlib import Path
import struct
import tempfile
import unittest

from tools.validation import validate_real_function as R
from tools.validation import validate_recomp as V


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS") == "1",
                     "opt in with PSYCHONAUTS_RUN_REAL_TESTS=1; proprietary input is required")
class RealFunctionIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = R.run_validation()
        if cls.report["stage_error"]:
            raise RuntimeError(cls.report["stage_error"])

    def test_verified_identity_and_mapping(self):
        self.assertEqual(self.report["executable_sha1"],R.PE.EXPECTED_SHA1)
        f = self.report["function"]
        self.assertEqual(f["mapping"]["name"],"lua_gettop")
        self.assertEqual(f["mapping_revision"],R.MAP_REVISION)
        self.assertEqual((f["entry_va"],f["length"]),(R.ENTRY,19))
        self.assertEqual(f["function_sha256"],R.FUNCTION_SHA256)

    def test_generated_code_was_compiled_and_executed_at_both_levels(self):
        self.assertEqual([r["optimization"] for r in self.report["results"]],["O0","O2"])
        for opt in ("O0","O2"):
            with (R.BUILD/("native-"+opt)).open("rb") as stream:
                self.assertEqual(stream.read(4),b"\x7fELF")
        self.assertEqual(len(self.report["function"]["compile_commands"]),2)

    def test_all_real_differential_cases_agree(self):
        self.assertTrue(self.report["success"])
        self.assertEqual(self.report["deterministic_count"],24)
        self.assertEqual(self.report["totals"],{"passed":1072,"failed":0,"errors":0})

    def test_original_and_reused_sources_remain_unchanged(self):
        self.assertTrue(self.report["input_unchanged"])
        self.assertTrue(self.report["sources_unchanged"])

    def test_translation_scope_is_one_leaf(self):
        f = self.report["function"]
        self.assertEqual(f["translated_function_count"],1)
        self.assertEqual(f["verified_dependency_count"],0)
        self.assertEqual(f["reachable_instruction_count"],9)
        self.assertEqual((f["calls"],f["branches"]),(0,0))


class RealHarnessRegression(unittest.TestCase):
    def test_wrong_executable_is_rejected_before_address_use(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"synthetic.exe"
            path.write_bytes(b"original synthetic non-game fixture")
            with self.assertRaises(R.RealValidationError):
                R.verify_input(path)

    def test_vectors_are_reproducible(self):
        case = R.make_case(123)
        self.assertEqual(case,R.make_case(123))
        self.assertEqual(R.make_vector(case,123),R.make_vector(case,123))
        self.assertNotEqual(R.make_vector(case,123),R.make_vector(R.make_case(124),124))

    def test_invalid_state_and_overlapping_frame_are_rejected(self):
        for changes in ({"state":V.ARENA-19},{"state":V.ESP},{"esp":V.ARENA-4}):
            case = {**R.make_case(0),**changes}
            with self.subTest(changes=changes), self.assertRaises(R.RealValidationError):
                R.make_vector(case,0)

    def test_unexpected_memory_and_preserved_register_changes_are_detected(self):
        case = R.make_case(0)
        vector = R.make_vector(case,0)
        regs,flags,cw,memory = vector
        state = list(regs)+[flags,V.STOP,cw,0,0xFFFF]
        state[0],state[1],state[4] = 0,case.get("state",0x14000),regs[4]+4
        expected = bytearray(memory)
        struct.pack_into("<I",expected,regs[4]-4,regs[5])
        good = {"state":state,"memory":bytes(expected)}
        self.assertEqual(R.contract_errors(good,case,vector),[])
        bad = copy.deepcopy(good)
        bad["state"][3] ^= 1
        changed = bytearray(bad["memory"]);changed[1] ^= 1
        bad["memory"] = bytes(changed)
        self.assertEqual(set(R.contract_errors(bad,case,vector)),
                         {"preserved_register","memory_side_effect"})

    def test_undefined_sar_flags_are_excluded(self):
        a = {"state":[0]*13,"memory":bytes(8)}
        b = copy.deepcopy(a)
        b["state"][8] = 0x810  # OF and AF undefined for SAR by three.
        self.assertEqual(V.compare(a,b,R.FLAGS),{})
        b["state"][8] ^= 1
        self.assertIn("eflags",V.compare(a,b,R.FLAGS))


if __name__ == "__main__":
    unittest.main()

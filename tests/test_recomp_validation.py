"""Synthetic translator/oracle integration and harness regression tests."""
from pathlib import Path
import contextlib
import io
import subprocess
import unittest
from unittest import mock

from tools.validation import validate_recomp as V


class DifferentialIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = V.run_validation()
        if cls.report["pipeline_error"]:
            raise RuntimeError(cls.report["pipeline_error"])

    def test_baseline_agrees_at_both_optimization_levels(self):
        rows = [r for r in self.report["results"] if r["case"] != "x87_precision"]
        self.assertEqual(len(rows), 42)
        self.assertEqual(sum(r["passed"] for r in rows), 3192)
        self.assertEqual(sum(r["failed"] + r["errors"] for r in rows), 0)

    def test_precision_probe_exposes_the_documented_runtime_limit(self):
        # This intentionally does not certify extended x87 arithmetic as correct.
        rows = [r for r in self.report["results"] if r["case"] == "x87_precision"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(sum(r["failed"] for r in rows), 152)
        self.assertEqual(sum(r["passed"] + r["errors"] for r in rows), 0)
        for row in rows:
            for example in row["examples"]:
                self.assertEqual(example["delta"]["fp_result"], {"native": 0.0, "oracle": 1.0})

    def test_unsupported_controls_are_not_silent_passes(self):
        self.assertEqual(set(self.report["translation_rejections"]), {"case_avx", "case_rdrand"})
        self.assertIn("unsupported", self.report["translation_rejections"]["case_avx"])
        self.assertIn("unhandled", self.report["translation_rejections"]["case_rdrand"])

    def test_unknown_code_and_infinite_loop_fail_closed(self):
        controls = self.report["negative_controls"]
        self.assertEqual(len(controls), 4)
        self.assertTrue(all(c["expected_failure_observed"] for c in controls))

    def test_failed_probe_makes_all_profile_nonpassing(self):
        self.assertEqual(self.report["totals"], {"passed": 3192, "failed": 152, "errors": 0})
        self.assertFalse(self.report["success"])
        self.assertTrue(self.report["references_unchanged"])


class HarnessRegression(unittest.TestCase):
    def test_inputs_are_independently_reproducible(self):
        a = V.make_vector("add", 50, V.SEED, b"\xc3")
        b = V.make_vector("add", 50, V.SEED, b"\xc3")
        self.assertEqual(a, b)
        self.assertNotEqual(a, V.make_vector("add", 51, V.SEED, b"\xc3"))

    def sample(self):
        return {"state": [0] * 13, "memory": bytes(32)}

    def test_defined_flags_and_register_deltas_are_detected(self):
        a, b = self.sample(), self.sample()
        b["state"][0] = 1
        b["state"][8] = 1
        self.assertEqual(set(V.compare(a,b,V.FULL_FLAGS)), {"eax","eflags"})

    def test_undefined_flags_are_not_compared(self):
        a, b = self.sample(), self.sample()
        b["state"][8] = 0x10  # AF undefined after logical instructions.
        self.assertEqual(V.compare(a,b,V.MASKS["logic"]), {})

    def test_memory_corruption_is_detected(self):
        a, b = self.sample(), self.sample()
        b["memory"] = b"\x01" + b["memory"][1:]
        self.assertIn("memory", V.compare(a,b,V.FULL_FLAGS))

    def test_crash_is_reported_as_execution_error(self):
        result = subprocess.CompletedProcess([], -11, stdout=b"", stderr=b"synthetic crash")
        vector = ([0]*8, 0x202, 0x37F, bytes(V.ARENA))
        with mock.patch.object(V.subprocess,"run",return_value=result):
            outcome = V.native_run(Path("/synthetic"), V.CODE, vector)
        self.assertEqual(outcome["error"],"native_exit")
        self.assertEqual(outcome["exit_code"],-11)
        self.assertIn("native_error", V.compare(outcome,self.sample(),V.FULL_FLAGS))

    def test_setup_failure_has_a_controlled_exit(self):
        with mock.patch.object(V, "run_validation", side_effect=V.ValidationError("synthetic missing compiler")):
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                result = V.main([])
        self.assertEqual(result, 2)
        self.assertIn("Validation setup failed", errors.getvalue())

    def test_oracle_enforces_instruction_budget(self):
        mem = bytearray(V.ARENA)
        mem[V.CODE:V.CODE+2] = b"\xeb\xfe"  # original infinite-loop control
        regs = [0]*8
        regs[4] = V.ESP
        outcome = V.oracle_run(V.CODE,(regs,0x202,0x37F,bytes(mem)))
        self.assertEqual(outcome["error"],"oracle_did_not_return")


if __name__ == "__main__":
    unittest.main()

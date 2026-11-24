"""D3DXVec4Transform against real-DLL captures, plus the oracle MXCSR default."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.graphics import d3dx_vector as V
from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]
RANDOM = V.REFERENCE["random_differential"]
REACHED = V.REFERENCE["reached"]
DIGEST = (int(RANDOM["digest"][0], 16) << 32) | int(RANDOM["digest"][1], 16)


def words(rows):
    return [int(word, 16) for word in rows]


class Vec4Transform(unittest.TestCase):
    def test_reached_camera_corners_match_windows_bits(self):
        matrix = words(REACHED["matrix_u32"])
        self.assertEqual(len(REACHED["cases"]), 8)
        for row in REACHED["cases"]:
            self.assertEqual(V.reference(words(row["input_u32"]), matrix, 0x27f, 0x1f80),
                             tuple(words(row["output_u32"])))

    def test_python_reference_matches_real_dll_digest(self):
        self.assertEqual(V.digest(int(RANDOM["seed"], 16), RANDOM["count"]), DIGEST)

    def test_fail_closed_domain(self):
        vector, matrix = [0x3f800000] * 4, [0] * 16
        for control, mxcsr in ((0x37f, 0x1f80), (0x27f, 0), (0x27f, 0x9f80), (0x27f, 0x1fc0)):
            with self.subTest(control=control, mxcsr=mxcsr), self.assertRaises(ValueError):
                V.reference(vector, matrix, control, mxcsr)
        for bad in (0x7f800000, 0xff800000, 0x7fc00000):
            with self.assertRaises(ValueError):
                V.reference([bad, 0, 0, 0], matrix, 0x27f, 0x1f80)
            with self.assertRaises(ValueError):
                V.reference(vector, [bad] + [0] * 15, 0x27f, 0x1f80)
        with self.assertRaises(ValueError):
            V.reference([0x7f7fffff, 0, 0, 0], [0x7f7fffff] + [0] * 15, 0x27f, 0x1f80)

    def test_sticky_status_does_not_disturb_admission(self):
        self.assertEqual(len(V.reference([0] * 4, [0] * 16, 0x27f, 0x1fbf)), 4)

    def test_profile_requires_expanded_startup(self):
        from tools.pipeline.automatic_startup import prepare
        for enabled, expanded in ((True, False), ("yes", True)):
            with self.subTest(enabled=enabled), self.assertRaisesRegex(ValueError, "D3DX vector"):
                prepare(d3dx_vector_services=enabled, expanded_startup=expanded)

    def test_c_service_replays_digest_native_and_arm64(self):
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, "-" + opt, "-std=c11", "-fno-fast-math",
                                           "-ffp-contract=off", "-I", str(ROOT / "tests/recomp"), "-I", str(ROOT / "runtime/guest"),
                                           f"-DVECTOR_SEED={int(RANDOM['seed'], 16)}u",
                                           f"-DVECTOR_COUNT={RANDOM['count']}u",
                                           f"-DVECTOR_DIGEST={DIGEST}ull",
                                           str(ROOT / "tests/recomp/d3dx_vector_probe.c"),
                                           *ld, "-lm", "-o", str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=60)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class OracleProcessState(unittest.TestCase):
    def test_unicorn_guest_starts_at_windows_mxcsr_default(self):
        from unicorn import x86_const as X
        from tools.contracts.guest_process import unicorn_process
        memory = bytes(4096)
        process = dict(base=0x10000, size=4096, regions=[dict(address=0x10000, size=4096, permissions=3)])
        u = unicorn_process(process, ((0,) * 8, 2, 0x27f, memory), {})
        u = u[0] if isinstance(u, tuple) else u
        self.assertEqual(u.reg_read(X.UC_X86_REG_MXCSR) & ~0x3f, 0x1f80)


if __name__ == "__main__":
    unittest.main()

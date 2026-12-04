"""Reached inverse reference, portable computation, and SSE-state admission bound."""
import json
import os
from pathlib import Path
import subprocess
import time
import unittest

from tools.graphics import d3dx_inverse as I
from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]
RANDOM = json.loads((ROOT / "manifests/windows/d3dx_inverse_random_windows_reference.json").read_text())
DIGEST = (int(RANDOM["digest"][0], 16) << 32) | int(RANDOM["digest"][1], 16)


class ReachedInverse(unittest.TestCase):
    def test_reference_exact_bits_and_controls(self):
        output, determinant, status = I.reference(I.INPUT, 0x27f, 0x1f80)
        self.assertEqual(output, I.OUTPUT)
        self.assertEqual(determinant, 0x3f800000)
        self.assertEqual(status, 0x1fa0)
        self.assertEqual(I.reference(I.INPUT, 0x27f, 0x1f81)[2], 0x1fa1)
        for index in range(16):
            words = list(I.INPUT)
            words[index] = 0x7f800000 if index & 1 else 0xffc00000
            with self.subTest(index=index), self.assertRaises(ValueError):
                I.reference(words, 0x27f, 0x1f80)
        with self.assertRaisesRegex(ValueError, "singular"):
            I.reference([0] * 16, 0x27f, 0x1f80)
        for control, mxcsr in ((0x37f, 0x1f80), (0x27f, 0x3f80), (0x27f, 0x9f80), (0x27f, 0)):
            with self.subTest(control=control, mxcsr=mxcsr), self.assertRaises(ValueError):
                I.reference(I.INPUT, control, mxcsr)

    def test_reached_projection_inverse_and_exact_domain(self):
        output, determinant, status = I.reference(I.PROJECTION_INPUT, 0x27f, 0x1fa0)
        self.assertEqual((output, determinant, status),
                         (I.PROJECTION_OUTPUT, 0xc1fc4676, 0x1fa0))
        for index in range(16):
            words=list(I.PROJECTION_INPUT)
            words[index]=0x7f800000
            with self.subTest(index=index), self.assertRaises(ValueError):
                I.reference(words,0x27f,0x1fa0)

    def test_third_reached_camera_inverse_matches_windows_bits(self):
        reached = RANDOM["reached"]
        output, determinant, _ = I.reference([int(w, 16) for w in reached["input_u32"]], 0x27f, 0x1f80)
        self.assertEqual(output, tuple(int(w, 16) for w in reached["matrix_u32"]))
        self.assertEqual(determinant, int(reached["determinant_u32"], 16))

    def test_python_reference_matches_real_dll_digest(self):
        from tools.graphics.d3dx_vector import Generator
        generator = Generator(int(RANDOM["seed"], 16))
        value, mixed = 0xcbf29ce484222325, 0
        for _ in range(RANDOM["count"]):
            words = [generator.word() for _ in range(16)]
            try:
                output, determinant, _ = I.reference(words, 0x27f, 0x1f80)
            except ValueError:
                continue
            mixed += 1
            for word in (*words, *output, determinant):
                for byte in word.to_bytes(4, "little"):
                    value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
        self.assertEqual((mixed, value), (RANDOM["mixed"], DIGEST))

    def test_rcpss_table_matches_measured_reference(self):
        import hashlib
        reference = json.loads((ROOT / "manifests/windows/d3dx_rcpss_reference.json").read_text())
        self.assertEqual(hashlib.sha256(",".join("%08x" % w for w in I.RCPSS_TABLE).encode()).hexdigest(),
                         reference["table_sha256"])
        self.assertEqual(I.rcpss(0x3f800000), 0x3f7ff000)
        self.assertEqual(I.rcpss(0xc1fc4676), 0xbd01e000)
        for word in (0, 0x80000000, 1, 0x7f800000, 0x7fc00000, (reference["max_exponent"] + 1) << 23):
            with self.subTest(word=word), self.assertRaises(ValueError):
                I.rcpss(word)

    def test_mxcsr_state_instructions_are_rejected_before_admission(self):
        import capstone
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        for raw in ("0fae1c24", "0fae1424", "0fae0424", "0fae0c24",
                    "0fae2424", "0fae2c24"):
            instructions = list(decoder.disasm(bytes.fromhex(raw), 0x401000))
            self.assertEqual(len(instructions), 1)
            with self.subTest(instruction=instructions[0].mnemonic), self.assertRaisesRegex(ValueError, "MXCSR-unobservable"):
                I.verify_observability(instructions)
        I.verify_observability(decoder.disasm(bytes.fromhex("8b442404c3"), 0x401000))

    def test_profile_requires_expanded_startup(self):
        from tools.pipeline.automatic_startup import prepare
        for enabled, expanded in ((True, False), ("yes", True)):
            with self.subTest(enabled=enabled, expanded=expanded), self.assertRaisesRegex(ValueError, "D3DX inverse"):
                prepare(d3dx_inverse_services=enabled, expanded_startup=expanded)

    def test_native_arm64_result_bits_environment_and_negative_inputs(self):
        out = ROOT / "build/fixtures/phase53/inverse-contracts"
        out.mkdir(parents=True, exist_ok=True)
        records = []
        start = time.monotonic()
        for target in (("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)):
            cc, flags, ld, runner = target_settings(target)
            for opt in ("O0", "O2"):
                binary = out / (target + "-" + opt)
                command = [cc, *flags, "-" + opt, "-std=c11", "-fno-fast-math",
                           "-ffp-contract=off", "-I", str(ROOT / "tests/recomp"), "-I", str(ROOT / "runtime/guest"),
                           f"-DINVERSE_SEED={int(RANDOM['seed'], 16)}u",
                           f"-DINVERSE_COUNT={RANDOM['count']}u",
                           f"-DINVERSE_MIXED={RANDOM['mixed']}u",
                           f"-DINVERSE_DIGEST={DIGEST}ull",
                           str(ROOT / "tests/recomp/d3dx_inverse_probe.c"),
                           *ld, "-lm", "-o", str(binary)]
                result = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                result = subprocess.run([*runner, str(binary)], capture_output=True,
                                        text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                records.append(dict(target=target, opt=opt, command=command))
        (out / "result.json").write_text(json.dumps(dict(seconds=time.monotonic() - start,
                                                       cases=records), indent=2) + "\n")

"""The fast functions' vector SSE helpers give the translator's bits (tests/recomp/fast_xmm_probe.c),
native and, with PSYCHONAUTS_RUN_ARM64_TESTS=1, AArch64 under QEMU; -O0 and -O2."""
import os, subprocess, tempfile, unittest
from pathlib import Path
from tools.pipeline.arm64_audit import target_settings
ROOT = Path(__file__).resolve().parents[1]
XR = ROOT / 'references/sh2-nx/third_party/xboxrecomp/templates/runtime'


class FastXmm(unittest.TestCase):
    def test_vector_helpers_match_translator(self):
        targets = ('native', 'aarch64') if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS') == '1' else ('native',)
        with tempfile.TemporaryDirectory(dir=ROOT / 'build/tmp') as tmp:
            for target in targets:
                cc, flags, ld, runner = target_settings(target)
                for opt in ('O0', 'O2'):
                    binary = Path(tmp) / (target + opt)
                    done = subprocess.run([cc, *flags, '-' + opt, '-std=c11', '-fwrapv', '-fno-strict-aliasing', '-I', str(XR),
                                           str(ROOT / 'tests/recomp/fast_xmm_probe.c'), *ld, '-lm', '-o', str(binary)],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    done = subprocess.run([*runner, str(binary)], capture_output=True, text=True, timeout=120)
                    with self.subTest(target=target, opt=opt):
                        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == '__main__':
    unittest.main()

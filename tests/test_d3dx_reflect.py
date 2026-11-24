"""Match the x86 Windows D3DX reflection routine on native and QEMU ARM64."""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]


class MatrixReflect(unittest.TestCase):
    def test_windows_reflection_matrices(self):
        source = ROOT / "manifests/windows/d3dx_reflect_windows_reference.json"
        rows = json.loads(source.read_text())["reflect"]
        planes = b"".join(struct.pack("<4I", *(int(word, 16) for word in row["plane"])) for row in rows)
        matrices = b"".join(struct.pack("<16I", *(int(word, 16) for word in row["matrix"])) for row in rows)
        targets = ["native"]
        if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1":
            targets.append("aarch64")
        scratch = ROOT / "build/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            for target in targets:
                cc, flags, libraries, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    with self.subTest(target=target, optimization=opt):
                        binary = Path(directory) / f"{target}-{opt}"
                        subprocess.run([cc, *flags, f"-{opt}", "-std=c11", "-Wall", "-Wextra", "-Werror",
                                        "-ffp-contract=off", "-I", str(ROOT / "runtime/guest"),
                                        str(ROOT / "tests/recomp/d3dx_reflect_probe.c"), *libraries,
                                        "-lm", "-o", str(binary)], check=True, timeout=60)
                        result = subprocess.run([*runner, str(binary)], input=planes, capture_output=True,
                                                check=True, timeout=30)
                        self.assertEqual(result.stdout, matrices)

"""ReadFile and SetFilePointer share the logical cursor across cached reads."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.contracts.cpp_startup_contract import PROJECT_SERVICES
from tools.pipeline.arm64_audit import target_settings

ROOT = Path(__file__).resolve().parents[1]


class ReadonlyFileCache(unittest.TestCase):
    def test_seek_read_eof_and_reused_overlapped_handle(self):
        scratch = ROOT / "build/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            out = Path(directory)
            for name in ("sh2_file_path.inc", "sh2_file_read.inc"):
                (out / name).write_text(PROJECT_SERVICES[name])
            with (out / "Asset.db").open("wb") as data:
                data.seek(65530)
                data.write(b"boundary1234")
                data.seek((1 << 32) + 511)
                data.write(b"ending")
            targets = ["native"]
            if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1":
                targets.append("aarch64")
            for target in targets:
                cc, flags, libraries, runner = target_settings(target)
                for opt in ("O0", "O2"):
                    with self.subTest(target=target, optimization=opt):
                        binary = out / f"{target}-{opt}"
                        subprocess.run([cc, *flags, f"-{opt}", "-std=c11", "-Wall", "-Wextra", "-Werror",
                                        "-Wno-unused-function", "-I", str(out), "-I", str(ROOT / "runtime/guest"),
                                        str(ROOT / "tests/recomp/readonly_file_cache_probe.c"), *libraries,
                                        "-o", str(binary)], check=True, timeout=60)
                        subprocess.run([*runner, str(binary), str(out)], check=True, timeout=30)

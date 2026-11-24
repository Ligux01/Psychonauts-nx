"""GlobalMemoryStatus for the game (runtime/guest/memory_status.h) against Windows."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "manifests/windows/global_memory_status_reference.json"
FIELDS = ("dwLength", "dwMemoryLoad", "dwTotalPhys", "dwAvailPhys", "dwTotalPageFile", "dwAvailPageFile",
          "dwTotalVirtual", "dwAvailVirtual")


class MemoryStatus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.binary = Path(cls.folder.name) / "probe"
        subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(ROOT / "tests/recomp/memory_status_probe.c"),
                        "-o", str(cls.binary)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def run_probe(self, *arguments, environment=None):
        return subprocess.run([str(self.binary), *map(str, arguments)], capture_output=True, text=True, timeout=30,
                              env=environment).stdout.split()

    def test_windows_runs(self):
        """The words Windows returned, from the GlobalMemoryStatusEx values of the same moment."""
        runs = json.loads(REFERENCE.read_text())["runs"]
        self.assertEqual(len(runs), 3)
        for run in runs:
            ex = run["ex"]
            words = self.run_probe(ex["ullTotalPhys"], ex["ullAvailPhys"], ex["ullTotalPageFile"], ex["ullAvailPageFile"],
                                   ex["ullAvailVirtual"])
            self.assertEqual(dict(zip(FIELDS, words)), run["status"])
            self.assertEqual(run["last_error"], "0x5A5A5A5A")

    def test_small_values_pass_unchanged(self):
        """Below the caps (not measured; Wine's rule): 1 GB of RAM, 256 MB free."""
        self.assertEqual(self.run_probe(1 << 30, 1 << 28, 3 << 30, 1 << 30, 0x10000000),
                         ["0x00000020", "0x0000004B", "0x40000000", "0x10000000", "0xC0000000", "0x40000000",
                          "0x7FFE0000", "0x10000000"])

    def test_host_values(self):
        fixed = dict(os.environ, PSYCHONAUTS_MEMORY_STATUS="100,40,300,240")
        self.assertEqual(self.run_probe("--host", environment=fixed), ["100", "40", "300", "240"])
        bad = dict(os.environ, PSYCHONAUTS_MEMORY_STATUS="100,140,300,240")
        self.assertEqual(self.run_probe("--host", environment=bad), [])
        live = dict(os.environ)
        live.pop("PSYCHONAUTS_MEMORY_STATUS", None)
        total, available, total_page, available_page = map(int, self.run_probe("--host", environment=live))
        self.assertTrue(0 < available <= total <= total_page and available <= available_page <= total_page)


if __name__ == "__main__":
    unittest.main()

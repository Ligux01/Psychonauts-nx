"""runtime/crt/guest_scanf.c against sscanf measured on the real msvcr90.dll.

Every measured row must give the same return value and the same bytes in all eight
output slots. Rows using things the implementation deliberately does not support
(wide characters, conversions the DLL does not know) must be reported as unsupported.
Runs natively and, when the toolchain is present, as ARM64 under QEMU.
"""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.pipeline.arm64_audit import ToolchainUnavailable, target_settings

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = json.loads((ROOT / "manifests/windows/crt_sscanf_windows_reference.json").read_text())
UNSUPPORTED_FORMATS = {b"%jd", b"%lc", b"%ls", b"%S"}


def run(target, optimization):
    compiler, cflags, ldflags, runner = target_settings(target)
    with tempfile.TemporaryDirectory() as folder:
        binary = Path(folder) / "probe"
        subprocess.run([compiler, *cflags, "-std=c11", "-" + optimization, "-Wall", "-Wextra", "-Werror",
                        "-I", str(ROOT / "runtime/crt"), str(ROOT / "runtime/crt/guest_scanf.c"),
                        str(ROOT / "tests/recomp/guest_scanf_probe.c"), *ldflags, "-o", str(binary)], check=True)
        lines = "".join("%s %s\n" % (row["input"] or "-", row["format"] or "-") for row in REFERENCE["rows"])
        done = subprocess.run([*runner, str(binary)], input=lines, capture_output=True, text=True, check=True, timeout=120)
    return done.stdout.splitlines()


class GuestScanf(unittest.TestCase):
    def check(self, target, optimization):
        try:
            output = run(target, optimization)
        except ToolchainUnavailable as missing:
            self.skipTest(str(missing))
        self.assertEqual(len(output), len(REFERENCE["rows"]))
        for row, line in zip(REFERENCE["rows"], output):
            status, result, slots = line.split()
            label = "%r | %r" % (bytes.fromhex(row["input"]), bytes.fromhex(row["format"]))
            if bytes.fromhex(row["format"]) in UNSUPPORTED_FORMATS:
                self.assertEqual(status, "1", label)
                continue
            self.assertEqual(status, "0", label)
            self.assertEqual(int(result) & 0xFFFFFFFF, int(row["result"], 16), label)
            self.assertEqual(slots, row["slots"], label)

    def test_native_O0(self):
        self.check("native", "O0")

    def test_native_O2(self):
        self.check("native", "O2")

    def test_arm64_O2(self):
        self.check("aarch64", "O2")

    def test_bad_guest_pointer_is_a_fault_not_a_crash(self):
        source = r'''
#include "guest_scanf.h"
static int no_read(void *c, uint32_t a, uint8_t *v) { (void)c; (void)a; (void)v; return 0; }
static int no_write(void *c, uint32_t a, const void *d, uint32_t s) { (void)c; (void)a; (void)d; (void)s; return 0; }
static uint32_t arg(void *c, unsigned i) { (void)c; return i; }
int main(void) {
    guest_scanf_io io = {0, no_read, no_write, arg};
    int32_t r; unsigned u;
    return guest_sscanf(&io, 0x1000, 0x2000, &r, &u) == GUEST_SCANF_FAULT ? 0 : 1;
}
'''
        compiler, cflags, ldflags, runner = target_settings("native")
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "fault.c").write_text(source)
            subprocess.run([compiler, *cflags, "-std=c11", "-I", str(ROOT / "runtime/crt"), str(Path(folder) / "fault.c"),
                            str(ROOT / "runtime/crt/guest_scanf.c"), *ldflags, "-o", str(Path(folder) / "fault")], check=True)
            self.assertEqual(subprocess.run([*runner, str(Path(folder) / "fault")]).returncode, 0)


if __name__ == "__main__":
    unittest.main()

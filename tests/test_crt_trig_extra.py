"""Measured VC90 sin/cos rows are exact, double-representable and fail closed."""
import json
import os
from pathlib import Path
import re
import struct
import unittest
from unittest import mock

from tools.contracts import crt_trig_contract as T

MANIFEST = Path(__file__).resolve().parents[1] / "manifests/windows/crt_trig_extra_windows_reference.json"
RANDOM = Path(__file__).resolve().parents[1] / "manifests/windows/crt_trig_random_windows_reference.json"


class CrtTrigExtra(unittest.TestCase):
    def test_libm_is_recorded_as_not_bit_identical(self):
        record = json.loads(RANDOM.read_text())
        self.assertEqual(record["inputs"], 500000)
        self.assertGreater(record["mismatches"]["sin"] + record["mismatches"]["cos"], 0)

    @unittest.skipUnless(MANIFEST.exists(), "no reached rows captured")
    def test_rows_return_measured_bits(self):
        for row in json.loads(MANIFEST.read_text())["rows"]:
            value = T.extended(int(row["input"], 16))
            self.assertEqual(T.reference("sin", value, 0x27f), T.extended(int(row["sin"], 16)))
            self.assertEqual(T.reference("cos", value, 0x27f), T.extended(int(row["cos"], 16)))

    def test_discovery_macro_requires_the_explicit_build_variable(self):
        with mock.patch.dict(os.environ, {"PSYCHONAUTS_TRIG_DISCOVERY_BUILD": "0"}):
            self.assertNotIn("SH2_TRIG_DISCOVERY", T.config())
        with mock.patch.dict(os.environ, {"PSYCHONAUTS_TRIG_DISCOVERY_BUILD": "1"}):
            self.assertIn("SH2_TRIG_DISCOVERY", T.config())

    def test_rows_are_sorted_for_binary_search(self):
        line = next(x for x in T.config().splitlines() if x.startswith("#define CPP_TRIG_EXTRA_ROWS"))
        inputs = [int(x, 16) for x in re.findall(r"\{0x([0-9a-f]{16})ull", line)]
        self.assertEqual(inputs, sorted(inputs))

    def test_probe_negative_controls_stay_uncaptured(self):
        captured = {row[0] for row in T.EXTRA}
        for value in (1.1234567890123457, -2.3456789012345678):
            self.assertNotIn(struct.unpack("<Q", struct.pack("<d", value))[0], captured)

    def test_general_path_uses_libm_and_stays_finite(self):
        import math
        value = T.extended(0x3ff123456789abcd)
        x = struct.unpack("<d", struct.pack("<Q", 0x3ff123456789abcd))[0]
        expected = T.extended(struct.unpack("<Q", struct.pack("<d", math.sin(x)))[0])
        self.assertEqual(T.reference("sin", value, 0x27f, general=True), expected)
        for bad in ((0x8000000000000000, 0x7fff), (1, 0)):
            with self.assertRaises(ValueError):
                T.reference("sin", bad, 0x27f, general=True)
        with self.assertRaises(ValueError):
            T.reference("sin", value, 0x37f, general=True)

    def test_unknown_input_and_control_fail_closed(self):
        unknown = T.extended(0x3ff123456789abcd)
        with self.assertRaises(ValueError):
            T.reference("sin", unknown, 0x27f)
        with self.assertRaises(ValueError):
            T.reference("sin", T.extended(T.BITS[0]), 0x37f)


if __name__ == "__main__":
    unittest.main()

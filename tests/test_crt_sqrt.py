"""_CIsqrt: real-DLL equality record and the admitted input domain."""
import json
from pathlib import Path
import unittest

from tools.contracts.crt_sqrt import admitted

RECORD = json.loads((Path(__file__).resolve().parents[1] / "manifests/windows/crt_sqrt_random_windows_reference.json").read_text())
ONE = 0x8000000000000000


class Sqrt(unittest.TestCase):
    def test_real_dll_agreement_is_recorded(self):
        self.assertEqual(RECORD["inputs"], 500000)
        self.assertEqual(RECORD["mismatches"], 0)

    def test_admitted_inputs(self):
        for row in ((ONE, 0x3fff), (0, 0), (ONE | 0x800, 0x4000), (ONE, 16383 - 1022), (ONE, 16383 + 1023)):
            self.assertTrue(admitted(*row, 0x27f), row)

    def test_refused_inputs(self):
        for row in ((ONE, 0xbfff), (0, 0x8000), (ONE, 0x7fff), (ONE | 1 << 62, 0x7fff), (ONE, 16383 - 1023),
                    (ONE, 16383 + 1024), (ONE | 1, 0x3fff), (0x4000000000000000, 0x3fff)):
            self.assertFalse(admitted(*row, 0x27f), row)

    def test_other_precision_controls_are_refused(self):
        self.assertFalse(admitted(ONE, 0x3fff, 0x37f))


if __name__ == "__main__":
    unittest.main()

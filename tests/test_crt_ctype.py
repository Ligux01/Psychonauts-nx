"""Measured VC90 ctype tables: shape, generated-header identity and fail-closed inputs."""
import json
from pathlib import Path
import re
import unittest

from tools.contracts.crt_ctype_contract import NAMES, result

ROOT = Path(__file__).resolve().parents[1]


class CrtCtype(unittest.TestCase):
    def test_manifest_covers_every_defined_input(self):
        functions = json.loads((ROOT / "manifests/windows/crt_ctype_windows_reference.json").read_text())["functions"]
        self.assertEqual(tuple(functions), NAMES)
        self.assertTrue(all(len(text) == 257 * 8 for text in functions.values()))

    def test_header_matches_manifest(self):
        text = (ROOT / "runtime/guest/crt_ctype_table.h").read_text()
        words = re.findall(r"0x([0-9a-f]{8})u", text)
        self.assertEqual(len(words), len(NAMES) * 257)
        functions = json.loads((ROOT / "manifests/windows/crt_ctype_windows_reference.json").read_text())["functions"]
        self.assertEqual("".join(words), "".join(functions[name] for name in NAMES))

    def test_measured_c_locale_values(self):
        self.assertEqual(result("isalpha", 65), 1)
        self.assertEqual(result("isalpha", 97), 2)
        self.assertEqual(result("isalpha", 0xe9), 0)
        self.assertEqual(result("toupper", 97), 65)
        self.assertEqual(result("toupper", 0xffffffff), 0xffffffff)

    def test_undefined_inputs_fail_closed(self):
        for value in (256, 0x80000000, 0xfffffffe):
            self.assertIsNone(result("isalpha", value))


if __name__ == "__main__":
    unittest.main()

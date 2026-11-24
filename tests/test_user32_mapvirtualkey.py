"""MapVirtualKeyExA table: the generated header matches the Windows measurement."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "manifests/windows/user32_mapvirtualkey_us_reference.json"


class MapVirtualKeyTable(unittest.TestCase):
    def test_header_is_generated_from_the_measurement(self):
        done = subprocess.run([sys.executable, str(ROOT / "tools/windows/build_mapvirtualkey_table.py"), "--check"])
        self.assertEqual(done.returncode, 0)

    def test_measurement_shape_the_runtime_relies_on(self):
        reference = json.loads(REFERENCE.read_text())
        self.assertEqual(reference["layout"], "0x04090409")
        for map_type in "0123":
            row = reference["map_types"][map_type]
            self.assertEqual(len(row["codes_0_to_255"]), 256)
            # The runtime answers 0 for codes 256 to 511.
            self.assertFalse([code for code in row["other_nonzero"] if int(code, 16) < 512])
        scan_to_key = reference["map_types"]["1"]["codes_0_to_255"]
        self.assertEqual((scan_to_key[0x1E], scan_to_key[0x39], scan_to_key[0x01]), (0x41, 0x20, 0x1B))


if __name__ == "__main__":
    unittest.main()

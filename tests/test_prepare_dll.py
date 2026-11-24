"""tools/pipeline/prepare_dll.py: the game's audio DLLs at a chosen guest base (roadmap M6 step 1)."""
import json
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GAME = ROOT / "game"


@unittest.skipUnless((GAME / "isactwin.dll").exists(), "needs the game's DLLs")
class PrepareDll(unittest.TestCase):
    def test_relocated_words_move_by_the_delta_and_nothing_else(self):
        from tools.pipeline.prepare_dll import relocate
        import pefile
        data = (GAME / "isactwin.dll").read_bytes()
        out, sites = relocate(data, 0x30000000)
        self.assertEqual(sites, 4386)
        pe = pefile.PE(data=out, fast_load=True)
        self.assertEqual(pe.OPTIONAL_HEADER.ImageBase, 0x30000000)
        changed = sum(1 for a, b in zip(data, out) if a != b)
        self.assertGreater(changed, 0)
        self.assertLessEqual(changed, 4 * sites + 4)
        # Relocating back gives the original bytes.
        back, _ = relocate(out, 0x10000000)
        self.assertEqual(back, data)

    def test_prepared_container_maps_through_the_upstream_parser(self):
        from tools.pipeline.prepare_dll import prepare_dll
        (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as folder:
            metadata = prepare_dll(GAME / "AudioDrv.dll", 0x30100000, Path(folder) / "AudioDrv.xbe")
            self.assertTrue(metadata["verified_by_upstream_parser"])
            self.assertEqual(metadata["image_base"], 0x30100000)
            self.assertEqual(json.loads((Path(folder) / "AudioDrv.json").read_text())["relocated_words"], 2634)

    def test_refusals(self):
        from tools.pipeline.prepare_dll import DllError, relocate
        data = (GAME / "isactwin.dll").read_bytes()
        with self.assertRaises(DllError):
            relocate(data, 0x30001000)  # not 64 KiB aligned
        with self.assertRaises(DllError):
            relocate((GAME / "Psychonauts.exe").read_bytes(), 0x30000000)  # not a DLL


if __name__ == "__main__":
    unittest.main()

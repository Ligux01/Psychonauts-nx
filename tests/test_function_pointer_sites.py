"""Static proof for runtime-checked guest function-pointer CALL sites."""
from pathlib import Path
import unittest

from tools.pipeline.indirect_targets import verify_function_pointer_sites as verify

ROOT = Path(__file__).resolve().parents[1]
OWNERS = [dict(address=0x6b0e10, size=0x90), dict(address=0x6bc120, size=134)]


@unittest.skipUnless((ROOT / "game/Psychonauts.exe").exists(), "requires the original executable")
class FunctionPointerSites(unittest.TestCase):
    def test_reached_memory_and_absolute_shapes(self):
        proof = verify([0x6b0e63, 0x6bc132], OWNERS)
        self.assertEqual(proof[0x6b0e63]["register"], "ebp")
        self.assertEqual(proof[0x6b0e63]["disp"], 12)
        self.assertIsNone(proof[0x6bc132]["register"])
        self.assertEqual(proof[0x6bc132]["disp"], 0x795dd8)

    def test_non_call_and_ownerless_sites_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "not a CALL"):
            verify([0x6b0e10], OWNERS)
        with self.assertRaisesRegex(ValueError, "owner"):
            verify([0x401000], OWNERS)
        with self.assertRaisesRegex(ValueError, "owner"):
            verify([0x6b0e63], OWNERS + OWNERS)

    def test_budget_and_duplicates_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "budget"):
            verify([0x6b0e63] * 2, OWNERS)
        with self.assertRaisesRegex(ValueError, "budget"):
            verify(list(range(0x401000, 0x401000 + 257)), OWNERS)


if __name__ == "__main__":
    unittest.main()

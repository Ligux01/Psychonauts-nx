"""The manifest byte ceiling widens only for the expanded startup profile."""
from pathlib import Path
import unittest
from unittest import mock

from tools.pipeline import function_manifest as M

ROOT = Path(__file__).resolve().parents[1]
MiB = 1024 * 1024


class ManifestSizeLimit(unittest.TestCase):
    def setUp(self):
        self.path = ROOT / "build/test-manifest-size-limit.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.addCleanup(self.path.unlink, missing_ok=True)

    def load(self, size, expanded):
        self.path.write_bytes(b" " * size)
        contract = dict(M.CONTRACTS.get("crt-cpp-auto-v1", {}))
        contract.pop("expanded_startup", None)
        if expanded:
            contract["expanded_startup"] = True
        with mock.patch.dict(M.CONTRACTS, {"crt-cpp-auto-v1": contract}):
            M.load(self.path)

    def test_default_ceiling_unchanged(self):
        with self.assertRaisesRegex(M.ManifestError, "Malformed"):
            self.load(2 * MiB, False)
        with self.assertRaisesRegex(M.ManifestError, "size limit"):
            self.load(2 * MiB + 1, False)

    def test_expanded_ceiling(self):
        with self.assertRaisesRegex(M.ManifestError, "Malformed"):
            self.load(8 * MiB, True)
        with self.assertRaisesRegex(M.ManifestError, "size limit"):
            self.load(8 * MiB + 1, True)


if __name__ == "__main__":
    unittest.main()

"""Synthetic-only tests: no proprietary executable or asset is opened."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tools.pipeline import inspect_pe
from tests.pe_fixtures import make_pe

ROOT = Path(__file__).resolve().parents[1]


def changed(data, offset, fmt, *values):
    result = bytearray(data)
    struct.pack_into("<" + fmt, result, offset, *values)
    return bytes(result)


class InspectionTests(unittest.TestCase):
    def test_pe32_metadata_and_hashes(self):
        data = make_pe()
        report = inspect_pe.inspect_bytes(data)
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(report["hashes"], {
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
        self.assertEqual(report["size_bytes"], len(data))
        p = report["pe"]
        self.assertEqual((p["architecture"], p["format"], p["pointer_bits"]), ("x86", "PE32", 32))
        self.assertEqual(p["image_base"], 0x400000)
        self.assertEqual(p["entry_point_rva"], 0x1000)
        self.assertEqual(p["entry_point_va"], 0x401000)
        section = p["sections"][0]
        self.assertEqual((section["name"], section["rva"], section["va"]), (".text", 0x1000, 0x401000))
        self.assertEqual((section["virtual_size"], section["raw_size"], section["raw_offset"]), (512, 512, 512))
        self.assertEqual(section["permissions"], {
            "read": True, "write": False, "execute": True, "discardable": False,
        })

    def test_pe64_full_width_addresses(self):
        report = inspect_pe.inspect_bytes(make_pe(bits=64))
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(report["pe"]["architecture"], "x64")
        self.assertEqual(report["pe"]["entry_point_va"], 0x140001000)
        self.assertEqual(report["imports"][0]["functions"][0]["iat_va"], 0x1400020A0)
        self.assertEqual(report["relocations"]["type_counts"], {"10": 1, "0": 1})

    def test_other_and_unknown_architectures(self):
        for machine, name in ((0xAA64, "ARM64"), (0xA641, "ARM64EC"), (0xFFFF, "unknown")):
            with self.subTest(machine=machine):
                report = inspect_pe.inspect_bytes(make_pe(bits=64, machine=machine))
                self.assertEqual(report["pe"]["architecture"], name)
                self.assertNotEqual(report["compatibility"]["status"], "verified_match")

    def test_import_names_and_ordinals(self):
        report = inspect_pe.inspect_bytes(make_pe())
        dll = report["imports"][0]
        self.assertEqual(dll["dll"], "fixture.dll")
        self.assertEqual(dll["functions"][0], {
            "name": "FixtureImport", "ordinal": None, "hint": 0, "iat_va": 0x4020A0,
        })
        self.assertEqual(dll["functions"][1]["ordinal"], 7)
        self.assertIsNone(dll["functions"][1]["name"])

    def test_delay_imports(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                report = inspect_pe.inspect_bytes(make_pe(bits))
                self.assertEqual(report["delay_imports"][0]["dll"], "delayed.dll")
                self.assertEqual(report["delay_imports"][0]["functions"][0]["name"], "DelayedImport")
                self.assertEqual(report["delay_imports"][0]["functions"][1]["ordinal"], 7)

    def test_legacy_va_delay_imports(self):
        data = bytearray(make_pe())
        struct.pack_into("<8I", data, 0x600,
                         0, 0x402240, 0x402250, 0x4022A0, 0x402280, 0, 0, 0)
        struct.pack_into("<I", data, 0x680, 0x4022C0)
        struct.pack_into("<I", data, 0x6A0, 0x4022C0)
        report = inspect_pe.inspect_bytes(bytes(data))
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(report["delay_imports"][0]["functions"][0]["name"], "DelayedImport")

    def test_parser_warnings_are_sanitized_and_block_compatibility(self):
        with mock.patch.object(inspect_pe.pefile.PE, "get_warnings",
                               return_value=["private-content"]):
            report = inspect_pe.inspect_bytes(make_pe())
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["compatibility"]["status"], "unverified")
        self.assertNotIn("private-content", json.dumps(report))
        self.assertIn("1 format warning", report["warnings"][0])

    def test_relocation_inspection_limit(self):
        with mock.patch.object(inspect_pe, "MAX_RELOCATIONS", 1):
            report = inspect_pe.inspect_bytes(make_pe())
        self.assertEqual(report["status"], "partial")
        self.assertTrue(any("inspection limit" in e for e in report["errors"]))

    def test_original_first_thunk_fallback(self):
        data = changed(make_pe(), 0x400, "I", 0)
        report = inspect_pe.inspect_bytes(data)
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(report["imports"][0]["functions"][0]["name"], "FixtureImport")

    def test_relocations_and_tls(self):
        report = inspect_pe.inspect_bytes(make_pe())
        self.assertEqual(report["relocations"]["entry_count"], 2)
        self.assertEqual(report["relocations"]["blocks"], [
            {"page_rva": 0x1000, "size": 12, "type_counts": {"3": 1, "0": 1}},
        ])
        self.assertFalse(report["relocations"]["stripped"])
        self.assertTrue(report["tls"]["present"])
        self.assertEqual(report["tls"]["callbacks_va"], 0x402360)

    def test_absent_directories_and_stripped_relocations(self):
        data = make_pe(imports=False, delay=False, relocations=False, tls=False)
        data = changed(data, 0x96, "H", 0x103)
        report = inspect_pe.inspect_bytes(data)
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(report["imports"], [])
        self.assertEqual(report["delay_imports"], [])
        self.assertFalse(report["tls"]["present"])
        self.assertFalse(report["relocations"]["present"])
        self.assertTrue(report["relocations"]["stripped"])

    def test_mismatch_never_claims_compatibility(self):
        report = inspect_pe.inspect_bytes(make_pe())
        self.assertEqual(report["compatibility"]["status"], "mismatch")
        self.assertFalse(report["compatibility"]["sha1_matches"])
        self.assertEqual(report["compatibility"]["expected"]["sha1"], inspect_pe.EXPECTED_SHA1)

    def test_match_decision_with_mocked_digest_only(self):
        # A synthetic fixture cannot genuinely have the proprietary digest.
        digest = mock.Mock()
        digest.hexdigest.return_value = inspect_pe.EXPECTED_SHA1
        with mock.patch.object(inspect_pe.hashlib, "sha1", return_value=digest):
            report = inspect_pe.inspect_bytes(make_pe())
        self.assertEqual(report["compatibility"]["status"], "verified_match")
        self.assertIn("not port/runtime compatibility", report["compatibility"]["scope"])

    def test_invalid_input_cannot_be_compatible_even_with_mocked_digest(self):
        digest = mock.Mock()
        digest.hexdigest.return_value = inspect_pe.EXPECTED_SHA1
        with mock.patch.object(inspect_pe.hashlib, "sha1", return_value=digest):
            report = inspect_pe.inspect_bytes(b"not a PE")
        self.assertEqual(report["status"], "error")
        self.assertEqual(report["compatibility"]["status"], "unverified")

    def test_truncated_files(self):
        data = make_pe()
        for length in (0, 1, 2, 63, 64, 127, 128, 150, 200, 300, 500, 512, 1024, len(data)-1):
            with self.subTest(length=length):
                report = inspect_pe.inspect_bytes(data[:length])
                self.assertNotEqual(report["status"], "ok")
                self.assertEqual(report["compatibility"]["status"], "unverified")
                self.assertTrue(report["errors"])

    def test_bad_signatures_and_header_offsets(self):
        data = make_pe()
        for payload in (b"private-do-not-print", b"ZZ" + data[2:],
                        changed(data, 0x3C, "I", 0xFFFFFFFF),
                        changed(data, 0x80, "I", 0)):
            with self.subTest(length=len(payload)):
                report = inspect_pe.inspect_bytes(payload)
                self.assertEqual(report["status"], "error")
                self.assertNotIn("private-do-not-print", json.dumps(report))

    def test_section_count_bounds(self):
        for count in (0, 4, 97, 65535):
            with self.subTest(count=count):
                report = inspect_pe.inspect_bytes(changed(make_pe(), 0x86, "H", count))
                self.assertEqual(report["status"], "error")

    def test_invalid_optional_header(self):
        for offset, fmt, value in ((0x98, "H", 0), (0x94, "H", 10), (0xF4, "I", 17)):
            with self.subTest(offset=offset):
                self.assertEqual(inspect_pe.inspect_bytes(changed(make_pe(), offset, fmt, value))["status"], "error")

    def test_section_outside_file_or_image_and_overlap(self):
        # First section header begins at 0x178 in PE32.
        for offset, value in ((0x178 + 20, 0xFFFF00), (0x178 + 12, 0xFFFF0000),
                              (0x178 + 40 + 12, 0x1000), (0x178 + 40 + 20, 0x200)):
            with self.subTest(offset=offset):
                self.assertEqual(inspect_pe.inspect_bytes(changed(make_pe(), offset, "I", value))["status"], "error")

    def test_entry_outside_image(self):
        report = inspect_pe.inspect_bytes(changed(make_pe(), 0xA8, "I", 0x4000))
        self.assertEqual(report["status"], "error")

    def test_directory_outside_file_backing(self):
        report = inspect_pe.inspect_bytes(changed(make_pe(), 0x100, "II", 0x900000, 40))
        self.assertEqual(report["status"], "partial")
        self.assertTrue(any("imports:" in e for e in report["errors"]))

    def test_inconsistent_directory_pair(self):
        report = inspect_pe.inspect_bytes(changed(make_pe(), 0x100, "II", 0, 40))
        self.assertEqual(report["status"], "partial")

    def test_import_descriptor_without_terminator(self):
        report = inspect_pe.inspect_bytes(changed(make_pe(), 0x104, "I", 20))
        self.assertEqual(report["status"], "partial")
        self.assertTrue(any("terminator" in e for e in report["errors"]))

    def test_import_name_or_thunk_outside_file(self):
        for offset in (0x40C, 0x400):
            with self.subTest(offset=offset):
                report = inspect_pe.inspect_bytes(changed(make_pe(), offset, "I", 0x900000))
                self.assertEqual(report["status"], "partial")

    def test_unterminated_import_name(self):
        data = bytearray(make_pe())
        data[0x440:0xC00] = b"A" * (0xC00 - 0x440)
        report = inspect_pe.inspect_bytes(bytes(data))
        self.assertNotEqual(report["status"], "ok")

    def test_invalid_relocation_blocks(self):
        for size in (0, 7, 9, 100):
            with self.subTest(size=size):
                report = inspect_pe.inspect_bytes(changed(make_pe(), 0xC04, "I", size))
                self.assertEqual(report["status"], "partial")
                self.assertEqual(report["compatibility"]["status"], "unverified")

    def test_truncated_tls_directory(self):
        report = inspect_pe.inspect_bytes(changed(make_pe(), 0x98 + 96 + 9 * 8 + 4, "I", 8))
        self.assertEqual(report["status"], "partial")

    def test_missing_dependency(self):
        with mock.patch.object(inspect_pe, "pefile", None):
            report = inspect_pe.inspect_bytes(make_pe())
        self.assertEqual(report["status"], "error")
        self.assertIn("Missing dependency", report["errors"][0])

    def test_parser_exception_cannot_leak_raw_content(self):
        with mock.patch.object(inspect_pe.pefile, "PE", side_effect=ValueError("private-content")):
            report = inspect_pe.inspect_bytes(make_pe())
        self.assertNotIn("private-content", json.dumps(report))
        self.assertEqual(report["status"], "error")

    def test_bounded_random_mutations_do_not_crash(self):
        rng = random.Random(20261018)
        for _ in range(100):
            data = bytearray(make_pe())
            for _ in range(8):
                data[rng.randrange(512)] = rng.randrange(256)
            report = inspect_pe.inspect_bytes(bytes(data))
            self.assertIn(report["status"], ("ok", "partial", "error"))
            json.dumps(report)


class FileAndCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "synthetic.exe"
        self.path.write_bytes(make_pe())

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "tools/pipeline/inspect_pe.py"), *map(str, args)],
            capture_output=True, text=True, timeout=15,
        )

    def test_read_only_input_and_no_output_files(self):
        before = self.path.read_bytes()
        metadata = self.path.stat()
        report = inspect_pe.inspect_file(self.path)
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.path.stat().st_mtime_ns, metadata.st_mtime_ns)
        self.assertEqual(list(Path(self.temp.name).iterdir()), [self.path])

    def test_only_read_mode_is_used(self):
        original = Path.open
        modes = []

        def observed(path, mode="r", *args, **kwargs):
            modes.append(mode)
            return original(path, mode, *args, **kwargs)

        with mock.patch.object(Path, "open", observed):
            inspect_pe.inspect_file(self.path)
        self.assertEqual(modes, ["rb"])

    def test_missing_and_directory_inputs(self):
        for path in (self.path.with_name("missing.exe"), Path(self.temp.name)):
            report = inspect_pe.inspect_file(path)
            self.assertEqual(report["status"], "error")
            self.assertIsNone(report["hashes"])
            self.assertEqual(report["compatibility"]["status"], "unverified")

    def test_size_limit_without_large_fixture(self):
        with mock.patch.object(inspect_pe, "MAX_FILE_SIZE", 1):
            report = inspect_pe.inspect_file(self.path)
        self.assertEqual(report["status"], "error")

    def test_json_cli(self):
        result = self.run_cli(self.path, "--json")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["compatibility"]["status"], "mismatch")
        self.assertEqual(result.stderr, "")

    def test_human_cli(self):
        result = self.run_cli(self.path)
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in ("Architecture: x86", "SHA1:", "SHA256:", "fixture.dll", "ordinal #7",
                     "Base relocations:", "Entry point:", "Decomp identity: mismatch"):
            self.assertIn(text, result.stdout)

    def test_require_compatible_cli(self):
        result = self.run_cli(self.path, "--json", "--require-compatible")
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout)["compatibility"]["status"], "mismatch")

    def test_missing_and_malformed_cli(self):
        self.path.write_bytes(b"MZprivate-content")
        for path in (self.path, self.path.with_name("missing.exe")):
            result = self.run_cli(path, "--json")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["status"], "error")
            self.assertNotIn("private-content", result.stdout)
            self.assertNotIn("Traceback", result.stderr)

    def test_human_escapes_untrusted_metadata(self):
        report = inspect_pe.inspect_bytes(make_pe())
        report["imports"][0]["dll"] = "bad\n\x1b[31m.dll"
        text = inspect_pe.format_human(report)
        self.assertIn('bad\\n\\u001b[31m.dll', text)
        self.assertNotIn("\x1b", text)

    def test_usage_error(self):
        self.assertEqual(self.run_cli().returncode, 2)


if __name__ == "__main__":
    unittest.main()

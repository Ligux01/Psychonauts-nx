#!/usr/bin/env python3
"""Read-only PE metadata inspection. Never maps or executes input code."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import stat
import struct
import sys

try:
    import pefile
except ImportError:
    pefile = None

EXPECTED_SHA1 = "21e9b89c80347c8360a8ce4b17ce45e7cd1d4a07"
REFERENCE = {
    "path": "references/psychonauts-decomp/README.md",
    "revision": "6959341ed94edeb17d77ad39c3b59ae5dd8f5011",
    "sha1": EXPECTED_SHA1,
}
MAX_FILE_SIZE = 512 * 1024 * 1024
MAX_IMPORTS = 65536
MAX_RELOCATIONS = 1_000_000
MACHINES = {
    0x014C: "x86", 0x8664: "x64", 0x01C0: "ARM", 0x01C2: "Thumb",
    0x01C4: "ARM Thumb-2", 0xAA64: "ARM64", 0xA641: "ARM64EC",
    0xA64E: "ARM64X", 0x0200: "Itanium", 0x5032: "RISC-V 32",
    0x5064: "RISC-V 64", 0x6264: "LoongArch 64",
}
DIRECTORIES = {1: "imports", 5: "base_relocations", 9: "tls", 13: "delay_imports"}


class InspectionError(Exception):
    """An expected input/format failure with a metadata-only diagnostic."""


def _base_report(path: str) -> dict:
    return {
        "schema_version": 1, "path": str(path), "status": "error",
        "size_bytes": None, "hashes": None, "pe": None,
        "imports": [], "delay_imports": [], "relocations": None, "tls": None,
        "errors": [], "warnings": [],
        "compatibility": {
            "status": "unverified", "sha1_matches": None,
            "expected": dict(REFERENCE),
            "scope": "Executable identity for the pinned decomp mappings only; not port/runtime compatibility.",
        },
    }


def _name(value: bytes | None) -> str | None:
    # Names are metadata. No resource extraction, byte dumps or parser exception text.
    return value.decode("ascii", errors="backslashreplace") if value is not None else None


def _raw_offset(pe, rva: int, size: int, file_size: int) -> int:
    """Require a uniquely mapped, file-backed range, never virtual zero-fill."""
    if rva < 0 or size <= 0 or rva + size > 0x100000000:
        raise InspectionError("Invalid or overflowing RVA range.")
    candidates = []
    if rva < pe.OPTIONAL_HEADER.SizeOfHeaders and rva + size <= pe.OPTIONAL_HEADER.SizeOfHeaders:
        candidates.append(rva)
    for section in pe.sections:
        delta = rva - section.VirtualAddress
        if delta >= 0 and delta + size <= section.SizeOfRawData:
            candidates.append(section.PointerToRawData + delta)
    if len(candidates) != 1 or candidates[0] + size > file_size:
        raise InspectionError("RVA range is ambiguous, unmapped or truncated.")
    return candidates[0]


def _string(pe, data: bytes, rva: int) -> None:
    """Validate a bounded import name without exposing its bytes on error."""
    start = _raw_offset(pe, rva, 1, len(data))
    stop = data.find(b"\0", start, min(start + 4096, len(data)))
    if stop < 0:
        raise InspectionError("Import name is unterminated or exceeds the inspection limit.")
    _raw_offset(pe, rva, stop - start + 1, len(data))


def _check_import_table(pe, data: bytes, rva: int, iat: int, width: int, legacy_va: bool = False) -> int:
    for index in range(MAX_IMPORTS):
        offset = _raw_offset(pe, rva + index * width, width, len(data))
        value = int.from_bytes(data[offset:offset + width], "little")
        if value == 0:
            _raw_offset(pe, iat, (index + 1) * width, len(data))
            return index
        if not value & (1 << (width * 8 - 1)):
            if legacy_va:
                value -= pe.OPTIONAL_HEADER.ImageBase
            _raw_offset(pe, value, 2, len(data))  # hint
            _string(pe, data, value + 2)
    raise InspectionError("Import count exceeds the inspection limit.")


def _check_import_directory(pe, data: bytes, offset: int, size: int, delayed: bool) -> list[int]:
    descriptor_size = 32 if delayed else 20
    counts = []
    width = 8 if pe.OPTIONAL_HEADER.Magic == 0x20B else 4
    for pos in range(offset, offset + size - descriptor_size + 1, descriptor_size):
        values = struct.unpack_from("<8I" if delayed else "<5I", data, pos)
        if not any(values):
            return counts
        legacy_va = False
        if delayed:
            attrs, name, _, iat, ilt, _, _, _ = values
            if attrs not in (0, 1):
                raise InspectionError("Unsupported delay import attributes.")
            if attrs == 0:  # Legacy delay descriptors contain VAs rather than RVAs.
                if width != 4 or pe.FILE_HEADER.Machine != 0x14C:
                    raise InspectionError("Legacy VA-based delay imports require an x86 PE32 image.")
                legacy_va = True
                base = pe.OPTIONAL_HEADER.ImageBase
                name, iat, ilt = (v - base if v else 0 for v in (name, iat, ilt))
        else:
            ilt, _, _, name, iat = values
        if not name or not iat:
            raise InspectionError("Import descriptor has no DLL name or IAT.")
        _string(pe, data, name)
        counts.append(_check_import_table(pe, data, ilt or iat, iat, width, legacy_va))
        if len(counts) > 4096 or sum(counts) > MAX_IMPORTS:
            raise InspectionError("Import count exceeds the inspection limit.")
    raise InspectionError("Import descriptor table has no terminator within its declared size.")


def _validate_headers(pe, data: bytes) -> None:
    header = pe.FILE_HEADER
    optional = pe.OPTIONAL_HEADER
    minimum = {0x10B: 96, 0x20B: 112}.get(optional.Magic)
    if minimum is None:
        raise InspectionError("Unsupported optional header (expected PE32 or PE32+).")
    count = header.NumberOfSections
    if not 1 <= count <= 96 or len(pe.sections) != count:
        raise InspectionError("Invalid, unsupported or truncated section table.")
    if (header.SizeOfOptionalHeader < minimum
            or optional.NumberOfRvaAndSizes > 16
            or minimum + 8 * optional.NumberOfRvaAndSizes > header.SizeOfOptionalHeader):
        raise InspectionError("Invalid or truncated optional-header data directories.")
    table_end = pe.DOS_HEADER.e_lfanew + 24 + header.SizeOfOptionalHeader + count * 40
    if table_end > len(data) or not table_end <= optional.SizeOfHeaders <= len(data):
        raise InspectionError("Truncated or inconsistent PE headers.")
    if optional.SizeOfImage < optional.SizeOfHeaders:
        raise InspectionError("Image size is smaller than its headers.")
    if optional.AddressOfEntryPoint and optional.AddressOfEntryPoint >= optional.SizeOfImage:
        raise InspectionError("Entry point lies outside the declared image.")
    virtual_ranges, raw_ranges = [], []
    for section in pe.sections:
        va, vs = section.VirtualAddress, max(section.Misc_VirtualSize, section.SizeOfRawData)
        start, size = section.PointerToRawData, section.SizeOfRawData
        if va + vs > optional.SizeOfImage or va + vs > 0x100000000:
            raise InspectionError("Section lies outside the declared image.")
        if size and (start < optional.SizeOfHeaders or start + size > len(data)):
            raise InspectionError("Section raw data overlaps headers or is truncated.")
        if vs:
            virtual_ranges.append((va, va + vs))
        if size:
            raw_ranges.append((start, start + size))
    for ranges in (virtual_ranges, raw_ranges):
        ordered = sorted(ranges)
        if any(a[1] > b[0] for a, b in zip(ordered, ordered[1:])):
            raise InspectionError("Overlapping sections are not supported by this inspector.")


def _imports(entries) -> list[dict]:
    return [
        {
            "dll": _name(entry.dll),
            "functions": [
                {
                    "name": None if imp.import_by_ordinal else _name(imp.name),
                    "ordinal": imp.ordinal if imp.import_by_ordinal else None,
                    "hint": None if imp.import_by_ordinal else imp.hint,
                    "iat_va": imp.address,
                }
                for imp in entry.imports
            ],
        }
        for entry in entries
    ]


def inspect_bytes(data: bytes, path: str = "<memory>") -> dict:
    """Inspect one immutable byte snapshot; all parse failures are diagnostics."""
    report = _base_report(path)
    report["size_bytes"] = len(data)
    report["hashes"] = {"sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest()}
    report["compatibility"]["sha1_matches"] = report["hashes"]["sha1"] == EXPECTED_SHA1
    if pefile is None:
        report["errors"].append("Missing dependency: install requirements.txt in an isolated environment.")
        return report
    pe = None
    try:
        if len(data) > MAX_FILE_SIZE:
            raise InspectionError("File exceeds the 512 MiB inspection limit.")
        pe = pefile.PE(data=data, fast_load=True)
        _validate_headers(pe, data)
        opt, coff = pe.OPTIONAL_HEADER, pe.FILE_HEADER
        report["pe"] = {
            "architecture": MACHINES.get(coff.Machine, "unknown"),
            "machine": coff.Machine, "format": "PE32+" if opt.Magic == 0x20B else "PE32",
            "pointer_bits": 64 if opt.Magic == 0x20B else 32,
            "image_base": opt.ImageBase, "image_size": opt.SizeOfImage,
            "entry_point_rva": opt.AddressOfEntryPoint,
            "entry_point_va": opt.ImageBase + opt.AddressOfEntryPoint if opt.AddressOfEntryPoint else None,
            "characteristics": coff.Characteristics, "is_dll": bool(coff.Characteristics & 0x2000),
            "sections": [
                {
                    "name": _name(s.Name.rstrip(b"\0")), "rva": s.VirtualAddress,
                    "va": opt.ImageBase + s.VirtualAddress, "virtual_size": s.Misc_VirtualSize,
                    "raw_size": s.SizeOfRawData, "raw_offset": s.PointerToRawData,
                    "characteristics": s.Characteristics,
                    "permissions": {
                        "read": bool(s.Characteristics & 0x40000000),
                        "write": bool(s.Characteristics & 0x80000000),
                        "execute": bool(s.Characteristics & 0x20000000),
                        "discardable": bool(s.Characteristics & 0x02000000),
                    },
                }
                for s in pe.sections
            ],
            "directories": {},
        }
        for index, name in DIRECTORIES.items():
            d = opt.DATA_DIRECTORY[index] if index < len(opt.DATA_DIRECTORY) else None
            rva, size = (d.VirtualAddress, d.Size) if d else (0, 0)
            report["pe"]["directories"][name] = {"rva": rva, "size": size, "present": bool(rva or size)}
            if not (rva or size):
                if index == 5:
                    report["relocations"] = {
                        "present": False, "stripped": bool(coff.Characteristics & 1),
                        "blocks": [], "entry_count": 0, "type_counts": {},
                    }
                if index == 9:
                    report["tls"] = {"present": False}
                continue
            try:
                if not rva or not size:
                    raise InspectionError("Directory has an inconsistent RVA/size pair.")
                offset = _raw_offset(pe, rva, size, len(data))
                counts = None
                if index in (1, 13):
                    counts = _check_import_directory(pe, data, offset, size, index == 13)
                if index == 5:
                    if size > MAX_RELOCATIONS * 2:
                        raise InspectionError("Base-relocation directory exceeds the inspection limit.")
                    pos = offset
                    while pos < offset + size:
                        if pos + 8 > offset + size:
                            raise InspectionError("Truncated base-relocation block header.")
                        page, block_size = struct.unpack_from("<II", data, pos)
                        if block_size < 8 or block_size % 2 or pos + block_size > offset + size:
                            raise InspectionError("Invalid base-relocation block size.")
                        if page >= opt.SizeOfImage:
                            raise InspectionError("Base-relocation page lies outside the image.")
                        pos += block_size
                if index == 9 and size < (40 if opt.Magic == 0x20B else 24):
                    raise InspectionError("Truncated TLS directory.")
                pe.parse_data_directories(directories=[index])
                if index in (1, 13):
                    attr = "DIRECTORY_ENTRY_DELAY_IMPORT" if index == 13 else "DIRECTORY_ENTRY_IMPORT"
                    entries = getattr(pe, attr, [])
                    if len(entries) != len(counts) or [len(e.imports) for e in entries] != counts:
                        raise InspectionError("Parser returned incomplete import metadata.")
                    report[name] = _imports(entries)
                elif index == 5:
                    blocks, types = [], {}
                    for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []):
                        block_types = {}
                        for entry in block.entries:
                            key = str(entry.type)
                            types[key] = types.get(key, 0) + 1
                            block_types[key] = block_types.get(key, 0) + 1
                            if entry.type != 0 and entry.rva >= opt.SizeOfImage:
                                raise InspectionError("Base-relocation target lies outside the image.")
                        blocks.append({"page_rva": block.struct.VirtualAddress,
                                       "size": block.struct.SizeOfBlock, "type_counts": block_types})
                    if not blocks:
                        raise InspectionError("Parser returned no base-relocation blocks.")
                    report["relocations"] = {
                        "present": True, "stripped": bool(coff.Characteristics & 1),
                        "blocks": blocks, "entry_count": sum(types.values()), "type_counts": types,
                    }
                elif index == 9:
                    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
                    if tls is None:
                        raise InspectionError("Parser returned no TLS metadata.")
                    report["tls"] = {
                        "present": True,
                        "start_raw_data_va": tls.struct.StartAddressOfRawData,
                        "end_raw_data_va": tls.struct.EndAddressOfRawData,
                        "index_va": tls.struct.AddressOfIndex,
                        "callbacks_va": tls.struct.AddressOfCallBacks,
                        "zero_fill_size": tls.struct.SizeOfZeroFill,
                    }
            except InspectionError as exc:
                report["errors"].append(name + ": " + str(exc))
        # pefile warning/exception strings can contain input bytes. Do not print them.
        warning_count = len(pe.get_warnings())
        if warning_count:
            report["warnings"].append(
                f"pefile reported {warning_count} format warning(s); metadata may be incomplete. "
                "Raw parser messages are intentionally omitted."
            )
        report["status"] = "partial" if report["errors"] or report["warnings"] else "ok"
        if report["status"] == "ok":
            report["compatibility"]["status"] = (
                "verified_match" if report["compatibility"]["sha1_matches"] else "mismatch"
            )
    except InspectionError as exc:
        report["errors"].append(str(exc))
    except Exception:
        # Boundary for parser exceptions on malformed input, including struct errors.
        report["errors"].append("PE parsing failed; input is malformed, incomplete or unsupported.")
    finally:
        if pe is not None:
            pe.close()
    return report


def inspect_file(path: Path | str) -> dict:
    """Open the input in rb mode only, rejecting non-regular/oversized files."""
    path = Path(path)
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise InspectionError("Input must be a regular file.")
        with path.open("rb") as stream:
            if path.stat().st_size > MAX_FILE_SIZE:
                raise InspectionError("File exceeds the 512 MiB inspection limit.")
            data = stream.read(MAX_FILE_SIZE + 1)
        return inspect_bytes(data, str(path))
    except (OSError, ValueError, InspectionError) as exc:
        report = _base_report(str(path))
        report["errors"].append(
            str(exc) if isinstance(exc, InspectionError)
            else "Input could not be read (missing, inaccessible or invalid path)."
        )
        return report


def format_human(report: dict) -> str:
    def hx(value):
        return "-" if value is None else f"0x{value:X}"

    def quoted(value):
        return json.dumps(value, ensure_ascii=True)

    lines = [f"PE inspection: {quoted(report['path'])}", f"Status: {report['status']}",
             f"Size: {report['size_bytes']} bytes"]
    if report["hashes"]:
        lines.extend(f"{name.upper()}: {digest}" for name, digest in report["hashes"].items())
    c = report["compatibility"]
    lines.extend([f"Decomp identity: {c['status']}", f"Expected SHA-1: {c['expected']['sha1']}",
                  f"Reference: {c['expected']['path']} @ {c['expected']['revision']}", c["scope"]])
    p = report["pe"]
    if p:
        lines.extend([
            f"Architecture: {p['architecture']} (machine {hx(p['machine'])}, {p['format']})",
            f"Image base: {hx(p['image_base'])}; image size: {hx(p['image_size'])}",
            f"Entry point: RVA {hx(p['entry_point_rva'])}; VA {hx(p['entry_point_va'])}",
            "Sections (permissions: R/W/X/D=discardable):",
        ])
        for s in p["sections"]:
            flags = "".join(letter if s["permissions"][key] else "-"
                            for key, letter in (("read", "R"), ("write", "W"),
                                                ("execute", "X"), ("discardable", "D")))
            lines.append(f"  {quoted(s['name'])}: RVA={hx(s['rva'])} VA={hx(s['va'])} "
                         f"virtual={hx(s['virtual_size'])} raw={hx(s['raw_size'])} "
                         f"offset={hx(s['raw_offset'])} {flags}")
        for kind in ("imports", "delay_imports"):
            lines.append(kind.replace("_", " ").title() + ":")
            for dll in report[kind]:
                lines.append("  " + quoted(dll["dll"]))
                for fn in dll["functions"]:
                    label = quoted(fn["name"]) if fn["name"] is not None else f"ordinal #{fn['ordinal']}"
                    lines.append(f"    {label} (IAT VA {hx(fn['iat_va'])})")
            if not report[kind]:
                lines.append("  None parsed; consult directory presence and diagnostics.")
        lines.append("Directory inventory: " + json.dumps(p["directories"], sort_keys=True))
        lines.append("Base relocations: " + json.dumps(report["relocations"], sort_keys=True))
        lines.append("TLS: " + json.dumps(report["tls"], sort_keys=True))
    lines.extend("ERROR: " + e for e in report["errors"])
    lines.extend("WARNING: " + w for w in report["warnings"])
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="Local PE file, opened read-only")
    parser.add_argument("--json", action="store_true", help="Emit JSON only to stdout")
    parser.add_argument("--require-compatible", action="store_true",
                        help="Return 3 unless the executable matches the pinned decomp identity")
    args = parser.parse_args(argv)
    report = inspect_file(args.executable)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        print(format_human(report), end="")
    if pefile is None:
        return 2
    if report["status"] != "ok":
        return 1
    if args.require_compatible and report["compatibility"]["status"] != "verified_match":
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Prepare one of the game's DLLs for analysis at a chosen guest base (roadmap M6 step 1).

Usage (repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/pipeline/prepare_dll.py game/isactwin.dll 0x30000000 build/NEW/isactwin.xbe

Every DLL the game ships is based at 0x10000000, where the port's guest heap lives, so each is
loaded elsewhere: the DLL's base relocations are applied for the new base (word by word, with
pefile only reading the tables), and the result is checked (every HIGHLOW site moved by exactly the base delta, no other byte changed).
The relocated image is then wrapped like the executable (prepare_executable.prepare_bytes) and
verified through the same upstream parser. The DLL in game/ is only read. Outputs stay under build/.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.pipeline import prepare_executable as P
from tools.validation import validate_recomp as V


class DllError(ValueError):
    pass


def relocate(data, base):
    """The DLL's file bytes as if built for `base`. Returns (bytes, number of relocated words)."""
    import pefile
    pe = pefile.PE(data=data)
    try:
        opt = pe.OPTIONAL_HEADER
        if pe.FILE_HEADER.Machine != 0x14C or opt.Magic != 0x10B or not pe.is_dll():
            raise DllError("only i386 PE32 DLLs")
        if opt.DATA_DIRECTORY[9].VirtualAddress or opt.DATA_DIRECTORY[9].Size:
            raise DllError("TLS is not implemented")
        if base & 0xffff or base + opt.SizeOfImage > 0x100000000:
            raise DllError("base must be 64 KiB aligned and the image must fit in 32 bits")
        delta = (base - opt.ImageBase) & 0xffffffff
        sites = []
        for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []):
            for entry in block.entries:
                if entry.type == 0:
                    continue
                if entry.type != 3:
                    raise DllError("relocation type %d is not implemented" % entry.type)
                sites.append(entry.rva)
        image_base_offset = opt.get_file_offset() + 28
        offsets = [pe.get_offset_from_rva(rva) for rva in sites]
    finally:
        pe.close()
    # Applied here, word by word (pefile's write() also rewrites the import structures it parsed).
    patched = bytearray(data)
    for offset in offsets:
        struct.pack_into("<I", patched, offset, (struct.unpack_from("<I", data, offset)[0] + delta) & 0xffffffff)
    struct.pack_into("<I", patched, image_base_offset, base)
    out = bytes(patched)
    # Independent check on the file bytes: only the relocated words changed, each by the delta.
    check = pefile.PE(data=data, fast_load=True)
    try:
        offsets = {check.get_offset_from_rva(rva): rva for rva in sites}
        image_base_offset = check.OPTIONAL_HEADER.get_file_offset() + 28
    finally:
        check.close()
    if len(out) != len(data):
        raise DllError("relocation changed the file size")
    for offset, rva in offsets.items():
        old, new = struct.unpack_from("<I", data, offset)[0], struct.unpack_from("<I", out, offset)[0]
        if (old + delta) & 0xffffffff != new:
            raise DllError("relocation at RVA 0x%x is not old + delta" % rva)
    changed = {i for i in range(len(data)) if data[i] != out[i]}
    allowed = {o + k for o in offsets for k in range(4)} | {image_base_offset + k for k in range(4)}
    if changed - allowed:
        raise DllError("bytes outside the relocation sites changed")
    return out, len(sites)


def prepare_dll(source, base, output):
    source, output = Path(source).resolve(), Path(output).resolve()
    if not source.is_relative_to((V.ROOT / "game").resolve()):
        raise DllError("the DLL must be one of the game's, under game/")
    if not output.is_relative_to((V.ROOT / "build").resolve()):
        raise DllError("outputs stay under build/")
    data = source.read_bytes()
    relocated, sites = relocate(data, base)
    wrapped, metadata = P.prepare_bytes(relocated)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(wrapped)
    P.verify_mapping(relocated, output, metadata)
    if source.read_bytes() != data:
        raise DllError("the DLL changed during preparation")
    metadata.update(dll=source.name, dll_sha256=hashlib.sha256(data).hexdigest(),
                    relocated_sha256=hashlib.sha256(relocated).hexdigest(), relocated_words=sites,
                    xbe_sha256=hashlib.sha256(wrapped).hexdigest(), verified_by_upstream_parser=True)
    output.with_suffix(".json").write_text(json.dumps(metadata, indent=2) + "\n")
    output.with_suffix(".dll").write_bytes(relocated)
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dll", type=Path)
    parser.add_argument("base", type=lambda text: int(text, 0))
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    metadata = prepare_dll(arguments.dll, arguments.base, arguments.output)
    print(json.dumps({k: metadata[k] for k in ("dll", "image_base", "entry_va", "relocated_words", "xbe_sha256")}))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Translate and compile the game's two sound DLLs (roadmap M6 step 2) into one object set.

Usage (repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/sound/build_dlls.py build/game-code/sound-dlls/NEW [--targets native ...]

Each DLL is discovered at its guest base (tools/pipeline/regenerate_dll.py: isactwin.dll at
0x30000000, AudioDrv.dll at 0x30100000) and translated with the DLL instruction forms
(regenerate_game.translate(..., dll=True)). Both translations are compiled together, as the
whole-game build is, into NEW/objects: one unit object set and one dispatch table, which the game
program links renamed (sound_lookup) beside the whole-game table. NEW/<dll>/ keep each DLL's
prepared image (the relocated .dll the program maps) and catalog.
"""
import argparse
import json
from pathlib import Path
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.pipeline import regenerate_dll as D
from tools.pipeline import regenerate_game as G

ROOT = Path(__file__).resolve().parents[2]
DLLS = (("isactwin", 0x30000000), ("AudioDrv", 0x30100000))


def copy_entries(path, base):
    """The C runtime's memcpy and memmove (VC8 memcpy.asm): found by their exact opening
    (push ebp / mov ebp,esp / push edi / push esi / mov esi,[ebp+0Ch] / mov ecx,[ebp+10h] /
    mov edi,[ebp+8] / mov eax,ecx / mov edx,ecx / add eax,esi / cmp edi,esi / jbe)."""
    import pefile
    pe = pefile.PE(str(path))
    text = [s for s in pe.sections if s.Characteristics & 0x20000000][0]
    data = text.get_data()
    signature = bytes.fromhex("558bec57568b750c8b4d108b7d088bc18bd103c63bfe76")
    found, at = [], data.find(signature)
    while at >= 0:
        found.append(base + text.VirtualAddress + at)
        at = data.find(signature, at + 1)
    return found


def sse2_dispatchers(path, base):
    """The C runtime's maths entries that pick an SSE2 or an x87 routine (pow, log and others), whose
    extent discovery cannot find: they share code with their neighbours. Each starts
    `cmp dword [__sse2_available], 0 / je x87 / sub esp, 8 / stmxcsr [esp+4]` and ends with the first
    `jmp rel32` that is followed by nop or int3 (the alignment before the next entry); all its jumps
    out of that range are tail jumps (regenerate_dll.discover, `declared`). Returns {address: size}."""
    import pefile
    import re
    pe = pefile.PE(str(path))
    text = [s for s in pe.sections if s.Characteristics & 0x20000000][0]
    data = text.get_data()
    start = base + text.VirtualAddress
    found = {}
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    for m in re.finditer(rb"\x83\x3d....\x00(?:\x74.|\x0f\x84....)\x83\xec\x08\x0f\xae\x5c\x24\x04", data, re.S):
        at = m.start()
        # The first ret, or the first jmp followed by alignment (nop or int3), ends it: the stack
        # forms end at their jump to the x87 routine (or before the next function's mov edi,edi),
        # the _CI forms (argument in ST(0)) at the ret
        # after they spill it and call that routine.
        for i in md.disasm(data[at:at + 128], start + at):
            end = i.address + i.size - start
            if i.mnemonic == "ret" or (i.mnemonic == "jmp" and end < len(data) and
                                       (data[end] in (0x90, 0xcc) or data[end:end + 2] == b"\x8b\xff")):
                found[start + at] = end - at
                break
    return found
PREAMBLE = ("\n_Noreturn void psychonauts_bulk_stop(uint32_t site,uint32_t target);\n"
            "void psychonauts_cpp_cpuid(uint32_t site);\n"
            "void psychonauts_timing_begin(uint32_t site);\n"
            "void psychonauts_timing_end(uint32_t site);\n"
            "void psychonauts_ldmxcsr(uint32_t value,uint32_t site);\n"
            "uint32_t psychonauts_stmxcsr(void);\n"
            "uint32_t psychonauts_sound_pushfd(uint32_t site);\n"
            "void psychonauts_sound_popfd(uint32_t flags,uint32_t site);\n"
            "void psychonauts_sound_math(uint32_t entry);\n"
            "void psychonauts_sound_memmove(uint32_t entry);\n")
# The C runtime's maths entries, answered by the runtime (runtime/guest/sound_dll_fixture.h,
# psychonauts_sound_math): their bodies are replaced by a call there. Identified by their descriptors'
# names (pow, log10, sin, exp) and their SSE2 paths' argument form; all are SSE2/x87 dispatchers
# (sse2_dispatchers below).
MATH_ENTRIES = {"AudioDrv": (0x3010A330, 0x3010A36C, 0x3010A3C0, 0x3010A400, 0x3010AC80, 0x3010ACC0),
                "isactwin": (0x30027820, 0x30027860, 0x30027970, 0x300279B0, 0x30028CB0, 0x30028CF0, 0x30029120, 0x3002915C, 0x30028BF0)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", type=Path)
    parser.add_argument("--targets", nargs="+", choices=("native", "aarch64", "switch"), default=["native"])
    parser.add_argument("--optimizations", nargs="+", choices=("O0", "O2"), default=["O0", "O2"])
    arguments = parser.parse_args()
    out = arguments.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    began = time.monotonic()
    bodies, report = [], dict(dlls={})
    for name, base in DLLS:
        folder = out / name
        if not (folder / "catalog.json").exists():
            D.discover(ROOT / "game" / (name + ".dll"), base, folder, sse2_dispatchers(ROOT / "game" / (name + ".dll"), base))
        catalog = json.loads((folder / "catalog.json").read_text())
        rows, translation = G.translate(catalog, folder, live_calls=True, dll=True)
        # An untranslated function stays out of the dispatch table, so calling it stops (fail closed).
        # The ones seen are candidates from code pointers holding `into` or far calls, which C code
        # never contains: data in the code section, reported here.
        failed = [dict(address=hex(f["address"]), reason=f.get("reason")) for f in
                  json.loads((folder / "translations.json").read_text())["functions"] if f["status"] != "translated"]
        replaced = set()
        for k, (address, symbol, _) in enumerate(rows):
            if address in MATH_ENTRIES[name]:
                rows[k] = (address, symbol, "/* %s: the C runtime's maths entry, answered by the runtime */\n"
                           "void %s(void) { psychonauts_sound_math(0x%08Xu); }\n" % (symbol, symbol, address))
                replaced.add(address)
        if replaced != set(MATH_ENTRIES[name]):
            raise SystemExit("%s: maths entries not found: %s" % (name, sorted(set(MATH_ENTRIES[name]) - replaced)))
        # memcpy/memmove: discovery rejects them (their tables), so their bodies are added here,
        # replacing the stop stubs translate() made for them as missing call targets.
        copies = copy_entries(ROOT / "game" / (name + ".dll"), base)
        rows = [row for row in rows if row[0] not in copies]
        rows += [(address, "sub_%08X" % address, "/* sub_%08X: the C runtime's memcpy/memmove, answered by the runtime */\n"
                  "void sub_%08X(void) { psychonauts_sound_memmove(0x%08Xu); }\n" % (address, address, address)) for address in copies]
        bodies += rows
        report["dlls"][name] = dict(base=hex(base), functions=len(catalog["functions"]),
                                    translated=translation["translated"], guards=translation["guards"], untranslated=failed)
    if len({address for address, _, _ in bodies}) != len(bodies):
        raise SystemExit("two DLLs define the same address")
    from tools.validation import validate_sh2_calls as C
    from tools.validation import validate_sh2_backend as S
    report["compilation"] = {}
    for target in arguments.targets:
        C.compile_group(bodies, S.load_backend()[1], out / "objects", "", target=target, preamble=PREAMBLE,
                        incremental=True, library=True, unit_bytes=16384,  # as regenerate_game.py --unit-bytes
                        optimizations=tuple(arguments.optimizations), keep_going=True)
        stats = json.loads((out / "objects" / ("build-cache-" + target + ".json")).read_text())
        report["compilation"][target] = {opt: len(addresses) for opt, addresses in stats["compiled_addresses"].items()}
    report["seconds"] = time.monotonic() - began
    (out / "report.json").write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()

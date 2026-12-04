"""Classify where a recorded run stopped, and list every stop the whole-game build still has.

Used by explain_stop.py (one stop, in detail) and frontier_report.py (stops by type).
"""
import json
import re
from pathlib import Path

import capstone
import pefile

from tools.replay.engine import HOW_STOP, REC_IN, REC_OUT, WHY_NAMES, Recording
from tools.validation import validate_real_function as R

ROOT = Path(__file__).resolve().parents[2]
GUEST = ROOT / "runtime/guest"
REGISTERS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
MISSING_PROVENANCE = "gap-only metadata has no anchored call/pointer/entry provenance"


class Executable:
    """The user's executable: imports, disassembly and the whole-game catalog."""

    def __init__(self, whole_game):
        self.pe = pefile.PE(data=R.verify_input())
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.end = self.base + self.pe.OPTIONAL_HEADER.SizeOfImage
        self.decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.imports = {i.address: (d.dll.decode(), i.name.decode() if i.name else "#%d" % i.ordinal)
                        for d in self.pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
        self.catalog = json.loads((Path(whole_game) / "discovery.json").read_text())
        self.proven = {row["address"]: row for row in self.catalog["functions"]}
        self.rejected = {row.get("address"): row.get("reason") for row in self.catalog["rejected"]}

    def instruction_ending_at(self, address):
        """The call that ends exactly at `address` (the call before a return address). Several
        byte counts can decode to an instruction ending there; a call is preferred, then the
        longest decode."""
        found = []
        for length in range(2, 8):
            for instruction in self.decoder.disasm(self.pe.get_data(address - length - self.base, length), address - length):
                if instruction.address + instruction.size == address and instruction.size == length:
                    found.append(instruction)
        found.sort(key=lambda i: (i.mnemonic != "call", -i.size))
        return found[0] if found else None

    def around(self, address, before=12, after=8):
        lines = []
        data = self.pe.get_data(address - before - self.base, before + after + 16)
        for instruction in self.decoder.disasm(data, address - before):
            if instruction.address > address + after:
                break
            marker = ">" if instruction.address == address else " "
            lines.append("%s %08x  %s %s" % (marker, instruction.address, instruction.mnemonic, instruction.op_str))
        return lines

    def owner(self, address):
        starts = [a for a in self.proven if a <= address < a + self.proven[a]["size"]]
        return hex(starts[0]) if starts else None


def last_crossing(folder):
    recording = Recording(Path(folder) / "recording")
    meta = recording.meta
    recording.start_of(recording.intervals - 1 if recording.complete else len(recording.offsets) - 1)
    last = []
    while True:
        try:
            record = recording.next()
        except EOFError:
            break
        if record is None:
            break
        last.append(record)
        last = last[-4:]
    recording.close()
    stop_in = next((r for r in reversed(last) if r["kind"] == REC_IN), None)
    stop_out = next((r for r in reversed(last) if r["kind"] == REC_OUT), None)
    return meta, stop_in, stop_out


def discard_recording(directory):
    """Delete the bulky part of a recording (crossing records and memory snapshots, about
    0.7 GB per run at the M3 frontier) and return the bytes freed. meta.json and the native
    program's messages stay. A recording is only needed again to diagnose a failure, and
    recording it again takes under a minute."""
    freed = 0
    for path in Path(directory).iterdir():
        if path.name in ("events.bin", "snapshots.idx") or (path.name.startswith("snapshot-") and path.suffix == ".bin"):
            freed += path.stat().st_size
            path.unlink()
    return freed


def classify(folder):
    """A dictionary describing the stop: its type, address, caller and the reason found.
    A passed check keeps this as stop.json and discards its recording; that copy is used then."""
    saved = Path(folder) / "stop.json"
    if saved.exists() and not (Path(folder) / "recording" / "events.bin").exists():
        return json.loads(saved.read_text())
    result_file = Path(folder) / "result.json"
    result = json.loads(result_file.read_text()) if result_file.exists() else {}
    if "native_error" in result:
        return dict(type="native run ended without recording a stop", check=result.get("status"),
                    native_error=result["native_error"])
    meta, stop_in, stop_out = last_crossing(folder)
    if stop_in is None:
        return dict(type="no crossing recorded", check=result.get("status"))
    if stop_out is None or stop_out["how"] != HOW_STOP:
        return dict(type="native run ended without recording a stop", check=result.get("status"))
    exe = Executable(meta.get("whole_game") or ROOT / "build/game-code/whole-game")
    address = stop_in["address"]
    return_address = stop_in["stack"][0]
    caller = exe.instruction_ending_at(return_address) if exe.base <= return_address < exe.end else None
    report = dict(check=result.get("status"), address=hex(address), reason=stop_out["target"],
                  crossing=WHY_NAMES[stop_in["why"]],
                  registers={n: hex(v) for n, v in zip(REGISTERS, stop_in["registers"])},
                  stack=[hex(v) for v in stop_in["stack"]], return_address=hex(return_address),
                  caller_function=exe.owner(return_address),
                  caller_instruction=None if caller is None else "%s %s" % (caller.mnemonic, caller.op_str))
    # Type, most specific first.
    slot = None
    if caller is not None and caller.mnemonic == "call" and "dword ptr [0x" in caller.op_str:
        slot = int(re.search(r"\[0x([0-9a-f]+)\]", caller.op_str).group(1), 16)
    if report["reason"] == 12:
        report.update(type="run budget reached (check.py --max-crossings)")
    elif report["reason"] == 13:
        if exe.imports.get(slot, ("", ""))[1] == "exit":
            report.update(type="game exited normally", exit_status=stop_in["stack"][1])
        else:
            report.update(type="player ended the run")
    elif report["reason"] >= 0x100:
        report.update(type="native runtime guard", guard_exit_code=report["reason"] - 0x100)
    elif report["crossing"] == "rdtsc" and report["reason"] == 9:
        report.update(type="timing model refused RDTSC")
    elif address >= 0xFE000000 and slot in exe.imports:
        dll, name = exe.imports[slot]
        report.update(type="missing Windows function", function="%s!%s" % (dll, name))
    elif address >= 0xFD000000:
        report.update(type="host object method not implemented")
    elif not exe.base <= address < exe.end:
        report.update(type="call to an address outside the executable")
    elif address in exe.proven:
        report.update(type="stop inside proven code")
    elif address in exe.rejected:
        reason = exe.rejected[address]
        report.update(type="function not proven", rejected_because=reason,
                      admissible=reason == MISSING_PROVENANCE and caller is not None and not caller.op_str.startswith("0x"))
    elif exe.owner(address):
        row = exe.proven[int(exe.owner(address), 16)]
        kind = ("quarantined bytes" if address in row.get("quarantined", []) else
                "exception entry" if address in row.get("exception_entries", []) else "stop inside a proven function")
        report.update(type=kind, inside=exe.owner(address))
    else:
        report.update(type="address not in the function map")
    report["code_at_stop"] = exe.around(address) if exe.base <= address < exe.end else []
    report["code_before_return"] = exe.around(return_address) if caller is not None else []
    return report


def implemented_imports(build=None):
    """Tokens of imported functions the guest runtime answers: every import whose generated
    macro the runtime sources mention (they compare the call's token against it, list it as
    handled, or index a table with it). Read from the newest start-up build folder."""
    if build is None:
        builds = sorted((ROOT / "build/cache/manifest-validation").glob("cpp-auto-1648-profile-*"),
                        key=lambda p: p.stat().st_mtime)
        build = builds[-1]
    macros = {}
    for name in ("calls_config.h", "cpp_imports.inc"):
        path = Path(build) / name
        if path.exists():
            for macro, token in re.findall(r"#define (CPP_[A-Z0-9_]+) (0x[0-9a-fA-F]+)u", path.read_text()):
                macros.setdefault(macro, int(token, 16))
    used, literal = set(), set()
    for path in GUEST.glob("*.h"):
        text = path.read_text()
        used.update(re.findall(r"\b(CPP_[A-Z0-9_]+)\b", text))
        # The earliest start-up imports are answered by their token written out (crt_lock_fixture.h:
        # va==0xfe000070u is InterlockedCompareExchange, for one).
        literal.update(int(t, 16) for t in re.findall(r"\b(0x[fF][eE][0-9a-fA-F]{6})u\b", text))
    tokens = {token for macro, token in macros.items() if macro in used} | literal
    manifest = json.loads((Path(build) / "manifest.json").read_text())
    return {int(imp["iat"], 16) for imp in manifest["imports"].values() if int(imp["token"], 16) in tokens}


def inventory(whole_game):
    """Every stop the whole-game build still contains, grouped by type."""
    exe = Executable(whole_game)
    translations = json.loads((Path(whole_game) / "translations.json").read_text())
    from collections import Counter
    rejected = Counter(row["reason"] for row in exe.catalog["rejected"])
    guarded = translations["guarded_targets"]
    guarded_reasons = Counter(exe.rejected.get(a, "not in the function map") for a in guarded)
    exception_entries = sum(len(row.get("exception_entries", [])) for row in exe.catalog["functions"])
    quarantined = sum(len(row.get("quarantined", [])) for row in exe.catalog["functions"])
    implemented = implemented_imports()
    data_imports = {"_acmdln", "_adjust_fdiv"}
    slots = {slot: "%s!%s" % pair for slot, pair in exe.imports.items() if pair[1] not in data_imports}
    imports = sorted(slots.values())
    missing = sorted(name for slot, name in slots.items() if slot not in implemented)
    # Static count of references to each unanswered import's slot in the executable's code
    # (call [slot], jmp [slot], mov reg, [slot]): how often the original code can reach it.
    code = (ROOT / "game/Psychonauts.exe").read_bytes()
    references = {name: code.count(slot.to_bytes(4, "little")) for slot, name in slots.items() if slot not in implemented}
    return dict(functions=len(exe.proven), rejected_functions=dict(rejected.most_common()),
                calls_to_unproven_functions=dict(count=len(guarded), by_reason=dict(guarded_reasons.most_common())),
                exception_entries=exception_entries, quarantined_instructions=quarantined,
                imports=dict(total=len(imports), implemented=len(imports) - len(missing), missing=missing,
                             references=references))

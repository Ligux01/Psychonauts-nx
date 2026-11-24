#!/usr/bin/env python3
"""Discovery over one of the game's DLLs (roadmap M6 step 1).

Usage (repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/pipeline/regenerate_dll.py game/isactwin.dll 0x30000000 build/NEW

The executable's discovery (regenerate_game.py) starts from the pinned decompilation's function
list; the DLLs have none, so their functions are found here. The DLL is prepared at `base`
(prepare_dll.py). Candidates come, in this order, from the entry point and the exports, then from
the direct calls and tail jumps of every validated function, then from relocated pointers into
code stored in data (vtables, callbacks), then from relocated pointers into code held in code
(a function's address stored or pushed), each only when it does not fall inside a function
already validated (switch tables point inside functions). Each candidate's size is its reachable extent (cfg_extent)
and it is then validated exactly as the executable's functions are (validate_range, with the
quarantine rule of live-calls builds). Nothing is accepted on evidence alone.

Writes OUT/catalog.json (functions in the executable catalog's row format, rejections with their
reasons) and OUT/report.json (counts, the imports the validated code calls, indirect call sites).
"""
import argparse
import collections
import json
from pathlib import Path
import struct
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.pipeline import prepare_dll as D
from tools.pipeline import regenerate_game as G


def discover(dll, base, out, declared=None):
    """`declared`: {address: size} of functions whose extent cannot be found automatically (the C
    runtime's hand-written routines that share code), each reviewed by hand and still validated like
    any other candidate; jumps leaving a declared range are tail jumps and their targets entries."""
    import pefile
    # The DLLs are optimised code: switches keep their selector in a register.
    from tools.pipeline import bounded_switch
    bounded_switch.REGISTER_SELECTORS = True
    G.DLL_TAILS = True  # tail jumps anywhere and indirect tail jumps (regenerate_game.validate_range)
    out.mkdir(parents=True, exist_ok=True)
    container = out / "Psychonauts.xbe"  # the name translate() reads
    metadata = D.prepare_dll(dll, base, container)
    data = container.with_suffix(".dll").read_bytes()
    pe = pefile.PE(data=data)
    image = pe.OPTIONAL_HEADER.ImageBase
    code = [(image + s.VirtualAddress, image + s.VirtualAddress + s.SizeOfRawData) for s in pe.sections
            if s.Characteristics & 0x20000000]

    def in_code(address):
        return any(lo <= address < hi for lo, hi in code)

    seeds = [(image + pe.OPTIONAL_HEADER.AddressOfEntryPoint, "entry")]
    for export in getattr(pe, "DIRECTORY_ENTRY_EXPORT", type("none", (), {"symbols": []})).symbols:
        seeds.append((image + export.address, "export"))
    seeds += [(address, "declared") for address in sorted(declared or {})]
    pointers, code_pointers = set(), set()
    for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []):
        for entry in block.entries:
            if entry.type == 3:
                value = pe.get_dword_at_rva(entry.rva)
                if in_code(value):
                    (code_pointers if in_code(image + entry.rva) else pointers).add(value)
    accepted, rejected, evidence = {}, {}, collections.defaultdict(list)
    entries = {a for a, _ in seeds} | pointers

    def take(address, source):
        evidence[address].append(source)
        if address in accepted or address in rejected:
            return
        if not in_code(address):
            rejected[address] = dict(category="invalid_boundary", reason="not in an executable section")
            return
        # Sizes to try, each fully validated; the first that validates is kept.
        size, tails = tail_extent(address)
        proposals = []
        if declared and address in declared:
            size, tails = declared[address], declared_tails(address, declared[address])
        for candidate, how in ((size, "tail_extent"), (G.cfg_extent(pe, address), "cfg_extent"),
                               (padded_extent(address), "padded_extent")):
            if candidate and candidate not in [p for p, _ in proposals]:
                proposals.append((candidate, how))
        row, error = None, G.Rejected("unresolved_extent", "reachable extent unbounded, indirect or undecodable")
        for candidate, how in proposals:
            try:
                row = G.validate_range(pe, address, candidate, entries | set(tails) if how == "tail_extent" else entries,
                                       container, quarantine=True)
                row["sized_by"] = how
                break
            except (G.Rejected, ValueError) as failed:
                error = failed
        if row is None:
            rejected[address] = dict(category=getattr(error, "category", "invalid_boundary"), reason=str(error))
            return
        if row["sized_by"] == "tail_extent":
            for target in tails:
                entries.add(target)
                work.append((target, "tail_jump"))
        accepted[address] = row
        for call in row["calls"]:
            entries.add(call["target"])
            work.append((call["target"], "direct_call"))
        if row["tail_target"] is not None:
            work.append((row["tail_target"], "tail_jump"))

    def tail_extent(address):
        """As cfg_extent, but an unconditional jump out of the function's padded window (up to the
        compiler's int3 padding or the next known entry) is a tail jump: not followed, its target
        becomes an entry. Returns (size or None, tail targets)."""
        import capstone as C
        md = C.Cs(C.CS_ARCH_X86, C.CS_MODE_32)
        md.detail = True
        window = padded_extent(address) or 65536
        raw = pe.get_data(address - image, 65536)
        seen, todo, end, tails = set(), [address], address, []
        while todo:
            a = todo.pop()
            if a in seen:
                continue
            if not address <= a < address + window:
                return None, tails
            seen.add(a)
            decoded = list(md.disasm(raw[a - address:a - address + 16], a, 1))
            if not decoded:
                return None, tails
            i = decoded[0]
            end = max(end, i.address + i.size)
            if i.group(C.CS_GRP_RET) or i.mnemonic in ("int3", "hlt", "ud2"):
                continue
            if i.group(C.CS_GRP_JUMP):
                op = i.operands[0]
                if op.type != C.x86.X86_OP_IMM:
                    return None, tails
                if i.mnemonic == "jmp" and not address <= op.imm < address + window:
                    tails.append(op.imm)
                    continue
                todo.append(op.imm)
                if i.mnemonic == "jmp":
                    continue
            todo.append(i.address + i.size)
        return end - address, tails

    def declared_tails(address, size):
        import capstone as C
        md = C.Cs(C.CS_ARCH_X86, C.CS_MODE_32)
        md.detail = True
        tails = []
        for i in md.disasm(pe.get_data(address - image, size), address):
            if i.group(C.CS_GRP_JUMP) and i.operands[0].type == C.x86.X86_OP_IMM and not address <= i.operands[0].imm < address + size:
                tails.append(i.operands[0].imm)
        return tails

    def padded_extent(address):
        """A size to try when the reachable extent stops at an indirect jump (switch tables): up to
        the compiler's int3 padding or the next known entry. validate_range still proves the
        range, its switch tables included."""
        import capstone as C
        limit = min([e for e in entries if e > address] + [address + 65536])
        raw = pe.get_data(address - image, limit - address)
        md = C.Cs(C.CS_ARCH_X86, C.CS_MODE_32)
        md.detail = True
        # A switch's jump table follows the function's code (MSVC): stop at the first table one of
        # the function's own `jmp [reg*4+table]` names, so the table is not decoded as code.
        for i in md.disasm(raw, address):
            if i.mnemonic == "int3":
                break
            if i.mnemonic == "jmp" and i.operands and i.operands[0].type == C.x86.X86_OP_MEM and i.operands[0].mem.index \
                    and not i.operands[0].mem.base and address < (i.operands[0].mem.disp & 0xffffffff) < limit:
                limit = i.operands[0].mem.disp & 0xffffffff
        raw = raw[:limit - address]
        end = 0
        decoded = []
        # int3 only where an instruction starts (0xCC also occurs inside instructions).
        for i in md.disasm(raw, address):
            if i.mnemonic == "int3":
                break
            decoded.append(i)
        # Alignment fillers before a following table or function (nop, lea r,[r], mov edi,edi)
        # are not part of the function's code.
        def filler(i):
            if i.mnemonic == "nop":
                return True
            if i.mnemonic == "lea" and i.operands[1].mem.base == i.operands[0].reg and not i.operands[1].mem.index \
                    and i.operands[1].mem.disp == 0:
                return True
            return i.mnemonic == "mov" and i.op_str == "edi, edi"
        while decoded and filler(decoded[-1]):
            decoded.pop()
        if decoded:
            end = decoded[-1].address + decoded[-1].size - address
        return end if 0 < end <= 65536 else None

    work = list(seeds)
    while work:
        take(*work.pop())
    # Code pointers in data, then those in code (relocated immediates: a function's address stored
    # or pushed, such as the C runtime's fallback for FlsAlloc): only those that are not inside a
    # validated function.
    for source, found in (("data_pointer", pointers), ("code_pointer", code_pointers)):
        for address in sorted(found):
            inside = any(r["address"] < address < r["address"] + r["size"] for r in accepted.values())
            if not inside:
                work.append((address, source))
                while work:
                    take(*work.pop())
    rows = [dict(accepted[a], evidence=evidence[a]) for a in sorted(accepted)]
    catalog = dict(dll=metadata["dll"], dll_sha256=metadata["dll_sha256"], input_sha256=metadata["relocated_sha256"],
                   base=base, functions=rows,
                   rejected=[dict(address=a, **r, evidence=evidence[a]) for a, r in sorted(rejected.items())],
                   candidates=sorted(set(accepted) | set(rejected)))
    imports = collections.Counter("%s!%s" % (i["dll"], i["name"]) for r in rows for i in r["imports"])
    report = dict(dll=metadata["dll"], base=hex(base), functions=len(rows), rejected=len(rejected),
                  rejections=dict(collections.Counter(r["category"] for r in rejected.values())),
                  instructions=sum(r["instructions"] for r in rows),
                  indirect_call_sites=sum(len(r["indirect_calls"]) for r in rows),
                  exception_scopes=sum(1 for r in rows if r["exception_entries"]),
                  quarantined_islands=sum(len(r["quarantined"]) for r in rows),
                  data_pointer_seeds=len(pointers), code_pointer_seeds=len(code_pointers),
                  imports=dict(sorted(imports.items())))
    G.save(out / "catalog.json", catalog)
    G.save(out / "report.json", report)
    return catalog, report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dll", type=Path)
    parser.add_argument("base", type=lambda text: int(text, 0))
    parser.add_argument("out", type=Path)
    arguments = parser.parse_args()
    _, report = discover(arguments.dll, arguments.base, arguments.out)
    print(json.dumps({k: v for k, v in report.items() if k != "imports"}, indent=1))
    print("imports called:", len(report["imports"]))


if __name__ == "__main__":
    main()

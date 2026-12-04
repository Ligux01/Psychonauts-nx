#!/usr/bin/env python3
"""Validate ONLY the pinned lua_gettop range; proprietary artifacts stay in build/."""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import random
import struct
import sys
from types import SimpleNamespace

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.pipeline import inspect_pe as PE
from tools.validation import validate_recomp as V

ROOT = V.ROOT
BUILD = ROOT / "build/test-work/real-function-validation"
EXE = ROOT / "game/Psychonauts.exe"
DECOMP = ROOT / "references/psychonauts-decomp"
MAP_REVISION = "6959341ed94edeb17d77ad39c3b59ae5dd8f5011"
ENTRY, LENGTH = 0x006AEF20, 19
FUNCTION_SHA256 = "7be7ffae85d52c68b4a5ac67fbf8825762bb1b4babf4d77172d232c7935b7e8e"
SEED = 0x50535933
# SAR by three leaves AF and OF undefined. CF/PF/ZF/SF and preserved DF are defined.
FLAGS = 0x4C5


class RealValidationError(Exception):
    pass


def verify_input(path=EXE):
    """Hash one immutable snapshot before using addresses; never write the input."""
    data = Path(path).read_bytes()
    if hashlib.sha1(data).hexdigest() != PE.EXPECTED_SHA1:
        raise RealValidationError("Executable SHA-1 does not match the pinned version.")
    if hashlib.sha256(data).hexdigest() != "cec69da17e9a5a385f88b8667f9370bf25198a12604a4c251459f68ca077a7e3":
        raise RealValidationError("Executable SHA-256 does not match Task 1.")
    return data


def build(optimizations=("O0", "O2")):
    import capstone
    import pefile
    data = verify_input()
    for repo, revision in ((DECOMP, MAP_REVISION), (V.KIT, V.REVISION)):
        if V.command(["git","-C",repo,"rev-parse","HEAD"],ROOT).strip() != revision:
            raise RealValidationError("Reference revision differs from the audited pin.")
    with (DECOMP / "engine/functions.csv").open() as stream:
        rows = [r for r in csv.DictReader(stream) if r["name"] == "lua_gettop"]
    if len(rows) != 1 or int(rows[0]["address"],16) != ENTRY or int(rows[0]["size"]) != LENGTH:
        raise RealValidationError("Function mapping differs from the audited boundary.")
    inspection = PE.inspect_bytes(data)
    if inspection["compatibility"]["status"] != "verified_match":
        raise RealValidationError("PE inspection did not establish exact identity.")
    pe = pefile.PE(data=data, fast_load=True)
    code = pe.get_data(ENTRY - pe.OPTIONAL_HEADER.ImageBase, LENGTH)
    file_offset = pe.get_offset_from_rva(ENTRY - pe.OPTIONAL_HEADER.ImageBase)
    pe.close()
    if hashlib.sha256(code).hexdigest() != FUNCTION_SHA256:
        raise RealValidationError("Selected byte range differs from the audited function.")
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    md.detail = True
    insns = list(md.disasm(code,ENTRY))
    allowed = {"push","mov","sub","sar","pop","ret"}
    if (len(insns) != 9 or sum(i.size for i in insns) != LENGTH
            or insns[0].address != ENTRY or insns[-1].mnemonic != "ret"
            or any(i.mnemonic not in allowed or i.group(capstone.CS_GRP_JUMP)
                   or i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_INT)
                   for i in insns)
            or sum(i.mnemonic == "ret" for i in insns) != 1):
        raise RealValidationError("Complete linear leaf control-flow audit failed.")
    BUILD.mkdir(parents=True,exist_ok=True)
    (BUILD / "selected.bin").write_bytes(code)
    (BUILD / "selected.asm").write_text("\n".join(
        f"{i.address:08x} {i.mnemonic} {i.op_str}" for i in insns)+"\n")
    T = V.load_translator()
    # Change this module instance only: no foreign game intrinsics or patches.
    T.INTRINSIC_BODY = {}
    T.OPERAND_REDIRECTS = {}
    T.INSTRUCTION_PATCHES = {}
    T.DATA_SEEDS = []
    T.VISUAL_ANIMATION_READS = frozenset()
    T.EXTRA_ENTRY_POINTS = frozenset()
    T.RESUMABLE_STACKS = False
    image = T.Image(str(EXE))
    if image.data[ENTRY-image.base:ENTRY-image.base+LENGTH] != code:
        raise RealValidationError("Recovery image differs from the verified byte snapshot.")
    recovered = image.recover(ENTRY,set(),bounds=(ENTRY,ENTRY+LENGTH))
    if [i.addr for i in recovered] != [i.address for i in insns]:
        raise RealValidationError("Kit recovery differs from independently decoded instruction boundaries.")
    fn = T.Function(ENTRY,rows[0]["name"],LENGTH,recovered)
    fn.measure(image)
    translator = T.Translator(image,{ENTRY},SimpleNamespace(eager_flags=False))
    translator.prepare(fn,strict=True)
    body = "\n".join(translator.translate(fn))
    if any(token in body for token in ("CALL_FN", "recomp_call(", "recomp_unmodelled(")):
        raise RealValidationError("Translation contains an unapproved dependency or fallback.")
    table = f'''
#include "x86.h"
{body}
int recomp_is_call_return(uint32_t a) {{ return a == {V.STOP}u; }}
int32_t recomp_index_of(uint32_t a) {{ return a == {ENTRY}u ? 0 : -1; }}
void recomp_call(X86 *c, uint32_t a) {{
    if (a == {ENTRY}u) fn_{ENTRY:08x}(c);
    else recomp_unknown_call(c,a);
}}
void recomp_jump(X86 *c, uint32_t a) {{ recomp_unknown_jump(c,a); }}
'''
    generated = BUILD / "selected-generated.c"
    generated.write_text(table)
    commands = []
    for opt in optimizations:
        args = ["gcc","-m64","-std=c11","-"+opt,"-fwrapv","-fno-strict-aliasing",
                "-Werror=implicit-function-declaration","-I",str(V.KIT/"runtime"),
                f"-DGUEST_SIZE={V.ARENA}","-DTEST_SINGLE_FRAME_WRITE",
                str(ROOT/"tests/recomp/native_host.c"),str(generated),"-lm",
                "-o",str(BUILD/("native-"+opt))]
        commands.append(args)
        V.command(args,cwd=BUILD)
    return code, {i.address for i in insns}, {
        "entry_va":ENTRY,"end_va_exclusive":ENTRY+LENGTH,"length":LENGTH,
        "file_offset":file_offset,"function_sha256":FUNCTION_SHA256,
        "mapping":rows[0],"mapping_revision":MAP_REVISION,"kit_revision":V.REVISION,
        "translated_function_count":1,"verified_dependency_count":0,
        "reachable_instruction_count":len(insns),"calls":0,"branches":0,
        "compile_commands":commands,"generated_sha256":V.digest(generated),
    }


def deterministic_cases():
    cases = [{"label":f"valid_count_{n}","top":0x10000+n*8,"base":0x10000,
              "domain":"valid_stack_slice"} for n in (0,1,2,7,31,255,1024)]
    pairs = [(0,0),(8,0),(0,8),(0xFFFFFFFF,0),(0,0xFFFFFFFF),
             (0x80000000,0),(0,0x80000000),(0x7FFFFFFF,0x80000000),
             (0x80000000,0x7FFFFFFF),(0xFFFFFFFF,0xFFFFFFF8),
             (0x1007,0x1000),(0,0xFFFFFFF8)]
    cases += [{"label":f"arithmetic_stress_{i}","top":top,"base":base,
               "domain":"arithmetic_stress"} for i,(top,base) in enumerate(pairs)]
    cases += [{"label":f"state_location_{i}","top":0x11018,"base":0x11000,
               "state":address,"domain":"valid_stack_slice"}
              for i,address in enumerate((0x10000,V.ARENA-20,0x14001))]
    cases += [{"label":f"frame_edge_{i}","top":0x11018,"base":0x11000,
               "esp":esp,"domain":"valid_stack_slice"}
              for i,esp in enumerate((0x10004,V.ARENA-8))]
    return cases


def make_case(index,seed=SEED):
    edges = deterministic_cases()
    if index < len(edges):
        return dict(edges[index])
    rng = random.Random(seed ^ index)
    if index % 2:
        base = 0x10000 + 8*rng.randrange(128)
        count = rng.randrange(1025)
        return {"label":f"random_valid_{index}","top":base+8*count,"base":base,
                "domain":"valid_stack_slice"}
    return {"label":f"random_bits_{index}","top":rng.getrandbits(32),
            "base":rng.getrandbits(32),"domain":"arithmetic_stress"}


def make_vector(case,index,seed=SEED):
    rng = random.Random(seed ^ index ^ 0xA17E)
    state = case.get("state",0x14000)
    esp = case.get("esp",V.ESP)
    if not 0x10000 <= state <= V.ARENA-20 or not 4 <= esp <= V.ARENA-8:
        raise RealValidationError("Test state/frame lies outside the bounded memory arena.")
    if max(state,esp-4) < min(state+20,esp+8):
        raise RealValidationError("Test state and call frame overlap.")
    memory = bytearray(rng.randbytes(V.ARENA))
    struct.pack_into("<I",memory,state,case["top"])
    struct.pack_into("<I",memory,state+16,case["base"])
    struct.pack_into("<II",memory,esp,V.STOP,state)
    regs = [rng.getrandbits(32) for _ in range(8)]
    regs[4] = esp
    return regs, 0x202 | (rng.getrandbits(12) & V.FULL_FLAGS), 0x37F, bytes(memory)


def oracle(code,addresses,vector,*,entry=ENTRY,extra_reads=(),extra_writes=(),complete_trace=True):
    from unicorn import (Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,
                         UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_EXEC)
    from unicorn import x86_const as U
    regs,flags,cw,memory = vector
    state = struct.unpack_from("<I",memory,regs[4]+4)[0]
    reads = {(regs[4]+4,4),(regs[4]-4,4),(regs[4],4),(state,4),(state+16,4)}
    reads.update(extra_reads)
    expected_writes = [(regs[4]-4,4),*extra_writes]
    writes,violations,executed = [],[],[]
    u = Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(0,V.ARENA)
    u.mem_write(0,memory)
    page = entry & ~0xFFF
    u.mem_map(page,0x1000)
    u.mem_write(entry,code)
    u.mem_protect(page,0x1000,UC_PROT_READ|UC_PROT_EXEC)
    def read_hook(uc,access,addr,size,value,user):
        if (addr,size) not in reads:
            violations.append("unexpected_read")
            uc.emu_stop()
    def write_hook(uc,access,addr,size,value,user):
        writes.append((addr,size))
        if (addr,size) not in expected_writes:
            violations.append("unexpected_write")
            uc.emu_stop()
    def code_hook(uc,addr,size,user):
        executed.append(addr)
        if addr not in addresses:
            violations.append("unexpected_control_flow")
            uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ,read_hook)
    u.hook_add(UC_HOOK_MEM_WRITE,write_hook)
    u.hook_add(UC_HOOK_CODE,code_hook)
    ids = [getattr(U,"UC_X86_REG_"+n) for n in ("EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI")]
    for reg,value in zip(ids,regs):
        u.reg_write(reg,value)
    for reg,value in ((U.UC_X86_REG_EFLAGS,flags),(U.UC_X86_REG_FPCW,cw),
                      (U.UC_X86_REG_FPSW,0),(U.UC_X86_REG_FPTAG,0xFFFF)):
        u.reg_write(reg,value)
    try:
        u.emu_start(entry,V.STOP,timeout=1_000_000,count=100)
    except UcError:
        return {"error":"oracle_execution_failure"}
    if (violations or writes != expected_writes or not executed
            or (complete_trace and (set(executed) != addresses or len(executed) != len(addresses)))
            or u.reg_read(U.UC_X86_REG_EIP) != V.STOP):
        return {"error":"oracle_access_or_control_flow_audit_failed"}
    output = [u.reg_read(reg) for reg in ids]
    output += [u.reg_read(U.UC_X86_REG_EFLAGS),u.reg_read(U.UC_X86_REG_EIP),
               u.reg_read(U.UC_X86_REG_FPCW),(u.reg_read(U.UC_X86_REG_FPSW)>>11)&7,
               u.reg_read(U.UC_X86_REG_FPTAG)]
    return {"state":output,"memory":bytes(u.mem_read(0,V.ARENA)),"executed":executed}


def contract_errors(result,case,vector):
    """Independent postconditions supplement (never replace) original-byte oracle."""
    if "error" in result:
        return ["execution_error"]
    regs,flags,cw,memory = vector
    output = result["state"]
    delta = (case["top"]-case["base"]) & 0xFFFFFFFF
    signed = delta if delta < 0x80000000 else delta-0x100000000
    errors = []
    if output[0] != (signed >> 3) & 0xFFFFFFFF:
        errors.append("return_value")
    state = struct.unpack_from("<I",memory,regs[4]+4)[0]
    if output[1] != state:
        errors.append("ecx_output")
    if output[4] != regs[4]+4 or output[9] != V.STOP:
        errors.append("stack_or_return")
    if any(output[i] != regs[i] for i in (2,3,5,6,7)):
        errors.append("preserved_register")
    expected = bytearray(memory)
    struct.pack_into("<I",expected,regs[4]-4,regs[5])
    if result["memory"] != expected:
        errors.append("memory_side_effect")
    return errors


def run_validation(random_count=512,seed=SEED,optimizations=("O0","O2"),vector_index=None):
    report = {"schema_version":1,"selected_function":"lua_gettop","seed":seed,
              "random_count":random_count,"deterministic_count":len(deterministic_cases()),
              "results":[],"stage_error":None,"success":False}
    try:
        import capstone,unicorn
        before = verify_input()
        original_sha = hashlib.sha256(before).hexdigest()
        mtime = EXE.stat().st_mtime_ns
        report["executable_sha1"] = hashlib.sha1(before).hexdigest()
        report["executable_sha256"] = original_sha
        report["versions"] = {"python":platform.python_version(),"host":platform.machine(),
            "gcc":V.command(["gcc","--version"],ROOT).splitlines()[0],
            "capstone_distribution":importlib.metadata.version("capstone"),
            "capstone_binding":capstone.__version__,"unicorn":unicorn.__version__}
        if platform.machine() != "x86_64":
            raise RealValidationError("This experiment is limited to the audited Linux x86_64 host.")
        watched = [V.KIT/"tools/recomp/translate.py",V.KIT/"runtime/x86.h",
                   DECOMP/"engine/functions.csv",ROOT/"tests/recomp/native_host.c"]
        report["source_hashes"] = {str(p.relative_to(ROOT)):V.digest(p) for p in watched}
        code,addresses,metadata = build(optimizations)
        report["function"] = metadata
        indices = [vector_index] if vector_index is not None else range(len(deterministic_cases())+random_count)
        for opt in optimizations:
            row = {"optimization":opt,"passed":0,"failed":0,"errors":0,"examples":[]}
            for index in indices:
                case = make_case(index,seed)
                vector = make_vector(case,index,seed)
                native = V.native_run(BUILD/("native-"+opt),ENTRY,vector)
                original = oracle(code,addresses,vector)
                differences = V.compare(native,original,FLAGS)
                native_contract = contract_errors(native,case,vector)
                oracle_contract = contract_errors(original,case,vector)
                failed = bool(differences or native_contract or oracle_contract)
                kind = "errors" if "error" in native or "error" in original else ("failed" if failed else "passed")
                row[kind] += 1
                if failed and len(row["examples"]) < 3:
                    row["examples"].append({"vector":index,"input":case,"delta":differences,
                        "native_contract":native_contract,"oracle_contract":oracle_contract})
            report["results"].append(row)
        report["input_unchanged"] = (hashlib.sha256(verify_input()).hexdigest() == original_sha
                                    and EXE.stat().st_mtime_ns == mtime)
        report["sources_unchanged"] = all(V.digest(p)==report["source_hashes"][str(p.relative_to(ROOT))]
                                          for p in watched)
    except Exception:
        # Exception messages from parsers/translators/compilers may contain game code.
        # Keep diagnostics private and print only metadata status.
        import traceback
        BUILD.mkdir(parents=True,exist_ok=True)
        (BUILD/"private-error.txt").write_text(traceback.format_exc())
        report["stage_error"] = "Setup/translation/build failed; see ignored private-error.txt."
    report["totals"] = {key:sum(row[key] for row in report["results"]) for key in ("passed","failed","errors")}
    report["success"] = (not report["stage_error"] and not report["totals"]["failed"]
                         and not report["totals"]["errors"] and bool(report["results"])
                         and report.get("input_unchanged") and report.get("sources_unchanged"))
    BUILD.mkdir(parents=True,exist_ok=True)
    (BUILD/"results.json").write_text(json.dumps(report,indent=2)+"\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--random-count",type=int,default=512)
    parser.add_argument("--seed",type=lambda s:int(s,0),default=SEED)
    parser.add_argument("--optimization",choices=("O0","O2"),action="append")
    parser.add_argument("--vector",type=int)
    args = parser.parse_args(argv)
    if args.random_count < 0 or args.vector is not None and args.vector < 0:
        parser.error("Counts and vector indices must be nonnegative.")
    result = run_validation(args.random_count,args.seed,args.optimization or ("O0","O2"),args.vector)
    print(json.dumps({key:result[key] for key in ("selected_function","totals","stage_error","success")},indent=2))
    print("Private artifacts: "+str(BUILD))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())

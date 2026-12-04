#!/usr/bin/env python3
"""Offline SH2/xboxrecomp backend check. All derived code stays under build/."""
import argparse
import csv
import random
import hashlib
import importlib
import json
from pathlib import Path
import re
import struct
import sys
import types

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.validation import validate_real_function as R
from tools.validation import validate_recomp as V

SH2 = V.ROOT / "references/sh2-nx"
XR = SH2 / "third_party/xboxrecomp"
BUILD = V.ROOT / "build/test-work/sh2-validation"
PIN = "c3c9c0afba8c76b0ff2645ac3c1d00f985a9479e"

INDEX_ENTRY, INDEX_LENGTH = 0x006AEE30, 49
INDEX_SHA256 = "a4879d7c8f3ef02b70be51c9bbb6a8d2d60eb25b13d626a20534872978f2c6ba"


def load_backend():
    """Separate namespace: do not mix xboxrecomp with recomp-kit or local tools."""
    sys.dont_write_bytecode = True
    name = "_psychonauts_xboxrecomp"
    package = types.ModuleType(name)
    package.__path__ = [str(XR / "tools")]
    sys.modules[name] = package
    return (importlib.import_module(name + ".recomp.config"),
            importlib.import_module(name + ".recomp.translator"))



def make_translator(data,db,*,indirect_frame_fix=True,hotpatch_frame_fix=True,mul32_flags=True,**kwargs):
    """Use the pinned translator/runtime with the proven frame-publication adapter."""
    _,backend=load_backend()
    translator=backend.FunctionTranslator(data,db,**kwargs)
    if mul32_flags:
        from tools.pipeline.sh2_compat import unsigned_mul32_flags
        unsigned_mul32_flags(translator)
    if hotpatch_frame_fix:
        from tools.pipeline.sh2_compat import recognize_hotpatch_prologue
        recognize_hotpatch_prologue(translator)
    if indirect_frame_fix:
        from tools.pipeline.sh2_compat import publish_indirect_frame
        publish_indirect_frame(translator)
    return translator


def build(function="lua_gettop",*,discovered=None):
    import pefile
    import capstone
    entry,length,digest = ((R.ENTRY,R.LENGTH,R.FUNCTION_SHA256) if function=="lua_gettop"
                           else (INDEX_ENTRY,INDEX_LENGTH,INDEX_SHA256))
    destination = BUILD if function=="lua_gettop" else BUILD/"index"
    if function not in ("lua_gettop","luaA_index"):
        raise ValueError("Unknown audited function.")
    if V.command(["git","-C",R.DECOMP,"rev-parse","HEAD"],V.ROOT).strip()!=R.MAP_REVISION:
        raise RuntimeError("Decomp reference revision changed.")
    with (R.DECOMP/"engine/functions.csv").open() as stream:
        rows=[r for r in csv.DictReader(stream) if r["name"]==function]
    if len(rows)!=1 or int(rows[0]["address"],16)!=entry or int(rows[0]["size"])!=length:
        raise RuntimeError("Function boundary mapping changed.")
    if V.command(["git", "-C", SH2, "rev-parse", "HEAD"], V.ROOT).strip() != PIN:
        raise RuntimeError("SH2 reference revision changed.")
    data = R.verify_input()
    pe = pefile.PE(data=data, fast_load=True)
    raw = pe.get_data(entry - pe.OPTIONAL_HEADER.ImageBase, length)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise RuntimeError("Selected function identity changed.")
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    md.detail=True
    ins=list(md.disasm(raw,entry))
    addresses={i.address for i in ins}
    allowed={"push","mov","sub","sar","pop","ret"} if function=="lua_gettop" else {"push","mov","cmp","jl","jmp","lea","pop","ret"}
    if (sum(i.size for i in ins)!=length or ins[-1].mnemonic!="ret"
            or len(ins)!=(9 if function=="lua_gettop" else 20)
            or sum(i.mnemonic=="ret" for i in ins)!=1
            or any(i.mnemonic not in allowed for i in ins)):
        raise RuntimeError("Instruction/dependency audit failed.")
    edges={}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            if len(i.operands)!=1 or i.operands[0].type!=capstone.x86.X86_OP_IMM:
                raise RuntimeError("Indirect jump is outside this experiment.")
            target=i.operands[0].imm
            if target not in addresses:
                raise RuntimeError("Branch escapes the verified boundary.")
            edges[i.address]=[target] if i.mnemonic=="jmp" else [target,i.address+i.size]
        elif i.mnemonic!="ret":
            edges[i.address]=[i.address+i.size]
    reachable,pending=set(),[entry]
    while pending:
        address=pending.pop()
        if address in reachable:continue
        if address not in addresses:raise RuntimeError("Control flow reaches undecoded bytes.")
        reachable.add(address);pending.extend(edges.get(address,()))
    if reachable!=addresses:raise RuntimeError("Unreachable bytes in the selected mapping.")
    config, translator = load_backend()
    from tools.pipeline import prepare_executable as P
    destination.mkdir(parents=True,exist_ok=True)
    prepared=P.prepare_file(R.EXE,destination/"Psychonauts.xbe")
    config,xbe=P.configure(destination/"Psychonauts.xbe")
    data=xbe.raw_data
    offset=config.va_to_file_offset(entry)
    if offset is None or data[offset:offset+length]!=raw:
        raise RuntimeError("Prepared XBE lost the selected function bytes.")
    wrapper_compatible = False  # historical original SH2 wrapper assertion
    pe.close()
    db = {entry: {"start": hex(entry), "end": entry+length,
                    "_addr": entry, "size": length, "name": f"sub_{entry:08X}"}}
    abi={}
    if discovered is not None:
        if discovered["blocked"] or discovered["input_sha256"]!=hashlib.sha256(R.verify_input()).hexdigest():
            raise RuntimeError("Discovery catalog is blocked or belongs to another input.")
        if discovered["prepared_xbe_sha256"]!=prepared["xbe_sha256"]:
            raise RuntimeError("Discovery container changed.")
        db={int(row["start"],16):dict(row) for row in discovered["functions"]}
        abi={int(row["address"],16):dict(row) for row in discovered["abi"]}
        if (entry not in db or db[entry]["end"]!=entry+length or db[entry]["sha256"]!=digest):
            raise RuntimeError("Discovery selected boundary differs.")
    body = make_translator(data, db,abi_db=abi).translate_function(entry, db[entry])
    if not body or "RECOMP_UNIMPL" in body:
        raise RuntimeError("Translation refused or emitted an unsupported operation.")
    # Derived text is private. Do not print or embed it in tracked source.
    symbol = re.search(r"void\s+(\w+)\(void\)", body)
    if not symbol:
        raise RuntimeError("Unexpected generated function ABI.")
    destination.mkdir(parents=True, exist_ok=True)
    generated = destination / "selected.c"
    generated.write_text('#define RECOMP_GENERATED_CODE\n#include "recomp_types.h"\n'+body)
    header = XR / "templates/runtime/recomp_types.h"
    # Instantiate the upstream declared register globals, without duplicating its layout.
    globals_ = "\n".join(line.removeprefix("extern ") for line in header.read_text().splitlines()
                         if line.startswith("extern ") and "(" not in line)
    (destination/"globals.c").write_text('#define RECOMP_GENERATED_CODE\n#include "recomp_types.h"\n'+globals_+"\n")
    commands = []
    for opt in ("O0", "O2"):
        args = ["gcc","-std=c11","-m64","-"+opt,"-fwrapv","-fno-strict-aliasing",
                "-Werror=implicit-function-declaration","-I",str(header.parent),
                "-DSELECTED_FUNCTION="+symbol.group(1),str(generated),str(destination/"globals.c"),
                str(V.ROOT/"tests/recomp/sh2_host.c"),"-lm","-o",str(destination/("native-"+opt))]
        commands.append(args)
        V.command(args, cwd=destination)
    return raw, {"backend":"SH2 patched xboxrecomp", "revision":PIN,
                 "generated_sha256":V.digest(generated),"compile_commands":commands,
                 "pe2xbe_layout_assertions_satisfied":wrapper_compatible,
                 "prepared_xbe_verified":prepared["verified_by_upstream_parser"],
                 "prepared_xbe_sha256":prepared["xbe_sha256"],
                 "function":{"name":function,"entry":entry,"length":length,
                             "sha256":digest,"mapping":rows[0],"instruction_count":len(ins),
                             "calls":0,"branch_count":sum(i.group(capstone.CS_GRP_JUMP) for i in ins)},
                 "build_directory":str(destination),"discovered_catalog_used":discovered is not None}


def native(binary, vector, entry=R.ENTRY, *,extra_words=0,env=None,runner=(),input_words=(),timeout=2):
    import subprocess
    # 7,200 s: the new-game scenario check (roadmap M5) records about 100M crossings.
    if not isinstance(timeout,(int,float))or not 0<timeout<=7200:raise ValueError("Invalid bounded native timeout")
    regs, flags, cw, memory = vector
    result = subprocess.run([*map(str,runner),str(binary)], input=struct.pack("<11I",*regs,flags,cw,entry)+struct.pack("<"+"I"*len(input_words),*input_words)+memory,
                            capture_output=True,timeout=timeout,env=env)
    prefix=36+4*extra_words
    if result.returncode or len(result.stdout) != prefix+len(memory):
        return {"error":"native_execution_or_protocol","exit_code":result.returncode,"stderr":result.stderr[-400:].decode("utf-8","replace")}
    return {"registers":list(struct.unpack("<8I",result.stdout[:32])),
            "df":struct.unpack("<I",result.stdout[32:36])[0],"memory":result.stdout[prefix:],
            "extra":list(struct.unpack("<"+"I"*extra_words,result.stdout[36:prefix])),"stderr":result.stderr[-400:].decode("utf-8","replace")}


def compare(result, original, vector, case, *,index_function=False):
    """Compare exported state only: SH2 doesn't export EFLAGS or EIP after RET."""
    if "error" in result or "error" in original:
        return {"execution_error":True}
    failures = []
    if any(result["registers"][i] != original["state"][i] for i in (0,1,2,3,4,6,7)):
        failures.append("registers")
    if result["df"] != ((original["state"][8] >> 10) & 1):
        failures.append("direction_flag")
    if result["memory"] != original["memory"]:
        failures.append("memory")
    # Independently require only the audited saved-EBP write and correct return stack.
    expected = bytearray(vector[3])
    struct.pack_into("<I",expected,vector[0][4]-4,vector[0][5])
    if index_function:
        value=index_return(case)
        struct.pack_into("<I",expected,vector[0][4]-8,value)
        if result["registers"][0]!=value or original["state"][0]!=value:
            failures.append("return_contract")
        if result["registers"][4]!=vector[0][4]+4 or original["state"][4]!=vector[0][4]+4:
            failures.append("stack_contract")
        if original["memory"]!=expected:
            failures.append("oracle_write_contract")
    if result["memory"] != expected:
        failures.append("write_contract")
    return failures



def index_return(case):
    bits=case["index"] & 0xFFFFFFFF
    signed=bits if bits<0x80000000 else bits-0x100000000
    return ((case["base"]+8*(signed-1)) if signed>=0 else (case["top"]+8*signed)) & 0xFFFFFFFF


def index_cases():
    indices=(0,1,2,7,31,255,1024,-1,-2,-7,-31,-255,-1024,
             0x7FFFFFFF,0x80000000,0xFFFFFFFF,0x10000000,0xF0000000,0x40000000,0xC0000000)
    cases=[{"index":n,"base":0x10000,"top":0x12000,"label":f"index_edge_{i}"}
           for i,n in enumerate(indices)]
    cases.extend([
        {"index":1,"base":0,"top":0xFFFFFFFF,"state":V.ARENA-20},
        {"index":-1,"base":0xFFFFFFFF,"top":0,"state":0x14001},
        {"index":0,"base":0,"top":0,"esp":0x10008},
        {"index":0x80000000,"base":0xFFFFFFFF,"top":0x80000000,"esp":V.ARENA-12}])
    return cases


def index_case(index):
    edges=index_cases()
    if index<len(edges):return dict(edges[index])
    rng=random.Random(R.SEED ^ index ^ 0xB12A)
    base=0x10000+8*rng.randrange(128)
    return {"index":rng.choice((-1,1))*rng.randrange(1,1025) if index%2 else rng.getrandbits(32),
            "base":base if index%2 else rng.getrandbits(32),
            "top":base+8192 if index%2 else rng.getrandbits(32)}


def index_vector(case,index):
    state=case.get("state",0x14000)
    esp=case.get("esp",V.ESP)
    if not 8<=esp<=V.ARENA-12 or max(state,esp-8)<min(state+20,esp+12):
        raise ValueError("Index frame is out of bounds or overlaps state.")
    regs,flags,cw,memory=R.make_vector(case,index)
    memory=bytearray(memory)
    struct.pack_into("<I",memory,esp+8,case["index"] & 0xFFFFFFFF)
    return regs,flags,cw,bytes(memory)


def run_validation(random_count=512,function="lua_gettop",*,discovered=None):
    is_index=function=="luaA_index"
    destination=BUILD/"index" if is_index else BUILD
    report = {"selected_function":function,"results":[],"success":False,"stage_error":None,
              "not_observed":["arithmetic EFLAGS at function exit","guest EIP register",
                              "post-return EBP (g_ebp is a frame bridge, as in SH2 oracle)"],
              "seed":R.SEED,"random_count":random_count}
    destination.mkdir(parents=True,exist_ok=True)
    try:
        before = hashlib.sha256(R.verify_input()).hexdigest()
        mtime=R.EXE.stat().st_mtime_ns
        sources = [XR/"tools/recomp/translator.py", XR/"tools/recomp/lifter.py",
                   XR/"templates/runtime/recomp_types.h",XR/"tools/recomp/config.py",
                   XR/"tools/xbe_parser/xbe_parser.py",SH2/"tools/pe2xbe.py",
                   R.DECOMP/"engine/functions.csv",V.ROOT/"tests/recomp/sh2_host.c"]
        report["source_hashes"] = {str(p.relative_to(V.ROOT)):V.digest(p) for p in sources}
        raw,metadata = build(function,discovered=discovered)
        report.update(metadata)
        # Decoder audit/independent oracle from the previously verified function workflow.
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
        md.detail=True
        entry,length=(INDEX_ENTRY,INDEX_LENGTH) if is_index else (R.ENTRY,R.LENGTH)
        ins = list(md.disasm(raw,entry))
        if sum(i.size for i in ins) != length or len(ins) != (20 if is_index else 9):
            raise RuntimeError("Instruction boundary audit failed.")
        addresses = {i.address for i in ins}
        conditional={i.address:(i.operands[0].imm,i.address+i.size) for i in ins if i.mnemonic=="jl"} if is_index else {}
        for opt in ("O0","O2"):
            covered=set()
            covered_edges=set()
            row = {"optimization":opt,"passed":0,"failed":0,"errors":0,"ebp_bridge_disagreements":0,"examples":[]}
            for i in range((len(index_cases()) if is_index else len(R.deterministic_cases()))+random_count):
                case = index_case(i) if is_index else R.make_case(i)
                vector = index_vector(case,i) if is_index else R.make_vector(case,i)
                actual = native(destination/("native-"+opt),vector,entry)
                esp=vector[0][4]
                original = (R.oracle(raw,addresses,vector,entry=entry,
                            extra_reads=((esp+8,4),(esp-8,4)),extra_writes=((esp-8,4),(esp-8,4)),
                            complete_trace=False) if is_index else R.oracle(raw,addresses,vector))
                if "error" not in original:
                    trace=original["executed"];covered.update(trace)
                    covered_edges.update((a,b) for a,b in zip(trace,trace[1:]) if a in conditional)
                if "error" not in actual and "error" not in original:
                    row["ebp_bridge_disagreements"] += actual["registers"][5] != original["state"][5]
                delta = compare(actual,original,vector,case,index_function=is_index)
                key = ("errors" if "error" in actual or "error" in original else
                       "failed" if delta else "passed")
                row[key] += 1
                if delta and len(row["examples"])<3:
                    row["examples"].append({"vector":i,"differences":delta})
            row["all_instructions_exercised"]=covered==addresses
            row["conditional_outcomes_covered"]=len(covered_edges)
            if covered!=addresses or (is_index and len(covered_edges)!=2):
                row["errors"]+=1
            report["results"].append(row)
        report["input_unchanged"] = (hashlib.sha256(R.verify_input()).hexdigest()==before
                                     and R.EXE.stat().st_mtime_ns==mtime)
        report["sources_unchanged"] = all(V.digest(p)==report["source_hashes"][str(p.relative_to(V.ROOT))]
                                           for p in sources)
    except Exception:
        import traceback
        (destination/"private-error.txt").write_text(traceback.format_exc())
        report["stage_error"] = "Build/execution failed; private diagnostics retained under build/."
    report["totals"] = {k:sum(r[k] for r in report["results"]) for k in ("passed","failed","errors")}
    report["success"] = (not report["stage_error"] and bool(report["results"])
                         and report["totals"]["failed"]==report["totals"]["errors"]==0
                         and report.get("input_unchanged") and report.get("sources_unchanged"))
    (destination/"results.json").write_text(json.dumps(report,indent=2)+"\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--random-count",type=int,default=512)
    p.add_argument("--function",choices=("lua_gettop","luaA_index"),default="lua_gettop")
    args = p.parse_args()
    if args.random_count<0:
        p.error("--random-count must be nonnegative")
    result = run_validation(args.random_count,args.function)
    print(json.dumps({k:result[k] for k in ("totals","stage_error","success")},indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())

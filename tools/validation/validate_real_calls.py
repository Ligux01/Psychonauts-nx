#!/usr/bin/env python3
"""Verify one pinned real call graph using SH2-generated native code and Unicorn."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import struct
import sys

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.validation import validate_real_function as R
from tools.validation import validate_recomp as V
from tools.validation import validate_sh2_backend as S
from tools.validation import validate_sh2_calls as C
from tools.pipeline import discover_sh2_functions as D
from tools.pipeline import prepare_executable as P

BUILD=V.ROOT/"build/test-work/real-cross-validation"
ENTRY,CALLEE,RETURN_VA=0x006B2270,0x006B2230,0x006B2285
SEED=0x50535944
AUDITED={
    "luaT_tag":(ENTRY,26,"d9f8bddbbb2c649cefd06e31ecc155a20fcc14c35bc384d5cbb86945f153bffd"),
    "luaT_tagvalue":(CALLEE,50,"b92b268fd1f9e31665f9c1c266f71ae2ebcc4b17f4f8356b3c14dbb1bc5d7392"),
}
ARGUMENTS={"luaT_tag":1,"luaT_tagvalue":2}


def build():
    import capstone
    import pefile
    original=R.verify_input()
    catalog=D.discover_real(audited=AUDITED,destination=BUILD,verified_arguments=ARGUMENTS)
    if catalog["blocked"]:raise ValueError("Real graph has an unreviewed dependency.")
    rows={int(row["start"],16):row for row in catalog["functions"]}
    if (set(rows)!={ENTRY,CALLEE} or rows[ENTRY]["calls_to"]!=[f"0x{CALLEE:08X}"] or
        rows[CALLEE]["calls_to"]):
        raise ValueError("Real dependency closure changed.")
    config,xbe=P.configure(BUILD/"Psychonauts.xbe")
    _,backend=S.load_backend()
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    code={};instructions={}
    pe=pefile.PE(data=original,fast_load=True)
    allowed={"push","mov","add","call","pop","ret","cmp","je","jmp"}
    for name,(start,size,digest) in AUDITED.items():
        raw=pe.get_data(start-pe.OPTIONAL_HEADER.ImageBase,size)
        offset=config.va_to_file_offset(start)
        if offset is None or xbe.raw_data[offset:offset+size]!=raw or hashlib.sha256(raw).hexdigest()!=digest:
            raise ValueError("Prepared range differs from the original executable.")
        ins=list(md.disasm(raw,start))
        if (len(ins)!=(12 if start==ENTRY else 22) or sum(i.size for i in ins)!=size or
            ins[-1].mnemonic!="ret" or sum(i.mnemonic=="ret" for i in ins)!=1 or
            any(i.mnemonic not in allowed for i in ins)):
            raise ValueError("Complete integer instruction audit failed.")
        calls=[i for i in ins if i.group(capstone.CS_GRP_CALL)]
        if start==ENTRY:
            if (len(calls)!=1 or calls[0].operands[0].type!=capstone.x86.X86_OP_IMM or
                calls[0].operands[0].imm!=CALLEE or calls[0].address+calls[0].size!=RETURN_VA):
                raise ValueError("Audited direct call changed.")
        elif calls:raise ValueError("Unexpected callee dependency.")
        instructions[start]=ins;code[start]=raw
    pe.close()
    abi={int(row["address"],16):row for row in catalog["abi"]}
    ft=S.make_translator(xbe.raw_data,rows,abi_db=abi,trace_functions=set(rows))
    bodies=[]
    for start,info in sorted(rows.items()):
        body=ft.translate_function(start,info)
        if not body or "RECOMP_UNIMPL" in body:raise ValueError("Unsupported real translation.")
        match=re.search(r"void\s+(\w+)\(void\)",body)
        if not match:raise ValueError("Generated ABI changed.")
        bodies.append((start,match.group(1),body))
    config_text=(
        f"#define CALLER_DIRECT 0x{ENTRY:x}u\n#define CALLER_INDIRECT 0u\n"
        f"#define CALLEE_CDECL 0x{CALLEE:x}u\n#define CALLEE_STDCALL 0u\n"
        f"#define CODE_LO 0x{CALLEE:x}u\n#define CODE_HI 0x{ENTRY+26:x}u\n"
        "#define EXPECTED_CALLEE_ENTRIES 1\n#define SH2_CAPTURE_FRAMES 1\n")
    commands=C.compile_group(bodies,backend,BUILD,config_text)
    return code,instructions,catalog,commands


def deterministic_cases():
    cases=[]
    for kind in (0,4):
        for tag in (0,1,0x7FFFFFFF,0x80000000,0xFFFFFFFF):
            cases.append({"type":kind,"tag":tag,"domain":"userdata_or_table"})
    cases.extend({"type":kind,"tag":0x12345678,"domain":"default_type_or_bit_stress"}
                 for kind in (0xFFFFFFFF,1,2,3,5,6,0x7FFFFFFF,0x80000000))
    for kind in (0,4):
        cases.extend([{"type":kind,"tag":0x87654321,"object":V.ARENA-8,"payload":0x10000},
                      {"type":kind,"tag":0x12345678,"object":0x14001,"payload":V.ARENA-8}])
    cases.extend([{"type":0,"tag":7,"esp":0x10018},{"type":4,"tag":8,"esp":V.ARENA-8}])
    return cases


def make_case(index):
    cases=deterministic_cases()
    if index<len(cases):return dict(cases[index])
    rng=random.Random(SEED^index)
    return {"type":rng.choice((0,4,rng.getrandbits(32))),"tag":rng.getrandbits(32),
            "object":0x14000+rng.randrange(256),"payload":0x15000+rng.randrange(256),
            "domain":"initialized_machine_state"}


def make_vector(case,index):
    rng=random.Random(SEED^index^0xCA11)
    obj=case.get("object",V.SCRATCH);payload=case.get("payload",0x15000)
    esp=case.get("esp",V.ESP)
    if not (0<=obj<=V.ARENA-8 and 0<=payload<=V.ARENA-8 and 24<=esp<=V.ARENA-8):
        raise ValueError("Graph state exceeds arena bounds.")
    ranges=[(obj,obj+8),(esp-24,esp+8)]
    if case["type"] in (0,4):ranges.append((payload,payload+8))
    if any(max(a,c)<min(b,d) for i,(a,b) in enumerate(ranges) for c,d in ranges[i+1:]):
        raise ValueError("Graph state ranges overlap.")
    memory=bytearray(rng.randbytes(V.ARENA))
    pointer=payload if case["type"] in (0,4) else rng.getrandbits(32)
    struct.pack_into("<II",memory,obj,case["type"],pointer)
    if case["type"] in (0,4):
        struct.pack_into("<I",memory,payload+(4 if case["type"]==4 else 0),case["tag"])
    struct.pack_into("<II",memory,esp,V.STOP,obj)
    regs=[rng.getrandbits(32) for _ in range(8)];regs[4]=esp
    return regs,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(memory)


def expected(vector):
    regs,flags,cw,memory=vector;esp=regs[4]
    obj=struct.unpack_from("<I",memory,esp+4)[0]
    kind,pointer=struct.unpack_from("<II",memory,obj)
    result=(struct.unpack_from("<I",memory,pointer+(4 if kind==4 else 0))[0]
            if kind in (0,4) else kind)
    final=bytearray(memory)
    for offset,value in ((-4,regs[5]),(-8,obj+4),(-12,kind),(-16,RETURN_VA),(-20,esp-4),(-24,kind)):
        struct.pack_into("<I",final,esp+offset,value)
    frames=[esp,esp-16,kind,obj+4,RETURN_VA,esp-4,esp-16,esp]
    return result,bytes(final),frames


def oracle(code,instructions,vector):
    from unicorn import (Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_EXEC)
    from unicorn import x86_const as X
    regs,flags,cw,memory=vector;esp=regs[4]
    obj=struct.unpack_from("<I",memory,esp+4)[0]
    kind,pointer=struct.unpack_from("<II",memory,obj)
    reads={(esp+4,4),(esp,4),(obj,4)}
    reads.update((esp+delta,4) for delta in (-4,-8,-12,-16,-20,-24))
    if kind in (0,4):reads.update(((obj+4,4),(pointer+(4 if kind==4 else 0),4)))
    writes_expected=[(esp+delta,4) for delta in (-4,-8,-12,-16,-20,-24,-24)]
    addresses={i.address for values in instructions.values() for i in values}
    calls={i.address:i.address+i.size for values in instructions.values() for i in values if i.mnemonic=="call"}
    returns={i.address:entry for entry,values in instructions.items() for i in values if i.mnemonic=="ret"}
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,V.ARENA);u.mem_write(0,memory)
    for page in sorted({start&~4095 for start in code}):u.mem_map(page,0x1000)
    for start,raw in code.items():u.mem_write(start,raw)
    for page in sorted({start&~4095 for start in code}):u.mem_protect(page,0x1000,UC_PROT_READ|UC_PROT_EXEC)
    ids=[getattr(X,"UC_X86_REG_"+n) for n in ("EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI")]
    for reg,value in zip(ids,regs):u.reg_write(reg,value)
    u.reg_write(X.UC_X86_REG_EFLAGS,flags);u.reg_write(X.UC_X86_REG_FPCW,cw)
    u.reg_write(X.UC_X86_REG_FPSW,0);u.reg_write(X.UC_X86_REG_FPTAG,0xFFFF)
    trace=[];writes=[];violations=[];entries=[];nesting=[];frames=[0]*8
    def code_hook(uc,address,size,_):
        trace.append(address)
        if address not in addresses:violations.append("unapproved_code");uc.emu_stop();return
        if address==ENTRY:entries.append(address);frames[0]=uc.reg_read(X.UC_X86_REG_ESP)
        if address==CALLEE:
            entries.append(address);current=uc.reg_read(X.UC_X86_REG_ESP);frames[1]=current
            frames[2:6]=[struct.unpack("<I",uc.mem_read(current+4,4))[0],
                         struct.unpack("<I",uc.mem_read(current+8,4))[0],
                         struct.unpack("<I",uc.mem_read(current,4))[0],uc.reg_read(X.UC_X86_REG_EBP)]
        if address in calls:nesting.append(calls[address])
        if address in returns:
            current=uc.reg_read(X.UC_X86_REG_ESP)
            destination=struct.unpack("<I",uc.mem_read(current,4))[0]
            required=nesting.pop() if nesting else V.STOP
            if destination!=required:violations.append("return_chain");uc.emu_stop()
            frames[6 if returns[address]==CALLEE else 7]=current
    def read_hook(uc,access,address,size,value,_):
        if (address,size) not in reads:violations.append("unapproved_read");uc.emu_stop()
    def write_hook(uc,access,address,size,value,_):
        writes.append((address,size))
        if writes!=writes_expected[:len(writes)]:violations.append("unapproved_write");uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,code_hook);u.hook_add(UC_HOOK_MEM_READ,read_hook);u.hook_add(UC_HOOK_MEM_WRITE,write_hook)
    try:u.emu_start(ENTRY,V.STOP,count=100,timeout=1_000_000)
    except UcError:return {"error":"oracle_execution"}
    if (violations or nesting or writes!=writes_expected or entries!=[ENTRY,CALLEE] or
        u.reg_read(X.UC_X86_REG_EIP)!=V.STOP):
        return {"error":"oracle_contract","violations":violations,"write_count":len(writes)}
    return {"state":[u.reg_read(reg) for reg in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
            "memory":bytes(u.mem_read(0,V.ARENA)),"frames":frames,"trace":trace,"entries":entries}


def compare(native,original,vector):
    if "error" in native or "error" in original:return ["execution_error"]
    differences=[]
    if any(native["registers"][i]!=original["state"][i] for i in (0,1,2,3,4,6,7)):
        differences.append("registers")
    if native["df"]!=((original["state"][8]>>10)&1):differences.append("direction_flag")
    if native["memory"]!=original["memory"]:differences.append("memory")
    value,memory,frames=expected(vector)
    for registers,arena in ((native["registers"],native["memory"]),(original["state"],original["memory"])):
        if registers[0]!=value:differences.append("return_contract")
        if registers[4]!=vector[0][4]+4:differences.append("stack_contract")
        if any(registers[i]!=vector[0][i] for i in (3,6,7)):differences.append("callee_saved")
        if arena!=memory:differences.append("write_contract")
    if native["extra"]!=[1,1,2,0]+frames:differences.append("native_call_frames")
    if original["frames"]!=frames or original["entries"]!=[ENTRY,CALLEE]:
        differences.append("oracle_call_frames")
    return differences


def run_validation(random_count=512):
    BUILD.mkdir(parents=True,exist_ok=True)
    report={"success":False,"stage_error":None,"results":[],"seed":SEED,"random_count":random_count,
            "not_observed":["architectural post-return EBP","arithmetic EFLAGS","native architectural EIP"]}
    try:
        before=hashlib.sha256(R.verify_input()).hexdigest();mtime=R.EXE.stat().st_mtime_ns
        watched=[S.XR/"tools/recomp/translator.py",S.XR/"tools/recomp/lifter.py",
                 S.XR/"templates/runtime/recomp_types.h",S.XR/"tools/disasm/functions.py",
                 S.XR/"tools/abi_analysis/analyzer.py",R.DECOMP/"engine/functions.csv",
                 V.ROOT/"tools/pipeline/sh2_compat.py",V.ROOT/"runtime/guest/sh2_calls_host.c"]
        hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        code,instructions,catalog,commands=build()
        report.update({"catalog":catalog,"compile_commands":commands,"source_hashes":hashes,
                       "translated_functions":2,"translated_instructions":sum(map(len,instructions.values())),
                       "calls":1,"indirect_calls":0,"external_dependencies":[]})
        required={i.address for values in instructions.values() for i in values}
        conditionals={i.address for values in instructions.values() for i in values if i.mnemonic=="je"}
        for opt in ("O0","O2"):
            for mode in ("binary","flat"):
                env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                row={"optimization":opt,"dispatch":mode,"passed":0,"failed":0,"errors":0,
                     "ebp_bridge_disagreements":0,"examples":[]}
                covered=set();edges=set()
                for index in range(len(deterministic_cases())+random_count):
                    vector=make_vector(make_case(index),index)
                    original=oracle(code,instructions,vector)
                    actual=S.native(BUILD/("native-"+opt),vector,ENTRY,extra_words=12,env=env)
                    delta=compare(actual,original,vector)
                    key="errors" if "error" in actual or "error" in original else ("failed" if delta else "passed")
                    row[key]+=1
                    if "error" not in original:
                        trace=original["trace"];covered.update(trace)
                        edges.update((a,b) for a,b in zip(trace,trace[1:]) if a in conditionals)
                    if "error" not in original and "error" not in actual:
                        row["ebp_bridge_disagreements"]+=actual["registers"][5]!=original["state"][5]
                    if delta and len(row["examples"])<3:
                        row["examples"].append({"index":index,"delta":delta,"native_error":actual.get("error"),
                            "oracle_error":original.get("error"),"violations":original.get("violations")})
                row["all_instructions_exercised"]=covered==required
                row["conditional_outcomes_covered"]=len(edges)
                if covered!=required or len(edges)!=4:row["errors"]+=1
                report["results"].append(row)
        report["input_unchanged"]=hashlib.sha256(R.verify_input()).hexdigest()==before and R.EXE.stat().st_mtime_ns==mtime
        report["sources_unchanged"]=all(V.digest(p)==hashes[str(p.relative_to(V.ROOT))] for p in watched)
    except Exception:
        import traceback
        (BUILD/"private-error.txt").write_text(traceback.format_exc())
        report["stage_error"]="Real graph setup/translation/validation failed; private diagnostics under build/."
    report["totals"]={key:sum(row[key] for row in report["results"]) for key in ("passed","failed","errors")}
    report["success"]=bool(report["results"]) and not report["stage_error"] and report.get("input_unchanged") and report.get("sources_unchanged") and not(report["totals"]["failed"] or report["totals"]["errors"])
    (BUILD/"results.json").write_text(json.dumps(report,indent=2)+"\n")
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--random-count",type=int,default=512)
    args=parser.parse_args()
    if args.random_count<0:parser.error("Count must be nonnegative.")
    report=run_validation(args.random_count)
    print(json.dumps({key:report[key] for key in ("totals","stage_error","success")},indent=2))
    return 0 if report["success"] else 1


if __name__=="__main__":sys.exit(main())

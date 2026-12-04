#!/usr/bin/env python3
"""Synthetic x86 CAS import differential validation through the existing SH2 pipeline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import struct
import sys
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.validation import validate_recomp as V;from tools.validation import validate_sh2_backend as S;from tools.validation import validate_sh2_calls as C
from tools.pipeline import prepare_executable as A;from tools.contracts import guest_process as P;from tools.pipeline import discover_sh2_functions as D;from tools.contracts import startup_spec as K
from tools.pipeline.arm64_audit import target_settings,binary_name
BUILD=V.ROOT/"build/test-work/interlocked-validation"
SEED=0x5053594B
DEST=0x11000
SLOT=DEST+4
TOKEN=0xFE000070


def build(target="native"):
    import capstone
    BUILD.mkdir(parents=True,exist_ok=True)
    if V.command(["git","-C",S.SH2,"rev-parse","HEAD"],V.ROOT).strip()!=S.PIN:
        raise ValueError("SH2 reference revision changed.")
    V.command(["as","--32","-o",BUILD/"fixture.o",V.ROOT/"tests/recomp/cas_probe.S"],BUILD)
    V.command(["ld","-m","elf_i386","-Ttext",hex(V.CODE),"-e","cas_probe","-o",BUILD/"fixture.elf",BUILD/"fixture.o"],BUILD)
    V.command(["objcopy","-O","binary","-j",".text",BUILD/"fixture.elf",BUILD/"fixture.bin"],BUILD)
    code=(BUILD/"fixture.bin").read_bytes()
    V.write_synthetic_pe(code,BUILD/"fixture.exe");A.prepare_file(BUILD/"fixture.exe",BUILD/"fixture.xbe")
    p=P.layout((BUILD/"fixture.exe").read_bytes())
    assert p["base"]+p["size"]==DEST
    p["regions"].insert(-1,{"address":DEST,"size":P.PAGE,"permissions":3,"name":"synthetic-data"})
    p["image"]+=bytes(P.PAGE);p["size"]+=P.PAGE
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    instructions=list(md.disasm(code,V.CODE));site=next(i.address for i in instructions if i.mnemonic=="call")
    imports={"InterlockedCompareExchange":{"iat":hex(SLOT),"site":hex(site),"token":hex(TOKEN)}}
    catalog=D.analyze(BUILD/"fixture.xbe",[{"entry":V.CODE,"size":len(code),"name":"cas_probe",
        "sha256":hashlib.sha256(code).hexdigest(),"verified_imports":{site:SLOT},"verified_stack_argument_slots":3}])
    if catalog["blocked"]:raise ValueError("Synthetic dependency audit failed.")
    config,xbe=A.configure(BUILD/"fixture.xbe");_,backend=S.load_backend()
    row=catalog["functions"][0];ft=S.make_translator(xbe.raw_data,{V.CODE:row},trace_functions={V.CODE})
    body=ft.translate_function(V.CODE,row)
    if not body or "RECOMP_UNIMPL" in body or ft.lifter.unimplemented:raise ValueError("Synthetic CAS translation failed.")
    symbol=re.search(r"void\s+(\w+)\(void\)",body).group(1)
    P.write_config(p,BUILD,imports=imports)
    cfg=(f"#define CALLER_DIRECT 0x{V.CODE:x}u\n#define CALLER_INDIRECT 0u\n"
         "#define IS_CALLEE_VA(va) 0\n#define EXPECTED_DEPTH 1\n#define EXPECTED_CALLEE_ENTRIES 0\n"
         f"#define CODE_LO 0x{V.CODE:x}u\n#define CODE_HI 0x{V.CODE+len(code):x}u\n"
         "#define SH2_PROCESS_FIXTURE 1\n#define SH2_CAS_PROBE 1\n")
    commands=C.compile_group([(V.CODE,symbol,body)],backend,BUILD,cfg,target=target)
    return p,imports,instructions,commands


def cases():
    return [(0,1,0),(1,2,0),(0xFFFFFFFF,0,0xFFFFFFFF),(0x80000000,0x7FFFFFFF,0x80000000),
            (0x7FFFFFFF,0x80000000,0xFFFFFFFF),(0,0,0),(0xFFFFFFFF,0xFFFFFFFF,0),
            (0x80000000,0x80000000,0x80000000),(1,1,1),(0,0xFFFFFFFF,1)]


def make_case(index):
    rng=random.Random(SEED^index)
    if index<len(cases()):old,value,comparand=cases()[index]
    else:
        old=rng.getrandbits(32);value=rng.getrandbits(32)
        comparand=old if index&1 else (old^0xFFFFFFFF)
    return {"old":old,"exchange":value,"comparand":comparand,"dest":DEST}


def vector(p,imports,case,index):
    rng=random.Random(SEED^index^0xB00);regs=[rng.getrandbits(32) for _ in range(8)];regs[4]=K.ESP
    m=bytearray(P.initialize(p,regs,rng.randbytes(K.STACK_SIZE),imports))
    for a,v in ((DEST,case["old"]),(regs[4]+4,case["dest"]),(regs[4]+8,case["exchange"]),(regs[4]+12,case["comparand"])):
        P.write32(p,m,a,v)
    return regs,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(m)


def oracle(p,imports,instructions,v):
    from unicorn import UC_HOOK_CODE,UcError
    from unicorn import x86_const as X
    u,ids=P.unicorn_process(p,v,imports);events=[];trace=[];errors=[];writes=[]
    allowed={i.address for i in instructions}
    def hook(uc,a,size,_):
        if a==TOKEN:
            sp=uc.reg_read(ids[4]);ret,dest,value,comparand=struct.unpack("<4I",uc.mem_read(sp,16))
            if dest%4 or not P.accessible(p["regions"],dest,4,3):
                errors.append("invalid_atomic_pointer");uc.emu_stop();return
            previous=int.from_bytes(uc.mem_read(dest,4),"little")
            # Independent integer contract. No common C serializer or atomic helper.
            if previous==comparand:
                uc.mem_write(dest,value.to_bytes(4,"little"));writes.append((dest,4,value))
            after=int.from_bytes(uc.mem_read(dest,4),"little")
            events.append([1,sp,ret,dest,value,comparand,previous,after])
            uc.reg_write(ids[0],previous);uc.reg_write(ids[4],sp+16);uc.reg_write(X.UC_X86_REG_EIP,ret);return
        if a not in allowed:errors.append("unexpected_code");uc.emu_stop();return
        trace.append(a)
    u.hook_add(UC_HOOK_CODE,hook)
    try:u.emu_start(V.CODE,K.RETURN,count=30,timeout=1000000)
    except UcError:return {"error":"original_execution"}
    if errors or u.reg_read(X.UC_X86_REG_EIP)!=K.RETURN:return {"error":"original_boundary","details":errors}
    return {"state":[u.reg_read(r) for r in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
            "memory":P.unicorn_snapshot(u,p,len(v[3])),"events":events,"trace":trace,"writes":writes}


def compare(p,imports,n,o,v,c):
    if "error" in n or "error" in o:return ["execution_error"]
    r=v[0];sp=r[4];old=c["old"]
    expected_value=c["exchange"] if c["comparand"]==old else old
    ret=int(imports["InterlockedCompareExchange"]["site"],16)+6
    expected=bytearray(v[3])
    for a,value in ((sp-4,c["comparand"]),(sp-8,c["exchange"]),(sp-12,c["dest"]),(sp-16,ret),(DEST,expected_value)):
        P.write32(p,expected,a,value)
    regs=[old,c["exchange"],c["comparand"],r[3],sp+4,r[5],r[6],r[7]]
    event=[1,sp-16,ret,c["dest"],c["exchange"],c["comparand"],old,expected_value]
    errors=[]
    if o["state"][:8]!=regs or n["registers"]!=regs:errors.append("independent_registers")
    if n["df"]!=((o["state"][8]>>10)&1):errors.append("df")
    if n["memory"]!=expected or o["memory"]!=expected:errors.append("independent_memory")
    if o["events"]!=[event] or n["extra"]!=[1,0,1,1,1]+event+[0]*32:errors.append("api_trace")
    writes=[(DEST,4,c["exchange"])] if old==c["comparand"] else []
    if o["writes"]!=writes:errors.append("oracle_write_condition")
    return errors


def run(random_count=128,target="native",*,fixture=None):
    watched=[V.ROOT/n for n in ("tools/validation/validate_interlocked.py","runtime/guest/interlocked_fixture.h","tests/recomp/cas_probe.S",
             "runtime/guest/sh2_calls_host.c","runtime/guest/guest_process_fixture.h","tools/pipeline/sh2_compat.py",
             "tools/validation/validate_sh2_calls.py","tools/pipeline/prepare_executable.py","tools/contracts/guest_process.py")]
    watched += [S.XR/n for n in ("tools/recomp/translator.py","tools/recomp/lifter.py","templates/runtime/recomp_types.h")]
    hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
    p,imports,ins,commands=fixture if fixture is not None else build(target);runner=target_settings(target)[3]
    report={"target":target,"seed":SEED,"random_count":random_count,"compiled":True,"execution_attempted":False,
            "compile_commands":commands,"backend_revision":S.PIN,"translated_functions":1,"translated_instructions":len(ins),
            "deterministic_count":len(cases()),"not_observed":["arithmetic EFLAGS","general architectural post-return EBP/EIP"],
            "results":[],"totals":{"passed":0,"failed":0,"errors":0}}
    for opt in ("O0","O2"):
        for mode in ("binary","flat"):
            env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
            if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
            row={"optimization":opt,"dispatch":mode,"passed":0,"failed":0,"errors":0,"examples":[]}
            covered=set()
            for i in range(len(cases())+random_count):
                c=make_case(i);v=vector(p,imports,c,i);o=oracle(p,imports,ins,v)
                n=S.native(BUILD/binary_name(opt,target),v,V.CODE,extra_words=45,input_words=[0]*8,runner=runner,env=env)
                report["execution_attempted"]=True;delta=compare(p,imports,n,o,v,c)
                if "error" not in o:covered.update(o["trace"])
                key="errors" if "error" in n or "error" in o else "failed" if delta else "passed"
                row[key]+=1
                if delta and len(row["examples"])<2:row["examples"].append({"input":i,"differences":delta})
            row["all_instructions_exercised"]=covered=={i.address for i in ins}
            if not row["all_instructions_exercised"]:row["errors"]+=1
            report["results"].append(row)
    report["totals"]={k:sum(r[k] for r in report["results"]) for k in ("passed","failed","errors")}
    report["success"]=not(report["totals"]["failed"] or report["totals"]["errors"])
    report["source_hashes"]=hashes
    report["sources_unchanged"]=all(V.digest(p)==hashes[str(p.relative_to(V.ROOT))] for p in watched)
    report["success"]=report["success"] and report["sources_unchanged"]
    (BUILD/("results.json" if target=="native" else "arm64-results.json")).write_text(json.dumps(report,indent=2)+"\n")
    return report


def stress(target="native"):
    """Probe the reused host atomic primitive, not a guest multithreaded CRT."""
    compiler,cflags,ldflags,runner=target_settings(target);rows=[]
    BUILD.mkdir(parents=True,exist_ok=True)
    for opt in ("O0","O2"):
        binary=BUILD/("atomic-stress-"+target+"-"+opt)
        args=[compiler,"-std=c11",*cflags,"-"+opt,"-pthread","-I",str(S.XR/"templates/runtime"),
              "-I",str(V.ROOT/"tests/recomp"),str(V.ROOT/"tests/recomp/cas_stress.c"),*ldflags,"-o",str(binary)]
        V.command(args,BUILD)
        result=V.command([*runner,binary],BUILD,timeout=20).strip()
        if result!="40000 successful increments; 40000 unique previous values":raise ValueError("Atomic stress failed.")
        rows.append({"target":target,"optimization":opt,"threads":4,"increments":40000,
                     "unique_previous_values":40000,"command":list(map(str,args)),"executed":True})
    (BUILD/("atomic-stress-"+target+".json")).write_text(json.dumps(rows,indent=2)+"\n")
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",choices=("native","aarch64"),default="native")
    parser.add_argument("--random-count",type=int,default=128)
    parser.add_argument("--stress-only",action="store_true");args=parser.parse_args()
    if args.stress_only:
        print(json.dumps(stress(args.target),indent=2));return 0
    if args.random_count<0:parser.error("Count must be nonnegative.")
    r=run(args.random_count,args.target)
    print(json.dumps({k:r[k] for k in ("target","totals","success")},indent=2))
    return 0 if r["success"] else 1
if __name__=="__main__":sys.exit(main())

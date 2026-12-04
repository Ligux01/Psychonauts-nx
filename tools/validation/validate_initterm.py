#!/usr/bin/env python3
"""Bounded _initterm_e compatibility validation using generated synthetic callbacks."""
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
from tools.contracts import initterm_oracle as O
from tools.pipeline.arm64_audit import target_settings,binary_name
BUILD=V.ROOT/"build/test-work/initializer-validation"
SEED=0x5053594C
DATA=0x11000
TABLE=0x11100
TOKEN=0xFE0000B0
GOOD=("initializer_a","initializer_b","initializer_c")
NAMES=("initializer_probe",*GOOD,"bad_initializer_register","bad_initializer_cleanup")
EXTRA_WORDS=313


def build(target="native"):
    import capstone
    BUILD.mkdir(parents=True,exist_ok=True)
    if V.command(["git","-C",S.SH2,"rev-parse","HEAD"],V.ROOT).strip()!=S.PIN:raise ValueError("SH2 pin changed.")
    V.command(["as","--32","-o",BUILD/"fixture.o",V.ROOT/"tests/recomp/initterm_probe.S"],BUILD)
    V.command(["ld","-m","elf_i386","-Ttext",hex(V.CODE),"-e","initializer_probe","-o",BUILD/"fixture.elf",BUILD/"fixture.o"],BUILD)
    V.command(["objcopy","-O","binary","-j",".text",BUILD/"fixture.elf",BUILD/"fixture.bin"],BUILD)
    code=(BUILD/"fixture.bin").read_bytes();functions={}
    for line in V.command(["nm","-S","--defined-only",BUILD/"fixture.elf"],BUILD).splitlines():
        fields=line.split()
        if len(fields)==4 and fields[3] in NAMES:functions[fields[3]]=(int(fields[0],16),int(fields[1],16))
    if set(functions)!=set(NAMES):raise ValueError("Synthetic initializer symbols missing.")
    V.write_synthetic_pe(code,BUILD/"fixture.exe");A.prepare_file(BUILD/"fixture.exe",BUILD/"fixture.xbe")
    p=P.layout((BUILD/"fixture.exe").read_bytes());assert p["base"]+p["size"]==DATA
    p["regions"].insert(-1,{"address":DATA,"size":P.PAGE,"permissions":3,"name":"synthetic-data"})
    p["image"]+=bytes(P.PAGE);p["size"]+=P.PAGE
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    ins={a:list(md.disasm(code[a-V.CODE:a-V.CODE+n],a)) for a,n in functions.values()}
    root=functions["initializer_probe"][0];site=next(i.address for i in ins[root] if i.mnemonic=="call")
    imports={"_initterm_e":{"iat":hex(DATA+4),"site":hex(site),"token":hex(TOKEN)}}
    specs=[{"entry":a,"size":n,"name":name,"sha256":hashlib.sha256(code[a-V.CODE:a-V.CODE+n]).hexdigest(),
            **({"verified_imports":{site:DATA+4}} if name=="initializer_probe" else {})} for name,(a,n) in functions.items()]
    catalog=D.analyze(BUILD/"fixture.xbe",specs)
    if catalog["blocked"]:raise ValueError("Synthetic dependency audit failed.")
    config,xbe=A.configure(BUILD/"fixture.xbe");_,backend=S.load_backend()
    db={int(r["start"],16):r for r in catalog["functions"]};ft=S.make_translator(xbe.raw_data,db,trace_functions=set(db))
    bodies=[]
    for a,row in sorted(db.items()):
        body=ft.translate_function(a,row)
        if not body or "RECOMP_UNIMPL" in body or ft.lifter.unimplemented:raise ValueError("Unsupported synthetic instruction.")
        symbol=re.search(r"void\s+(\w+)\(void\)",body).group(1);bodies.append((a,symbol,body))
    P.write_config(p,BUILD,imports=imports)
    others=" || ".join(f"(va)==0x{a:x}u" for a,_ in functions.values() if a!=root)
    cfg=(f"#define CALLER_DIRECT 0x{root:x}u\n#define CALLER_INDIRECT 0u\n#define IS_CALLEE_VA(va) ({others})\n"
         f"#define CODE_LO 0x{V.CODE:x}u\n#define CODE_HI 0x{V.CODE+len(code):x}u\n"
         "#define SH2_PROCESS_FIXTURE 1\n#define SH2_INITTERM_PROBE 1\n")
    commands=C.compile_group(bodies,backend,BUILD,cfg,target=target)
    O.reference_image()
    return p,imports,functions,ins,commands


def cases():
    return [{"slots":[]},{"slots":[None,None]},{"slots":[0]},{"slots":[0,1,2]},
            {"slots":[0,1,2],"results":[0,7,0]},{"slots":[2,0,1],"results":[0,0,0x80000000]},
            {"slots":[None,0,None,1,2]},{"slots":[0,0,1]},{"slots":[1,0,0],"mutate":True,"results":[0,0,9]},
            {"slots":[0,"unresolved"],"results":[0xFFFFFFFF,0,0]},{"slots":[],"null_empty":True},
            {"slots":[None,2],"results":[0,0,0xFFFFFFFF]},{"slots":[None,0,1,2]*4},
            {"slots":[2,1,0]}]


def make_case(index,functions):
    rng=random.Random(SEED^index)
    c={"slots":[rng.choice((None,None,0,1,2)) for _ in range(rng.randrange(17))],
       "results":[rng.getrandbits(32) if rng.randrange(4)==0 else 0 for _ in range(3)],"mutate":False,"null_empty":False}
    if index<len(cases()):
        c.update(results=[0,0,0],mutate=False,null_empty=False);c.update(cases()[index])
    c["targets"]=[0 if x is None else V.CODE+0x700 if x=="unresolved" else functions[GOOD[x]][0] for x in c["slots"]]
    c["mutation_target"]=functions["initializer_c"][0]
    return c


def vector(p,imports,c,index):
    rng=random.Random(SEED^index^0xB00);r=[rng.getrandbits(32) for _ in range(8)];r[4]=K.ESP
    m=bytearray(P.initialize(p,r,rng.randbytes(K.STACK_SIZE),imports))
    begin=0 if c.get("null_empty") else c.get("begin",TABLE)
    end=0 if c.get("null_empty") else c.get("end",begin+4*len(c["targets"]))
    for a,value in ((r[4]+4,begin),(r[4]+8,end),(DATA+12,0),(DATA+16,int(c["mutate"])),(DATA+20,c["mutation_target"])):
        P.write32(p,m,a,value)
    for i,v in enumerate(c["results"]):P.write32(p,m,DATA+0x20+4*i,v)
    for i,v in enumerate(c["targets"]):P.write32(p,m,TABLE+4*i,v)
    return r,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(m)


def oracle(p,imports,functions,instructions,v):
    from unicorn import UC_HOOK_CODE,UcError
    from unicorn import x86_const as X
    u,ids=P.unicorn_process(p,v,imports);walker=O.ReferenceWalker(u,ids,p,known_targets={a for a,_ in functions.values() if a!=V.CODE})
    allowed={i.address for seq in instructions.values() for i in seq};trace=[];errors=[]
    def hook(uc,a,size,_):
        if a==TOKEN:walker.start();return
        if walker.code_hook(a):return
        walker.callback_entry(a)
        if a not in allowed:errors.append("unexpected_synthetic_code");uc.emu_stop();return
        trace.append(a)
    u.hook_add(UC_HOOK_CODE,hook)
    try:u.emu_start(V.CODE,K.RETURN,count=1500,timeout=1000000)
    except UcError:return {"error":"original_execution"}
    if walker.error or errors or u.reg_read(X.UC_X86_REG_EIP)!=K.RETURN:return {"error":"original_contract","details":walker.error or errors}
    return {"state":[u.reg_read(r) for r in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
            "memory":P.unicorn_snapshot(u,p,len(v[3])),"trace":trace,"initializer":walker.wire(),"dispatches":walker.dispatches}


def expected(p,imports,functions,v,c):
    r=v[0];e=r[4];sp=e-12;ret=int(imports["_initterm_e"]["site"],16)+6
    begin=0 if c.get("null_empty") else c.get("begin",TABLE);end=0 if c.get("null_empty") else c.get("end",begin+4*len(c["targets"]))
    m=bytearray(v[3]);slots=list(c["targets"]);events=[];order=[];ecx=r[1];edx=end;result=0
    for a,value in ((e-4,end),(e-8,begin),(e-12,ret)):P.write32(p,m,a,value)
    ids={functions[name][0]:i for i,name in enumerate(GOOD)}
    for i in range(len(slots)):
        target=slots[i];row=[0]*16;row[0]=begin+4*i;row[1]=target
        if not target:row[2]=sp;row[12]=sp;events.append(row);continue
        cb=ids[target];P.write32(p,m,sp-4,O.CALLBACK_RETURN)
        row[2:12]=[sp-4,O.CALLBACK_RETURN,target,ecx,edx,r[3],r[6],r[7],r[5],1]
        P.write32(p,m,DATA+0x40+4*len(order),cb);order.append(cb);P.write32(p,m,DATA+12,len(order))
        if cb==1 and c["mutate"]:
            P.write32(p,m,TABLE+8,c["mutation_target"])
            if len(slots)>2:slots[2]=c["mutation_target"]
        result=c["results"][cb];ecx=0xCCCC0000+cb;edx=0xDDDD0000+cb
        row[12:16]=[sp,result,ecx,edx];events.append(row)
        if result:break
    regs=[result,ecx,edx,r[3],e+4,r[5],r[6],r[7]]
    entry=[sp,ret,begin,end,sp+4,result,1,r[5]]
    wire=entry+[len(events),len(order),1,0]+[x for row in events for x in row]+[0]*(256-16*len(events))
    return m,regs,wire,order


def compare(p,imports,functions,n,o,v,c):
    if "error" in n or "error" in o:return ["execution_error"]
    m,regs,wire,order=expected(p,imports,functions,v,c);errors=[]
    if n["registers"]!=regs or o["state"][:8]!=regs:errors.append("independent_register_contract")
    if n["memory"]!=m or o["memory"]!=m:errors.append("independent_memory_contract")
    if n["df"]!=((o["state"][8]>>10)&1) or n["df"]!=((v[1]>>10)&1):errors.append("df")
    expected_extra=[1,len(order),2 if order else 1,1,0]+[0]*40+wire
    if n["extra"]!=expected_extra or o["initializer"]!=wire:errors.append("independent_callback_order_abi_result")
    dispatches=[[functions[GOOD[cb]][0],v[0][4]-16,O.CALLBACK_RETURN] for cb in order]
    if o["dispatches"]!=dispatches:errors.append("original_callback_dispatch")
    return errors


def run(random_count=128,target="native",*,fixture=None):
    watched=[V.ROOT/n for n in ("tools/validation/validate_initterm.py","tools/contracts/initterm_oracle.py","runtime/guest/initterm_fixture.h",
      "tests/recomp/initterm_probe.S","tests/recomp/initterm_oracle.S","runtime/guest/sh2_calls_host.c","runtime/guest/guest_process_fixture.h",
      "tools/validation/validate_sh2_calls.py","tools/pipeline/sh2_compat.py","tools/pipeline/discover_sh2_functions.py",
      "tools/contracts/guest_process.py","tools/pipeline/prepare_executable.py","tools/pipeline/arm64_audit.py")]
    watched += [S.XR/n for n in ("tools/recomp/translator.py","tools/recomp/lifter.py","templates/runtime/recomp_types.h")]
    hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
    p,imports,functions,ins,commands=fixture if fixture is not None else build(target)
    report={"target":target,"seed":SEED,"random_count":random_count,"deterministic_count":len(cases()),"compiled":True,
            "execution_attempted":False,"compile_commands":commands,"results":[],
            "oracle":"Project-owned x86 contract reference, not the unavailable MSVCR90 DLL"}
    positive={functions[n][0] for n in ("initializer_probe",*GOOD)}
    required={i.address for a,seq in ins.items() if a in positive for i in seq}
    import capstone
    conditional={i.address for a,seq in ins.items() if a in positive for i in seq if i.group(capstone.CS_GRP_JUMP) and i.mnemonic!="jmp"}
    for opt in ("O0","O2"):
        for mode in ("binary","flat"):
            env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
            if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
            row={"optimization":opt,"dispatch":mode,"passed":0,"failed":0,"errors":0,"examples":[]};covered=set();edges=set()
            for index in range(len(cases())+random_count):
                c=make_case(index,functions);c["mutation_target"]=functions["initializer_c"][0]
                v=vector(p,imports,c,index);o=oracle(p,imports,functions,ins,v)
                n=S.native(BUILD/binary_name(opt,target),v,V.CODE,extra_words=EXTRA_WORDS,input_words=[0]*8,
                           runner=target_settings(target)[3],env=env)
                report["execution_attempted"]=True;delta=compare(p,imports,functions,n,o,v,c)
                key="errors" if "error" in n or "error" in o else "failed" if delta else "passed";row[key]+=1
                if "error" not in o:
                    covered.update(o["trace"]);edges.update((a,b) for a,b in zip(o["trace"],o["trace"][1:]) if a in conditional)
                if delta and len(row["examples"])<2:row["examples"].append({"input":index,"differences":delta,"oracle_error":o.get("details")})
            row["all_positive_instructions_exercised"]=covered==required
            row["conditional_outcomes"]=len(edges)
            if covered!=required or len(edges)!=2*len(conditional):row["errors"]+=1
            report["results"].append(row)
    report["totals"]={k:sum(r[k] for r in report["results"]) for k in ("passed","failed","errors")}
    report["source_hashes"]=hashes;report["sources_unchanged"]=all(V.digest(p)==hashes[str(p.relative_to(V.ROOT))] for p in watched)
    report["success"]=not(report["totals"]["failed"] or report["totals"]["errors"]) and report["sources_unchanged"]
    (BUILD/("results.json" if target=="native" else "arm64-results.json")).write_text(json.dumps(report,indent=2)+"\n")
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--target",choices=("native","aarch64"),default="native")
    ap.add_argument("--random-count",type=int,default=128);args=ap.parse_args()
    if args.random_count<0:ap.error("Count must be nonnegative.")
    r=run(args.random_count,args.target);print(json.dumps({k:r[k] for k in ("target","totals","success")},indent=2))
    return 0 if r["success"] else 1
if __name__=="__main__":sys.exit(main())

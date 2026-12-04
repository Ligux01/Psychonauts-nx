#!/usr/bin/env python3
"""Read-only, seven-node bounded first-initializer dependency audit; no game execution."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.validation import validate_real_function as R;from tools.validation import validate_recomp as V;from tools.pipeline import prepare_executable as P
from tools.pipeline import audit_initializers as A;from tools.pipeline import discover_sh2_functions as D;from tools.pipeline import analyze_startup as T
ROOT=0x6ED6BE
RANGES={ROOT:225,0x6EDC26:38,0x6EDE49:3,0x6EDE14:43,0x6EE012:6,0x6EE00C:6,0x6EDE46:3}
WORK=V.ROOT/"build/fixtures/phase12/initializer-audit"
IMPORTS={0x6ED724:0x700140,0x6ED72C:0x70018C,0x6ED73E:0x700144,0x6ED74C:0x700148,
         0x6ED77E:0x700154,0x6ED795:0x700158}
TAILS={0x6EE012:0x700350,0x6EE00C:0x700130}


def audit(*,ranges=None):
    import capstone,pefile
    ranges=RANGES if ranges is None else ranges
    if ranges!=RANGES or len(ranges)>7 or sum(ranges.values())>324:raise ValueError("Only seven reviewed initializer ranges / 324 bytes may be audited.")
    data=R.verify_input();mtime=R.EXE.stat().st_mtime_ns;WORK.mkdir(parents=True,exist_ok=True)
    P.prepare_file(R.EXE,WORK/"Psychonauts.xbe")
    pe=pefile.PE(data=data);base=pe.OPTIONAL_HEADER.ImageBase
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    imports={i.address:{"dll":d.dll.decode(),"name":i.name.decode() if i.name else "#"+str(i.ordinal)}
             for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
    table=struct.unpack("<4I",pe.get_data(0x701EA4-base,16))
    if table!=(0,ROOT,0x6EDA45,0x6EDC0C):raise ValueError("Original C table changed.")
    nodes=[];specs=[];sequences={}
    for address,size in ranges.items():
        raw=pe.get_data(address-base,size);ins=list(md.disasm(raw,address));sequences[address]=ins
        if sum(i.size for i in ins)!=size:raise ValueError("Incomplete initializer decoding.")
        if address not in TAILS:
            candidate=A.recover(WORK/"Psychonauts.xbe",address,address+size)
            if not candidate["structural_boundary_closed"] or candidate["size"]!=size:raise ValueError("Initializer structural extent changed.")
        else:
            if len(ins)!=1 or ins[0].mnemonic!="jmp" or ins[0].operands[0].mem.disp!=TAILS[address]:
                raise ValueError("IAT thunk changed.")
        calls=[];branches=[];mem=[];register_writes=set();stack_refs=[]
        for i in ins:
            try:register_writes.update(i.reg_name(x) for x in i.regs_access()[1])
            except capstone.CsError:pass
            if i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP):
                op=i.operands[0];dest=op.imm if op.type==capstone.x86.X86_OP_IMM else None
                slot=op.mem.disp if op.type==capstone.x86.X86_OP_MEM and not op.mem.base and not op.mem.index else None
                item={"site":hex(i.address),"kind":i.mnemonic,"target":hex(dest) if dest is not None else None,
                      "iat":hex(slot) if slot is not None else None,
                      "import":imports.get(slot) if slot else T.thunk_import(pe,dest,imports) if dest and i.group(capstone.CS_GRP_CALL) else None}
                (calls if i.group(capstone.CS_GRP_CALL) else branches).append(item)
            for op in i.operands:
                if op.type==capstone.x86.X86_OP_MEM:
                    if not op.mem.base and not op.mem.index:
                        mem.append({"site":hex(i.address),"operation":i.mnemonic,"address":hex(op.mem.disp&0xffffffff),
                                    "width":op.size,"read":bool(op.access&capstone.CS_AC_READ),"write":bool(op.access&capstone.CS_AC_WRITE),
                                    "import":imports.get(op.mem.disp)})
                    if op.mem.base in (capstone.x86.X86_REG_ESP,capstone.x86.X86_REG_EBP):
                        stack_refs.append({"site":hex(i.address),"base":i.reg_name(op.mem.base),"displacement":op.mem.disp,"width":op.size})
        digest=hashlib.sha256(raw).hexdigest()
        specs.append({"name":"candidate_"+hex(address)[2:],"entry":address,"size":size,"sha256":digest,
                      **({"verified_imports":IMPORTS} if address==ROOT else {}),
                      **({"verified_import_tail":TAILS[address]} if address in TAILS else {})})
        nodes.append({"address":hex(address),"end":hex(address+size),"size":size,"sha256":digest,"instructions":len(ins),
                      "calls":calls,"branches":branches,"absolute_memory":mem,"stack_references":stack_refs,
                      "register_writes":sorted(register_writes),
                      "floating_point_instructions":[hex(i.address) for i in ins if i.mnemonic.startswith("f")],
                      "terminal_return_cleanup":ins[-1].operands[0].imm if ins[-1].mnemonic=="ret" and ins[-1].operands else 0 if ins[-1].mnemonic=="ret" else None,
                      "executed":False,"verified_abi":False})
    catalog=D.analyze(WORK/"Psychonauts.xbe",specs)
    # Exact immediate operands explain the latent indirect call without pretending
    # that the syntactic discovery graph or a runtime callback contract is verified.
    immediates=[op.imm for i in sequences[0x6EDC26] if i.mnemonic=="mov" for op in i.operands if op.type==capstone.x86.X86_OP_IMM]
    if immediates!=[0x77BA34,0x77BA34]:raise ValueError("Internal callback-table bound proof changed.")
    if not any(i.address==0x6ED779 and i.mnemonic=="push" and i.operands[0].imm==0x6EDE46 for i in sequences[ROOT]):
        raise ValueError("Math callback registration provenance changed.")
    from tools.contracts import seh_contract as H;from tools.contracts import guest_process as G
    process=H.process();initial=process["image"]+bytes(0x10000)+process["thread_image"]
    globals_={hex(a):G.read32(process,initial,a) for a in (0x795DF0,0x796154,0x796158,0x795E10,0x795E0C,0x796140,0x781FA4,0x781FA0)}
    # Separately bounded, previously reviewed startup ranges: static future
    # dependencies only, never additional functions approved for execution.
    future=[]
    for start,size,digest in ((0x6ED480,479,"cbb4c6a40279476df2f2670e4abd63a213851c19f69de4f015c26758ab5d15a0"),
                              (0x6ED435,75,"df5d7346856927d0772d39c98abc19407d83792941b2f3175c97740cd5f3b687")):
        raw=pe.get_data(start-base,size)
        if hashlib.sha256(raw).hexdigest()!=digest:raise ValueError("Previously reviewed continuation range changed.")
        calls=[]
        for ins in md.disasm(raw,start):
            if not ins.group(capstone.CS_GRP_CALL):continue
            op=ins.operands[0]
            target=op.imm if op.type==capstone.x86.X86_OP_IMM else None
            slot=op.mem.disp if op.type==capstone.x86.X86_OP_MEM and not op.mem.base and not op.mem.index else None
            calls.append({"site":hex(ins.address),"target":hex(target) if target is not None else None,
                "iat":hex(slot) if slot is not None else None,
                "import":imports.get(slot) if slot else T.thunk_import(pe,target,imports) if target else None})
        future.append({"address":hex(start),"size":size,"sha256":digest,"calls":calls,"executed_by_this_audit":False})
    if any(r["base"] in ("esp","ebp") and r["displacement"]>0 for r in nodes[0]["stack_references"]):
        raise ValueError("Unexpected first-initializer argument read.")
    report={"executable_sha256":hashlib.sha256(data).hexdigest(),"root":hex(ROOT),
      "table":{"begin":"0x701ea4","end":"0x701eb4","first_nonnull_slot":"0x701ea8","targets":[hex(x) for x in table]},
      "nodes":nodes,"selected_bytes":sum(ranges.values()),"decoded_instructions":sum(n["instructions"] for n in nodes),
      "upstream_discovery":catalog,"globals_loaded_values":globals_,
      "callback_registration":{"site":"0x6ed779","target":"0x6ede46","registration_import":"__setusermatherr","invoked_by_initializer":False},
      "internal_callback_table":{"begin":"0x77ba34","end":"0x77ba34","empty_literal_bounds":True,
          "indirect_site":"0x6edc40","runtime_verified":False,"discovery_still_conservatively_unresolved":True},
      "external_data":{"slot":"0x700150","name":"MSVCR90.dll!_adjust_fdiv","usage":"Loaded as a guest data pointer then dereferenced; never a function token.",
                       "ownership_verified":False},
      "fp_dependency":{"helper":"0x6ede14","import":"_controlfp_s","new_value":"0x10000","mask":"0x30000",
                       "error_import":"_invoke_watson","behavior_verified":False},
      "abi":{"caller":"_initterm_e int(void) callback contract","explicit_stack_argument_reads":False,
             "bare_ret":True,"static_normal_return":"EAX zero if all dependencies return normally",
             "upstream_estimates":"Heuristic only; not a verified ABI or executed return value."},
      "blockers":["No verified __set_app_type/_encode_pointer/__p__fmode/__p__commode/__setusermatherr/_configthreadlocale bridges",
                  "Guest ownership and writable pointer contracts for CRT modes and imported _adjust_fdiv data are unresolved",
                  "_controlfp_s environment/error behavior and _invoke_watson termination are unsupported",
                  "The internal empty-table proof has not been promoted to a reviewed runtime/discovery contract"],
      "future_static_ranges":future,
      "future_control_flow":{"initterm_e_return":"0x6ed514","nonzero_result_transfer":"0x6ed51a -> 0x6ed64d",
          "next_walker_call":"0x6ed538 -> _initterm","state_two_store":"0x6ed53f",
          "release_call":"0x6ed54f","argument_setup":"__getmainargs dependency in first static-table target 0x6ed435",
          "executed":False},
      "execution_approved":False,"execution_attempted":False,
      "closure_status":"All seven bounded code nodes and external service/data/registration edges enumerated; complete behavior remains unverified.",
      "input_unchanged":R.EXE.read_bytes()==data and R.EXE.stat().st_mtime_ns==mtime}
    pe.close()
    (WORK/"dependencies.json").write_text(json.dumps(report,indent=2)+"\n")
    return report


if __name__=="__main__":
    r=audit();print(json.dumps({k:r[k] for k in ("root","selected_bytes","decoded_instructions","execution_approved","input_unchanged","blockers")},indent=2))

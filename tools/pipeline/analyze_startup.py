#!/usr/bin/env python3
"""Read-only bounded startup dependency inventory; never translates or executes guest code."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import sys
if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.validation import validate_recomp as V
from tools.validation import validate_real_function as R


def decode_range(pe,start,size):
    import capstone
    if not 0<size<=4096:raise ValueError("Startup range exceeds the 4096-byte inspection bound.")
    base=pe.OPTIONAL_HEADER.ImageBase
    sections=[s for s in pe.sections if base+s.VirtualAddress<=start and
              start+size<=base+s.VirtualAddress+s.SizeOfRawData and s.Characteristics&0x20000000]
    if len(sections)!=1:raise ValueError("Startup range must be file-backed executable code.")
    raw=pe.get_data(start-base,size)
    if len(raw)!=size:raise ValueError("Truncated startup range.")
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    instructions=list(md.disasm(raw,start))
    if sum(i.size for i in instructions)!=size:raise ValueError("Incomplete startup range decoding.")
    return instructions,hashlib.sha256(raw).hexdigest()


def reachable_instructions(instructions,start):
    """Conservative local CFG: both conditional edges; calls may return.
    Does not claim feasibility of a branch or traverse exceptions/callbacks.
    """
    import capstone
    by={i.address:i for i in instructions};seen=set();pending=[start];outside=set()
    while pending:
        address=pending.pop()
        if address in seen:continue
        ins=by.get(address)
        if ins is None:outside.add(address);continue
        seen.add(address)
        if ins.group(capstone.CS_GRP_RET):continue
        if ins.group(capstone.CS_GRP_JUMP):
            if ins.operands[0].type==capstone.x86.X86_OP_IMM:pending.append(ins.operands[0].imm)
            if ins.mnemonic=="jmp":continue
        pending.append(ins.address+ins.size)
    return seen,outside


def import_operand(ins,iat):
    import capstone
    if not ins.operands:return None
    op=ins.operands[0]
    if op.type==capstone.x86.X86_OP_MEM and not op.mem.base and not op.mem.index and not op.mem.segment:
        return iat.get(op.mem.disp)
    return None


def thunk_import(pe,address,iat):
    # A six-byte jmp [IAT] can be classified without inventing a function boundary.
    try:instructions,_=decode_range(pe,address,6)
    except ValueError:return None
    return import_operand(instructions[0],iat) if len(instructions)==1 and instructions[0].mnemonic=="jmp" else None


def inspect_startup(pe,mappings,*,max_depth=2,max_functions=24,max_bytes=32768):
    import capstone
    if not 0<=max_depth<=2 or not 1<=max_functions<=24 or not 1<=max_bytes<=32768:
        raise ValueError("Startup inspection budget exceeded.")
    base=pe.OPTIONAL_HEADER.ImageBase;entry=base+pe.OPTIONAL_HEADER.AddressOfEntryPoint
    iat={i.address:{"dll":d.dll.decode(errors="replace"),"name":i.name.decode(errors="replace") if i.name else "#"+str(i.ordinal)}
         for d in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[]) for i in d.imports}
    by={int(r["address"],16):r for r in mappings}
    queue=[(entry,0)];seen=set();functions=[];deferred=[];used=0
    while queue:
        address,depth=queue.pop(0)
        if address in seen:continue
        seen.add(address);mapping=by.get(address)
        if mapping is None:
            deferred.append({"address":hex(address),"reason":"No verified mapping boundary."});continue
        size=int(mapping["size"])
        if len(functions)>=max_functions or used+size>max_bytes:
            deferred.append({"address":hex(address),"reason":"Inspection budget."});continue
        try:instructions,digest=decode_range(pe,address,size)
        except ValueError as exc:
            deferred.append({"address":hex(address),"reason":str(exc)});continue
        used+=size;reachable,outside=reachable_instructions(instructions,address)
        row={"address":hex(address),"mapping_name":mapping.get("name") or None,"size":size,
             "range_sha256":digest,"depth":depth,"decoded_instructions":len(instructions),
             "cfg_reachable_instructions":len(reachable),"calls":[],"tail_transfers":[],
             "fs_accesses":[],"absolute_data":[],"unresolved_indirect":[]}
        for n,ins in enumerate(instructions):
            is_call=ins.group(capstone.CS_GRP_CALL)
            is_jump=ins.group(capstone.CS_GRP_JUMP)
            reachable_here=ins.address in reachable
            if is_call or is_jump and ins.mnemonic=="jmp":
                op=ins.operands[0];target=op.imm if op.type==capstone.x86.X86_OP_IMM else None
                imported=import_operand(ins,iat) or (thunk_import(pe,target,iat) if target is not None else None)
                local=target is not None and address<=target<address+size
                if is_call or not local:
                    item={"site":hex(ins.address),"target":hex(target) if target is not None else None,
                          "import":imported,"cfg_reachable":reachable_here}
                    if op.type==capstone.x86.X86_OP_MEM and not op.mem.base and not op.mem.index:
                        item["pointer_slot"]=hex(op.mem.disp&0xFFFFFFFF)
                    # Metadata about adjacent immediate pushes, not ABI inference.
                    pushes=[]
                    for prev in reversed(instructions[max(0,n-2):n]):
                        if prev.mnemonic!="push" or prev.operands[0].type!=capstone.x86.X86_OP_IMM:break
                        pushes.append(prev.operands[0].imm&0xFFFFFFFF)
                    if pushes:item["adjacent_immediate_pushes"]=pushes
                    row["calls" if is_call else "tail_transfers"].append(item)
                    if reachable_here and not imported:
                        if target is None:row["unresolved_indirect"].append(item)
                        elif not local:
                            if depth<max_depth:queue.append((target,depth+1))
                            else:deferred.append({"address":hex(target),"reason":"Depth limit; statically referenced, not inspected."})
            for op in ins.operands:
                if op.type!=capstone.x86.X86_OP_MEM:continue
                if op.mem.segment==capstone.x86.X86_REG_FS:
                    row["fs_accesses"].append({"site":hex(ins.address),"offset":op.mem.disp,"operation":ins.mnemonic,"cfg_reachable":reachable_here})
                elif not op.mem.base and not op.mem.index and not op.mem.segment:
                    row["absolute_data"].append({"site":hex(ins.address),"address":hex(op.mem.disp&0xFFFFFFFF),
                                                "operation":ins.mnemonic,"cfg_reachable":reachable_here,"iat":iat.get(op.mem.disp)})
        functions.append(row)
    return {"entry":hex(entry),"functions":functions,"deferred":deferred,"analyzed_bytes":used,
            "budget":{"max_depth":max_depth,"max_functions":max_functions,"max_bytes":max_bytes},
            "import_inventory":[{"dll":d.dll.decode(errors="replace"),"count":len(d.imports)} for d in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[])],
            "limitations":["Conservative local CFG, not dynamic execution or proven path feasibility.",
                           "Calls assumed returning; exception handlers, data callbacks and initializer targets are not recursively followed.",
                           "Mapping boundaries are inspection bounds, not verified translation contracts."]}



def initializer_tables(pe,functions,mappings):
    """Read the two explicitly bounded CRT tables; never follow their pointers."""
    import struct
    by={int(r["address"],16):r for r in mappings};result=[]
    for fn in functions:
        for call in fn["calls"]:
            imported=call.get("import")
            if not imported or imported["name"] not in ("_initterm","_initterm_e"):continue
            args=call.get("adjacent_immediate_pushes",[])
            if len(args)!=2:continue
            begin,end=args;length=end-begin
            if not 0<=length<=8192 or length%4:raise ValueError("Initializer table exceeds bounded pointer inventory.")
            base=pe.OPTIONAL_HEADER.ImageBase
            sections=[s for s in pe.sections if base+s.VirtualAddress<=begin and
                      end<=base+s.VirtualAddress+s.SizeOfRawData]
            if len(sections)!=1:raise ValueError("Initializer table is not fully file-backed.")
            raw=pe.get_data(begin-base,length)
            if len(raw)!=length:raise ValueError("Truncated initializer table.")
            targets=[]
            for index,(target,) in enumerate(struct.iter_unpack("<I",raw)):
                if target:targets.append({"slot":hex(begin+4*index),"target":hex(target),
                                          "mapping_name":by.get(target,{}).get("name") or None,
                                          "mapped_boundary":target in by})
            result.append({"import":imported,"callsite":call["site"],"begin":hex(begin),"end":hex(end),
                           "slots":length//4,"nonnull_count":len(targets),"targets":targets,
                           "scope":"Pointer inventory only; not executed or recursively inspected."})
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=V.ROOT/"build/fixtures/startup-analysis/report.json")
    args=parser.parse_args()
    output=args.output.resolve()
    if not any(output.is_relative_to((V.ROOT/n).resolve()) for n in ("build","generated")):
        parser.error("Output must stay inside ignored build/ or generated/.")
    import pefile
    original=R.verify_input();mtime=R.EXE.stat().st_mtime_ns
    mappings=list(csv.DictReader((R.DECOMP/"engine/functions.csv").open()))
    pe=pefile.PE(data=original);report=inspect_startup(pe,mappings)
    report["initializer_tables"]=initializer_tables(pe,report["functions"],mappings)
    report["mapping_sha256"]=V.digest(R.DECOMP/"engine/functions.csv")
    report["executable_sha256"]=hashlib.sha256(original).hexdigest()
    report["input_unchanged"]=R.EXE.read_bytes()==original and R.EXE.stat().st_mtime_ns==mtime
    pe.close();output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"entry":report["entry"],"inspected_functions":len(report["functions"]),
                      "analyzed_bytes":report["analyzed_bytes"],"deferred":len(report["deferred"]),
                      "input_unchanged":report["input_unchanged"]},indent=2))
    return 0 if report["input_unchanged"] else 1


if __name__=="__main__":sys.exit(main())

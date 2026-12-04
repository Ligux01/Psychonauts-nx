#!/usr/bin/env python3
"""Read-only pointer audit and bounded SH2 recovery; no initializer execution."""
import argparse
from collections import Counter
import csv
import hashlib
import importlib
import json
from pathlib import Path
import sys
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.pipeline import analyze_startup as A;from tools.validation import validate_real_function as R;from tools.validation import validate_sh2_backend as S;from tools.pipeline import prepare_executable as P;from tools.validation import validate_recomp as V


def audit_tables(pe,tables,mappings):
    base=pe.OPTIONAL_HEADER.ImageBase
    by={int(r["address"],16):r for r in mappings};ranges=[(a,a+int(r["size"])) for a,r in by.items()]
    result=[]
    for table in tables:
        counts=Counter(int(t["target"],16) for t in table["targets"]);rows=[]
        for address,count in sorted(counts.items()):
            sections=[s for s in pe.sections if base+s.VirtualAddress<=address<base+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)]
            executable=bool(len(sections)==1 and sections[0].Characteristics&0x20000000)
            rows.append({"address":hex(address),"occurrences":count,"executable_address":executable,
                         "mapped_start":address in by,"mapping_name":by.get(address,{}).get("name") or None,
                         "inside_other_mapping":any(a<address<b for a,b in ranges),
                         "classification":"mapped executable function start" if executable and address in by else
                                          "executable address requiring boundary review" if executable else "non-executable/unmapped pointer"})
        result.append({"walker":table["import"]["name"],"begin":table["begin"],"end":table["end"],
                       "slots":table["slots"],"null_entries":table["slots"]-table["nonnull_count"],
                       "nonnull_entries":table["nonnull_count"],"distinct_targets":len(counts),
                       "duplicate_entries":sum(c-1 for c in counts.values()),
                       "all_targets_executable":all(r["executable_address"] for r in rows),"targets":rows})
    return result


def base_in_section(pe,section,address):
    return (pe.OPTIONAL_HEADER.ImageBase+section.VirtualAddress<=address<
            pe.OPTIONAL_HEADER.ImageBase+section.VirtualAddress+max(section.Misc_VirtualSize,section.SizeOfRawData))


def recover(path,address,limit):
    """Use upstream decoding/recursive reachability on a strictly bounded seed window."""
    if not address<limit<=address+512:raise ValueError("Recovery window must be <=512 bytes.")
    S.load_backend();prefix="_psychonauts_xboxrecomp."
    loader=importlib.import_module(prefix+"disasm.loader");engine_mod=importlib.import_module(prefix+"disasm.engine")
    _,xbe=P.configure(path)
    matches=[s for s in xbe.sections if s.virtual_addr<=address and limit<=s.virtual_addr+s.raw_size and s.flags&4]
    if len(matches)!=1:raise ValueError("Recovery window must be file-backed executable memory.")
    section=matches[0];offset=section.raw_addr+address-section.virtual_addr
    class Bounded(loader.BinaryImage):
        def read_bytes_at_va(self,va,size,name_hint=None):
            if not address<=va or va+size>limit:raise ValueError("Recovery escaped its window.")
            return super().read_bytes_at_va(va,size)
    window=loader.SectionInfo("initializer-candidate",address,limit-address,offset,limit-address,False,True,"RX")
    image=Bounded(str(path),xbe.raw_data,xbe.header.base_address,xbe.header.image_size,address,0,[window])
    engine=engine_mod.DisasmEngine(image);engine.linear_sweep(window)
    reached=engine.recursive_descent([address],[(address,limit)])
    ins=sorted((engine.instructions[a] for a in reached),key=lambda i:i.address)
    if not ins:raise ValueError("No decoded candidate entry.")
    end=max(i.end_address for i in ins);cursor=address;continuous=True;escapes=[];calls=[]
    for i in ins:
        if i.address!=cursor:continuous=False
        cursor=i.end_address
        if i.is_call:calls.append({"site":hex(i.address),"target":hex(i.call_target) if i.call_target is not None else None,"iat":hex(i.memory_ref) if i.memory_ref is not None else None})
        if i.is_branch and (i.jump_target is None or not address<=i.jump_target<end):
            escapes.append({"site":hex(i.address),"target":hex(i.jump_target) if i.jump_target is not None else None,"iat":hex(i.memory_ref) if i.memory_ref is not None else None})
    in_window_calls=[c for c in calls if c["target"] and address<=int(c["target"],16)<limit]
    closed=continuous and ins[-1].is_ret and not escapes and not in_window_calls
    raw=xbe.raw_data[offset:offset+end-address]
    return {"address":hex(address),"end":hex(end),"size":end-address,"range_sha256":hashlib.sha256(raw).hexdigest(),
            "instructions":len(ins),"window_end":hex(limit),"contiguous_reachable_decode":continuous,
            "terminal_return":ins[-1].is_ret,"external_transfers":escapes,"calls":calls,"in_window_calls":in_window_calls,
            "structural_boundary_closed":closed,
            "status":"bounded CFG boundary recovered; ABI and behavior unverified" if closed else
                     "heuristic candidate extent; unresolved layout/control flow",
            "not_a_verified_translation_manifest":True}


def recover_initializer_dependencies(path,pe,mappings,candidates):
    """One read-only dependency level, at most four missing direct starts."""
    mapped={int(row["address"],16) for row in mappings}
    targets=sorted({int(call["target"],16) for candidate in candidates for call in candidate["calls"]
                    if call["target"] and not call.get("import") and int(call["target"],16) not in mapped})
    if len(targets)>4:raise ValueError("Initializer dependency recovery is limited to four reviewed seeds.")
    iat={i.address:{"dll":d.dll.decode(),"name":i.name.decode() if i.name else "#"+str(i.ordinal)}
         for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
    import capstone
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    output=[]
    for address in targets:
        limit=min([a for a in mapped if a>address]+[address+512])
        candidate=recover(path,address,min(address+512,limit))
        for call in candidate["calls"]:
            call["import"]=iat.get(int(call["iat"],16)) if call["iat"] else A.thunk_import(pe,int(call["target"],16),iat) if call["target"] else None
        if candidate["structural_boundary_closed"]:
            from tools.pipeline import discover_sh2_functions as D
            catalog=D.analyze(path,[{"entry":address,"size":candidate["size"],"sha256":candidate["range_sha256"],
                                    "name":"candidate_"+hex(address)[2:]}])
            candidate["upstream_boundary_confirmed"]=True
            candidate["dependency_closure_blocked"]=catalog["blocked"]
            candidate["abi_heuristic"]=catalog["abi"]
        ins=list(md.disasm(pe.get_data(address-pe.OPTIONAL_HEADER.ImageBase,candidate["size"]),address))
        candidate["absolute_data_references"]=sorted({hex(op.mem.disp&0xFFFFFFFF) for i in ins for op in i.operands
            if op.type==capstone.x86.X86_OP_MEM and not op.mem.base and not op.mem.index and not op.mem.segment})
        candidate["positive_ebp_displacements"]=sorted({op.mem.disp for i in ins for op in i.operands
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_EBP and op.mem.disp>0})
        candidate["esp_based_displacements"]=sorted({op.mem.disp for i in ins for op in i.operands
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_ESP and op.mem.disp>0})
        candidate["register_call_sites"]=[{"site":hex(i.address),"register":i.reg_name(i.operands[0].reg)}
            for i in ins if i.group(capstone.CS_GRP_CALL) and i.operands and i.operands[0].type==capstone.x86.X86_OP_REG]
        candidate["return_cleanup_bytes"]=sorted({i.operands[0].imm if i.operands else 0 for i in ins if i.mnemonic=="ret"})
        candidate["executed"]=False
        output.append(candidate)
    return output


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.parse_args(argv)
    import pefile
    original=R.verify_input();mtime=R.EXE.stat().st_mtime_ns
    pe=pefile.PE(data=original)
    with (R.DECOMP/"engine/functions.csv").open() as mapping_file:mappings=list(csv.DictReader(mapping_file))
    startup=A.inspect_startup(pe,mappings);tables=A.initializer_tables(pe,startup["functions"],mappings)
    work=V.ROOT/"build/fixtures/startup-analysis";work.mkdir(exist_ok=True)
    P.prepare_file(R.EXE,work/"Psychonauts.xbe")
    report={"tables":audit_tables(pe,tables,mappings),"c_initializer_candidates":[]}
    iat={i.address:{"dll":d.dll.decode(),"name":i.name.decode() if i.name else "#"+str(i.ordinal)} for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
    for table in tables:
        if table["import"]["name"]!="_initterm_e":continue
        for item in table["targets"]:
            address=int(item["target"],16)
            next_start=min([int(r["address"],16) for r in mappings if int(r["address"],16)>address]+[address+512])
            candidate=recover(work/"Psychonauts.xbe",address,min(address+512,next_start))
            for call in candidate["calls"]:
                call["import"]=iat.get(int(call["iat"],16)) if call["iat"] else A.thunk_import(pe,int(call["target"],16),iat) if call["target"] else None
            if candidate["structural_boundary_closed"]:
                # Recheck the proposed extent with the established strict boundary/xref/ABI pipeline.
                from tools.pipeline import discover_sh2_functions as D
                catalog=D.analyze(work/"Psychonauts.xbe",[{"entry":address,"size":candidate["size"],"name":"candidate_"+hex(address)[2:],"sha256":candidate["range_sha256"]}])
                candidate["upstream_boundary_confirmed"]=True
                candidate["abi_heuristic"]=catalog["abi"]
            report["c_initializer_candidates"].append(candidate)
    # Audit only unmapped table starts in bounded upstream windows, never the full table.
    report["unmapped_static_candidates"]=[]
    for table in report["tables"]:
        if table["walker"]!="_initterm":continue
        for item in table["targets"]:
            if item["mapped_start"] or not item["executable_address"] or item["inside_other_mapping"]:continue
            address=int(item["address"],16)
            next_start=min([int(r["address"],16) for r in mappings if int(r["address"],16)>address]+[address+512])
            candidate=recover(work/"Psychonauts.xbe",address,min(address+512,next_start))
            for call in candidate["calls"]:
                call["import"]=iat.get(int(call["iat"],16)) if call["iat"] else A.thunk_import(pe,int(call["target"],16),iat) if call["target"] else None
                if call["target"]:
                    match=next((r for r in mappings if int(r["address"],16)==int(call["target"],16)),None)
                    call["mapping_name"]=match.get("name") or None if match else None
                    call["mapped_size"]=int(match["size"]) if match else None
            if candidate["structural_boundary_closed"]:
                from tools.pipeline import discover_sh2_functions as D
                D.analyze(work/"Psychonauts.xbe",[{"entry":address,"size":candidate["size"],"name":"candidate_"+hex(address)[2:],"sha256":candidate["range_sha256"]}])
                candidate["upstream_boundary_confirmed"]=True
            candidate["pointer_slots"]=[entry["slot"] for original_table in tables if original_table["import"]["name"]=="_initterm"
                                        for entry in original_table["targets"] if int(entry["target"],16)==address]
            candidate["executable_section"]=next(section.Name.rstrip(b"\0").decode("ascii") for section in pe.sections
                                                   if base_in_section(pe,section,address))
            report["unmapped_static_candidates"].append(candidate)
    report["initializer_direct_candidates"]=recover_initializer_dependencies(work/"Psychonauts.xbe",pe,mappings,report["c_initializer_candidates"])
    report["input_unchanged"]=R.EXE.read_bytes()==original and R.EXE.stat().st_mtime_ns==mtime
    report["executable_sha256"]=hashlib.sha256(original).hexdigest()
    (work/"initializer-audit.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"tables":[{k:v for k,v in t.items() if k!="targets"} for t in report["tables"]],
                      "c_candidates":report["c_initializer_candidates"],"direct_candidates":report["initializer_direct_candidates"],"unmapped_static_candidates":report["unmapped_static_candidates"],"input_unchanged":report["input_unchanged"]},indent=2))
    pe.close()
    return 0 if report["input_unchanged"] else 1


if __name__=="__main__":sys.exit(main())

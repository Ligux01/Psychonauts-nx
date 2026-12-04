#!/usr/bin/env python3
"""Strict allowlist adapter over SH2 discovery, xrefs and heuristic ABI analysis."""
import argparse
import csv
import hashlib
import importlib
import json
from pathlib import Path
import sys

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.validation import validate_sh2_backend as S
from tools.validation import validate_real_function as R
from tools.validation import validate_recomp as V
from tools.pipeline import prepare_executable as P

BUILD=V.ROOT/"build/test-work/sh2-discovery"
# Adding a function also requires an audited input/oracle contract before execution.
AUDITED={"lua_gettop":(R.ENTRY,R.LENGTH,R.FUNCTION_SHA256),
         "luaA_index":(S.INDEX_ENTRY,S.INDEX_LENGTH,S.INDEX_SHA256)}


def analyze(path,specs):
    """Recover only seeded ranges. Never invoke upstream full-image detect_all."""
    S.load_backend()
    prefix="_psychonauts_xboxrecomp."
    loader=importlib.import_module(prefix+"disasm.loader")
    engine_mod=importlib.import_module(prefix+"disasm.engine")
    functions_mod=importlib.import_module(prefix+"disasm.functions")
    labels_mod=importlib.import_module(prefix+"disasm.labels")
    xrefs_mod=importlib.import_module(prefix+"disasm.xrefs")
    abi_mod=importlib.import_module(prefix+"abi_analysis.analyzer")
    _,xbe=P.configure(path)
    ranges=sorted((s["entry"],s["entry"]+s["size"]) for s in specs)
    if not ranges or len({a for a,b in ranges})!=len(ranges):
        raise ValueError("Allowlist must be nonempty with unique starts.")
    if any(b<=a for a,b in ranges) or any(b>c for (a,b),(c,d) in zip(ranges,ranges[1:])):
        raise ValueError("Invalid or overlapping allowlist ranges.")
    read_ranges=list(ranges)
    approved_indirect={a:edge for spec in specs for a,edge in spec.get("approved_indirect_edges",{}).items()}
    if approved_indirect:
        from tools.pipeline.indirect_targets import verify
        request=[{k:e[k]for k in("site","slot","target")}for e in approved_indirect.values()]
        actual=verify(request,[dict(address=spec["entry"],size=spec["size"])for spec in specs])
        if actual!=approved_indirect:raise ValueError("Original vtable CALL provenance changed")
    if any(spec.get("closed_switches")for spec in specs):
        import pefile,capstone
        from tools.pipeline.bounded_switch import recover
        pe=pefile.PE(data=R.verify_input());md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        try:
            for spec in specs:
                if not spec.get("closed_switches"):continue
                seq=list(md.disasm(pe.get_data(spec["entry"]-pe.OPTIONAL_HEADER.ImageBase,spec["size"]),spec["entry"]))
                actual=recover(seq,pe,path)
                if actual!=spec["closed_switches"]:raise ValueError("Closed switch metadata changed")
                for row in actual.values():
                    read_ranges.append((row["table"],row["table"]+4*len(row["targets"])))
                    if row["selector_count"]:read_ranges.append((row["selector"],row["selector"]+row["selector_count"]))
        finally:pe.close()
    class BoundedImage(loader.BinaryImage):
        def read_bytes_at_va(self,va,size,name_hint=None):
            if size<0 or not any(a<=va and va+size<=b for a,b in read_ranges):
                raise ValueError("Discovery attempted a read outside the allowlist.")
            return super().read_bytes_at_va(va,size)
    sections=[]
    for spec in specs:
        start,size=spec["entry"],spec["size"]
        matches=[section for section in xbe.sections if
                 section.virtual_addr<=start and start+size<=section.virtual_addr+section.raw_size]
        if len(matches)!=1 or not matches[0].flags&4:
            raise ValueError("Allowlist range is not completely file-backed executable code.")
        sec=matches[0];offset=sec.raw_addr+start-sec.virtual_addr
        raw=xbe.raw_data[offset:offset+size]
        if hashlib.sha256(raw).hexdigest()!=spec["sha256"]:
            raise ValueError("Function range identity differs.")
        sections.append(loader.SectionInfo(spec["name"],start,size,offset,size,False,True,"RX"))
    image=BoundedImage(str(path),xbe.raw_data,xbe.header.base_address,
                       xbe.header.image_size,specs[0]["entry"],0,sections)
    engine=engine_mod.DisasmEngine(image)
    for section in sections:engine.linear_sweep(section)
    for spec in specs:
        for row in spec.get("closed_switches",{}).values():
            engine.jump_tables[row["table"]]=row["table"]+4*len(row["targets"])

    xrefs=xrefs_mod.build_xrefs(engine,image)
    labels=labels_mod.LabelManager()
    detector=functions_mod.FunctionDetector(engine,image,xrefs,labels)
    for spec in specs:detector._add_candidate(spec["entry"],1.0,"verified_allowlist")
    detector._build_functions(sections)
    detector._build_call_graph()
    if set(detector.functions)!={spec["entry"] for spec in specs}:
        raise ValueError("Discovery changed the allowed function set.")
    rows=[];unresolved=[];indirect=[];transfers=[];import_calls=[];boundaries=[];deferred=[]
    for spec in specs:
        start,end=spec["entry"],spec["entry"]+spec["size"]
        fn=detector.functions[start]
        instructions=engine.get_instructions_in_range(start,end)
        approved=spec.get("verified_boundaries",{})
        terminal_boundary=(bool(instructions) and instructions[-1].mnemonic=="jmp" and
                           instructions[-1].address in approved and approved[instructions[-1].address]==instructions[-1].jump_target)
        prefix=spec.get("reviewed_prefix")
        prefix_boundary=(bool(prefix) and bool(instructions) and end==prefix["end"] and
                         instructions[-1].address==prefix["site"] and instructions[-1].end_address==end and
                         instructions[-1].is_call and instructions[-1].memory_ref==prefix["iat"] and
                         spec.get("verified_imports",{}).get(prefix["site"])==prefix["iat"])
        import_tail=(len(instructions)==1 and instructions[0].mnemonic=="jmp" and
                     instructions[0].jump_target is None and
                     spec.get("verified_import_tail") is not None and
                     instructions[0].memory_ref==spec["verified_import_tail"])
        closed_backedge=(bool(instructions) and instructions[-1].mnemonic=="jmp" and
                         instructions[-1].jump_target is not None and start<=instructions[-1].jump_target<end and
                         any(i.mnemonic=="ret"for i in instructions))
        if fn.end!=end or not instructions or not (instructions[-1].mnemonic=="ret" or terminal_boundary or prefix_boundary or import_tail or closed_backedge):
            raise ValueError("Recovered terminal boundary differs from mapping.")
        # Prove register-loaded IAT calls independently from original instruction
        # operands with a CFG must-analysis. Caller-saved bindings die at calls.
        from tools.pipeline.automatic_worklist import register_imports
        import capstone
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        raw=image.read_bytes_at_va(start,end-start)
        register_iat=register_imports(list(md.disasm(raw,start)),set(spec.get("verified_imports",{}).values()))
        cursor=start
        for insn in instructions:
            if insn.address!=cursor:raise ValueError("Undecoded bytes inside the allowlist.")
            cursor=insn.end_address
            if insn.is_call and insn.call_target is None:
                import_slot=spec.get("verified_imports",{}).get(insn.address)
                if import_slot is not None and (insn.memory_ref==import_slot or register_iat.get(insn.address,(None,None))[1]==import_slot):
                    import_calls.append({"site":insn.address,"iat":import_slot})
                elif insn.address in spec.get("approved_indirect_edges",{}):pass
                elif insn.address not in spec.get("runtime_indirect_stops",set()):
                    indirect.append({"site":insn.address,"status":"unresolved"})
            elif insn.is_call and insn.call_target not in detector.functions:
                row={"site":insn.address,"target":insn.call_target}
                if spec.get("runtime_direct_stops",{}).get(insn.address)==insn.call_target:deferred.append(row)
                else:unresolved.append(row)
            if import_tail:
                import_calls.append({"site":insn.address,"iat":insn.memory_ref})
            if insn.is_branch and (insn.jump_target is None or not start<=insn.jump_target<end):
                if insn.mnemonic=="jmp" and insn.address in approved and approved[insn.address]==insn.jump_target and insn.address==instructions[-1].address:
                    boundaries.append({"site":insn.address,"target":insn.jump_target})
                elif prefix and prefix.get("branches",{}).get(insn.address)==insn.jump_target and approved.get(insn.address)==insn.jump_target and insn.jump_target is not None:
                    boundaries.append({"site":insn.address,"target":insn.jump_target})
                elif insn.address in spec.get("closed_switches",{}):pass
                elif not import_tail:transfers.append({"site":insn.address,"target":insn.jump_target})
        if cursor!=end:raise ValueError("Trailing undecoded bytes.")
        frontier=set(spec.get("runtime_indirect_stops",set()))
        if not frontier<={i.address for i in instructions if i.is_call and i.call_target is None}:
            raise ValueError("Runtime indirect frontier is not an exact indirect CALL.")
        direct=spec.get("runtime_direct_stops",{})
        observed={i.address:i.call_target for i in instructions if i.is_call and i.call_target not in detector.functions and i.address in direct}
        if direct!=observed:raise ValueError("Runtime direct frontier is not an exact unresolved CALL.")
        exceptional=spec.get("exception_entries",[])
        if not set(exceptional)<={i.address for i in instructions}:
            raise ValueError("Exception entry is not an instruction boundary.")
        reachable=engine.recursive_descent([start,*exceptional,*{a for row in spec.get("closed_switches",{}).values()for a in row["targets"]}],[(start,end)])
        unreachable={insn.address for insn in instructions}-reachable
        guarded=[]
        if spec.get("guarded_layout"):
            from tools.pipeline.guarded_layout import verify
            guarded=verify(image.read_bytes_at_va(start,end-start),start,spec['guarded_layout'],exception_entries=exceptional)
            if set(guarded)!=unreachable:raise ValueError('Guarded layout disagrees with upstream CFG')
        remaining=unreachable-set(guarded)
        reviewed=set(spec.get("reviewed_unreachable_jumps",[]))
        if (spec.get("closed_switches")or spec.get("automatic_closed_layout"))and not reviewed:
            # Use the existing strict dead-layout verifier below; only pure
            # acyclic internal JMP chains into reachable original code qualify.
            reviewed=set(remaining)
        if remaining!=reviewed:
            raise ValueError("Unreachable or embedded data bytes need an explicit reviewed layout at 0x%08x: %s"%(start,",".join(hex(a) for a in sorted(unreachable))))
        # Only exact, decoded, dead internal JMP instructions may be exempted.
        # Calls, data, missing/extra entries and transfers outside reachable code stay rejected.
        dead_jumps={insn.address:insn for insn in instructions if insn.address in reviewed}
        for address in reviewed:
            chain=set();current=address
            while current not in reachable:
                insn=dead_jumps.get(current)
                if current in chain or insn is None or insn.mnemonic!="jmp":
                    raise ValueError("Reviewed dead layout must contain acyclic internal jumps to reachable code.")
                chain.add(current);current=insn.jump_target
        row=fn.to_dict()
        row.update({"name":spec["name"],"_addr":start,"end":end,"sha256":spec["sha256"],
                    "all_bytes_reachable":not unreachable,"embedded_data":"opaque guarded bytes, not certified code" if guarded else "none in approved range",
                    "guarded_instructions":guarded,
                    "reviewed_unreachable_jumps":sorted(reviewed),"exception_entries":list(exceptional),
                    "mapping_source":"reviewed_prefix_of_pinned_mapping" if prefix_boundary else "reviewed_initializer_pointer" if "reviewed_pointer_slot" in spec else "reviewed_direct_call" if "reviewed_call_site" in spec else "pinned_decomp_mapping",
                    **({"prefix_stop":dict(prefix)} if prefix_boundary else {}),
                    **({"pointer_slot":spec["reviewed_pointer_slot"]} if "reviewed_pointer_slot" in spec else {})})
        rows.append(row)
    analyzer=abi_mod.AbiAnalyzer(image,rows,{},verbose=False)
    abi=analyzer.analyze_all()
    if len(abi)!=len(rows):raise ValueError("ABI analysis skipped a selected function.")
    from tools.pipeline.sh2_compat import estimate_parameters
    specs_by_start={spec["entry"]:spec for spec in specs}
    for info in abi:
        start=int(info["address"],16);spec=specs_by_start[start]
        instructions=engine.get_instructions_in_range(start,start+spec["size"])
        info["upstream_estimated_params"]=info["estimated_params"]
        info["estimated_params"]=estimate_parameters(analyzer,instructions,
            analyzer._find_ret_immediate(instructions),info["calling_convention"])
        info["parameter_estimate_source"]="Upstream heuristic with normalized EBP operand spacing"
        if "verified_stack_argument_slots" in spec:
            info["verified_stack_argument_slots"]=spec["verified_stack_argument_slots"]
            info["argument_contract_source"]="Explicitly audited selected-function contract, not heuristic"

    return {"approved_indirect_edges":approved_indirect,"functions":rows,"abi":abi,"direct_unresolved":unresolved,
            "indirect_unresolved":indirect,"runtime_direct_stops":deferred,"external_transfers":transfers,"import_calls":import_calls,"execution_boundaries":boundaries,
            "runtime_indirect_stops":sorted(a for s in specs for a in s.get("runtime_indirect_stops",set())),
            "analyzed_bytes":sum(s["size"] for s in specs),
            "decoded_instructions":engine.instruction_count(),
            "blocked":bool(unresolved or indirect or transfers),
            "scope":"Only explicit verified ranges; no full-image detection."}


def discover_real(*,audited=None,destination=BUILD,verified_arguments=None,reviewed_unreachable=None,mapping_names=None,verified_imports=None,verified_boundaries=None,recovered_entries=None,prefixes=None,import_tails=None,recovered_calls=None,runtime_indirect_stops=None,exception_entries=None,runtime_direct_stops=None,switch_tables=None,closed_layout_functions=None,approved_indirect_edges=None,guarded_layouts=None):
    """Verify an explicit catalog; the default remains the original two leaves."""
    audited=AUDITED if audited is None else audited
    destination=Path(destination).resolve()
    if not any(destination.is_relative_to((V.ROOT/name).resolve()) for name in ("build","generated")):
        raise ValueError("Discovery output must remain in ignored workspace roots.")
    data=R.verify_input()
    if V.command(["git","-C",R.DECOMP,"rev-parse","HEAD"],V.ROOT).strip()!=R.MAP_REVISION:
        raise ValueError("Decomp revision changed.")
    if V.command(["git","-C",S.SH2,"rev-parse","HEAD"],V.ROOT).strip()!=S.PIN:
        raise ValueError("SH2 revision changed.")
    with (R.DECOMP/"engine/functions.csv").open() as stream:
        mappings=list(csv.DictReader(stream))
    # Index this freshly read table once; duplicate rows remain visible.
    by_name={}
    for row in mappings:by_name.setdefault(row['name'],[]).append(row)
    unnamed=None;specs=[];pe=None
    try:
        for name,(entry,size,digest) in audited.items():
            mapped_name=mapping_names.get(name,name) if mapping_names else name
            if mapped_name=="":
                if unnamed is None:
                    unnamed={}
                    for row in by_name.get('',[]):unnamed.setdefault(int(row['address'],16),[]).append(row)
                rows=unnamed.get(entry,[])
            else:rows=by_name.get(mapped_name,[])
            recovered_slot=(recovered_entries or {}).get(name)
            reviewed_prefix=(prefixes or {}).get(name)
            if reviewed_prefix is not None:
                import pefile
                if pe is None:pe=pefile.PE(data=data)
                if (len(rows)!=1 or int(rows[0]["address"],16)!=entry or int(rows[0]["size"])!=reviewed_prefix["full_size"]
                    or entry+size!=reviewed_prefix["end"]
                    or hashlib.sha256(pe.get_data(entry-pe.OPTIONAL_HEADER.ImageBase,reviewed_prefix["full_size"])).hexdigest()!=reviewed_prefix["full_sha256"]):
                    raise ValueError("Reviewed prefix differs from full pinned mapping.")
            elif recovered_slot is not None:
                import pefile
                import struct
                if pe is None:pe=pefile.PE(data=data)
                raw=pe.get_data(recovered_slot-pe.OPTIONAL_HEADER.ImageBase,4)
                if len(raw)!=4 or struct.unpack("<I",raw)[0]!=entry:
                    raise ValueError("Reviewed initializer pointer source changed.")
            elif name in (recovered_calls or {}):
                import pefile,capstone
                site=recovered_calls[name]
                if not any(a<=site< a+n for a,n,_ in audited.values()):
                    raise ValueError("Recovered helper has no selected caller.")
                if pe is None:pe=pefile.PE(data=data)
                md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
                ins=next(md.disasm(pe.get_data(site-pe.OPTIONAL_HEADER.ImageBase,5),site),None)
                if ins is None or ins.mnemonic!="call" or ins.size!=5 or ins.operands[0].type!=capstone.x86.X86_OP_IMM or ins.operands[0].imm!=entry:
                    raise ValueError("Recovered direct-call provenance changed.")
            elif len(rows)!=1 or int(rows[0]["address"],16)!=entry or int(rows[0]["size"])!=size:
                raise ValueError("Decomp boundary differs from approved allowlist.")
            spec={"name":name,"entry":entry,"size":size,"sha256":digest}
            if approved_indirect_edges:spec["approved_indirect_edges"]={a:e for a,e in approved_indirect_edges.items()if entry<=a<entry+size}
            if guarded_layouts and name in guarded_layouts:spec["guarded_layout"]=guarded_layouts[name]
            if closed_layout_functions and name in closed_layout_functions:spec["automatic_closed_layout"]=True
            if switch_tables and name in switch_tables:spec["closed_switches"]=switch_tables[name]
            if runtime_direct_stops:spec["runtime_direct_stops"]={a:t for a,t in runtime_direct_stops.items() if entry<=a<entry+size}
            if exception_entries and name in exception_entries:spec["exception_entries"]=exception_entries[name]
            if recovered_calls and name in recovered_calls:spec["reviewed_call_site"]=recovered_calls[name]
            if runtime_indirect_stops:spec["runtime_indirect_stops"]={a for a in runtime_indirect_stops if entry<=a<entry+size}
            if import_tails and name in import_tails:spec["verified_import_tail"]=import_tails[name]
            if recovered_slot is not None:spec["reviewed_pointer_slot"]=recovered_slot
            if reviewed_prefix is not None:spec["reviewed_prefix"]=reviewed_prefix
            if verified_arguments is not None and name in verified_arguments:
                spec["verified_stack_argument_slots"]=verified_arguments[name]
            if reviewed_unreachable and name in reviewed_unreachable:
                spec["reviewed_unreachable_jumps"]=reviewed_unreachable[name]
            if verified_imports:
                spec["verified_imports"]={site:slot for site,slot in verified_imports.items() if entry<=site<entry+size}
            if verified_boundaries:
                spec["verified_boundaries"]={site:target for site,target in verified_boundaries.items() if entry<=site<entry+size}
            specs.append(spec)
    finally:
        if pe is not None:pe.close()
    destination.mkdir(parents=True,exist_ok=True)
    prepared=P.prepare_file(R.EXE,destination/"Psychonauts.xbe")
    result=analyze(destination/"Psychonauts.xbe",specs)
    result.update({"input_sha256":hashlib.sha256(data).hexdigest(),
                   "prepared_xbe_sha256":prepared["xbe_sha256"],"mapping_revision":R.MAP_REVISION,
                   "backend_revision":S.PIN})
    for name,value in (("functions.json",result["functions"]),("abi_functions.json",result["abi"]),
                       ("discovery.json",result)):
        (destination/name).write_text(json.dumps(value,indent=2)+"\n")
    return result


def run_validation(random_count=512):
    report={"success":False,"stage_error":None,"results":[]}
    BUILD.mkdir(parents=True,exist_ok=True)
    try:
        catalog=discover_real()
        report["catalog"]=catalog
        if catalog["blocked"]:raise ValueError("Unreviewed dependency prevents translation.")
        for row in catalog["functions"]:
            report["results"].append(S.run_validation(random_count,row["name"],discovered=catalog))
        report["success"]=bool(report["results"]) and all(row["success"] for row in report["results"])
    except Exception:
        import traceback
        (BUILD/"private-error.txt").write_text(traceback.format_exc())
        report["stage_error"]="Bounded discovery/translation failed; diagnostics retained in build/."
    report["totals"]={k:sum(row["totals"][k] for row in report["results"]) for k in ("passed","failed","errors")}
    (BUILD/"results.json").write_text(json.dumps(report,indent=2)+"\n")
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--random-count",type=int,default=512)
    args=parser.parse_args()
    if args.random_count<0:parser.error("Count must be nonnegative.")
    report=run_validation(args.random_count)
    print(json.dumps({k:report[k] for k in ("totals","stage_error","success")},indent=2))
    return 0 if report["success"] else 1


if __name__=="__main__":sys.exit(main())

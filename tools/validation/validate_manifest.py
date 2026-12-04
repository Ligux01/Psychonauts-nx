#!/usr/bin/env python3
"""Manifest -> bounded SH2 discovery -> native group build -> independent oracle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.contracts import startup_spec as K
from tools.pipeline import function_manifest as M
from tools.validation import validate_recomp as V
from tools.validation import validate_real_function as R
from tools.validation import validate_sh2_backend as S
from tools.validation import validate_sh2_calls as C
from tools.validation import validate_real_calls as G
from tools.pipeline import discover_sh2_functions as D
from tools.pipeline import prepare_executable as P
from tools.pipeline.arm64_audit import target_settings, binary_name, ToolchainUnavailable

BUILD=V.ROOT/"build/cache/manifest-validation"


def process_adapter(contract_id):
    if contract_id=="crt-cpp-auto-v1":
        from tools.contracts import cpp_startup_contract as T
        return T.INITIALIZER
    if contract_id=="crt-c-initialization-v1":
        from tools.contracts import c_initialization_contract as T
        return T.INITIALIZER
    if contract_id=="crt-first-initializer-v1":
        from tools.contracts import first_initializer_contract as T
        return T.INITIALIZER
    if contract_id=="crt-init-boundary-v1":
        from tools.contracts import crt_initializer_contract as T
        return T.INITIALIZER
    if contract_id=="crt-lock-v1":
        from tools.contracts import crt_lock_contract as T
        return T.LOCK
    if contract_id=="crt-startup-v1":
        from tools.contracts import startup_info_contract as T
        return T.CONTINUATION
    if contract_id in ("seh-prolog-v1","seh-epilog-v1","crt-prefix-v1"):
        from tools.contracts import seh_contract as T
        return {"seh-prolog-v1":T.PROLOG,"seh-epilog-v1":T.EPILOG,"crt-prefix-v1":T.PREFIX}[contract_id]
    if contract_id=="filter-v1":
        from tools.contracts import filter_contract as adapter
    elif contract_id=="pe-entry-v1":
        from tools.contracts import pe_entry_contract as adapter
    else:
        from tools.contracts import cookie_contract as adapter
    return adapter


def check_catalog(manifest,group,catalog):
    """Compare declared dependencies with observed original instructions before generation."""
    M.require(not catalog["blocked"],"Unresolved dependencies or external transfers.")
    selected=group["functions"];functions=manifest["functions"]
    contract=M.CONTRACTS[group["validation_contract"]]
    M.require(catalog.get("approved_indirect_edges",{})==contract.get("approved_indirect_edges",{}),"Observed vtable CALL provenance differs.")
    M.require(set(catalog.get("runtime_indirect_stops",[]))==contract.get("runtime_indirect_stops",set()),
              "Runtime indirect frontier mismatch.")
    M.require({i["site"]:i["target"] for i in catalog.get("runtime_direct_stops",[])}==contract.get("runtime_direct_stops",{}),"Runtime direct frontier mismatch.")
    expected_boundaries=sorted((int(b["site"],16),int(b["target"],16)) for b in manifest.get("boundaries",{}).values())
    M.require(sorted((b["site"],b["target"]) for b in catalog.get("execution_boundaries",[]))==expected_boundaries,"Boundary transfer mismatch.")
    observed={row["name"]:row for row in catalog["functions"]}
    M.require(set(observed)==set(selected),"Discovered function set conflicts with manifest.")
    for name in selected:
        declared=functions[name];row=observed[name]
        start=M.address(declared["address"])
        M.require(int(row["start"],16)==start and row["end"]==start+declared["size"] and
                  row["sha256"]==declared["sha256"],"Recovered function boundary conflicts with manifest.")
        expected=sorted({M.address(functions[x]["address"]) for x in declared["dependencies"]["direct"]}|{M.address(i["target"]) for i in declared["dependencies"].get("deferred",[])})
        M.require(sorted(int(x,16) for x in row["calls_to"])==expected,"Observed direct dependencies conflict with manifest.")
        if manifest.get("imports"):
            expected_calls=sorted((site,slot) for site,(name,slot) in M.import_calls(manifest).items() if start<=site<row["end"])
            M.require(sorted((i["site"],i["iat"]) for i in catalog.get("import_calls",[]) if start<=i["site"]<row["end"])==expected_calls,"Recovered IAT calls conflict with manifest.")
            expected_deps=sorted((hex(site),name) for site,(name,slot) in M.import_calls(manifest).items() if start<=site<row["end"])
            actual_deps=sorted((i["site"],i["targets"][0]) for i in declared["dependencies"]["indirect"] if len(i["targets"])==1)
            M.require(actual_deps==expected_deps and len(actual_deps)==len(declared["dependencies"]["indirect"]),"Import dependencies conflict with manifest.")
        else:
            M.require(not declared["dependencies"]["indirect"],"Indirect target declarations are report-only until separately supported.")
    return catalog


def build(manifest,group_name,*,target="native",progress=None):
    import capstone
    M.validate(manifest)
    M.require(group_name in manifest["groups"],"Unknown manifest group.")
    target_settings(target)
    data=R.verify_input()
    M.require(manifest["executable"]["sha1"]==hashlib.sha1(data).hexdigest() and
              manifest["executable"]["sha256"]==hashlib.sha256(data).hexdigest(),"Manifest executable identity mismatch.")
    M.require(manifest["revisions"]=={"sh2":S.PIN,"decomp":R.MAP_REVISION},"Manifest revision mismatch.")
    group=manifest["groups"][group_name];functions=manifest["functions"]
    contract=M.CONTRACTS[group["validation_contract"]]
    destination=BUILD/group_name
    if contract.get("process_fixture"):
        T=process_adapter(group["validation_contract"])
        T.verify_imports(data,manifest)
    audited={name:(M.address(functions[name]["address"]),functions[name]["size"],functions[name]["sha256"])
             for name in group["functions"]}
    catalog=D.discover_real(audited=audited,destination=destination,
                           verified_arguments={name:functions[name]["abi"]["stack_argument_slots"] for name in audited if functions[name]["abi"]["status"]=="verified"},
                           reviewed_unreachable=contract.get("reviewed_unreachable"),
                           mapping_names=contract.get("mapping_names"),
                           verified_imports={site:slot for site,(name,slot) in M.import_calls(manifest).items()},
                           verified_boundaries={int(i["site"],16):int(i["target"],16) for i in manifest.get("boundaries",{}).values()},recovered_entries=contract.get("recovered_entries"),prefixes=contract.get("prefixes"),import_tails=contract.get("import_tails"),recovered_calls=contract.get("recovered_calls"),runtime_indirect_stops=contract.get("runtime_indirect_stops"),exception_entries=contract.get("exception_entries"),runtime_direct_stops=contract.get("runtime_direct_stops"),switch_tables=contract.get("switch_tables"),closed_layout_functions=contract.get("closed_layout_functions"),guarded_layouts=contract.get("guarded_layouts"),approved_indirect_edges=contract.get("approved_indirect_edges"))
    check_catalog(manifest,group,catalog)
    from tools.pipeline.guarded_layout import require_runtime_guards
    require_runtime_guards(catalog,T if contract.get("process_fixture") else None)
    config,xbe=P.configure(destination/"Psychonauts.xbe")
    _,backend=S.load_backend()
    db={int(row["start"],16):row for row in catalog["functions"]}
    abi={int(row["address"],16):row for row in catalog["abi"]}
    ft=S.make_translator(xbe.raw_data,db,abi_db=abi,trace_functions=set(db),
                         **({"seh_prolog":K.SEH_PROLOG,"seh_epilog":K.SEH_EPILOG} if contract.get("seh") else {}))
    if contract.get("seh"):
        from tools.pipeline.sh2_compat import checked_seh_calls
        checked_seh_calls(ft)
    if contract.get("seh") and hasattr(T,"instrument"):
        T.instrument(ft)
    ft.lifter.manual_functions.update(contract.get("manual_functions",set())|set(contract.get("runtime_direct_stops",{}).values()))
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    code={};instructions={};bodies=[]
    cached_bodies=None;cache_file=None
    import time
    translation_started=time.monotonic()
    if group["validation_contract"]=="crt-cpp-auto-v1":
        inputs=[(str(p.relative_to(V.ROOT)),V.digest(p)) for base in (V.ROOT/"tools",S.XR/"tools") for p in sorted(base.rglob("*.py"))]
        context=hashlib.sha256(json.dumps([manifest,catalog,inputs,T.config(),T.preamble(),getattr(T,"instruction_stops",{}),
            sorted((k,v) for k,v in os.environ.items() if k.startswith("PSYCHONAUTS_"))],sort_keys=True).encode()).hexdigest()
        cache_file=V.ROOT/"build/cache/translation-cache"/(context+".json")
        if cache_file.exists():
            try:
                item=json.loads(cache_file.read_text())
                if item["context"]==context and hashlib.sha256(json.dumps(item["bodies"]).encode()).hexdigest()==item["sha256"]:
                    cached_bodies={a:(name,body) for a,name,body in item["bodies"]}
                    if set(cached_bodies)!=set(db):cached_bodies=None
            except (ValueError,KeyError,TypeError):cached_bodies=None
    for start,info in sorted(db.items()):
        offset=config.va_to_file_offset(start)
        raw=xbe.raw_data[offset:offset+info["size"]]
        ins=list(md.disasm(raw,start))
        M.require(sum(i.size for i in ins)==info["size"],"Incomplete selected instruction decoding.")
        instructions[start]=ins;code[start]=raw
        body=cached_bodies[start][1] if cached_bodies is not None else ft.translate_function(start,info)
        M.require(bool(body) and "RECOMP_UNIMPL" not in body and not ft.lifter.unimplemented,"Unsupported instruction in selected function.")
        match=re.search(r"void\s+(\w+)\(void\)",body)
        M.require(match is not None,"Unexpected generated function ABI.")
        if cached_bodies is None and contract.get("process_fixture") and hasattr(T,"instrument_body"):body=T.instrument_body(body,start,ins)
        from tools.pipeline.regenerate_game import setjmp_frames
        body=setjmp_frames(body) # coroutine schedulers unoptimized (tools/pipeline/regenerate_game.py)
        bodies.append((start,match.group(1),body))
    if cache_file is not None and cached_bodies is None:
        cache_file.parent.mkdir(parents=True,exist_ok=True)
        cache_file.write_text(json.dumps({"context":context,"bodies":bodies,"sha256":hashlib.sha256(json.dumps(bodies).encode()).hexdigest()})+"\n")
    if progress is not None:
        progress.update(translation_reused=len(bodies) if cached_bodies is not None else 0,
                        translation_generated=0 if cached_bodies is not None else len(bodies),
                        translation_seconds=round(time.monotonic()-translation_started,3))
    root=M.address(functions[group["root"]]["address"])
    others=sorted(set(db)-{root})
    expression=" || ".join(f"(va)==0x{address:x}u" for address in others) or "0"
    config_text=(f"#define CALLER_DIRECT 0x{root:x}u\n#define CALLER_INDIRECT 0u\n"
                 "#define CALLEE_CDECL 0u\n#define CALLEE_STDCALL 0u\n"
                 f"#define IS_CALLEE_VA(va) ({expression})\n"
                 f"#define CODE_LO 0x{min([*db,*contract.get("manual_functions",set())]):x}u\n#define CODE_HI 0x{max(x['end'] for x in db.values()):x}u\n"
                 f"#define EXPECTED_CALLEE_ENTRIES {contract['callee_entries']}\n#define EXPECTED_DEPTH {contract['depth']}\n")
    if contract["capture"]:config_text+="#define SH2_CAPTURE_FRAMES 1\n"
    if contract.get("graph_trace"):config_text+="#define SH2_CAPTURE_GRAPH 1\n"
    if contract.get("process_fixture"):
        from tools.contracts import guest_process as F
        F.write_config(T.process(),destination,imports=manifest.get("imports",{}))
        config_text+="#define SH2_PROCESS_FIXTURE 1\n"
        if hasattr(T,"config"):config_text+=T.config()
    if progress is not None:
        progress.update(translation_completed=True,translated_functions=len(code),
                        translated_instructions=sum(map(len,instructions.values())),compilation_attempted=True)
    if contract.get("process_fixture") and hasattr(T,"prepare_runtime"):T.prepare_runtime(destination)
    commands=C.compile_group(bodies,backend,destination,config_text,target=target,preamble=T.preamble() if contract.get("seh") else "",incremental=group["validation_contract"]=="crt-cpp-auto-v1",
                           # The Switch program is the release-style -O2 build only; O0/O2 agreement is
                           # checked on the desktop and ARM64 Linux configurations (tools/replay/gate.py).
                           optimizations=("O2",) if target=="switch" else ("O0","O2"))
    return code,instructions,catalog,commands,destination,root


def vector_and_oracle(contract_id,index,code,instructions):
    if contract_id in ("cookie-v1","pe-entry-v1","filter-v1","seh-prolog-v1","seh-epilog-v1","crt-prefix-v1","crt-startup-v1","crt-lock-v1","crt-init-boundary-v1","crt-first-initializer-v1","crt-c-initialization-v1","crt-cpp-auto-v1"):
        T=process_adapter(contract_id)
        case=T.make_case(index);case["_index"]=index;vector=T.make_vector(case,index)
        return vector,T.oracle(code,instructions,vector,case,index),case
    if contract_id=="lua-tag-v1":
        from tools.contracts import lua_tag_contract as T
        case=T.make_case(index);vector=T.make_vector(case,index)
        return vector,T.oracle(code,instructions,vector),case
    if contract_id=="proto-v1":
        from tools.contracts import proto_contract as Q
        case=Q.make_case(index);vector=Q.make_vector(case,index)
        return vector,Q.oracle(code,instructions,vector),case
    if contract_id=="tags-v1":
        case=G.make_case(index);vector=G.make_vector(case,index)
        return vector,G.oracle(code,instructions,vector),case
    is_index=contract_id=="index-v1"
    case=S.index_case(index) if is_index else R.make_case(index)
    vector=S.index_vector(case,index) if is_index else R.make_vector(case,index)
    entry=S.INDEX_ENTRY if is_index else R.ENTRY
    addresses={i.address for i in instructions[entry]}
    esp=vector[0][4]
    original=(R.oracle(code[entry],addresses,vector,entry=entry,extra_reads=((esp+8,4),(esp-8,4)),
                      extra_writes=((esp-8,4),(esp-8,4)),complete_trace=False) if is_index
              else R.oracle(code[entry],addresses,vector))
    if "error" not in original:original["trace"]=original["executed"]
    return vector,original,case


def compare(contract_id,native,original,vector,case):
    if contract_id in ("cookie-v1","pe-entry-v1","filter-v1","seh-prolog-v1","seh-epilog-v1","crt-prefix-v1","crt-startup-v1","crt-lock-v1","crt-init-boundary-v1","crt-first-initializer-v1","crt-c-initialization-v1","crt-cpp-auto-v1"):
        T=process_adapter(contract_id)
        return T.compare(native,original,vector,case,case["_index"])
    if contract_id=="lua-tag-v1":
        from tools.contracts import lua_tag_contract as T
        return T.compare(native,original,vector)
    if contract_id=="proto-v1":
        from tools.contracts import proto_contract as Q
        return Q.compare(native,original,vector)
    if contract_id=="tags-v1":return G.compare(native,original,vector)
    differences=S.compare(native,original,vector,case,index_function=contract_id=="index-v1")
    if isinstance(differences,dict):return ["execution_error"]
    if native.get("extra")!=[1,0,1,0]:differences.append("native_entry_trace")
    return differences


def run_group(group_name,manifest_path=M.DEFAULT,random_count=512,*,target="native"):
    import time
    report={"group":group_name,"target":target,"success":False,"blocked":False,"stage_error":None,
            "compilation_attempted":False,"execution_attempted":False,"results":[],
            "not_observed":["architectural post-return EBP","arithmetic EFLAGS","native architectural EIP"]}
    BUILD.mkdir(parents=True,exist_ok=True)
    destination=BUILD
    try:
        manifest=M.load(manifest_path)
        M.require(group_name in manifest["groups"],"Unknown manifest group.")
        destination=BUILD/group_name;destination.mkdir(parents=True,exist_ok=True)
        group=manifest["groups"][group_name];contract_id=group["validation_contract"]
        contract=M.CONTRACTS[contract_id]
        compiler,cflags,ldflags,runner=target_settings(target)
        before=hashlib.sha256(R.verify_input()).hexdigest();mtime=R.EXE.stat().st_mtime_ns
        watched=[S.XR/"tools/recomp/translator.py",S.XR/"tools/recomp/lifter.py",
                 S.XR/"templates/runtime/recomp_types.h",R.DECOMP/"engine/functions.csv",
                 V.ROOT/"tools/pipeline/sh2_compat.py",V.ROOT/"runtime/guest/sh2_calls_host.c"]
        hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        if contract.get("process_fixture"):
            watched.extend([V.ROOT/"runtime/guest/guest_process_fixture.h",V.ROOT/"tools/contracts/cookie_contract.py",
                            V.ROOT/"tools/contracts/guest_process.py",V.ROOT/"tools/contracts/startup_spec.py"])
            hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        if contract_id in ("pe-entry-v1","filter-v1"):
            watched.append(V.ROOT/("tools/contracts/pe_entry_contract.py" if contract_id=="pe-entry-v1" else "tools/contracts/filter_contract.py"))
            hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        if contract.get("seh"):
            watched.extend([V.ROOT/"tools/contracts/seh_contract.py",V.ROOT/"tools/validation/validate_manifest.py",V.ROOT/"tools/pipeline/discover_sh2_functions.py"])
            hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        if contract_id in ("crt-startup-v1","crt-lock-v1","crt-init-boundary-v1","crt-first-initializer-v1","crt-c-initialization-v1","crt-cpp-auto-v1"):
            watched.append(V.ROOT/"tools/contracts/startup_info_contract.py")
            if contract_id in ("crt-lock-v1","crt-init-boundary-v1","crt-first-initializer-v1","crt-c-initialization-v1","crt-cpp-auto-v1"):
                watched.extend(V.ROOT/n for n in ("tools/contracts/crt_lock_contract.py","runtime/guest/crt_lock_fixture.h",
                               "runtime/guest/interlocked_fixture.h","tools/pipeline/function_manifest.py"))
            if contract_id=="crt-init-boundary-v1":
                watched.extend(V.ROOT/n for n in ("tools/contracts/crt_initializer_contract.py","tools/contracts/initterm_oracle.py",
                    "tests/recomp/initterm_oracle.S","runtime/guest/initterm_fixture.h"))
            hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        if contract_id=="crt-first-initializer-v1":
            watched.extend(V.ROOT/n for n in ("tools/contracts/first_initializer_contract.py","tools/contracts/initializer_spec.py",
                "tools/contracts/first_initializer_coverage.py","runtime/guest/first_initializer_fixture.h","tools/contracts/initterm_oracle.py",
                "runtime/guest/initterm_fixture.h","tools/contracts/crt_initializer_contract.py"))
            hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        if contract.get("process_fixture"):
            adapter=process_adapter(contract_id)
            if hasattr(adapter,"evidence_notes"):report["evidence_notes"]=dict(adapter.evidence_notes)
        if contract_id in ("crt-c-initialization-v1","crt-cpp-auto-v1"):
            watched.extend(V.ROOT/n for n in ("tools/contracts/c_initialization_contract.py","tools/contracts/c_initialization_spec.py",
                "tools/contracts/c_initialization_coverage.py","tools/contracts/first_initializer_contract.py","tools/contracts/initializer_spec.py",
                "tools/contracts/initterm_oracle.py","tests/recomp/initterm_oracle.S","runtime/guest/initterm_fixture.h",
                "runtime/guest/first_initializer_fixture.h","runtime/guest/c_initialization_fixture.h"))
            hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        if contract_id=="crt-cpp-auto-v1":
            watched.extend(V.ROOT/n for n in ("tools/validation/validate_sh2_calls.py","runtime/guest/guest_process_fixture.h",
                "references/sh2-nx/src/runtime/rt_core.c","references/sh2-nx/src/win32/msvcrt.c"))
            watched.extend(V.ROOT/n for n in ("tools/pipeline/automatic_worklist.py","tools/pipeline/automatic_startup.py","tools/contracts/cpp_startup_contract.py","tools/contracts/guest_timing.py","tools/contracts/steam_dependency.py","runtime/guest/guest_timing_fixture.h","runtime/guest/cpp_startup_fixture.h"))
            hashes={str(p.relative_to(V.ROOT)):V.digest(p) for p in watched}
        report["source_hashes"]=hashes
        code,instructions,catalog,commands,destination,entry=build(manifest,group_name,target=target,progress=report)
        report.update({"compilation_attempted":True,"compiled":True,"catalog":catalog,"compile_commands":commands,
                       "manifest_sha256":V.digest(Path(manifest_path)),
                       "validation_contract":contract_id,"translated_functions":len(code),
                       "translated_instructions":sum(map(len,instructions.values()))})
        dead={a for row in catalog["functions"] for a in row.get("reviewed_unreachable_jumps",[])}
        required={i.address for values in instructions.values() for i in values}-dead
        stopped_coverage=process_adapter(contract_id).coverage(instructions) if contract_id in ("crt-lock-v1","crt-init-boundary-v1","crt-first-initializer-v1","crt-c-initialization-v1","crt-cpp-auto-v1") else None
        if stopped_coverage:
            report["boundary_limited_coverage"]=stopped_coverage
            required-=set(stopped_coverage["not_executed_before_dependencies"])
        report["reviewed_unreachable_jumps"]=sorted(dead)
        report["runner_prefix"]=list(runner)
        report["seed"]={"lua-tag-v1":0x50535936,"cookie-v1":0x50535937,"pe-entry-v1":0x50535937,"filter-v1":0x50535938,
                        "seh-prolog-v1":0x50535939,"seh-epilog-v1":0x50535939,"crt-prefix-v1":0x50535939,"crt-startup-v1":0x5053593A,"crt-lock-v1":0x5053593B,"crt-init-boundary-v1":0x5053593C,"crt-first-initializer-v1":0x5053593D,"crt-c-initialization-v1":0x5053593E,"crt-cpp-auto-v1":0x5053593E}.get(contract_id)
        report["random_count"]=random_count
        import capstone
        conditional={i.address for values in instructions.values() for i in values if i.group(capstone.CS_GRP_JUMP) and i.mnemonic!="jmp"}
        if contract_id in ("cookie-v1","pe-entry-v1","filter-v1","seh-prolog-v1","seh-epilog-v1","crt-prefix-v1","crt-startup-v1","crt-lock-v1","crt-init-boundary-v1","crt-first-initializer-v1","crt-c-initialization-v1","crt-cpp-auto-v1"):
            T=process_adapter(contract_id)
            deterministic=len(T.cases())
        elif contract_id=="lua-tag-v1":
            from tools.contracts import lua_tag_contract as T
            deterministic=len(T.cases())
        elif contract_id=="proto-v1":
            from tools.contracts import proto_contract as Q
            deterministic=len(Q.cases())
        else:
            deterministic=(len(G.deterministic_cases()) if contract_id=="tags-v1" else
                       len(S.index_cases()) if contract_id=="index-v1" else len(R.deterministic_cases()))
        oracle_cache={};oracle_seconds=0.0
        for opt in ("O0","O2"):
            for mode in ("binary","flat"):
                env=dict(os.environ);env.pop("PSYCHONAUTS_TEST_FLAT",None)
                if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                row={"optimization":opt,"dispatch":mode,"passed":0,"failed":0,"errors":0,
                     "ebp_bridge_disagreements":0,"examples":[]}
                covered=set();edges=set()
                for index in range(deterministic+random_count):
                    if contract_id=="crt-cpp-auto-v1":
                        if index not in oracle_cache:
                            oracle_started=time.monotonic()
                            oracle_cache[index]=vector_and_oracle(contract_id,index,code,instructions)
                            oracle_seconds+=time.monotonic()-oracle_started
                        vector,original,case=oracle_cache[index]
                    else:vector,original,case=vector_and_oracle(contract_id,index,code,instructions)
                    report["execution_attempted"]=True
                    actual=S.native(destination/binary_name(opt,target),vector,entry,
                                    extra_words=getattr(T,"EXTRA_WORDS",45) if contract.get("process_fixture") else 133 if contract.get("graph_trace") else 12 if contract["capture"] else 4,
                                    env=env,runner=runner,input_words=T.services(case,index) if contract.get("process_fixture") else ())
                    delta=compare(contract_id,actual,original,vector,case)
                    key="errors" if "error" in actual or "error" in original else "failed" if delta else "passed"
                    row[key]+=1
                    if "error" not in original:
                        trace=original["trace"];covered.update(trace)
                        edges.update((a,b) for a,b in zip(trace,trace[1:]) if a in conditional)
                        if stopped_coverage and trace and trace[-1] in conditional:
                            edges.add((trace[-1],original["stopped_eip"]))
                    if "error" not in original and "error" not in actual:
                        row["ebp_bridge_disagreements"]+=actual["registers"][5]!=original["state"][5]
                    if delta and len(row["examples"])<2:row["examples"].append({"vector":index,"differences":delta})
                row["all_instructions_exercised"]=covered==required and not dead and not stopped_coverage
                row["all_reachable_instructions_exercised"]=covered==required
                row["instruction_coverage"]={"decoded":sum(map(len,instructions.values())),"reachable_required":len(required),
                                             "observed":len(covered),"reviewed_dead":len(dead)}
                row["conditional_outcomes_covered"]=len(edges)
                if stopped_coverage:
                    if stopped_coverage.get("observational"):
                        row["coverage_is_observational"]=True
                        row["instruction_coverage"]["not_observed"]=len(required-covered)
                    else:
                        expected_edges={tuple(e) for e in stopped_coverage["required_conditional_edges"]}
                        row["expected_conditional_outcomes"]=len(expected_edges)
                        row["instruction_coverage"]["not_executed_before_dependencies"]=len(stopped_coverage["not_executed_before_dependencies"])
                        if covered!=required or edges!=expected_edges:row["errors"]+=1
                elif covered!=required or len(edges)!=2*len(conditional):row["errors"]+=1
                report["results"].append(row)
        if contract_id=="crt-cpp-auto-v1":
            report.update(fresh_startup_per_native_case=True,oracle_evaluations=len(oracle_cache),oracle_seconds=round(oracle_seconds,3),
                          build_cache=json.loads((destination/("build-cache-"+target+".json")).read_text()))
        report["sources_unchanged"]=all(V.digest(p)==hashes[str(p.relative_to(V.ROOT))] for p in watched)
        report["input_unchanged"]=hashlib.sha256(R.verify_input()).hexdigest()==before and R.EXE.stat().st_mtime_ns==mtime
    except ToolchainUnavailable as exc:
        report["blocked"]=True;report["stage_error"]=str(exc)
    except Exception:
        import traceback
        (destination/"private-error.txt").write_text(traceback.format_exc())
        report["stage_error"]="Manifest validation/build/execution failed; private diagnostics under build/cache/manifest-validation."
    report["totals"]={key:sum(row[key] for row in report["results"]) for key in ("passed","failed","errors")}
    report["success"]=bool(report["results"]) and not report["stage_error"] and report.get("input_unchanged") and report.get("sources_unchanged") and not(report["totals"]["failed"] or report["totals"]["errors"])
    (destination/("results.json" if target=="native" else "arm64-results.json")).write_text(json.dumps(report,indent=2)+"\n")
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest",type=Path,default=M.DEFAULT)
    parser.add_argument("--group",required=True)
    parser.add_argument("--random-count",type=int,default=512)
    parser.add_argument("--target",choices=("native","aarch64"),default="native")
    args=parser.parse_args()
    if args.random_count<0:parser.error("Count must be nonnegative.")
    report=run_group(args.group,args.manifest,args.random_count,target=args.target)
    print(json.dumps({key:report[key] for key in ("group","totals","stage_error","blocked","success")},indent=2))
    return 0 if report["success"] else 2 if report["blocked"] else 1


if __name__=="__main__":sys.exit(main())

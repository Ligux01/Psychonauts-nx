#!/usr/bin/env python3
"""Prepare an original-CRT SD-loader diagnostic; no raw game image is embedded."""
import hashlib,json,os,re,shutil,struct,subprocess,sys
from pathlib import Path
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.pipeline import automatic_startup as A;from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M
from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.contracts import initializer_spec as J
from tools.pipeline.arm64_audit import target_settings,binary_name
BUILD=W.V.ROOT/"build/switch-startup-protection"
GEN=BUILD/"generated"
def array(name,data,ctype="uint8_t"):
    return "static const %s %s[]={%s};\n"%(ctype,name,",".join(str(x) for x in data))
def prepare(*,destination=None,application_roots=(),application_indirect_edges=(),application_budgets=None,advance_mul=False,engine_services=False,directory_services=False):
    from contextlib import nullcontext
    from tools.graphics.window_host import WindowHost
    build=Path(destination)if destination is not None else BUILD
    if not build.resolve().is_relative_to((W.V.ROOT/"build").resolve()):raise ValueError("Diagnostic output must remain ignored")
    with WindowHost()if application_roots else nullcontext():
        return _prepare(build,application_roots,application_indirect_edges,application_budgets,advance_mul,engine_services,directory_services)
def _prepare(BUILD,application_roots,application_indirect_edges,application_budgets,advance_mul=False,engine_services=False,directory_services=False):
    GEN=BUILD/"generated"
    BUILD.mkdir(parents=True,exist_ok=True);GEN.mkdir(exist_ok=True)
    app=dict(directory_services=directory_services,engine_services=engine_services,advance_mul=advance_mul,steam_profile="client-unavailable",window_profile="creation-v1",indirect_edges=application_indirect_edges)if application_roots else {}
    limits=dict(max_functions=1792,max_bytes=65536,max_instructions=32768,max_image_write_bytes=32768)
    if application_roots and application_budgets is not None:
        if set(application_budgets)!=set(limits):raise ValueError("Unexpected application resource limits")
        limits.update(application_budgets)
    plan,path=A.prepare(1648,timing_profile="standard",continue_crt=True,extra_roots=tuple(application_roots)if application_roots else(0x465FC0,),**app,
        **limits)
    m=M.load(path);code,ins,_,_,source,entry=W.build(m,plan["group"])
    t=W.process_adapter(A.ID);c=t.make_case(0);c["esp"]=K.STACK+K.STACK_SIZE-64
    v=t.make_vector(c,0);regs,flags,cw,memory=v
    memory=bytearray(memory);off=P.memory_offset(t.process(),K.STACK,K.STACK_SIZE,P.R|P.W)
    memory[off:off+K.STACK_SIZE]=bytes(K.STACK_SIZE)
    struct.pack_into("<I",memory,off+regs[4]-K.STACK,K.RETURN)
    # SH2 setup_guest_thread field layout, with a single owned diagnostic thread.
    for offset,value in ((0x20,1234),(0x24,0x100)):
        P.write32(t.process(),memory,K.TIB+offset,value)
    import pefile
    pe0=pefile.PE(data=W.R.verify_input())
    try:
        known={0x700150}|{int(i["iat"],16)for i in t.imports.values()}|{int(a,16)for a in plan.get("data_imports",{}).values()}
        all_slots=[i.address for d in pe0.DIRECTORY_ENTRY_IMPORT for i in d.imports]
        for index,slot in enumerate(all_slots):
            if slot not in known:struct.pack_into("<I",memory,slot-t.process()["base"],0xfe800000+16*index)
    finally:pe0.close()
    v=regs,flags,0x027f,bytes(memory)
    oracle=t.oracle(code,ins,v,c,0)
    if "error" in oracle:
        (BUILD/"oracle-error.json").write_text(json.dumps({k:v for k,v in oracle.items()if k in ("error","details","trace","stop")},indent=2))
        raise ValueError("Original x86 zero-stack diagnostic oracle failed")
    summary=t.execution_summary
    if not(summary["all_callbacks_returned"] and summary["crt_state"]==2 and summary["application_call_executed"]):
        raise ValueError("Original CRT diagnostic did not complete genuine startup")
    if application_roots:
        if oracle.get("window_wire",[])[:4]!=[1,1,4,4]or summary["blocker"]["category"]not in("unresolved_import","untranslated_direct_target","unsupported_instruction","unresolved_target"):
            raise ValueError("Original window creation did not reach a bounded application frontier")
        block=summary["blocker"]
        before_instruction=block["category"]in("unsupported_instruction","unresolved_target")
        stop_site=int(block["address"]if before_instruction else block.get("executed_call_site",block.get("site","0")),16)
        stop_return=0 if before_instruction else int(block["return_address"],16)
        stop_token=summary["stop"][1];stop_kind=summary["stop"][0]
    else:
        if summary["blocker"]["name"]!="SteamAPI_Init":raise ValueError("CRT profile boundary changed")
        stop_site=0x534695;stop_return=0x53469b;stop_token=int(t.imports["SteamAPI_Init"]["token"],16);stop_kind=8
    comparisons=[]
    for target in ("native","aarch64"):
        if target=="aarch64":W.build(m,plan["group"],target=target)
        for opt in ("O0","O2"):
            for flat in (False,True):
                env=dict(os.environ)
                if flat:env["PSYCHONAUTS_TEST_FLAT"]="1"
                else:env.pop("PSYCHONAUTS_TEST_FLAT",None)
                n=W.S.native(source/binary_name(opt,target),v,entry,extra_words=t.EXTRA_WORDS,
                    input_words=t.services(c,0),runner=target_settings(target)[3],env=env)
                diff=t.compare(n,oracle,v,c,0)
                if diff:raise ValueError("Zero-stack differential mismatch: "+str((target,opt,flat,diff)))
                comparisons.append(dict(target=target,opt=opt,flat=flat,differences=[]))
    # Metadata and owned environment only. The SD loader starts from the raw PE.
    p=t.process();raw=W.R.verify_input()
    import pefile
    pe=pefile.PE(data=raw)
    try:
        slots={i.address for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
        allowed=slots|{0x781f90,0x781f94,0x795e00}
        patches=[]
        initial=p["image"]
        for offset in range(0,p["size"],4):
            if memory[offset:offset+4]!=initial[offset:offset+4]:
                va=p["base"]+offset
                if va not in allowed:raise ValueError("Unexpected initial image patch at "+hex(va))
                patches.append((va,struct.unpack_from("<I",memory,offset)[0]))
        # Every unresolved IAT receives a token unique to that slot; unknown lookup fails.
        if not slots.issubset({a for a,_ in patches}):raise ValueError("Some IAT bindings were not isolated")
        lines=["#pragma once","#include <stdint.h>",
            "#define STARTUP_PE_ENTRY_RVA 0x%xu"%pe.OPTIONAL_HEADER.AddressOfEntryPoint,
            "#define STARTUP_SECTION_COUNT %du"%len(pe.sections),
            "#define STARTUP_PATCH_COUNT %du"%len(patches),
             "#define STARTUP_EXPECTED_STOP 0x%xu"%stop_token,
            "#define STARTUP_EXPECTED_KIND %du"%stop_kind,
            "#define STARTUP_EXPECTED_SITE 0x%xu"%stop_site,
            "#define STARTUP_EXPECTED_RETURN 0x%xu"%stop_return,
            "#define STARTUP_STEAM_TOKEN %su"%t.imports["SteamAPI_Init"]["token"],
            array("startup_pe_sha256",hashlib.sha256(raw).digest()),
            array("startup_input",[*regs,flags,0x027f,entry],"uint32_t"),
            array("startup_services",t.services(c,0),"uint32_t")]
        if application_roots:lines.append(array("startup_expected_files",oracle["file_wire"],"uint32_t"))
        for name,va in (("startup_tib",K.TIB),("startup_crt",J.CRT)):
            off=P.memory_offset(p,va,4096,P.R|P.W)
            lines.append(array(name,memory[off:off+4096]))
        lines.append("static const struct {uint32_t va,value;} startup_patches[]={"+
            ",".join("{%du,%du}"%pair for pair in patches)+"};")
        lines.append("static const struct {uint32_t rva,virtual_size,raw_size,raw_offset,flags;} startup_sections[]={"+
            ",".join("{%du,%du,%du,%du,%du}"%(s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData,s.Characteristics)for s in pe.sections)+"};")
        (GEN/"startup_profile.h").write_text("\n".join(lines)+"\n")
    finally:pe.close()
    for f in source.iterdir():
        if f.suffix in (".c",".h",".inc"):shutil.copyfile(f,GEN/f.name)
    config=(GEN/"calls_config.h").read_text()
    constants=[]
    for name in ("CPP_FUNCTION_CAPACITY","CPP_OUTPUT_WORDS","CPP_TRACE_OFFSET",*(("CPP_WINDOW_WIRE_WORDS","CPP_WINDOW_PROC","CPP_SERVICE_CAPACITY","CPP_FILE_WIRE_WORDS")if application_roots else())):
        constants.append(re.search(r"(?m)^#define "+name+r" .+$",config).group(0))
    (GEN/"startup_limits.h").write_text("\n".join(constants)+"\n")
    from tools.pipeline import sh2_memory_adapter
    host_adapter=sh2_memory_adapter.prepare(GEN)
    shutil.copyfile(W.V.ROOT/"diagnostics/switch_startup/horizon_arena_cleanup.h",GEN/"horizon_arena_cleanup.h")
    report=dict(application_roots=list(application_roots),window_wire=oracle.get("window_wire"),file_wire=oracle.get("file_wire"),file_events=oracle.get("file_events"),directory_events=oracle.get("directory_events"),host_adapter=host_adapter,startup_entry=hex(entry),pe_entry_continuous=False,profile="standard controlled timeline; zero stack; SH2 x87 CW=027F",
        oracle=summary,differential=comparisons,functions=len(code),
        discovered=plan.get("discovered"),original_range_bytes=sum(map(len,code.values())),
        decoded_instructions=sum(map(len,ins.values())),raw_pe_embedded=False,
        owned_initial_patches=[hex(a)for a,_ in patches if a not in slots],hardware_executed=False,
        pe_sha256=hashlib.sha256(raw).hexdigest())
    if application_roots:
        assets={}
        for event in oracle.get("file_events",[]):
            if event["operation"]=="attributes" and not event["exists"]:continue
            name=event["name"]
            matches=[f for f in (W.V.ROOT/"game").iterdir()if f.name.lower()==name.lower()]
            if len(matches)!=1:raise ValueError("Observed package requires exactly one owned file")
            f=matches[0];assets[f.name]=dict(bytes=f.stat().st_size,sha256=W.V.digest(f))
        if directory_services:
            directories=set()
            for event in oracle.get("directory_events",[]):
                if event["name"]is None:continue
                folder=event["directory"];directories.add(folder)
                if event["name"]in(".",".."):continue
                relative=Path(folder)/event["name"];f=W.V.ROOT/"game"/relative
                if f.is_dir():directories.add(relative.as_posix())
                elif f.is_file():assets[relative.as_posix()]=dict(bytes=f.stat().st_size,sha256=W.V.digest(f))
                else:raise ValueError("Enumerated owned entry disappeared")
            report["required_directories"]=sorted(directories)
            from tools.contracts.directory_contract import SNAPSHOT
            report["directory_snapshot_sha256"]=W.V.digest(SNAPSHOT)
        report["required_assets"]=assets
    # Save a private original oracle vector for comparing the identical PE-loader driver.
    (BUILD/"oracle-memory.bin").write_bytes(oracle["memory"])
    (BUILD/"oracle-output.json").write_text(json.dumps(oracle["state"][:8]))
    report["generated_hashes"]={f.name:W.V.digest(f)for f in GEN.iterdir()if f.is_file()}
    (BUILD/"preparation.json").write_text(json.dumps(report,indent=2)+"\n")
    print("Prepared %d genuine generated functions; zero-stack oracle/native comparisons: %d passed."%(len(code),len(comparisons)))
    return report
if __name__=="__main__":
    try:prepare()
    except Exception:
        import traceback
        BUILD.mkdir(parents=True,exist_ok=True);(BUILD/"prepare-error.txt").write_text(traceback.format_exc())
        print("Preparation failed: build/switch-startup-protection/prepare-error.txt",file=sys.stderr);sys.exit(1)

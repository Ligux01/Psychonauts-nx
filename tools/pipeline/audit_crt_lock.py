#!/usr/bin/env python3
"""Read-only CRT lock, thunk and initializer dependency metadata; no execution."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.validation import validate_real_function as R;from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M
from tools.contracts import startup_spec as K;from tools.pipeline import analyze_startup as A;from tools.pipeline import discover_sh2_functions as D;from tools.contracts import guest_process as P

def audit():
    import pefile,capstone
    data=R.verify_input();mtime=R.EXE.stat().st_mtime_ns
    manifest=M.load(R.V.ROOT/"manifests/functions/crt_lock.json");contract=M.CONTRACTS["crt-lock-v1"]
    W.process_adapter("crt-lock-v1").verify_imports(data,manifest)
    audited={n:(int(f["address"],16),f["size"],f["sha256"]) for n,f in manifest["functions"].items()}
    work=R.V.ROOT/"build/fixtures/phase11/audit";work.mkdir(parents=True,exist_ok=True)
    catalog=D.discover_real(audited=audited,destination=work,
        verified_arguments=contract["arguments"],mapping_names=contract["mapping_names"],
        verified_imports={int(i["site"],16):int(i["iat"],16) for i in K.CRT_LOCK_IMPORTS.values()},
        verified_boundaries={int(i["site"],16):int(i["target"],16) for i in K.CRT_LOCK_BOUNDARIES.values()},
        prefixes=contract["prefixes"],import_tails=contract["import_tails"])
    W.check_catalog(manifest,manifest["groups"]["crt-lock"],catalog)
    pe=pefile.PE(data=data);base=pe.OPTIONAL_HEADER.ImageBase
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    with (R.DECOMP/"engine/functions.csv").open() as f:mappings=list(csv.DictReader(f))
    tables=A.initializer_tables(pe,A.inspect_startup(pe,mappings)["functions"],mappings)
    summary=[]
    for table in tables:
        summary.append({k:table[k] for k in ("begin","end","slots","nonnull_count","import")})
        summary[-1]["layout"]="32-bit guest pointers, begin inclusive/end exclusive"
        if table["import"]["name"]=="_initterm_e":
            summary[-1]["nonnull_targets"]=table["targets"]
        summary[-1]["executed"]=False
    process=W.process_adapter("crt-lock-v1").process()
    initial=process["image"]+bytes(K.STACK_SIZE)+process["thread_image"]
    globals_={hex(a):P.read32(process,initial,a) for a in (0x796148,0x796144,0x795E00)}
    funcs=[]
    for label,(a,n,d) in audited.items():
        ins=list(md.disasm(pe.get_data(a-base,n),a))
        funcs.append({"label":label,"address":hex(a),"end":hex(a+n),"size":n,"sha256":d,
                      "decoded_instructions":len(ins),"verified_stack_slots":contract["arguments"][label],
                      "dll_body":False,"scope":"selected original CRT prefix" if label=="crt_lock" else "original SEH helper" if label=="seh_prolog" else "single original IAT tail thunk, not imported DLL implementation"})
    report={"executable_sha256":hashlib.sha256(data).hexdigest(),"globals_original_values":globals_,"global_initialization":"Verified PE loader image includes zero-filled virtual section tails, not file-backed DWORD reads",
      "functions":funcs,"imports":K.CRT_LOCK_IMPORTS,"static_external_branches":K.CRT_LOCK_BOUNDARIES,
      "initializer_tables":summary,"dll_implementation_in_executable":False,
      "unsupported":["_initterm_e body/callback iteration and error propagation","_amsg_exit termination behavior",
                     "_initterm body and all 1648 C++ targets","post-lock dependency at 0x006ED555"],
      "input_unchanged":R.EXE.read_bytes()==data and R.EXE.stat().st_mtime_ns==mtime,
      "scope":"Static metadata only; execution evidence is in manifest-validation/crt-lock reports."}
    pe.close()
    (R.V.ROOT/"build/fixtures/phase11/lock-audit.json").write_text(json.dumps(report,indent=2)+"\n")
    return report

if __name__=="__main__":
    r=audit()
    print(json.dumps({"functions":len(r["functions"]),"globals":r["globals_original_values"],"input_unchanged":r["input_unchanged"],"initializer_tables_executed":False},indent=2))
    sys.exit(0 if r["input_unchanged"] else 1)

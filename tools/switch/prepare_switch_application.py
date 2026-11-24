#!/usr/bin/env python3
"""Reuse the proven SD loader/preparer for the separate original application NRO."""
import json,os,sys
from pathlib import Path
if __package__ in(None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.switch import prepare_switch_startup as S
BUILD=S.W.V.ROOT/"build"/os.environ.get("PSYCHONAUTS_APPLICATION_OUTPUT","switch-application-display")
if not BUILD.resolve().is_relative_to((S.W.V.ROOT/"build").resolve()):
    raise ValueError("Application output must stay under ignored build/")
def roots():
    path=S.W.V.ROOT/"manifests/profiles/application_startup_profile.json"
    profile=json.loads(path.read_text())
    if profile["profile"]!="creation-v1"or profile["callbacks"]!=1648 or profile["entry"]!="0x006ed480":
        raise ValueError("Unsupported application profile")
    values=[int(v,0)for v in profile["extra_roots"]]
    if not values or len(values)>64:raise ValueError("Expected verified bounded application worklist")
    return tuple(values)
def prepare():
    profile=json.loads((S.W.V.ROOT/"manifests/profiles/application_startup_profile.json").read_text())
    S.prepare(destination=BUILD,application_roots=roots(),application_indirect_edges=profile.get("indirect_edges",[]),application_budgets=profile["budgets"])
    root=S.W.V.ROOT;paths=set((root/"tests/recomp").glob("*.h"))|set((root/"runtime/guest").glob("*.h"))
    paths.add(root/"runtime/guest/sh2_calls_host.c")
    for folder in("diagnostics/switch_startup","diagnostics/switch_application"):
        paths.update(p for p in(root/folder).iterdir()if p.is_file())
    path=BUILD/"preparation.json";report=json.loads(path.read_text())
    report["runtime_sources"]={str(p.relative_to(root)):S.W.V.digest(p)for p in sorted(paths)}
    path.write_text(json.dumps(report,indent=2)+"\n")
    return report
if __name__=="__main__":
    try:prepare()
    except Exception:
        import traceback
        BUILD.mkdir(parents=True,exist_ok=True);(BUILD/"prepare-error.txt").write_text(traceback.format_exc())
        print("Application preparation failed: build/switch-application/prepare-error.txt",file=sys.stderr);sys.exit(1)

"""Distinct experimental engine continuation; preserves the physically verified Phase 24 baseline."""
import json,sys
from pathlib import Path
if __package__ in(None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.switch import prepare_switch_startup as S
BUILD=S.W.V.ROOT/"build/switch-engine-25b"
def prepare():
 p=json.loads((S.W.V.ROOT/"manifests/profiles/engine_directory_profile.json").read_text())
 if p["profile"]!="engine-directory-v1" or not p["advance_mul"]:raise ValueError("Unsupported engine profile")
 report=S.prepare(destination=BUILD,application_roots=tuple(int(x,0)for x in p["extra_roots"]),application_indirect_edges=p["indirect_edges"],application_budgets=p["budgets"],advance_mul=True,engine_services=True,directory_services=True)
 frontier=report["oracle"].get("blocker",{})
 operations={e["operation"]for e in report.get("directory_events",[])or[]}
 if (frontier.get("name"),frontier.get("site"))!=("CreateFileA","0x6a82ae")or not {"FindFirstFileA","FindNextFileA","FindClose"}<=operations:
  raise ValueError("Engine 25 preparation did not execute the reviewed directory continuation")
 root=S.W.V.ROOT
 paths=set((root/"tests/recomp").glob("*.h"))|set((root/"runtime/guest").glob("*.h"))|{root/"runtime/guest/sh2_calls_host.c"}
 for folder in ("diagnostics/switch_startup","diagnostics/switch_engine"):
  paths.update(p for p in (root/folder).iterdir() if p.is_file())
 report["runtime_sources"]={str(p.relative_to(root)):S.W.V.digest(p)for p in sorted(paths)}
 (BUILD/"preparation.json").write_text(json.dumps(report,indent=2)+"\n")
 return report
if __name__=="__main__":prepare()

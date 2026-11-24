"""Explain where a recorded run stopped: its type, the caller and the code there.

Usage (from the repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/replay/explain_stop.py build/CHECK-FOLDER [--admit]

--admit adds the stop address to manifests/functions/observed_entries.json, but only when
the check passed (the original code agreed up to the stop), the stop is an indirect call to
an address the function map lists, and discovery rejected it for missing provenance alone.
"""
if __name__ != "__main__":
    raise ImportError("Run this script directly.")
import json
import sys
from pathlib import Path

from tools.replay.stops import ROOT, classify

folder = Path(sys.argv[1])
admit = "--admit" in sys.argv[2:]
report = classify(folder)
print(json.dumps({k: v for k, v in report.items() if not k.startswith("code_")}, indent=2))
for label in ("code_at_stop", "code_before_return"):
    if report.get(label):
        print("--", label.replace("_", " "))
        print("\n".join(report[label]))

if admit:
    reasons = []
    if report.get("check") != "passed":
        reasons.append("the check did not pass")
    if report.get("type") != "function not proven" or not report.get("admissible"):
        reasons.append("the stop is not an indirect call to a function rejected for missing provenance alone")
    if reasons:
        sys.exit("not admitted: " + "; ".join(reasons))
    result = json.loads((folder / "result.json").read_text())
    manifest = ROOT / "manifests/functions/observed_entries.json"
    data = json.loads(manifest.read_text())
    address = int(report["address"], 16)
    if all(int(row["address"], 16) != address for row in data["entries"]):
        call_site = int(report["return_address"], 16) - len(report["caller_instruction"] and "x" * 6)
        data["entries"].append(dict(address=report["address"], caller_function=report["caller_function"],
                                    return_address=report["return_address"], instruction=report["caller_instruction"],
                                    evidence=str(folder / "result.json"), binary_sha256=result.get("binary_sha256")))
        data["entries"].sort(key=lambda row: int(row["address"], 16))
        manifest.write_text(json.dumps(data, indent=2) + "\n")
    print("admitted", report["address"])

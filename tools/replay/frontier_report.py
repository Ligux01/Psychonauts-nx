"""The frontier, by type: where the latest check stopped, and every stop still left.

Usage (from the repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/replay/frontier_report.py build/CHECK-FOLDER
        [--whole-game build/game-code/whole-game-program] [--json OUT.json] [--unanswered]

--unanswered prints every imported Windows function the runtime does not answer yet, one
per line with the number of references to it in the executable (roadmap T5): the list a
second agent measures on Windows ahead of the frontier (lane W, docs/PARALLEL_WORK.md).

Part 1 is the stop the check ended at, with its type. Part 2 lists every stop the
whole-game build still contains, grouped by type: functions discovery could not prove
(and why), calls into them, exception entries, quarantined bytes, and imported Windows
functions the guest runtime does not answer yet. Each of those is a fail-closed stop: the
game cannot pass it until the stop is fixed, and nothing is guessed in its place.
"""
if __name__ != "__main__":
    raise ImportError("Run this script directly.")
import argparse
import json
from pathlib import Path

from tools.replay.stops import ROOT, classify, inventory

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("check", type=Path)
parser.add_argument("--whole-game", type=Path, default=ROOT / "build/game-code/whole-game-program")
parser.add_argument("--json", type=Path, default=None)
parser.add_argument("--unanswered", action="store_true", help="list every unanswered import with its reference count")
arguments = parser.parse_args()

current = classify(arguments.check)
remaining = inventory(arguments.whole_game)
report = dict(current_stop={k: v for k, v in current.items() if not k.startswith("code_")}, remaining_stops=remaining)
if arguments.json:
    arguments.json.write_text(json.dumps(report, indent=2) + "\n")

print("Current stop (%s check)" % current.get("check"))
print("  type:     %s" % current.get("type"))
for key in ("function", "rejected_because", "address", "guard_exit_code", "caller_function", "caller_instruction"):
    if current.get(key):
        print("  %-9s %s" % (key.replace("_", " ") + ":", current[key]))
if "native_error" in current:
    error = current["native_error"]
    print("  native exit: %s" % error.get("exit_code"))
    if error.get("stderr"):
        print(error["stderr"].strip())
print()
print("Remaining stops in the whole-game build (%d proven functions)" % remaining["functions"])
calls = remaining["calls_to_unproven_functions"]
print("  calls to unproven functions: %d" % calls["count"])
for reason, count in calls["by_reason"].items():
    print("      %4d  %s" % (count, reason))
print("  exception entries: %d" % remaining["exception_entries"])
print("  quarantined instructions: %d" % remaining["quarantined_instructions"])
imports = remaining["imports"]
print("  Windows functions imported: %d, answered: %d, not yet: %d" % (imports["total"], imports["implemented"], len(imports["missing"])))
by_dll = {}
for name in imports["missing"]:
    dll, function = name.split("!", 1)
    by_dll.setdefault(dll, []).append(function)
for dll, functions in sorted(by_dll.items()):
    print("      %-14s %3d  %s" % (dll, len(functions), ", ".join(functions[:12]) + (" ..." if len(functions) > 12 else "")))
print("  functions discovery rejected, by reason:")
for reason, count in remaining["rejected_functions"].items():
    print("      %4d  %s" % (count, reason))
if arguments.unanswered:
    print()
    print("Unanswered imports, most referenced first (references in Psychonauts.exe):")
    for name, count in sorted(imports["references"].items(), key=lambda item: (-item[1], item[0])):
        print("  %4d  %s" % (count, name))

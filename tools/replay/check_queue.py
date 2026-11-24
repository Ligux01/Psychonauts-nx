"""Run a list of windowed scenario checks one after another (roadmap step T4).

Usage (from the repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/replay/check_queue.py LIST.json OUT

LIST.json is a list of checks, each {"scenario": NAME, "frame": FRAME, "crossings": N} with an
optional "label". Every check runs as `tools/play.py NAME OUT/LABEL --check FRAME:N` under
`flock build/heavy.lock`, so it never overlaps another heavy job. A passed check deletes its
recording (check.py does); a failed one keeps it for narrow.py. OUT/summary.json lists each
check's status, crossings and time, and is rewritten after every check, so a queue cut short
still shows what finished. Stop the queue before the session ends: a recording in progress is
only deleted when its check passes.

Exit status 0 when every check passed.
"""
if __name__ != "__main__":
    raise ImportError("Run this script directly.")
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("checks", type=Path)
parser.add_argument("out", type=Path)
arguments = parser.parse_args()

checks = json.loads(arguments.checks.read_text())
if not isinstance(checks, list) or not checks:
    parser.error("the list must hold at least one check")
labels = []
for number, check in enumerate(checks):
    if set(check) - {"scenario", "frame", "crossings", "label"} or not {"scenario", "frame", "crossings"} <= set(check):
        parser.error("check %d needs scenario, frame and crossings (and an optional label)" % number)
    labels.append(check.get("label") or "%s-%d" % (check["scenario"], check["frame"]))
if len(set(labels)) != len(labels):
    parser.error("two checks have the same label")
if arguments.out.exists():
    parser.error("%s exists; use a new folder" % arguments.out)
arguments.out.mkdir(parents=True)

summary = []
for check, label in zip(checks, labels):
    folder = arguments.out / label
    command = ["flock", str(ROOT / "build/heavy.lock"), sys.executable, str(ROOT / "tools/play.py"), check["scenario"],
               str(folder), "--check", "%d:%d" % (check["frame"], check["crossings"])]
    began = time.monotonic()
    with open(arguments.out / (label + ".log"), "w") as log:
        returncode = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT).returncode
    result_file = folder / "result.json"
    result = json.loads(result_file.read_text()) if result_file.exists() else {}
    summary.append(dict(label=label, **check, status=result.get("status", "no result (exit %d)" % returncode),
                        crossings_checked=result.get("crossings"), window_start_repeats=result.get("window_start_repeats"),
                        mismatch=result.get("mismatch"), seconds=round(time.monotonic() - began, 1)))
    (arguments.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print("%-28s %s (%.0f s)" % (label, summary[-1]["status"], summary[-1]["seconds"]), flush=True)

sys.exit(0 if all(row["status"] == "passed" for row in summary) else 1)

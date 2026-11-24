"""Narrow a replay mismatch to the instruction that caused it.

Usage (from the repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/replay/narrow.py build/FAILED-CHECK build/NEW-FOLDER [--back N]

FAILED-CHECK is a folder written by check.py whose result.json reports a mismatch.
The native program is rebuilt so that it reports the register state before every
instruction, for the stretch of game code where the mismatch showed (and N stretches
before it). That stretch is replayed with the original code stepping one instruction
at a time. The first instruction after which the two disagree is written to
NEW-FOLDER/narrow.json.

Registers, the direction flag and the x87 stack depth are compared at each step.
An instruction that only stores a wrong value to memory is not pinned to one address;
the report then lists the stretch instead.
"""
if __name__ != "__main__":
    raise ImportError("Run this script directly; importing it would start a game run.")
import argparse
import json
import os
import sys
import time
from pathlib import Path

from tools.replay.engine import replay_interval
from tools.replay.recorder import record

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("failed", type=Path)
parser.add_argument("out", type=Path)
parser.add_argument("--back", type=int, default=4, help="earlier stretches of game code to step through as well")
arguments = parser.parse_args()

failed = json.loads((arguments.failed / "result.json").read_text())
if failed.get("status") != "mismatch":
    parser.error("%s does not report a mismatch" % (arguments.failed / "result.json"))
meta = json.loads((arguments.failed / "recording" / "meta.json").read_text())
interval, segment = failed["mismatch"]["interval"], failed["mismatch"]["segment"]
first = max(0, segment - arguments.back)
plant = None if meta.get("planted_error") is None else int(meta["planted_error"], 16)

out = arguments.out.resolve()
out.mkdir(parents=True, exist_ok=False)
recording_directory = out / "recording"
result = dict(status="running", interval=interval, segments=[first, segment], planted_error=meta.get("planted_error"),
              original_mismatch=failed["mismatch"])
started = time.monotonic()
try:
    # The same program as the failed run (the whole-game build, the game program), stopped a little
    # after the interval it narrows: a game in its main loop no longer stops by itself.
    os.environ["PSYCHONAUTS_RECORD_LIMIT"] = str(2 * meta["snapshot_every"] * (interval + 2))
    result["native_seconds"] = record(recording_directory, meta["profile"], meta["snapshot_every"], plant=plant,
                                      steps=(interval, first, segment), whole_game=meta.get("whole_game"),
                                      program=bool(meta.get("program")))
    # Start the interval from the exact state the one before it ended in.
    ended = None
    if interval:
        previous = replay_interval(str(recording_directory), interval - 1)
        if previous["status"] != "passed":
            raise RuntimeError("interval %d no longer passes in the new recording" % (interval - 1))
        ended = previous["ended"]
    replayed = replay_interval(str(recording_directory), interval, ended)
    if replayed["status"] == "passed":
        result.update(status="not reproduced", note="the stepped recording replays without a mismatch")
    else:
        found = replayed["mismatch"]
        result["mismatch"] = found
        if found.get("instruction"):
            result.update(status="narrowed", instruction=found["instruction"], disassembly=found.get("disassembly"))
        else:
            result.update(status="not narrowed",
                          note="registers agree before every stepped instruction; see mismatch for where memory or control differs")
except BaseException as error:
    if result["status"] == "running":
        result.update(status="failed", error=repr(error)[:800])
    raise
finally:
    result["seconds"] = round(time.monotonic() - started, 3)
    if result["status"] == "narrowed" and recording_directory.is_dir():
        from tools.replay.stops import discard_recording
        result["recording_discarded_bytes"] = discard_recording(recording_directory)
    (out / "narrow.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
sys.exit(0 if result["status"] == "narrowed" else 1)

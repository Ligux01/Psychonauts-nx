"""Gate-level check: all eight build configurations against the original x86 code.

Usage (from the repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/replay/gate.py build/NEW-FOLDER [--workers N] [--strict]

The x86-64 -O0 build is recorded and replayed against the original code as
check.py does. The other seven configurations (x86-64 and ARM64 under QEMU, -O0
and -O2, both dispatch methods) are recorded from the same starting state and
compared with it. A build that records the same as a replay-checked build agrees
with the original code too.

  x86-64 builds   the recording must be byte-for-byte identical: every crossing,
                  every register value, every byte written, every memory snapshot.
  ARM64 builds    recorded without per-write tracking, which is too slow under
                  QEMU. Every crossing with its register state and stack words,
                  every value host code returned, and every full memory snapshot
                  must be identical; bytes are compared at the snapshots only.

Configurations run one at a time, and a run that passes --memory-limit is killed.

--strict replays the reference recording sequentially as well, carrying every
flag and status bit from interval to interval.
"""
if __name__ != "__main__":
    raise ImportError("Run this script directly; importing it would start a game run.")
import argparse
import multiprocessing  # workers by fork: Python 3.14 defaults to forkserver, which re-imports the script
import hashlib
import json
import os
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from tools.replay.engine import Recording, compatible, replay_interval
from tools.replay.recorder import CONFIGURATIONS, configuration_name, crossing_digest, record_many

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("out", type=Path)
parser.add_argument("--snapshot-every", type=int, default=100000)
parser.add_argument("--workers", type=int, default=min(6, max(1, (os.cpu_count() or 2) // 2)))
parser.add_argument("--strict", action="store_true", help="also replay the reference sequentially")
parser.add_argument("--profile", type=Path, default=Path("manifests/profiles/engine_frame_profile.json"))
parser.add_argument("--max-crossings", type=int, default=None, metavar="N",
                    help="end every recorded run after N crossings with a recorded stop (reason 12), "
                         "for a game that runs on (as check.py --max-crossings)")
parser.add_argument("--timeout", type=int, default=900, help="seconds allowed for each recorded run")
parser.add_argument("--memory-limit", type=int, default=6000, metavar="MB", help="kill a recorded run above this")
parser.add_argument("--whole-game", type=Path, default=None, metavar="FOLDER",
                    help="link the whole-game build (as check.py --whole-game)")
parser.add_argument("--program", action="store_true", help="record the game program instead of the harness")
parser.add_argument("--keep-recording", action="store_true",
                    help="keep the reference recording after a passed gate (about 0.7 GB; kept anyway on failure)")
parser.add_argument("--only", default=None, metavar="NAMES",
                    help="comma-separated configurations to run besides the reference (for diagnosis; not a gate)")
arguments = parser.parse_args()
if arguments.max_crossings:
    # The recorder counts both directions of a crossing.
    os.environ["PSYCHONAUTS_RECORD_LIMIT"] = str(2 * arguments.max_crossings)
# The game program reads the disk's free space at start; every configuration must see the same value.
os.environ.setdefault("PSYCHONAUTS_FREE_CLUSTERS", "100000000")
# GlobalMemoryStatus (runtime/guest/memory_status.h): 16 GB of RAM, 8 GB free, no swap.
os.environ.setdefault("PSYCHONAUTS_MEMORY_STATUS", "17179869184,8589934592,17179869184,8589934592")

out = arguments.out.resolve()
out.mkdir(parents=True, exist_ok=False)
reference = CONFIGURATIONS[0]
result = dict(status="running", reference=configuration_name(reference), configurations={})
started = time.monotonic()


def digests(folder):
    """SHA-256 of the crossing records and of every snapshot. meta.json names the build and differs."""
    found = {}
    for path in sorted(folder.iterdir()):
        if path.name == "meta.json":
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 22), b""):
                digest.update(block)
        found[path.name] = digest.hexdigest()
    return found


expected = {}
expected_crossings = {}


def after(configuration, folder, seconds):
    name = configuration_name(configuration)
    found = digests(folder)
    row = dict(native_seconds=seconds, files=len(found))
    if configuration == reference:
        expected.update(found)
        expected_crossings.update(crossing_digest(folder))
        row.update(role="reference", crossings=expected_crossings["crossings"])
    else:
        light = configuration[0] != "native"
        # A light recording has no changed bytes in events.bin and so different record offsets.
        skipped = ("events.bin", "snapshots.idx") if light else ()
        different = sorted(n for n in set(found) | set(expected) if n not in skipped and found.get(n) != expected.get(n))
        if light:
            crossings = crossing_digest(folder)
            row.update(compared="crossings and snapshots", crossings=crossings["crossings"])
            if crossings != expected_crossings:
                different.insert(0, "crossing records")
        else:
            row["compared"] = "every byte"
        row["identical_to_reference"] = not different
        if different:
            row["different"] = different[:8]  # the recording is kept for diagnosis
        else:
            shutil.rmtree(folder)
    result["configurations"][name] = row
    print(json.dumps({name: row}), flush=True)


def replay_reference(sequential):
    directory = str(out / configuration_name(reference))
    recording = Recording(directory)
    count = recording.intervals
    recording.close()
    began = time.monotonic()
    results = [None] * count
    reruns = 0
    if sequential:
        ended = None
        for number in range(count):
            results[number] = replay_interval(directory, number, ended)
            if results[number]["status"] != "passed":
                break
            ended = results[number]["ended"]
    else:
        with ProcessPoolExecutor(max_workers=arguments.workers, mp_context=multiprocessing.get_context("fork")) as pool:
            futures = [pool.submit(replay_interval, directory, number) for number in range(count)]
            for number, future in enumerate(futures):
                results[number] = future.result()
        for number in range(1, count):
            previous, current = results[number - 1], results[number]
            if previous["status"] != "passed":
                break
            if current["status"] != "passed" or not compatible(previous["ended"], current["seeded"]):
                reruns += 1
                results[number] = replay_interval(directory, number, previous["ended"])
    done = [r for r in results if r and r["status"] == "passed"]
    failed = next((r for r in results if r and r["status"] != "passed"), None)
    summary = dict(passed=failed is None and len(done) == count, intervals=count, chained_reruns=reruns,
                   seconds=round(time.monotonic() - began, 3), crossings=sum(r["crossings"] for r in done),
                   pages_checked=sum(r["pages_checked"] for r in done),
                   worker_peak_memory_mb=max((r["peak_memory_mb"] for r in done), default=0))
    if failed is not None:
        summary["mismatch"] = dict(interval=failed["interval"], **failed["mismatch"])
    elif done:
        summary["stop"] = done[-1]["stop"]
    return summary


try:
    selected = list(CONFIGURATIONS)
    if arguments.only:
        wanted = set(arguments.only.split(","))
        unknown = wanted - {configuration_name(c) for c in CONFIGURATIONS}
        if unknown:
            parser.error("unknown configurations: %s" % ", ".join(sorted(unknown)))
        selected = [c for c in CONFIGURATIONS if c == reference or configuration_name(c) in wanted]
    result["complete_gate"] = len(selected) == len(CONFIGURATIONS)
    record_many({configuration: out / configuration_name(configuration) for configuration in selected},
                arguments.profile, arguments.snapshot_every, after=after, timeout=arguments.timeout,
                memory_limit_mb=arguments.memory_limit, whole_game=arguments.whole_game, program=arguments.program)
    meta = json.loads((out / configuration_name(reference) / "meta.json").read_text())
    result.update(profile_sha256=meta["profile_sha256"], functions=meta["functions"], whole_game=meta.get("whole_game"),
                  program=meta.get("program"))
    result["replay_parallel"] = replay_reference(False)
    if arguments.strict:
        result["replay_sequential"] = replay_reference(True)
    identical = all(row.get("identical_to_reference", True) for row in result["configurations"].values())
    replays = [result["replay_parallel"]] + ([result["replay_sequential"]] if arguments.strict else [])
    agreed = identical and len(result["configurations"]) == len(selected) and all(r["passed"] for r in replays)
    # Only a run of all eight configurations is a gate.
    result["status"] = ("passed" if result["complete_gate"] else "passed (partial)") if agreed else "failed"
    if agreed and not arguments.keep_recording:
        from tools.replay.stops import discard_recording
        result["recording_discarded_bytes"] = discard_recording(out / configuration_name(reference))
except BaseException as error:
    result.update(status="failed", error=repr(error)[:800])
    raise
finally:
    result["seconds"] = round(time.monotonic() - started, 3)
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
sys.exit(0 if result["status"].startswith("passed") else 1)

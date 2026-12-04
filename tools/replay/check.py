"""Record the native start-up run and replay it against the original x86 code.

Usage (from the repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/replay/check.py build/NEW-FOLDER
        [--snapshot-every N] [--workers N] [--sequential] [--reuse]

Writes NEW-FOLDER/recording/ (crossing records and memory snapshots from the
native x86-64 -O0 build) and NEW-FOLDER/result.json. Exit status 0 means the
original code agreed with the native run at every crossing and every snapshot.

By default the intervals between snapshots are replayed in parallel, each seeded
from the native snapshot, and a seeded result is kept only if the interval before
it ended in a compatible state; otherwise that interval is replayed again from the
exact state. --sequential replays every interval from the exact state the previous
one ended in, which carries every flag and status bit and takes longer.

Windowed check (roadmap D11): --from K runs the first K crossings natively without
recording and records from the first return to game code after them; --max-crossings N
then counts from K (a window is at most 14,000,000 crossings, the 20 GB recording
limit). The window's first interval can only be seeded (its EBP is the native value), so
start the window one snapshot interval before the stretch that matters: that lead-in
interval's end is what validates the next one. Unless --no-verify-start is given, a second
short native run must reach a byte-identical window start, which shows the run is
repeatable up to K. An error before K is not seen by a windowed check.
"""
if __name__ != "__main__":
    raise ImportError("Run this script directly; importing it would start a game run.")
import argparse
import multiprocessing  # workers by fork: Python 3.14 defaults to forkserver, which re-imports the script
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from tools.replay.engine import Recording, compatible, replay_interval

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("out", type=Path)
parser.add_argument("--snapshot-every", type=int, default=100000, help="crossings between memory snapshots")
parser.add_argument("--workers", type=int, default=min(6, max(1, (os.cpu_count() or 2) // 2)))
parser.add_argument("--sequential", action="store_true", help="chain every interval from the exact previous state")
parser.add_argument("--max-crossings", type=int, default=None, metavar="N",
                    help="end the recorded run after N crossings with a recorded stop (reason 12), for a game that runs on")
parser.add_argument("--profile", type=Path, default=Path("manifests/profiles/engine_frame_profile.json"))
parser.add_argument("--reuse", action="store_true", help="replay the recording already in OUT")
parser.add_argument("--timeout", type=int, default=None, metavar="SECONDS",
                    help="seconds allowed for the recorded run (the profile's limit, 600, by default); a long "
                         "--max-crossings run through a level load needs more")
parser.add_argument("--whole-game", type=Path, default=None, metavar="FOLDER",
                    help="take functions the start-up build did not translate from this whole-game build")
parser.add_argument("--program", action="store_true",
                    help="record the game program, which loads the executable itself, instead of the harness")
parser.add_argument("--keep-recording", action="store_true",
                    help="keep the recording after a passed check (about 0.7 GB; kept anyway when the check fails)")
parser.add_argument("--from", dest="window_from", type=int, default=0, metavar="K",
                    help="windowed check: run K crossings unrecorded, then record (see above)")
parser.add_argument("--from-frame", type=int, default=0, metavar="P",
                    help="windowed check (game program): start at the first return to game code once P frames "
                         "have been presented (and K crossings, if --from is also given)")
parser.add_argument("--no-verify-start", action="store_true",
                    help="windowed check: skip the second run that confirms the window start repeats")
parser.add_argument("--plant", type=lambda text: int(text, 0), default=None, metavar="ADDRESS",
                    help="self-test: translate the instruction at ADDRESS wrongly on purpose and expect a mismatch")
arguments = parser.parse_args()

out = arguments.out.resolve()
# The free-space answer is the one live value in the game's start-up memory; fixed, as gate.py
# fixes it, every run of the same build is repeatable (a windowed check depends on that).
os.environ.setdefault("PSYCHONAUTS_FREE_CLUSTERS", "100000000")
os.environ.setdefault("PSYCHONAUTS_MEMORY_STATUS", "17179869184,8589934592,17179869184,8589934592")  # as gate.py
WINDOW_LIMIT = 14_000_000
windowed = bool(arguments.window_from or arguments.from_frame)
if windowed:
    if not arguments.max_crossings or arguments.max_crossings > WINDOW_LIMIT:
        parser.error("a windowed check needs --max-crossings of at most %d" % WINDOW_LIMIT)
    if arguments.from_frame and not arguments.program:
        parser.error("--from-frame needs --program")
    # The recorder counts both directions of a crossing; the window's length counts from its start.
    os.environ["PSYCHONAUTS_RECORD_FROM"] = str(2 * arguments.window_from)
    os.environ["PSYCHONAUTS_RECORD_FROM_PRESENT"] = str(arguments.from_frame)
    os.environ["PSYCHONAUTS_RECORD_WINDOW_RECORDS"] = str(2 * arguments.max_crossings)
elif arguments.max_crossings:
    os.environ["PSYCHONAUTS_RECORD_LIMIT"] = str(2 * arguments.max_crossings)
recording_directory = out / "recording"
result = dict(status="running", mode="sequential" if arguments.sequential else "parallel")
started = time.monotonic()


def replay_all(count):
    """Replay `count` intervals; return (per-interval results, first mismatch or None, chained reruns)."""
    results = [None] * count
    reruns = 0
    if arguments.sequential:
        ended = None
        for number in range(count):
            results[number] = replay_interval(str(recording_directory), number, ended)
            if results[number]["status"] != "passed":
                return results, results[number], reruns
            ended = results[number]["ended"]
        return results, None, reruns
    with ProcessPoolExecutor(max_workers=arguments.workers, mp_context=multiprocessing.get_context("fork")) as pool:
        futures = [pool.submit(replay_interval, str(recording_directory), number) for number in range(count)]
        for number, future in enumerate(futures):
            results[number] = future.result()
    # A seeded interval stands only if the interval before it really ended in the seeded state.
    for number in range(count):
        current = results[number]
        if number:
            previous = results[number - 1]
            needs_chain = current["status"] != "passed" or not compatible(previous["ended"], current["seeded"])
            if needs_chain:
                reruns += 1
                current = results[number] = replay_interval(str(recording_directory), number, previous["ended"])
        if current["status"] != "passed":
            return results, current, reruns
    return results, None, reruns


def verify_window_start():
    """Record a second, short run up to just past the window start and compare its snapshot 0
    (memory and starting registers) with the main recording's."""
    import hashlib
    import shutil
    from tools.replay.engine import SNAPSHOT_RECORD_BYTES
    from tools.replay.recorder import record
    second = out / "start-check"
    saved = os.environ["PSYCHONAUTS_RECORD_WINDOW_RECORDS"]
    os.environ["PSYCHONAUTS_RECORD_WINDOW_RECORDS"] = "2000"
    try:
        record(second, arguments.profile, arguments.snapshot_every, plant=arguments.plant,
               whole_game=arguments.whole_game, program=arguments.program, timeout=arguments.timeout)
    finally:
        os.environ["PSYCHONAUTS_RECORD_WINDOW_RECORDS"] = saved

    def start(folder):
        digest = hashlib.sha256((folder / "snapshot-000000.bin").read_bytes())
        with open(folder / "events.bin", "rb") as events:
            digest.update(events.read(SNAPSHOT_RECORD_BYTES))
        return digest.hexdigest()
    same = start(second) == start(recording_directory)
    if same:
        shutil.rmtree(second)
    else:
        result["window_start_differences"] = snapshot_differences(recording_directory, second)
    return same


def snapshot_differences(first, second, limit=20):
    """Pages that differ between the two runs' snapshot 0, and whether the registers differ."""
    from tools.replay.engine import SNAPSHOT_RECORD_BYTES

    def pages(folder):
        import struct
        data = (folder / "snapshot-000000.bin").read_bytes()
        count = struct.unpack_from("<I", data, 0)[0]
        at = 8 + 12 * count
        found = {}
        while at + 8 <= len(data):
            address, length = struct.unpack_from("<II", data, at)
            if address == 0xFFFFFFFF:
                break
            found[address] = data[at + 8:at + 8 + length]
            at += 8 + length
        return found
    a, b = pages(first), pages(second)
    differing = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    rows = []
    for address in differing[:limit]:
        x, y = a.get(address, b""), b.get(address, b"")
        offsets = [i for i in range(min(len(x), len(y))) if x[i] != y[i]]
        rows.append(dict(page=hex(address), bytes_differing=len(offsets), first=hex(address + offsets[0]) if offsets else None))
    with open(first / "events.bin", "rb") as f1, open(second / "events.bin", "rb") as f2:
        registers_equal = f1.read(SNAPSHOT_RECORD_BYTES) == f2.read(SNAPSHOT_RECORD_BYTES)
    return dict(pages_differing=len(differing), pages=rows, start_record_equal=registers_equal)


try:
    if not arguments.reuse:
        from tools.replay.recorder import record
        out.mkdir(parents=True, exist_ok=False)
        result["native_seconds"] = record(recording_directory, arguments.profile, arguments.snapshot_every,
                                          plant=arguments.plant, whole_game=arguments.whole_game,
                                          program=arguments.program, timeout=arguments.timeout)
    index = recording_directory / "snapshots.idx"
    if windowed and (not index.exists() or index.stat().st_size == 0):
        raise RuntimeError("the run stopped before the window started")
    if windowed and not arguments.no_verify_start and not arguments.reuse:
        result["window_start_repeats"] = verify_window_start()
        if not result["window_start_repeats"]:
            raise RuntimeError("a second run did not reach the same window start: the run is not repeatable")
    recording = Recording(recording_directory)
    intervals = recording.intervals
    result.update(window_from=recording.meta.get("window_from", 0),
                  window_from_frame=recording.meta.get("window_from_present", 0))
    result.update(profile_sha256=recording.meta["profile_sha256"], functions=recording.meta["functions"],
                  planted_error=recording.meta.get("planted_error"), whole_game=recording.meta.get("whole_game"),
                  binary_sha256=recording.meta["binary_sha256"],
                  headless=recording.meta.get("headless", False), intervals=intervals,
                  recording_bytes=sum(f.stat().st_size for f in recording_directory.iterdir()))
    recording.close()
    began = time.monotonic()
    results, mismatch, reruns = replay_all(intervals)
    result["replay_seconds"] = round(time.monotonic() - began, 3)
    done = [r for r in results if r and r["status"] == "passed"]
    result.update(intervals_passed=len(done), chained_reruns=reruns,
                  crossings=sum(r["crossings"] for r in done),
                  crossings_with_equal_ebp=sum(r["crossings_with_equal_ebp"] for r in done),
                  records=sum(r["records"] for r in done), blocks=sum(r["blocks"] for r in done),
                  pages_checked=sum(r["pages_checked"] for r in done),
                  x87_exception_bytes_cleared=sum(r["status_cleared"] for r in done),
                  worker_peak_memory_mb=max((r["peak_memory_mb"] for r in done), default=0),
                  pages_unverifiable=sum(r["pages_unverifiable"] for r in done),
                  guest_seconds=round(sum(r["guest_seconds"] for r in done), 3),
                  interval_seconds=[r["seconds"] for r in done])
    if mismatch is not None:
        result.update(status="mismatch", mismatch=dict(interval=mismatch["interval"], chained=mismatch["chained"],
                                                       **mismatch["mismatch"]))
    else:
        result.update(status="passed", stop=results[-1]["stop"])
except BaseException as error:
    if result["status"] == "running":
        result.update(status="failed", error=repr(error)[:800])
    raise
finally:
    result["seconds"] = round(time.monotonic() - started, 3)
    error_file = recording_directory / "native-error.json"
    if error_file.exists():
        result["native_error"] = json.loads(error_file.read_text())
        if result["status"] == "passed":
            result["status"] = "failed"
    if out.is_dir():
        (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        if result["status"] == "passed" and not arguments.keep_recording and not arguments.reuse:
            # The stop description is all the frontier tools need from a passed check.
            from tools.replay.stops import classify, discard_recording
            (out / "stop.json").write_text(json.dumps(classify(out), indent=2) + "\n")
            result["recording_discarded_bytes"] = discard_recording(recording_directory)
            (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
sys.exit(0 if result["status"] == "passed" else 1)

# Development workflow

How to run, test and check work. There are three check levels. Run everything from the repository
root with `PYTHONPATH=.:build/recomp-deps`. Output folders must not exist yet.
A passed check leaves a few kilobytes; see "Keeping disk use down".

| Level | When | Command | What it proves |
|---|---|---|---|
| Quick suite | after any edit | `python3 -m unittest discover -s tests -p 'test_*.py'` | Unit tests and the runtime modules' own tests pass (about 780 tests, 80 s). Tests that run the real game are skipped. |
| Advance | each frontier step | `python3 tools/replay/check.py build/NEW --whole-game build/game-code/whole-game-program --program`, then `tools/replay/frontier_report.py build/NEW` | The game program ran to its next stop, checked against the original code, and the stop is named by type. |
| Checkpoint | each coherent piece of work | the same check | The native x86-64 `-O0` game program agrees with the original x86 code at every crossing and snapshot (about 3 minutes at the current frontier). |
| Gate | end of a milestone | `python3 tools/replay/gate.py build/NEW --strict --whole-game build/game-code/whole-game-program --program`, then the full test gate and integrity audit below | All eight build configurations agree with the original code; every test passes; protected inputs are unchanged. |

## The game program and the whole-game build

- `tools/pipeline/regenerate_game.py --live-calls --output build/game-code/whole-game-program`
  translates every function discovery can prove (about 10,200) with imported and
  indirect calls left as run-time dispatch. Rebuild it after changing discovery or
  translation; add `--targets aarch64` for the ARM64 gate.
- `--whole-game FOLDER` links that build into the program: any function the
  start-up profile did not translate comes from it.
- `--program` builds the game program itself: it reads `Psychonauts.exe` from the
  game folder, checks its SHA-256, maps it and builds its own starting memory
  (`runtime/guest/game_loader.h`). Python only generates `game_state.h` at build time.
- `python3 tools/play.py SCENARIO build/NEW [--headless] [--sound] [--seconds N]` builds the
  desktop program and runs a named scenario (`manifests/scenarios/*.json`: input, pad and mouse
  scripts, starting user data, time limit, expected outcome), then prints how the run ended,
  the last frame and the stop with its import name. `--list` names the scenarios; `--no-build`
  reuses the last binary; `--build-only` only builds. `--headless` links the no-GPU graphics
  platform as a separate `native-O2-headless` binary: every Direct3D call is still checked,
  nothing is drawn, and it runs several times faster than llvmpipe rendering. Use it to hunt
  stops; render when pixels matter. A replay check of a scenario runs `check.py` with the same
  `PSYNX_*` script variables set (the recorder passes the environment through).
- `python3 tools/run_game.py` is the older recorded run of the bare program (no input).
- Heavy jobs (replay checks, gates, `narrow.py`, whole-game, Switch and sound-DLL builds,
  the full test run) run one at a time under `flock build/heavy.lock` (roadmap D16).

## Advancing the frontier

1. `tools/replay/frontier_report.py build/CHECK` names the stop: a missing Windows
   function (implement it in general, with a Windows measurement as for `sscanf` in
   `tools/windows/capture_crt_sscanf.py`), a function discovery could not prove (fix
   the class in `regenerate_game.py`, never one address), or something else.
2. `tools/replay/explain_stop.py build/CHECK --admit` adds an entry the original code
   was seen calling indirectly, but only when the check passed and discovery rejected
   it for missing provenance alone.
3. Rebuild what changed and run the check again.

## How the replay check works

`check.py` builds the native program, runs it once in record mode, and replays the
recording against the original machine code in the Unicorn emulator.

- **Crossing:** a point where control passes between original game code and project
  code: an imported function is called or returns, a callback runs, a guard stops
  the run. The native run writes a record at every crossing.
- **What is compared at every crossing:** the registers (except EBP, which the
  native build does not keep exactly), the direction flag, the x87 stack depth,
  eight stack words, and a checksum of every memory page the game code wrote since
  the previous crossing.
- **What is applied, not modelled:** whatever project code did (return values,
  bytes written, memory committed) is taken from the recording. There is no second
  implementation of any Windows function. Those are checked separately by the
  tests that compare them with measurements from real Windows.
- **Snapshot and interval:** every 100,000 crossings the native run dumps all of
  guest memory, and the replay compares all of it. The stretch between two
  snapshots is an interval. Intervals are replayed in parallel.
- **Parallel and strict modes:** an interval replayed on its own starts from the
  native snapshot and has to guess EBP and leave the arithmetic flags at a default.
  The result is kept only if the previous interval ended in a matching state;
  otherwise the interval is replayed from the exact state. `--sequential`
  (`--strict` in `gate.py`) replays every interval from the exact previous state.

## Windowed checks (roadmap D11)

A check from start-up costs time and disk in proportion to everything before the code
that matters. A windowed check runs the first part natively without writing anything and
records only the window:

```sh
flock build/heavy.lock python3 tools/replay/check.py build/NEW --program --whole-game build/game-code/whole-game-program \
    --from-frame 2150 --max-crossings 5000000      # or --from CROSSINGS
flock build/heavy.lock python3 tools/play.py progress-save build/NEW --check 2150:5000000   # a scenario's window
```

- The window opens at the first return to game code once the frame (and crossing) count is
  reached; `--max-crossings` is its length, at most 14,000,000 (the 20 GB recording limit).
- Its first interval can only be seeded (EBP is the native value). Start the window at
  least one snapshot interval (100,000 crossings) before the part that matters: the end of
  that lead-in interval is what validates the next one, as in any parallel check.
- For a desktop window that checks guest behaviour without pixels, add `--headless` to
  `tools/play.py ... --check FRAME:N`. Both native runs use the no-GPU build, and the
  result records `headless: true`.
- The second native run must reach a byte-identical window start (memory and registers).
  `check.py` and `gate.py` pin free-space and memory-status answers. Replay-created saves
  use deterministic modification times in the isolated userdata overlay. A difference
  is reported page by page (`window_start_differences`) and fails the check.
- Several windows in a row: `python3 tools/replay/check_queue.py LIST.json build/NEW` (a list of
  `{"scenario", "frame", "crossings"}`), each under the heavy lock, with `build/NEW/summary.json`.
- Not seen by a windowed check: an error before the window that leaves no trace inside it.
  Gates still check from start-up.
- Self-test: `--plant ADDRESS` changes only the start-up build's copy of a function; later
  code often calls the whole-game build's copy, so a planted error is only meaningful at a
  site whose start-up copy runs inside the window (measured 2026-11-18: planted at
  `0x69329A`, caught from start-up at crossing about 71,000 and by a window from 50,000).
- Measured 2026-11-18 (start-up path, window 3,000,000 + 1,000,000): native run to the
  window 93 s, replay 182 s, whole check with the repeat run 446 s, recording 0.94 GB
  (deleted on pass).

A mismatch names the interval and the stretch of game code where it showed. To find
the instruction:

```sh
python3 tools/replay/narrow.py build/FAILED-CHECK build/NEW-FOLDER
```

It rebuilds the native program to report its registers before every instruction of
that stretch and replays it one instruction at a time. An instruction that only
stores a wrong value to memory is reported as a stretch, not as one address.

`check.py --plant ADDRESS` is the checker's self-test: it translates one instruction
wrongly on purpose and must end in a mismatch.

`gate.py` records all eight build configurations from the same starting state. The
x86-64 ones must be byte-for-byte identical to the replay-checked reference. The
ARM64 ones run under QEMU in a light mode (crossings and snapshots, no per-write
tracking) and must match the reference at every crossing and every snapshot.

## Keeping the machine usable

- Run one heavy job at a time. `gate.py` runs its configurations one after another
  and kills a recorded run that passes `--memory-limit` (6,000 MB by default).
- A recording is 0.7 GB. `gate.py` deletes each one once it has been compared.

## Keeping disk use down

- `check.py`, `gate.py` and `narrow.py` delete the bulky part of their recording
  (crossing records and memory snapshots) when they succeed. A passed check keeps
  `result.json`, `stop.json` (what `frontier_report.py` and `explain_stop.py`
  read) and `recording/meta.json`. A failed check keeps its recording, because
  `narrow.py` needs it; delete that folder once the failure is understood.
  `--keep-recording` keeps it on success (needed for `check.py --reuse`).
- A whole-game build folder is 0.7 to 1.4 GB. Regenerate into the same folder
  when only discovery or translation changed (unchanged functions come from the
  cache); start a new folder only when the old one is still needed as evidence,
  and delete the old one when it is no longer needed.
- Everything the tools write stays inside this checkout. Temporary files go in
  `build/tmp` (`TMPDIR=$PWD/build/tmp`). No copies, overlay mounts or scratch
  folders of the repository anywhere else.
- When a session has added more than about 2 GB under `build/`, say so in the
  end-of-task report with the folders and what can be deleted.
- Do not scan the whole `build/` folder (`du`, `find`) while a heavy job runs; it
  holds hundreds of thousands of small files.
- `pilot.py`, `verify.py`, `check.py`, `narrow.py` and `gate.py` are scripts and
  refuse to be imported. Keep `pilot.py` to about 30 steps per run.

The older eight-way comparison (`tools/frontier/verify.py`) replays the whole run
from the start with a Python model of every Windows function. It took 2,196 s at the
M0 frontier and is kept for cross-checking, not for routine use.

# Efficient development without weaker verification

Read only the source and evidence the active change needs; keep detailed results in
build/. Do not copy caches or workspaces.

## One reusable runner

The runner supplies local dependency/test paths, a private build/tmp default,
faulthandler and no-bytecode settings. It refuses invalid selectors before setup,
existing evidence labels, missing full-gate flags, and missing/unsuccessful
baseline logs. Class progress is compact on stdout; complete per-test evidence,
setup/build metrics, candidate hash and source-file checks stay under --out.

Focused contracts (no full startup class unless needed):

```sh
python3 tools/validation/run_regression.py --out build/MY-TASK --label focused test_generated_dependencies test_discovery_setup
```

Original execution subsystem (all eight relevant native/A64 O0/O2 binary/flat cases):

```sh
PSYCHONAUTS_RUN_REAL_TESTS=1 PSYCHONAUTS_RUN_ARM64_TESTS=1 python3 tools/validation/run_regression.py --out build/MY-TASK --label subsystem test_engine_d3d9_device
```

After a narrow coherent change, run the affected subsystem and label it subsystem-verified. Preserve all tests; do not run the full gate automatically each phase.

For a subsystem checkpoint, `tools/validation/verify_integrity.py --out build/MY-TASK --label subsystem --report subsystem-integrity.json` audits the tested source and protected inputs. Its legacy `full_*` report keys refer to the selected label; they do not mean the complete suite ran. Record the scope explicitly in the checkpoint.

For major milestones or substantial shared translator/ABI/dispatch/memory risk, freeze a hashed source backup and run the full gate ONCE:

```sh
PSYCHONAUTS_RUN_REAL_TESTS=1 PSYCHONAUTS_RUN_ARM64_TESTS=1 python3 tools/validation/run_regression.py --out build/MY-TASK --baseline build/fixtures/phase34/full.log
python3 tools/validation/verify_integrity.py --out build/MY-TASK
```

Use the latest successful full log as --baseline. Every previous test ID must
remain. No modules means complete discovery; mandatory real/ARM64 flags are
required and unexpected skips fail the gate. A passing run verifies only its
frozen source. No edits or concurrent heavy jobs while it runs. Do not rerun an
unchanged passing gate. Integrity retries use a new --report filename, preserving
failed evidence. Both tools keep outputs under build/ and never commit/stage.

Group related edits before subsystem testing. Use class/method selectors to avoid
unrelated setup; preserve full matrices in the complete gate. Do not lower random
case counts, remove negatives, reuse mutable guest state, or weaken comparisons.
Fixture hit counters can be reset by tests: they are not whole-gate hit totals.

## Implemented optimizations and limits

Generated dependencies: freshly preprocess one representative per equivalent
header family per target/optimization, plus every exceptional/host source. Only
identical header preambles with pure forward-declaration tails qualify. Bodies
cannot introduce includes; only known post-header x87 macro definitions qualify.
File-sensitive or macro-include closures fall back to full scans. New shadowing
headers and transitive changes remain visible because there is no persistent
scan cache. Every source/header still contributes its own content hash; cached
objects retain checksum checks. Linking current libraries stays fresh.

Discovery: index freshly read mapping rows without collapsing duplicates; share
one read-only PE parser within a single call, close it on success/error, and run
all range/provenance/ABI checks freshly. No catalog/oracle result cache added.

Scaled startup tests: defer prefix matrices until consumed. Full execution still
runs every original prefix/architecture/case; isolated cache controls no longer
pay for unrelated original-execution matrices. Moving setup into a test is not
itself a full-gate speedup: compare total elapsed time and retained case counts.

Evidence for this optimization: build/test-work/workflow-opt/. Exact fresh-scan equivalence
on a 1,894-source profile covered native/A64 O0/O2; dependency controls cover
shadowing, transitive changes, flags, macro/file-sensitive and recursive includes.
A preserved-baseline comparison produced the identical 1,891-function catalog.
The final full/integrity reports, not targeted timing projections, establish the
verified checkpoint and measured end-to-end benefit. No Phase35 engine work.

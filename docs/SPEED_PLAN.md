# Speed plan: the whole game (written 2026-12-07, not started)

Where things stand (0.5.7-test2): the camp runs at about 36-40 FPS on a stock-clocked Switch, with heavy
spots at 25-28 FPS where the game thread needs 31-36 ms (the main camp near the Main Lodge, CAMA;
Reception, CARE). The frame rate is limited by the game thread (the game's own code on the CPU), not
the GPU. The profile-guided build is trained on all 48 level packs; retraining it does not move these
heavy spots. What does is making the code that runs there cheaper, as the SSE work did for 0.5.6
(camp 29 -> 40 FPS).

Everything below runs on the desktop; any of the 48 levels can be reached there with the game's own
`LoadNewLevel('CODE')` (`PSYNX_LUA_AT`, see `build/runs/pgo/train4.py`).

## Phase 1: measure the whole game (about half a day, mostly unattended)

- Line counts of the translated code in every level (the gcov build, `tools/perf/README.md`), one
  warp run per level, weighted per frame like `build/fixtures/perf/v65/lines.py`.
- Time profiles (`perf`, `build/runs/perf/profile-ns.sh`) in the heavy spots: CAMA near the Main
  Lodge, CARE, and whichever levels the counts show as heaviest.
- Result: the functions and host calls that cost time across the whole game, not just in the three
  levels measured so far (camp, Basic Braining, Asylum Grounds).

## Phase 2: fast functions for the whole game (about half a day; tooling exists)

- The faster translated form (`tools/pipeline/fast_functions.py`: registers and the x87 stack in
  locals, plain memory, SSE on vector types) covers about 1,000 functions, chosen from those three
  levels (`manifests/switch/fast_functions.json`, `tools/perf/select_fast_functions.py`). Functions
  hot only in other levels still run in the slow form.
- Reselect with the whole-game counts (and the frame-shadow list, `select_frame_shadow.py`), then the
  usual checks: replay windows, crash sweep, a new desktop-trained profile.
- Expected: about 5-15% less game-thread time in levels outside the first three; little in the camp.
  When fast functions were introduced they took 21-24% off the game thread where they applied.

## Phase 3: targeted work on what the profile shows (several sessions; each item measured)

Candidates seen so far, to be confirmed by Phase 1:
- x87 floating-point emulation: about a quarter of the game code's operations in the camp.
- The port's Direct3D call layer (`cpp_d3d9_frame_call`, `cpp_di_owner`, `cpp_service_body`): about
  8% of the desktop game thread.
- The setjmp (script coroutine) functions compiled at -O0 on purpose (hardware v16 crash, see
  `setjmp_frames` in `tools/pipeline/regenerate_game.py`): about 3% in Basic Braining. Only with a
  proof that optimized code keeps no values in stack slots across a resume.
- Each item 2-10% where it applies; some will not pan out.

## Expected overall

Roughly 15-30% less game-thread time in the heavy spots after the three phases, which would take
the 25-28 FPS dips to about 30-35. Not a promise: the numbers depend on what Phase 1 finds.

## Rules that stay

Exact original-code behaviour (replay windows against x86 for every change), A/B timing pinned to
two cores in the order A B B A A B, the crash sweep before a test build, and a fresh profile-guided
training after any change to translated code.

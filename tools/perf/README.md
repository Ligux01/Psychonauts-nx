# Performance measurement (Switch speed work)

The console cannot be profiled from here, so the cost of the generated code on the Switch is
estimated from two things the desktop can measure exactly:

1. **How often each line of generated C runs in gameplay** (gcov). Build the whole game and the
   program with coverage into a separate folder, run a scenario twice and keep the difference:

       export PYTHONPATH=.:build/recomp-deps PSYNX_COVERAGE=1
       python3 tools/pipeline/regenerate_game.py --live-calls --output build/fixtures/perf/whole-game-gcov --targets native --optimizations O2
       # headless program against it (PSYCHONAUTS_WHOLE_GAME=build/fixtures/perf/whole-game-gcov, PSYCHONAUTS_HEADLESS=1)
       python3 tools/perf/coverage_run.py level-camp-day 90 build/fixtures/perf/switch-gcov/run-90    # copy the .gcda to build/fixtures/perf/switch-gcov/gcda-90
       python3 tools/perf/coverage_run.py level-camp-day 210 build/fixtures/perf/switch-gcov/run-210  # ... gcda-210
       python3 tools/perf/coverage_lines.py

   The counts do not depend on the desktop's speed: the run is repeatable (scripted input, the
   game's clock), so they are the console's counts too.

2. **How many ARM instructions each line becomes** with the Switch compiler (DWARF line table of
   each function compiled with -g). `tools/perf/estimate_arm.py VARIANT_DIR N` multiplies the two
   for the N hottest functions: the estimated executed instructions and memory operations of a
   variant of their sources, to compare variants without hardware.

Findings (2026-11-21, camp gameplay, `build/fixtures/perf/switch-gcov/analysis.txt`): 200 functions are 90% of the
executed generated lines; executed operations are integer memory 29%, x87 stack 24%, flags 18%
(mostly removed by the compiler), float memory 12%, calls 1.3%. Estimated 72 million ARM
instructions per gameplay frame in those 200 functions, half of them memory operations.

Several levels (2026-11-29, `build/fixtures/perf/v65`): `coverage_run.py` also takes a scenario file's path;
`PSYNX_GAMEPLAY_LINES=FILE` points `estimate_arm.py`, `select_fast_functions.py` (parallel,
`PSYNX_JOBS`) and `select_hot_functions.py` at another counts file. The current lists come from
camp, Basic Braining and Asylum Grounds walks, each weighted per frame (`build/fixtures/perf/v65/lines.py`).

#!/usr/bin/env python3
"""Choose the fast functions (tools/pipeline/fast_functions.py) from measurements.

Usage (repository root; needs build/fixtures/perf/switch-gcov/gameplay-lines.json, tools/perf/README.md):
    PYTHONPATH=.:build/recomp-deps python3 tools/perf/select_fast_functions.py N [--sources DIR]

For the N hottest translated functions of the gameplay counts, estimates the executed ARM
instructions (tools/perf/estimate_arm.py, Switch compiler) of the translator's text and of its fast
form, and writes manifests/switch/fast_functions.json with the functions whose estimate drops.

The translator's text comes from the whole-game build's objects, which hold the fast form of the
functions already listed; --sources DIR names a folder with the translator's own text of the N
functions (function-XXXXXXXX.c, the object file's two-line prefix included) for a new selection.
"""
import concurrent.futures, json, os, sys, tempfile
import multiprocessing  # workers by fork: Python 3.14 defaults to forkserver, which re-imports the script
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.perf import estimate_arm as E
from tools.pipeline.fast_functions import fast_function, LIST

SOURCES = ROOT / 'build/game-code/whole-game-program/objects'


def measure(job):
    """Both estimates of one function (its own object file name in work, so jobs run apart)."""
    base, fast, work, name = job
    b = E.estimate(base, name, work)[0]
    try:
        return name, b, E.estimate(fast, name, work)[0], None
    except SystemExit as error:
        return name, b, None, str(error)[:300]


def main():
    n = int(sys.argv[1])
    sources = Path(sys.argv[sys.argv.index('--sources') + 1]) if '--sources' in sys.argv else SOURCES
    hot = sorted(E.per_fn, key=lambda f: -sum(E.per_fn[f].values()))[:n]
    chosen, rows, base_total, fast_total = [], [], 0, 0
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as folder:
        base, fast, work = Path(folder) / 'base', Path(folder) / 'fast', Path(folder) / 'obj'
        for d in (base, fast, work):
            d.mkdir()
        for name in hot:
            text = (sources / name).read_text()
            if 'RECOMP_REGS_IN' in text:
                raise SystemExit(name + ': already in its fast form; pass --sources with the translator\'s text')
            (base / name).write_text(text)
            (fast / name).write_text(fast_function(text))
        # PSYNX_JOBS functions at a time (default 8): the compiles are independent.
        with concurrent.futures.ProcessPoolExecutor(int(os.environ.get('PSYNX_JOBS', '8')), mp_context=multiprocessing.get_context('fork')) as pool:
            measured = list(pool.map(measure, [(base, fast, work, name) for name in hot]))
        for name, b, f, error in measured:
            if error:
                print('not admitted (does not compile):', name, error)
            base_total += b
            if f is not None and f < b:
                chosen.append(name)
                fast_total += f
            else:
                fast_total += b
            rows.append(dict(function=name, base=b, fast=f))
    addresses = sorted('0x%08X' % int(name[len('function-'):-2], 16) for name in chosen)
    LIST.parent.mkdir(parents=True, exist_ok=True)
    LIST.write_text(json.dumps(dict(
        description='Translated functions compiled in their fast form (tools/pipeline/fast_functions.py): '
                    'those of the hottest gameplay functions whose estimated executed ARM instructions drop '
                    '(tools/perf/select_fast_functions.py)',
        measured_functions=len(hot), estimated_change='%.1f%%' % (100.0 * (fast_total - base_total) / base_total),
        functions=addresses), indent=1) + '\n')
    (E.COUNTS.parent / 'fast-selection.json').write_text(json.dumps(rows, indent=1) + '\n')
    print('chose %d of %d; estimated executed instructions %.1f%% for them all' % (
        len(addresses), len(hot), 100.0 * (fast_total - base_total) / base_total))


if __name__ == '__main__':
    main()

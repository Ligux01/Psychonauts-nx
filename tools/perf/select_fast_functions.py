#!/usr/bin/env python3
"""Choose the fast functions (tools/pipeline/fast_functions.py) from measurements.

Usage (repository root; needs build/m4/gcov/gameplay-lines.json, tools/perf/README.md):
    PYTHONPATH=.:build/recomp-deps python3 tools/perf/select_fast_functions.py N [--sources DIR]

For the N hottest translated functions of the gameplay counts, estimates the executed ARM
instructions (tools/perf/estimate_arm.py, Switch compiler) of the translator's text and of its fast
form, and writes manifests/switch/fast_functions.json with the functions whose estimate drops.

The translator's text comes from the whole-game build's objects, which hold the fast form of the
functions already listed; --sources DIR names a folder with the translator's own text of the N
functions (function-XXXXXXXX.c, the object file's two-line prefix included) for a new selection.
"""
import json, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.perf import estimate_arm as E
from tools.pipeline.fast_functions import fast_function, LIST

SOURCES = ROOT / 'build/m3/whole-game-codeptr-v1/objects'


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
            b = E.estimate(base, name, work)[0]
            try:
                f = E.estimate(fast, name, work)[0]
            except SystemExit as error:
                print('not admitted (does not compile):', name, str(error)[:300])
                f = None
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
    (ROOT / 'build/m4/gcov/fast-selection.json').write_text(json.dumps(rows, indent=1) + '\n')
    print('chose %d of %d; estimated executed instructions %.1f%% for them all' % (
        len(addresses), len(hot), 100.0 * (fast_total - base_total) / base_total))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Choose the frame-shadow functions (tools/pipeline/fast_functions.py frame_shadow) from measurements.

Usage (repository root; gameplay counts as for select_fast_functions.py):
    PYTHONPATH=.:build/recomp-deps [PSYNX_GAMEPLAY_LINES=FILE] python3 tools/perf/select_frame_shadow.py N --sources DIR

For the fast functions among the N hottest of the counts, estimates the executed ARM instructions
(tools/perf/estimate_arm.py, Switch compiler) of the fast form with and without frame shadows, and
writes manifests/switch/frame_shadow_functions.json with those whose estimate drops. DIR holds the
translator's own text (function-XXXXXXXX.c), as for select_fast_functions.py.
"""
import concurrent.futures, json, os, sys, tempfile
import multiprocessing  # workers by fork: Python 3.14 defaults to forkserver, which re-imports the script
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.perf import estimate_arm as E
from tools.pipeline.fast_functions import fast_function, frame_shadow, selected, SHADOW_LIST


def measure(job):
    plain, shadow, work, name = job
    return name, E.estimate(plain, name, work)[0], E.estimate(shadow, name, work)[0]


def main():
    n = int(sys.argv[1])
    sources = Path(sys.argv[sys.argv.index('--sources') + 1])
    fast, _ = selected()
    hot = [f for f in sorted(E.per_fn, key=lambda f: -sum(E.per_fn[f].values()))[:n] if int(f[9:-2], 16) in fast]
    rows, chosen, reasons = [], [], {}
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as folder:
        plain, shadow, work = Path(folder) / 'plain', Path(folder) / 'shadow', Path(folder) / 'obj'
        for d in (plain, shadow, work):
            d.mkdir()
        candidates = []
        for name in hot:
            text = fast_function((sources / name).read_text())
            shadowed, why = frame_shadow(text)
            reasons[why if not why.endswith('slots') else 'applies'] = reasons.get(why if not why.endswith('slots') else 'applies', 0) + 1
            if not shadowed:
                continue
            (plain / name).write_text(text)
            (shadow / name).write_text(shadowed)
            candidates.append(name)
        with concurrent.futures.ProcessPoolExecutor(int(os.environ.get('PSYNX_JOBS', '8')), mp_context=multiprocessing.get_context('fork')) as pool:
            for name, before, after in pool.map(measure, [(plain, shadow, work, name) for name in candidates]):
                rows.append(dict(function=name, fast=before, shadow=after))
                if after < before:
                    chosen.append(name)
    before = sum(r['fast'] for r in rows)
    after = sum(min(r['fast'], r['shadow']) for r in rows)
    SHADOW_LIST.write_text(json.dumps(dict(
        description='Fast functions compiled with frame shadows (tools/pipeline/fast_functions.py frame_shadow): '
                    'those of the hottest gameplay functions whose estimated executed ARM instructions drop '
                    '(tools/perf/select_frame_shadow.py)',
        measured_functions=len(rows), estimated_change='%.1f%%' % (100.0 * (after - before) / before if before else 0.0),
        functions=sorted('0x%08X' % int(name[9:-2], 16) for name in chosen)), indent=1) + '\n')
    (E.COUNTS.parent / 'frame-shadow-selection.json').write_text(json.dumps(dict(reasons=reasons, rows=rows), indent=1) + '\n')
    print('fast functions among the %d hottest: %d; %s' % (n, len(hot), reasons))
    print('chose %d of %d measured; estimated executed instructions %.1f%% for them' % (
        len(chosen), len(rows), 100.0 * (after - before) / before if before else 0.0))


if __name__ == '__main__':
    main()

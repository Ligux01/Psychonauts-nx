#!/usr/bin/env python3
"""Gameplay line counts of the generated code, and where they go.

Reads the .gcda sets saved as build/fixtures/perf/switch-gcov/gcda-90 and gcda-210 (the counts of two
tools/perf/coverage_run.py runs of the same scenario, ended at 90 s and 210 s), takes their
difference (the stretch between: gameplay, without start-up and loading), writes
build/fixtures/perf/switch-gcov/gameplay-lines.json ("function-XXXXXXXX.c:LINE": count) and prints the share of
executed operations by kind (x87 stack, memory, flags, calls...) and the hottest functions.
"""
import json, subprocess, re, sys, collections, os, shutil, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
OBJ = ROOT / 'build/fixtures/perf/whole-game-gcov/objects'
G = ROOT / 'build/fixtures/perf/switch-gcov'
def counts(run):
    d = Path(tempfile.mkdtemp(dir=G))
    result = collections.Counter()
    for gcda in sorted((G / ('gcda-%s' % run)).glob('*.gcda')):
        shutil.copy(gcda, d / gcda.name)
        shutil.copy(OBJ / gcda.name.replace('.gcda', '.gcno'), d)
        out = subprocess.run(['gcov', '--json-format', '--stdout', gcda.name], cwd=d, capture_output=True, text=True).stdout
        for line in out.splitlines():
            if not line.strip(): continue
            data = json.loads(line)
            for f in data['files']:
                name = f['file'].split('/')[-1]
                for l in f['lines']:
                    result[(name, l['line_number'])] += l['count']
    shutil.rmtree(d)
    return result
a = counts(90); b = counts(210)
play = {k: b[k] - a.get(k, 0) for k in b if b[k] - a.get(k, 0) > 0}
json.dump({'%s:%d' % k: v for k, v in play.items()}, open(G / 'gameplay-lines.json', 'w'))
CLASSES = [
    ('x87 stack', r'\bfp_(push|pop|top|st1?)\b'),
    ('x87 control/compare', r'RECOMP_FP_PC|RECOMP_FCMP|recomp_fist'),
    ('float memory', r'\bMEM[FD]\('),
    ('call', r'RECOMP_ABI_CALL|RECOMP_ICALL|RECOMP_ITAIL'),
    ('push/pop', r'\b(PUSH32|POP32)\('),
    ('integer memory', r'\bS?MEM(8|16|32|64)\('),
    ('flags', r'\b_(fa|fb|fas|fbs|zr|cf|of|sf|pf|flags)\b'),
    ('branch', r'\bgoto\b'),
]
lines_cache = {}
def text(name, n):
    if name not in lines_cache:
        p = OBJ / name
        lines_cache[name] = p.read_text().splitlines() if p.exists() else []
    t = lines_cache[name]
    return t[n - 1] if 0 < n <= len(t) else ''
ops = collections.Counter(); per_fn = collections.Counter(); total_lines = 0
for (name, n), c in play.items():
    t = text(name, n); total_lines += c
    per_fn[name] += c
    for cls, pat in CLASSES:
        k = len(re.findall(pat, t))
        if k: ops[cls] += c * k
total_ops = sum(ops.values())
print('executed generated lines in gameplay: %d' % total_lines)
for cls, v in ops.most_common(): print('%-20s %5.1f%%  (%d)' % (cls, 100 * v / total_ops, v))
print('--- hottest functions (share of executed lines)')
acc = 0
for i, (fn, v) in enumerate(per_fn.most_common(40)):
    acc += v
    print('%3d %-24s %5.2f%%  cumulative %5.1f%%' % (i + 1, fn, 100 * v / total_lines, 100 * acc / total_lines))
fns = sorted(per_fn.values(), reverse=True)
for k in (10, 50, 100, 200, 500, 1000):
    print('top %d functions: %.1f%% of executed lines' % (k, 100 * sum(fns[:k]) / total_lines))

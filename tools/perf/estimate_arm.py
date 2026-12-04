"""Estimated executed ARM instructions (Switch compiler) for generated functions, from gameplay line
counts (gcov) and per-line instruction counts (DWARF line table of the compiled function).

usage: estimate.py VARIANT_DIR N   (VARIANT_DIR holds function-*.c/.h; same line numbering as the
originals: transformations keep lines or resync with #line)"""
import json, re, subprocess, sys, collections
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
B = ROOT / 'build/devkitpro'
CC = str(B / 'devkitA64/bin/aarch64-none-elf-gcc'); OBJDUMP = str(B / 'devkitA64/bin/aarch64-none-elf-objdump')
import os
EXTRA = os.environ.get('EXTRA_INCLUDE','').split()
# The Switch fast build's flags (tools/pipeline/arm64_audit.py), with -g for the line table.
FLAGS = [*EXTRA, '-std=c11', '-march=armv8-a+crc+crypto', '-mtune=cortex-a57', '-mtp=el0', '-fPIE', '-D__SWITCH__', '-ftls-model=local-exec', '-mtls-size=12',
         '-isystem', str(B / 'libnx/include'), '-O2', '-g', '-fwrapv', '-fno-strict-aliasing', '-DRECOMP_ABI_CHECK',
         '-DPSYNX_ABI_CHECK_STACK_ONLY', '-I', str(ROOT / 'runtime/guest/fast_functions'),
         '-I', str(ROOT / 'runtime/switch/stack_check'), '-I', str(ROOT / 'references/sh2-nx/third_party/xboxrecomp/templates/runtime')]
# PSYNX_GAMEPLAY_LINES: another counts file of the same form (several levels, 2026-11-29).
COUNTS = Path(os.environ.get('PSYNX_GAMEPLAY_LINES', ROOT / 'build/fixtures/perf/switch-gcov/gameplay-lines.json'))
counts = json.load(open(COUNTS))
per_fn = collections.defaultdict(dict)
for key, value in counts.items():
    name, line = key.rsplit(':', 1)
    if name.startswith('function-'): per_fn[name][int(line)] = value
def estimate(variant, name, work):
    src = Path(variant) / name
    obj = work / (name + '.o')
    r = subprocess.run([CC, *FLAGS, '-I', str(variant), '-I', str(ROOT / 'build/game-code/whole-game-program/objects'), '-c', str(src), '-o', str(obj)], capture_output=True, text=True)
    if r.returncode: raise SystemExit(name + ': ' + r.stderr[:2000])
    dump = subprocess.run([OBJDUMP, '-d', '-l', '--no-show-raw-insn', str(obj)], capture_output=True, text=True).stdout
    line = 0; total = 0; memory = 0; c = per_fn[name]
    for text in dump.splitlines():
        m = re.match(r'^(/\S+|\S+):(\d+)', text)
        if m:
            if m.group(1).endswith(name): line = int(m.group(2))
            continue
        m = re.match(r'^\s+[0-9a-f]+:\s+(\w+)', text)
        if m:
            k = c.get(line, 0); total += k
            if m.group(1).startswith(('ldr', 'str', 'ldp', 'stp')): memory += k
    return total, memory
if __name__ == '__main__':
    variant, n = sys.argv[1], int(sys.argv[2])
    work = Path(variant) / 'obj'; work.mkdir(exist_ok=True)
    hot = sorted(per_fn, key=lambda f: -sum(per_fn[f].values()))[:n]
    result = {}
    for name in hot:
        if not (Path(variant) / name).exists(): continue
        result[name] = estimate(variant, name, work)
    json.dump(result, open(Path(variant) / 'estimate.json', 'w'), indent=1)
    print('functions %d, estimated instructions %.3e, memory ops %.3e' % (len(result), sum(v[0] for v in result.values()), sum(v[1] for v in result.values())))

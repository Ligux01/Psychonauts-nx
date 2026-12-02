#!/usr/bin/env python3
"""Generate runtime/d3d9/d3d9_warmup.h from runs with PSYNX_PROGRAM_TRACE=1 (d3d9_host.c).

Usage (repository root):
    python3 tools/graphics/warmup_pairs.py RUN_DIR... [--first-preset perf]

Each RUN_DIR holds a stderr.txt with "warm pair VERTEX VHASH PIXEL PHASH CUBES at FRAME" lines.
Pairs are ordered so that what is compiled first is what most levels use: pairs of runs whose
name contains the first preset (default "perf", the release's display preset) before the others,
then by the number of runs that used the pair (most first), then by the earliest frame. The
render thread compiles them while the game loads and whenever it pauses (d3d9_host.c warm-up)."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LINE = re.compile(r"^warm pair (\d+) ([\da-f]+) (\d+) ([\da-f]+) (\d+) at (\d+)", re.M)


def main():
    args = sys.argv[1:]
    first = 'perf'
    if '--first-preset' in args:
        i = args.index('--first-preset')
        first = args[i + 1]
        del args[i:i + 2]
    runs, frames, preferred = {}, {}, set()
    for run in args:
        path = Path(run) / 'stderr.txt'
        seen = set()
        for v, hv, p, hp, c, f in LINE.findall(path.read_text(errors='replace')):
            key = (int(v), int(p), int(c), hv, hp)
            if key[0] > 0xFFFF or key[1] > 0xFFFF:
                continue  # a fixed-function stage (d3d9_host.c FFP_HANDLE): made on first use, not warmable
            seen.add(key)
            frames[key] = min(frames.get(key, 10 ** 9), int(f))
            if first in Path(run).name:
                preferred.add(key)
        for key in seen:
            runs[key] = runs.get(key, 0) + 1
    if not runs:
        raise SystemExit('no warm pair lines')
    order = sorted(runs, key=lambda k: (k not in preferred, -runs[k], frames[k], k))
    out = ROOT / 'runtime/d3d9/d3d9_warmup.h'
    out.write_text(
        "/* Programmable pairs observed in %d runs over the game's levels (tools/graphics/warmup_pairs.py),\n"
        " * the release preset's first, then by how many runs used them. The ids are lookup hints;\n"
        " * each stage must also match its D3D bytecode fingerprint. */\n"
        "static const struct {\n    uint16_t vertex, pixel;\n    uint32_t cubes;\n    uint64_t vertex_hash, pixel_hash;\n"
        "} startup_programs[] = {\n" % len(args) +
        "".join("    {%3d, %3d, %u, UINT64_C(0x%s), UINT64_C(0x%s)},\n" % key for key in order) + "};\n")
    print('%d pairs (%d of the first preset) from %d runs' % (len(order), len(preferred), len(args)))


if __name__ == '__main__':
    main()

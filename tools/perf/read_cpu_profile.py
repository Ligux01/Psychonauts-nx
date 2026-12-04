#!/usr/bin/env python3
"""Symbolize a desktop CPU profile of the game thread (PSYNX_CPU_PROFILE, runtime/d3d9/cpu_sampler.c).

Usage (repository root): python3 tools/perf/read_cpu_profile.py PROFILE BINARY [--top N]

PROFILE starts with "base ADDRESS" (main's address in the run), then one sampled instruction
address per line (one per millisecond of the game thread's CPU time). BINARY is the program that
ran (play.py prints it: build/cache/manifest-validation/.../native-O2). Prints the share of samples per
function and per kind: translated game code (sub_...), the import dispatcher and host services
(cpp_*, process_*, lock_*), graphics host (psych_d9_*, d3d9), libc/libm and others.
"""
import argparse
import bisect
import collections
import re
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('profile')
    parser.add_argument('binary')
    parser.add_argument('--top', type=int, default=40)
    args = parser.parse_args()
    lines = open(args.profile).read().split()
    base = int(lines[1], 16)
    pcs = [int(x, 16) for x in lines[2:]]
    symbols = []
    for line in subprocess.run(['nm', '-C', '--defined-only', args.binary], capture_output=True, text=True).stdout.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[1] in 'tTwW':
            symbols.append((int(parts[0], 16), parts[2]))
    symbols.sort()
    main_address = next(a for a, n in symbols if n == 'main')
    slide = base - main_address
    starts = [a for a, _ in symbols]
    sections = re.findall(r'^\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)', subprocess.run(
        ['objdump', '-h', args.binary], capture_output=True, text=True).stdout, re.M)
    text_end = max(int(vma, 16) + int(size, 16) for name, size, vma in sections if name.startswith('.text') or name in ('.init', '.fini', '.plt', '.plt.got', '.plt.sec'))
    names = collections.Counter()
    for pc in pcs:
        i = bisect.bisect_right(starts, pc - slide) - 1
        inside = 0 <= pc - slide < text_end and i >= 0
        names[symbols[i][1] if inside else '(outside the program: libraries)'] += 1
    total = len(pcs)

    def kind(name):
        if re.match(r'sub_[0-9A-F]{8}', name):
            return 'translated game code'
        if name.startswith(('cpp_', 'process_', 'lock_', 'rec_', 'guest_', 'stdio_', 'sound_', 'al_')):
            return 'runtime services (imports)'
        if name.startswith(('psych_d9', 'd3d9', 'draw_', 'render_', 'targets_', 'present')):
            return 'graphics host'
        if name.startswith('(outside'):
            return 'shared libraries'
        return 'other: ' + name.split('.')[0][:24]
    kinds = collections.Counter()
    for name, count in names.items():
        kinds[kind(name)] += count
    print('%d samples (1 ms of game-thread CPU each)' % total)
    for k, v in kinds.most_common(12):
        print('  %5.1f%%  %s' % (100.0 * v / total, k))
    print('busiest functions:')
    for name, count in names.most_common(args.top):
        print('  %5.1f%%  %s' % (100.0 * count / total, name))


if __name__ == '__main__':
    main()

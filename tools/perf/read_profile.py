#!/usr/bin/env python3
"""Read a console profile (runtime/switch/profile_sampler.c) with names and a summary.

Usage (repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/perf/read_profile.py PROFILE [--window N]

PROFILE is profile-all.txt (totals) or profile.txt (one block per minute; --window picks one, the
last by default). Host tokens are named from the program's import table (cpp_imports.inc of the
newest start-up build): 0xFE... the game's imports, 0xFC... the sound DLLs' imports, 0xFD... host
object methods. Translated functions are grouped by where they come from: the game
(Psychonauts.exe), isactwin.dll (0x30000000) or AudioDrv.dll (0x30100000), as the sound DLLs are
loaded on the console (psychonauts.log: "sound DLLs: ... at").
"""
import argparse
import collections
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def import_names():
    builds = sorted((ROOT / 'build/cache/manifest-validation').glob('cpp-auto-1648-profile-*/cpp_imports.inc'),
                    key=lambda p: p.stat().st_mtime)
    names = {}
    if builds:
        for macro, token in re.findall(r'#define CPP_IMPORT_(\w+) (0x[0-9a-fA-F]+)u', builds[-1].read_text()):
            names.setdefault(int(token, 16), macro)
    return names


def origin(name):
    m = re.fullmatch(r'sub_([0-9A-F]{8})', name)
    if not m:
        return 'host' if name.startswith('host ') else 'runtime'
    address = int(m.group(1), 16)
    if 0x30100000 <= address < 0x30200000:
        return 'sound: AudioDrv.dll'
    if 0x30000000 <= address < 0x30100000:
        return 'sound: isactwin.dll'
    return 'game code'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('profile', type=Path)
    parser.add_argument('--window', type=int, default=None)
    parser.add_argument('--top', type=int, default=40)
    args = parser.parse_args()
    blocks, current = [], None
    for line in args.profile.read_text().splitlines():
        if not re.match(r'\s*\d+\.\d+%', line):
            current = [line, []]
            blocks.append(current)
        elif current is not None:
            share, count, name = line.split(None, 2)
            current[1].append((float(share.rstrip('%')), int(count), name))
    if not blocks:
        raise SystemExit('no profile blocks in ' + str(args.profile))
    header, rows = blocks[-1] if args.window is None else blocks[args.window - 1]
    names = import_names()
    print(header)
    groups = collections.Counter()
    for share, _, name in rows:
        groups[origin(name)] += share
    print('by origin (of the listed rows):')
    for group, share in groups.most_common():
        print('  %6.2f%%  %s' % (share, group))
    print('busiest:')
    for share, count, name in rows[:args.top]:
        label = name
        if name.startswith('host '):
            token = int(name.split()[1], 16)
            label = 'host %s (%08X)' % (names.get(token, 'unknown'), token)
        print('  %6.2f%% %9d  %s' % (share, count, label))


if __name__ == '__main__':
    main()

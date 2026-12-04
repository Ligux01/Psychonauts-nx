#!/usr/bin/env python3
"""Choose the functions placed together in the Switch build's hot code (manifests/switch/hot_functions.json).

Usage (repository root; needs build/fixtures/perf/switch-gcov/gameplay-lines.json, tools/perf/README.md):
    PYTHONPATH=.:build/recomp-deps python3 tools/perf/select_hot_functions.py [SHARE]

Lists the busiest translated functions of the gameplay counts until they hold SHARE (default
0.995) of the executed generated lines. The Switch build gives each a section of its own under
.text.hot (PSYNX_HOT_SECTION, runtime/guest/fast_functions/recomp_types.h), which libnx's linker
script gathers right after the start-up code: the code gameplay runs sits together instead of
spread over the 48 MB program, for the console's 48 KB instruction cache, 2 MB second-level cache
and its address translation. Placement only: the compiled code of each function is unchanged, and
the desktop build ignores the list.
"""
import collections
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COUNTS = Path(os.environ.get('PSYNX_GAMEPLAY_LINES', ROOT / 'build/fixtures/perf/switch-gcov/gameplay-lines.json'))
LIST = ROOT / 'manifests/switch/hot_functions.json'


def main():
    share = float(sys.argv[1]) if len(sys.argv) > 1 else 0.995
    per_function = collections.Counter()
    for key, value in json.loads(COUNTS.read_text()).items():
        name = key.rsplit(':', 1)[0]
        if name.startswith('function-'):
            per_function[name] += value
    total = sum(per_function.values())
    chosen, running = [], 0
    for name, count in per_function.most_common():
        if running >= share * total or not count:
            break
        chosen.append('0x%08X' % int(name[len('function-'):-len('.c')], 16))
        running += count
    LIST.write_text(json.dumps(dict(
        description='Translated functions placed together in the Switch build\'s hot code '
                    '(tools/perf/select_hot_functions.py), busiest first, from gameplay line counts (%s)' % os.environ.get('PSYNX_GAMEPLAY_SOURCE', 'camp'),
        share_of_executed_lines=round(running / total, 4), functions=chosen), indent=1) + '\n')
    print('%d functions, %.2f%% of executed generated lines' % (len(chosen), 100.0 * running / total))


if __name__ == '__main__':
    main()

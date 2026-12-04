#!/usr/bin/env python3
"""Run a scenario on a coverage build of the game program, ending it cleanly after SECONDS.

Usage (repository root, after building with PSYNX_COVERAGE=1, see tools/perf/README.md):
    PYTHONPATH=.:build/recomp-deps python3 tools/perf/coverage_run.py SCENARIO SECONDS OUT

The headless program runs under gdb with the scenario's input; after SECONDS gdb calls exit(0) in
it, which writes the .gcda counts next to the objects. Counts add up across runs: delete the
.gcda files first. Two runs (an early time and a later one) give the counts of the stretch
between them by difference (tools/perf/coverage_lines.py).
"""
import json, os, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import tools.play as P


def main():
    name, seconds, out = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3]).resolve()
    # A scenario name (manifests/scenarios) or the path of a scenario file.
    path = Path(name) if name.endswith('.json') else ROOT / 'manifests/scenarios' / (name + '.json')
    scenario = json.loads(path.read_text())
    binary = ROOT / 'build/cache/manifest-validation/cpp-auto-1648-profile-f1ab77e6688843bfb88b35c6/native-O2-headless'
    out.mkdir(parents=True, exist_ok=True)
    userdata = P.fresh_userdata(scenario.get('userdata'))
    env = dict(os.environ, PSYCHONAUTS_GAME_DIR=str(ROOT / 'game'), PSYCHONAUTS_GAME_ROOT=str(ROOT / 'game'),
               PSYCHONAUTS_USERDATA_ROOT=str(userdata), PSYNX_PRESENT_LOG='100', PSYCHONAUTS_WINDOW_HIDDEN='1',
               PSYNX_HEADLESS_QUERIES='100')
    for key, variable in (('input', 'PSYNX_INPUT_SCRIPT'), ('pad', 'PSYNX_PAD_SCRIPT'), ('mouse', 'PSYNX_MOUSE_SCRIPT')):
        if scenario.get(key):
            env[variable] = scenario[key]
    script = out / 'dump.py'
    script.write_text(f'''import gdb, threading, time, os, signal
def later():
    time.sleep({seconds})
    os.kill(gdb.selected_inferior().pid, signal.SIGINT)
gdb.execute("set pagination off")
gdb.execute("handle SIGPIPE nostop noprint pass")
gdb.execute("handle SIGSEGV nostop noprint pass")
threading.Thread(target=later, daemon=True).start()
gdb.execute("run < /dev/null > {out}/stdout.bin 2> {out}/stderr.txt")
gdb.execute("call (void)exit(0)")
''')
    subprocess.run(['gdb', '-batch', '-x', str(script), str(binary)], cwd=out, env=env, check=False)


if __name__ == '__main__':
    main()

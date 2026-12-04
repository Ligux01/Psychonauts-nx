"""Build and run the game program on desktop.

Usage (from the repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/run_game.py [--game-dir game] [--record build/NEW-FOLDER]

Builds the program (the guest runtime in runtime/guest with the start-up build and the
whole-game build from build/game-code/whole-game-program linked in), then runs it. The program reads
Psychonauts.exe from the game folder itself. Graphics run inside the program
(runtime/d3d9/). The run is recorded (the native -O0 recorder build), so it is slow and its
recording is large: for everyday runs with input scripts use the commands in CURRENT_STATE.md,
"How to run", until roadmap step T1 provides tools/play.py.

The program runs until the first point the port cannot pass yet, prints what that is, and
exits. With --record it also writes a recording that tools/replay/check.py --reuse can check.
"""
if __name__ != "__main__":
    raise ImportError("Run this script directly; importing it would start the game.")
import argparse
import os
import subprocess
import sys
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--game-dir", type=Path, default=Path("game"))
parser.add_argument("--whole-game", type=Path, default=Path("build/game-code/whole-game-program"))
parser.add_argument("--profile", type=Path, default=Path("manifests/profiles/engine_frame_profile.json"))
parser.add_argument("--record", type=Path, default=None, help="also write a recording into this new folder")
arguments = parser.parse_args()

os.environ["PSYCHONAUTS_GAME_DIR"] = str(arguments.game_dir.resolve())
from tools.replay.recorder import record

folder = arguments.record or Path("build/tmp/run-game")
if arguments.record is None and folder.exists():
    import shutil
    shutil.rmtree(folder)
folder.mkdir(parents=True, exist_ok=True)
# explain_stop.py reads FOLDER/recording, as check.py writes it.
seconds = record(folder / "recording", arguments.profile, 100000, whole_game=arguments.whole_game, program=True)
print("program ran for %.1f s" % seconds)
done = subprocess.run([sys.executable, "tools/replay/explain_stop.py", str(folder)], capture_output=True, text=True,
                      env=dict(os.environ, PYTHONPATH=os.environ.get("PYTHONPATH", ".")))
print(done.stdout[:2000] or done.stderr[-2000:])

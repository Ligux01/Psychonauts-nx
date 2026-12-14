"""Build the desktop game program and run a named scenario (roadmap D12, step T1).

Usage (from the repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/play.py SCENARIO OUT [--headless] [--no-sound]
        [--seconds N] [--no-build] [--input SCRIPT] [--frame-every N]
    PYTHONPATH=.:build/recomp-deps python3 tools/play.py SCENARIO OUT --check FRAME:CROSSINGS [--headless]
    PYTHONPATH=.:build/recomp-deps python3 tools/play.py --build-only [--headless] [--no-sound]
    PYTHONPATH=.:build/recomp-deps python3 tools/play.py --list

SCENARIO is a name in manifests/scenarios/ (NAME.json) or a path to such a file. OUT is a new
folder (an existing one is refused). The program is built as the replay recorder prepares it
(same start-up group, game_state.h and whole-game build), then run natively with the
scenario's input scripts. The run ends at the program's first stop or at the time limit.

Writes OUT/stderr.txt, OUT/out.bin (the stop words), OUT/frames/ (every Nth presented frame,
when rendered), OUT/userdata-root.txt and OUT/result.json, and prints a short report: how the
run ended, the last frame reached, the stop reason, its address and the import it names.

--headless links the no-GPU graphics platform (runtime/d3d9/d3d9_platform_none.c): every
Direct3D call is still checked and tracked, nothing is drawn and no frames are saved. Use it
to hunt stops; use a rendered run when pixels matter.

--check FRAME:CROSSINGS runs a windowed replay check of the scenario instead (roadmap D11):
tools/replay/check.py records the -O0 game program with the scenario's scripts and starting
save, from the first return to game code at or after frame FRAME, for CROSSINGS crossings
(at most 14,000,000), and replays that window against the original code. Start the window a
little before the part that matters (see check.py). Add --headless to check a window
without rendering. Run it under `flock build/heavy.lock`.

Scenario file fields (all optional except "description"):
    description     what the run shows
    input           PSYNX_INPUT_SCRIPT, "PRESENT:DIK[:COUNT],..."
    pad             PSYNX_PAD_SCRIPT, "PRESENT:BUTTONS[:COUNT[:LX[:LY]]],..."
    mouse           PSYNX_MOUSE_SCRIPT, "PRESENT:DX:DY[:BUTTONS[:COUNT]],..."
    userdata        a folder under build/ whose contents are copied into the run's fresh
                    user-data root (a starting save, roadmap D13); default: empty
    sound           false to run without the game's sound engine (PSYCHONAUTS_SOUND_DLLS); on by
                    default, as the game ships (roadmap V5)
    real_clock      true for PSYNX_REAL_CLOCK=1
    seconds         run time limit (default 600)
    frame_every     save every Nth presented frame (default 100; 0 saves none)
    environment     extra environment variables
    expect          {"through_present": N}, {"stop": "TEXT in the report"}, or
                    {"present_within_seconds_of_timeout": N} for an idle run
"""
import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "manifests/scenarios"
WHOLE_GAME = ROOT / "build/game-code/whole-game-program"
PROFILE = ROOT / "manifests/profiles/engine_frame_profile.json"
SOUND_DLLS = ROOT / "build/game-code/sound-dlls/desktop"
STOP_WORDS = 400
STOP_REASON_WORD = 384
STOP_NAMES = {
    8: "unanswered import or host method",
    9: "call to an unproven function",
    12: "run budget reached",
    13: "player ended the run",
}


def load_scenario(name):
    path = Path(name)
    if not path.suffix:
        path = SCENARIOS / (name + ".json")
    scenario = json.loads(path.read_text())
    if "description" not in scenario:
        raise SystemExit("%s: a scenario needs a description" % path)
    known = {"description", "input", "pad", "mouse", "userdata", "sound", "real_clock", "seconds",
             "frame_every", "environment", "expect"}
    unknown = set(scenario) - known
    if unknown:
        raise SystemExit("%s: unknown fields %s" % (path, sorted(unknown)))
    scenario["name"] = path.stem
    return scenario


def build_program(headless, sound):
    """Build the desktop program and return the binary's path."""
    os.environ["PSYCHONAUTS_WHOLE_GAME"] = str(WHOLE_GAME)
    os.environ["PSYCHONAUTS_GAME_PROGRAM"] = "1"
    os.environ["PSYCHONAUTS_HEADLESS"] = "1" if headless else "0"
    if sound:
        os.environ["PSYCHONAUTS_SOUND_DLLS"] = str(SOUND_DLLS)
    else:
        os.environ.pop("PSYCHONAUTS_SOUND_DLLS", None)
    from inspect import signature
    from tools.contracts.startup_fixture import get
    from tools.pipeline import function_manifest
    from tools.pipeline import game_state
    from tools.pipeline.automatic_startup import prepare
    from tools.validation import validate_manifest
    from tools.validation.validate_sh2_calls import headless_binary
    profile = json.loads(PROFILE.read_text())
    budgets = dict(profile["budgets"], timing_profile=profile["timing_profile"], continue_crt=True,
                   steam_profile="client-unavailable", window_profile="creation-v1", advance_mul=True,
                   engine_services=True, directory_services=True,
                   extra_roots=tuple(int(a, 0) for a in profile["extra_roots"]),
                   indirect_edges=profile["indirect_edges"])
    for key in signature(prepare).parameters:
        if key in profile and key not in budgets:
            budgets[key] = profile[key]
    contract, plan, path, code, instructions = get(1648, budgets)
    contract.config()
    case = contract.make_case(0)
    case["volume_geometry"] = contract.volume_geometry
    vector = contract.make_vector(case, 0)
    game_state.write(path.parent, contract.process(), vector, contract.services(case, 0),
                     validate_manifest.K.CRT_HANDOFF)
    validate_manifest.build(function_manifest.load(path), plan["group"], target="native")
    binary = path.parent / "native-O2"
    return headless_binary(binary) if headless else binary


def fresh_userdata(source):
    from tools.contracts.userdata_contract import new_namespace
    root = new_namespace()
    if source:
        source = (ROOT / source).resolve()
        if not source.is_relative_to((ROOT / "build").resolve()):
            raise SystemExit("userdata must be a folder under build/")
        shutil.copytree(source, root, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".nx-owner"))
    return root


def import_names(binary):
    names = {}
    table = binary.parent / "cpp_imports.inc"
    if not table.exists():
        return names
    for line in table.read_text().splitlines():
        if line.startswith("#define CPP_IMPORT_"):
            _, name, value = line.split()[:3]
            names[int(value.rstrip("uU"), 16)] = name[len("CPP_IMPORT_"):]
    return names


def read_stop(out, binary):
    data = (out / "out.bin").read_bytes() if (out / "out.bin").exists() else b""
    if len(data) < 4 * STOP_WORDS:
        return None
    words = struct.unpack("<%dI" % STOP_WORDS, data[:4 * STOP_WORDS])
    reason, target, esp = words[STOP_REASON_WORD:STOP_REASON_WORD + 3]
    if not reason:
        return None
    stop = dict(reason=reason, reason_name=STOP_NAMES.get(reason, "guard exit %d" % (reason - 0x100)
                                                         if reason >= 0x100 else "reason %d" % reason),
                target=hex(target), esp=hex(esp))
    name = import_names(binary).get(target)
    if name:
        stop["import"] = name
    return stop


def last_present(stderr_text):
    found = re.findall(r"^present (\d+) at (\d+\.\d+) s", stderr_text, re.M)
    if not found:
        return None, None
    frame, monotonic_time = found[-1]
    return int(frame), float(monotonic_time)


def configure_execution(environment, scenario, headless):
    """Keep the requested build mode consistent across native runs and replay."""
    environment.update(scenario.get("environment", {}))
    environment["PSYCHONAUTS_HEADLESS"] = "1" if headless else "0"
    if scenario.get("sound"):
        environment["PSYCHONAUTS_SOUND_DLLS"] = str(SOUND_DLLS)
    else:
        environment.pop("PSYCHONAUTS_SOUND_DLLS", None)


def run(scenario, out, binary, headless, seconds, frame_every):
    out.mkdir(parents=True)
    out = out.resolve()  # the program runs inside OUT, so every path it is given is absolute
    frames = out / "frames"
    userdata = fresh_userdata(scenario.get("userdata"))
    (out / "userdata-root.txt").write_text(str(userdata) + "\n")
    environment = dict(os.environ, PSYCHONAUTS_GAME_DIR=str(ROOT / "game"), PSYCHONAUTS_GAME_ROOT=str(ROOT / "game"),
                       PSYCHONAUTS_USERDATA_ROOT=str(userdata), PSYNX_PRESENT_LOG="100",
                       PSYCHONAUTS_WINDOW_HIDDEN="1")
    for key, variable in (("input", "PSYNX_INPUT_SCRIPT"), ("pad", "PSYNX_PAD_SCRIPT"), ("mouse", "PSYNX_MOUSE_SCRIPT")):
        if scenario.get(key):
            environment[variable] = scenario[key]
    if scenario.get("real_clock"):
        environment["PSYNX_REAL_CLOCK"] = "1"
    if frame_every and not headless:
        frames.mkdir()
        environment.update(PSYNX_FRAME_DIR=str(frames), PSYNX_FRAME_LIMIT="0", PSYNX_FRAME_EVERY=str(frame_every))
    configure_execution(environment, scenario, headless)
    began = time.monotonic()
    timed_out = False
    with open(out / "out.bin", "wb") as stdout, open(out / "stderr.txt", "wb") as stderr:
        try:
            process = subprocess.run([str(binary)], cwd=out, env=environment, stdin=subprocess.DEVNULL,
                                     stdout=stdout, stderr=stderr, timeout=seconds)
            ended = "exit %d" % process.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            ended = "time limit (%d s)" % seconds
    finished = time.monotonic()
    stderr_text = (out / "stderr.txt").read_text(errors="replace")
    frame, present_time = last_present(stderr_text)
    present_age = None if present_time is None else round(finished - present_time, 3)
    messages = [line[:300] for line in stderr_text.splitlines()
                if not line.startswith(("present", "  host")) and "PCMain" not in line][-8:]
    return dict(scenario=scenario["name"], binary=str(binary), headless=headless, ended=ended,
                seconds=round(finished - began, 1), timed_out=timed_out, last_present=frame,
                last_present_age_seconds=present_age, stop=read_stop(out, binary),
                last_messages=messages)


def verdict(result, expect):
    if not expect:
        return None
    stop = result["stop"]
    if "through_present" in expect:
        if (result["last_present"] or 0) < expect["through_present"]:
            return False
        if stop is None:
            return result["timed_out"] or result["ended"] == "exit 0"
        return stop["reason"] == 13 and result["ended"] == "exit 0"
    if "stop" in expect:
        if stop is None or (stop["reason"] == 13 and result["ended"] != "exit 0"):
            return False
        return expect["stop"] in json.dumps(stop)
    if "present_within_seconds_of_timeout" in expect:
        age = result["last_present_age_seconds"]
        return result["timed_out"] and stop is None and age is not None and \
            0 <= age <= expect["present_within_seconds_of_timeout"]
    raise SystemExit("unknown expectation %r" % expect)


def check(scenario, out, window, *, headless=False):
    """Windowed replay check of a scenario through tools/replay/check.py."""
    frame, crossings = (int(part) for part in window.split(":"))
    environment = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ROOT), str(ROOT / "build/recomp-deps")]))
    environment.setdefault("TMPDIR", str(ROOT / "build/tmp"))
    for key, variable in (("input", "PSYNX_INPUT_SCRIPT"), ("pad", "PSYNX_PAD_SCRIPT"), ("mouse", "PSYNX_MOUSE_SCRIPT")):
        if scenario.get(key):
            environment[variable] = scenario[key]
    if scenario.get("userdata"):
        environment["PSYCHONAUTS_USERDATA_SEED"] = str(ROOT / scenario["userdata"])
    environment.pop("PSYNX_REAL_CLOCK", None)
    configure_execution(environment, scenario, headless)
    if scenario.get("real_clock") or environment.get("PSYNX_REAL_CLOCK", "").startswith("1"):
        raise SystemExit("a real-clock run is not repeatable; check it with the virtual clock")
    command = [sys.executable, str(ROOT / "tools/replay/check.py"), str(out), "--program",
               "--whole-game", str(WHOLE_GAME), "--from-frame", str(frame), "--max-crossings", str(crossings),
               "--timeout", str(min(7200, max(3600, scenario.get("seconds", 600) * 6)))]  # the runner allows 7,200 s
    print(" ".join(command), flush=True)
    return subprocess.run(command, cwd=ROOT, env=environment).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scenario", nargs="?")
    parser.add_argument("out", nargs="?", type=Path)
    parser.add_argument("--headless", action="store_true", help="no GPU: nothing drawn, no frames saved")
    parser.add_argument("--no-sound", action="store_true", help="build and run without the game's sound engine")
    parser.add_argument("--sound", action="store_true", help=argparse.SUPPRESS)  # the default since roadmap V5
    parser.add_argument("--seconds", type=int, default=None, help="run time limit (the scenario's by default)")
    parser.add_argument("--frame-every", type=int, default=None, help="save every Nth frame (0: none)")
    parser.add_argument("--input", default=None, help="replace the scenario's keyboard script")
    parser.add_argument("--no-build", action="store_true", help="run the binary built last time")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--list", action="store_true", help="list the scenarios")
    parser.add_argument("--check", default=None, metavar="FRAME:CROSSINGS", help="windowed replay check of the scenario")
    arguments = parser.parse_args()
    if arguments.list:
        for path in sorted(SCENARIOS.glob("*.json")):
            print("%-14s %s" % (path.stem, json.loads(path.read_text())["description"]))
        return 0
    scenario = None
    if not arguments.build_only:
        if not arguments.scenario or not arguments.out:
            parser.error("SCENARIO and OUT are needed (or --build-only, --list)")
        if arguments.out.exists():
            parser.error("%s exists; use a new folder" % arguments.out)
        scenario = load_scenario(arguments.scenario)
        if arguments.input is not None:
            scenario["input"] = arguments.input
    # Sound is on unless --no-sound or the scenario says "sound": false (roadmap V5).
    sound = not arguments.no_sound and (scenario is None or scenario.get("sound", True) is not False)
    if scenario is not None:
        scenario["sound"] = sound
    if arguments.check:
        return check(scenario, arguments.out, arguments.check, headless=arguments.headless)
    os.environ.setdefault("TMPDIR", str(ROOT / "build/tmp"))
    if arguments.no_build:
        found = sorted((ROOT / "build/cache/manifest-validation").glob("cpp-auto-1648-profile-*/native-O2" +
                                                                   ("-headless" if arguments.headless else "")),
                       key=lambda p: p.stat().st_mtime)
        if not found:
            raise SystemExit("no built program; run without --no-build")
        binary = found[-1]
    else:
        began = time.monotonic()
        binary = build_program(arguments.headless, sound)
        print("built %s in %.0f s" % (binary.relative_to(ROOT), time.monotonic() - began), flush=True)
    if arguments.build_only:
        return 0
    seconds = arguments.seconds or scenario.get("seconds", 600)
    frame_every = arguments.frame_every if arguments.frame_every is not None else scenario.get("frame_every", 100)
    result = run(scenario, arguments.out, binary, arguments.headless, seconds, frame_every)
    result["expected"] = scenario.get("expect")
    result["as_expected"] = verdict(result, scenario.get("expect"))
    (arguments.out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("ended: %s after %.0f s, last frame %s" % (result["ended"], result["seconds"], result["last_present"]))
    if result["stop"]:
        stop = result["stop"]
        print("stop: %s (%d) at %s%s" % (stop["reason_name"], stop["reason"], stop["target"],
                                         "  import " + stop["import"] if "import" in stop else ""))
    for line in result["last_messages"]:
        print("  " + line)
    if result["as_expected"] is not None:
        print("as expected: %s" % ("yes" if result["as_expected"] else "NO"))
    return 0 if result["as_expected"] in (None, True) else 1


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    sys.exit(main())

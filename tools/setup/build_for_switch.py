#!/usr/bin/env python3
"""Build Psychonauts-NX for your Switch from your own copy of the game, in one command.

    python3 tools/setup/build_for_switch.py [--game FOLDER] [--sd FOLDER]

On Windows, double-click "Build for Switch.bat" instead: it runs this inside WSL.

Each step is skipped when it is already done, so running it again picks up where it stopped.
  1. Check this computer (Linux or WSL, Python, free disk space, tools).
  2. Find your game (Steam on Windows) and check it is the supported version.
  3. Copy the game into game/ and record its folder listing with Windows.
  4. Fetch the three reference projects at their pinned versions.
  5. Install the Python packages the translator uses (into build/recomp-deps).
  6. Fetch the Switch compiler (devkitPro, a pinned image) into build/devkitpro.
  7. Translate the game's code and its two sound libraries for the Switch.
  8. Build the program (psychonauts-nx.nro).
  9. Lay out the SD card folder, and copy it to your SD card with --sd.
Everything it makes stays inside this folder (game/, references/, build/). Nothing is sent
anywhere; the only downloads are the pinned projects, Python packages and compiler image.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PINS = json.loads((ROOT / "manifests/setup/pins.json").read_text())
WORK = ROOT / "build/setup"
LOG = WORK / "setup.log"
DEPS = ROOT / "build/recomp-deps"
CAPTURE = ROOT / "build/fixtures/phase25/windows-game-find.json"
STEPS = 9


class Problem(Exception):
    """A step cannot go on. `fix` says, in plain words, what to do about it."""

    def __init__(self, what, fix):
        super().__init__(what)
        self.what, self.fix = what, fix


def say(text=""):
    print(text, flush=True)
    with LOG.open("a") as f:
        f.write(text + "\n")


def step(number, title):
    say()
    say(f"[{number}/{STEPS}] {title}")


def run(command, what, fix, cwd=ROOT, env=None, quiet=True):
    """Runs a command; its output goes to the log. Raises Problem when it fails."""
    with LOG.open("a") as f:
        f.write("$ " + " ".join(map(str, command)) + "\n")
        f.flush()
        done = subprocess.run([str(c) for c in command], cwd=cwd, env=env, text=True,
                              stdout=f if quiet else None, stderr=subprocess.STDOUT if quiet else None)
    if done.returncode:
        raise Problem(what, fix)


def python_env():
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{ROOT}:{DEPS}"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["TMPDIR"] = str(ROOT / "build/tmp")
    (ROOT / "build/tmp").mkdir(parents=True, exist_ok=True)
    return env


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def in_wsl():
    return "microsoft" in platform.uname().release.lower()


# 1 ------------------------------------------------------------------------------------------
def check_computer():
    step(1, "Checking this computer")
    if platform.system() != "Linux":
        raise Problem("This step runs on Linux.",
                      "On Windows, double-click \"Build for Switch.bat\" in this folder instead.")
    if sys.version_info < (3, 10):
        raise Problem("Python 3.10 or newer is needed.", "Install a newer Python (Ubuntu 24.04 has 3.12).")
    missing = [p for p in ("git", "gcc") if not shutil.which(p)]
    if not (shutil.which("podman") or shutil.which("docker")):
        missing.append("podman")
    if missing:
        raise Problem("Some tools are missing: " + ", ".join(missing) + ".",
                      "Run:  sudo apt-get update && sudo apt-get install -y " + " ".join(PINS["system_packages"]))
    free = shutil.disk_usage(ROOT).free / 2**30
    if free < PINS["free_disk_gb"]:
        raise Problem(f"Only {free:.0f} GB free here; the build needs about {PINS['free_disk_gb']} GB.",
                      "Free some space on this drive, then run this again.")
    say(f"  Linux{' (WSL)' if in_wsl() else ''}, Python {platform.python_version()}, {free:.0f} GB free: fine.")


# 2 ------------------------------------------------------------------------------------------
def steam_candidates():
    """Psychonauts folders in the Steam libraries this computer can see."""
    libraries = []
    roots = [Path("/mnt/c/Program Files (x86)/Steam"), Path("/mnt/c/Program Files/Steam"),
             Path.home() / ".steam/steam", Path.home() / ".local/share/Steam"]
    for steam in roots:
        vdf = steam / "steamapps/libraryfolders.vdf"
        if steam.is_dir():
            libraries.append(steam)
        if vdf.is_file():
            for value in re.findall(r'"path"\s+"([^"]+)"', vdf.read_text(errors="replace")):
                value = value.replace("\\\\", "\\")
                if re.match(r"^[A-Za-z]:\\", value):
                    value = "/mnt/" + value[0].lower() + "/" + value[3:].replace("\\", "/")
                libraries.append(Path(value))
    seen, found = set(), []
    for library in libraries:
        folder = library / "steamapps/common" / PINS["game"]["steam_folder"]
        if folder.is_dir() and folder.resolve() not in seen:
            seen.add(folder.resolve())
            found.append(folder)
    return found


def find_game(given):
    step(2, "Finding your copy of Psychonauts")
    exe_name, wanted = PINS["game"]["executable"], PINS["game"]["sha256"]
    if given:
        text = given.strip().strip('"')
        if re.match(r"^[A-Za-z]:[\\/]", text):  # a Windows path, e.g. D:\Games\Psychonauts
            text = "/mnt/" + text[0].lower() + "/" + text[3:].replace("\\", "/")
        candidates = [Path(text)]
    elif (ROOT / "game" / exe_name).is_file():
        candidates = [ROOT / "game"]
    else:
        candidates = steam_candidates()
    if not candidates:
        raise Problem("Psychonauts was not found in your Steam libraries.",
                      "Install Psychonauts from Steam, or give its folder:  --game \"D:\\path\\to\\Psychonauts\"")
    for folder in candidates:
        exe = folder / exe_name
        if not exe.is_file():
            continue
        say(f"  Found {folder}")
        if sha256(exe) != wanted:
            raise Problem(f"{exe} is not the supported version.",
                          f"This port needs {PINS['game']['edition']}. Other editions (GOG, disc, "
                          "Windows Store) have different program code. In Steam, use "
                          "Properties > Installed Files > Verify integrity, then run this again.")
        say("  It is the supported Steam version.")
        return folder
    raise Problem(f"No {exe_name} in " + ", ".join(map(str, candidates)) + ".",
                  "Give the folder that holds Psychonauts.exe:  --game \"D:\\path\\to\\Psychonauts\"")


# 3 ------------------------------------------------------------------------------------------
def windows_path(path):
    return subprocess.run(["wslpath", "-w", str(path)], capture_output=True, text=True, check=True).stdout.strip()


def copy_game(source):
    step(3, "Copying the game into this folder and recording its folder listing")
    game = ROOT / "game"
    if source.resolve() != game.resolve():
        if game.exists() and any(game.iterdir()):
            if sha256(game / PINS["game"]["executable"]) != PINS["game"]["sha256"]:
                raise Problem("game/ already holds other files.",
                              "Move the game/ folder somewhere else (or delete it), then run this again.")
            say("  game/ already holds the supported game; keeping it.")
        else:
            say("  Copying about 5 GB; this takes a few minutes.")
            game.mkdir(exist_ok=True)
            run(["cp", "-a", f"{source}/.", str(game)], "Copying the game failed.",
                "Check there is enough free space, then run this again.")
    if CAPTURE.is_file():
        say("  The folder listing is already recorded.")
        return
    if not in_wsl():
        raise Problem("The game's folder listing must be recorded by Windows.",
                      "Run this from WSL on a Windows PC (\"Build for Switch.bat\"), with the game "
                      "installed by Steam on Windows.")
    shell = Path("/mnt/c/Windows/SysWOW64/WindowsPowerShell/v1.0/powershell.exe")
    if not shell.is_file():
        raise Problem("32-bit Windows PowerShell was not found.", "This needs 64-bit Windows 10 or 11.")
    windows_source = source if source.resolve() != game.resolve() else game
    CAPTURE.parent.mkdir(parents=True, exist_ok=True)
    out = CAPTURE.with_suffix(".new")
    run([shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
         windows_path(ROOT / "tools/windows/capture-game-directory.ps1"),
         "-Root", windows_path(windows_source), "-Output", windows_path(out)],
        "Windows could not list the game folder.", "Run this again; if it keeps failing, send build/setup/setup.log.")
    out.replace(CAPTURE)
    (CAPTURE.parent / "namespace-identity.json").unlink(missing_ok=True)  # made again for this copy
    say("  Recorded.")


# 4 ------------------------------------------------------------------------------------------
def fetch_references():
    step(4, "Fetching the reference projects")
    for ref in PINS["references"]:
        folder = ROOT / "references" / ref["name"]
        if folder.is_dir():
            head = subprocess.run(["git", "-C", str(folder), "rev-parse", "HEAD"], capture_output=True,
                                  text=True).stdout.strip()
            if head == ref["commit"]:
                say(f"  {ref['name']}: present.")
                continue
            raise Problem(f"references/{ref['name']} is at a different version.",
                          f"Delete references/{ref['name']} and run this again.")
        say(f"  {ref['name']}: downloading.")
        folder.parent.mkdir(exist_ok=True)
        fix = "Check your internet connection, then run this again."
        run(["git", "clone", "--quiet", ref["url"], str(folder)], f"Downloading {ref['name']} failed.", fix)
        run(["git", "-C", str(folder), "checkout", "--quiet", ref["commit"]],
            f"{ref['name']} does not have the pinned version.", fix)


# 5 ------------------------------------------------------------------------------------------
def install_python_packages():
    step(5, "Installing Python packages")
    try:
        subprocess.run([sys.executable, "-c", "import capstone, unicorn, pefile"], env=python_env(),
                       check=True, capture_output=True)
        say("  Present.")
        return
    except subprocess.CalledProcessError:
        pass
    command = [sys.executable, "-m", "pip", "install", "--quiet", "--target", str(DEPS),
               "-r", str(ROOT / "requirements-recomp.txt")]
    fix = "Run:  sudo apt-get install -y python3-pip   and run this again."
    try:
        run(command, "Installing the Python packages failed.", fix)
    except Problem:
        run(command + ["--break-system-packages"], "Installing the Python packages failed.", fix)
    say("  Installed into build/recomp-deps.")


# 6 ------------------------------------------------------------------------------------------
def fetch_toolchain():
    step(6, "Fetching the Switch compiler")
    if (ROOT / "build/devkitpro/devkitA64/bin/aarch64-none-elf-gcc").is_file():
        say("  Present.")
        return
    engine = "podman" if shutil.which("podman") else "docker"
    pin = PINS["toolchain"]
    say("  Downloading the pinned devkitPro image (about 1 GB).")
    run([engine, "pull", pin["image"]], "Downloading the compiler failed.",
        "Check your internet connection, then run this again.")
    image_id = subprocess.run([engine, "image", "inspect", "--format", "{{.Id}}", pin["image"]],
                              capture_output=True, text=True).stdout.strip().removeprefix("sha256:")
    if image_id != pin["image_id"]:
        raise Problem("The downloaded compiler is not the pinned one.", "Send build/setup/setup.log.")
    script = ROOT / "tools/switch/extract_toolchain.sh"
    env = dict(os.environ)
    if engine == "docker":  # extract_toolchain.sh speaks podman; docker takes the same commands
        shim = WORK / "shim"
        shim.mkdir(parents=True, exist_ok=True)
        (shim / "podman").write_text('#!/bin/sh\n[ "$1" = create ] && { shift; [ "$1" = --pull=never ] && shift; '
                                     'exec docker create "$@"; }\nexec docker "$@"\n')
        (shim / "podman").chmod(0o755)
        env["PATH"] = f"{shim}:{env['PATH']}"
    run(["sh", script], "Unpacking the compiler failed.", "Send build/setup/setup.log.", env=env)
    say("  Unpacked into build/devkitpro.")


# 7, 8 ---------------------------------------------------------------------------------------
def translate_and_build():
    env = python_env()
    # The release is built with link-time optimization: its objects are compiled for it here too,
    # so step 8 does not compile them again (tools/pipeline/arm64_audit.py lto_compile_flags).
    env = dict(env, PSYNX_LTO="1")
    whole, sound = WORK / "whole-game", WORK / "sound"
    step(7, "Translating the game for the Switch (the first time: about 10 minutes or more)")
    began = time.time()
    run([sys.executable, ROOT / "tools/pipeline/regenerate_game.py", "--live-calls", "--output", whole,
         "--targets", "switch", "--optimizations", "O2"],
        "Translating the game failed.", "Send build/setup/setup.log.", env=env)
    if not (sound / "objects").is_dir():
        run([sys.executable, ROOT / "tools/sound/build_dlls.py", sound, "--targets", "switch",
             "--optimizations", "O2"], "Translating the sound libraries failed.", "Send build/setup/setup.log.",
            env=env)
    say(f"  Done in {(time.time() - began) / 60:.0f} minutes.")
    step(8, "Building psychonauts-nx.nro (about 10 minutes)")
    out = WORK / ("program-" + time.strftime("%Y%m%d-%H%M%S"))
    run([sys.executable, ROOT / "tools/switch/build_game.py", out, "--whole-game", whole, "--sound", sound, "--lto"],
        "Building the program failed.", "Send build/setup/setup.log.", env=env)
    say("  Built.")
    return out


# 9 ------------------------------------------------------------------------------------------
def lay_out_sd(program, sd):
    step(9, "Laying out the SD card folder")
    card = WORK / "sdcard"
    target = card / "switch/psychonauts-nx"
    if card.exists():
        shutil.rmtree(card)
    target.mkdir(parents=True)
    # Hard links: the game's files take no second copy of space here.
    run(["cp", "-al", f"{ROOT / 'game'}/.", str(target)], "Laying out the game files failed.",
        "Send build/setup/setup.log.")
    shutil.copyfile(program / "psychonauts-nx.nro", target / "psychonauts-nx.nro")
    say(f"  Ready: {card}")
    if in_wsl():
        say(f"  In Windows Explorer: {windows_path(card)}")
    if sd:
        text = sd.strip().strip('"')
        if re.match(r"^[A-Za-z]:\\?$", text):
            text = "/mnt/" + text[0].lower()
        drive = Path(text)
        if not drive.is_dir():
            raise Problem(f"{sd} is not a drive this computer can see.",
                          "Put the SD card in, check its drive letter, and run this again with --sd.")
        say(f"  Copying to {sd} (about 5 GB; this takes a while).")
        (drive / "switch").mkdir(exist_ok=True)
        tool = ["rsync", "-r", "--size-only", "--info=progress2"] if shutil.which("rsync") else ["cp", "-r"]
        run([*tool, f"{target}{'/' if tool[0] == 'rsync' else ''}", str(drive / "switch/psychonauts-nx")],
            "Copying to the SD card failed.", "Check the card has 6 GB free and is not write-protected.",
            quiet=False)
        say("  Copied.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--game", help="the folder holding Psychonauts.exe (found in Steam when left out)")
    parser.add_argument("--sd", help="your SD card (a drive such as E: or a folder): copy the result there")
    parser.add_argument("--check", action="store_true", help="only steps 1-6: check and fetch, build nothing")
    arguments = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    LOG.write_text(time.strftime("Psychonauts-NX setup, %Y-%m-%d %H:%M:%S\n"))
    say("Psychonauts-NX: building the Switch version from your copy of the game.")
    try:
        check_computer()
        source = find_game(arguments.game)
        copy_game(source)
        fetch_references()
        install_python_packages()
        fetch_toolchain()
        if arguments.check:
            say()
            say("Everything the build needs is here. Run again without --check to build.")
            return 0
        program = translate_and_build()
        lay_out_sd(program, arguments.sd)
    except Problem as problem:
        say()
        say("Stopped: " + problem.what)
        say("What to do: " + problem.fix)
        say(f"(Details are in {LOG})")
        return 1
    except KeyboardInterrupt:
        say("\nStopped. Run this again to continue where it left off.")
        return 130
    say()
    say("All done. Put the folder switch/psychonauts-nx from")
    say(f"  {WORK / 'sdcard'}")
    say("onto your SD card (so the card has /switch/psychonauts-nx/psychonauts-nx.nro), then start")
    say("Psychonauts-NX from the Homebrew Menu. Your saves go to /switch/psychonauts-nx/userdata.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

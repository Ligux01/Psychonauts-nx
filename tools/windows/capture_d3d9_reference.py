#!/usr/bin/env python3
"""Build the logging d3d9.dll and record the real game on Windows (roadmap M3 step 4).

Usage (repository root, WSL with the MSYS2 tools the other Windows captures use):
    python3 tools/windows/capture_d3d9_reference.py build/NEW-FOLDER
        [--first N] [--movie-frames N] [--stop-presents N] [--timeout S] [--game DIR]
        [--every N] [--keys PRESENT:SCAN[:COUNT],...]

--keys presses keys (DirectInput scan codes, as the port's PSYNX_INPUT_SCRIPT) at those presents
with SendInput, only while the game window has the focus (see d3d9_logger.c); reference.json
lists each press and release and whether it was sent.

Writes to NEW-FOLDER:
    run/Psychonauts.exe   a byte-identical copy of game/Psychonauts.exe (hash checked)
    run/d3d9.dll          tools/windows/d3d9_logger.c; the game loads it from its own folder
    launcher.exe          tools/windows/d3d9_launcher.c
    log/calls.bin         the device call stream, Bink calls and capture records
    log/present-NNNNNN.png  captured back buffers (raw captures are converted, then removed)
    reference.json        identities, settings, launcher result and a summary of the stream

The game runs with "Psychonauts.exe -nosound", the port's command line. Its current
directory, where it finds its data, is the Windows Steam install by default: same
executable and data as game/ (profiles/ differs), on NTFS, where names are looked up
without regard to case as the game expects. The repository's game/ is on the
case-sensitive WSL disk, where the game's own file names do not all resolve. The game's
DLLs are copied (hash-checked, also under the spelling their importers use) beside the
executable copy, because the loader does not search a UNC current directory or PATH entry.
The logger writes only to NEW-FOLDER; the script checks that the game folder's files are
unchanged afterwards. The device is created windowed (see d3d9_logger.c); that is the one
change to what the game asked for.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.graphics.d3d9_stream import read_windows_log  # noqa: E402

GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
DLLTOOL = "/mnt/c/msys64/ucrt64/bin/dlltool.exe"
WINDOWS_GAME = Path("/mnt/c/Program Files (x86)/Steam/steamapps/common/Psychonauts")
GAME_SHA256 = "cec69da17e9a5a385f88b8667f9370bf25198a12604a4c251459f68ca077a7e3"
KERNEL32 = ["GetEnvironmentVariableA@12", "CreateFileA@28", "WriteFile@20", "CloseHandle@4", "ExitProcess@4",
            "QueryPerformanceCounter@4", "VirtualProtect@16", "EnterCriticalSection@4", "LeaveCriticalSection@4",
            "InitializeCriticalSection@4", "TerminateProcess@8", "GetCurrentProcess@0", "GetSystemDirectoryA@8",
            "LoadLibraryA@4", "GetModuleHandleA@4", "GetProcAddress@8", "GetStdHandle@4", "CreateProcessA@40",
            "GetLastError@0", "WaitForSingleObject@8", "GetExitCodeProcess@8", "SetEnvironmentVariableA@8", "ReadFile@20"]
CFLAGS = ["-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
          "-Wall", "-Werror"]


def windows(path):
    text = str(path)
    if text.startswith("/mnt/") and len(text) > 6 and text[6] == "/":
        return text[5].upper() + ":" + text[6:].replace("/", "\\")
    return "\\\\wsl.localhost\\Ubuntu" + text.replace("/", "\\")


def unc(path):
    return "//wsl.localhost/Ubuntu" + str(path)


def run(arguments, **options):
    done = subprocess.run([str(a) for a in arguments], capture_output=True, text=True, stdin=subprocess.DEVNULL, **options)
    if done.returncode:
        raise SystemExit(f"{arguments[0]} failed ({done.returncode}): {done.stdout}{done.stderr}")
    return done.stdout


def build(out):
    (out / "run").mkdir(parents=True)
    (out / "log").mkdir()
    definition = out / "kernel32.def"
    definition.write_text("LIBRARY kernel32.dll\nEXPORTS\n" + "\n".join(KERNEL32) + "\n")
    run([DLLTOOL, "-m", "i386", "-f", "--32", "-k", "-d", unc(definition), "-l", unc(out / "kernel32.a")])
    for name in ("d3d9_logger", "d3d9_launcher"):
        run([GCC, *CFLAGS, "-c", unc(ROOT / "tools/windows" / (name + ".c")), "-o", unc(out / (name + ".o"))])
    run(["ld", "-mi386pe", "--dll", "--kill-at", "--entry", "_entry@12", "--subsystem", "windows",
         "--image-base", "0x6C000000", "-o", out / "run/d3d9.dll", out / "d3d9_logger.o", out / "kernel32.a"])
    run(["ld", "-mi386pe", "--entry", "_launcher_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", out / "launcher.exe", out / "d3d9_launcher.o", out / "kernel32.a"])
    exports = run(["objdump", "-p", out / "run/d3d9.dll"])
    if "Direct3DCreate9" not in exports:
        raise SystemExit("the logging DLL does not export Direct3DCreate9")
    shutil.copyfile(ROOT / "game/Psychonauts.exe", out / "run/Psychonauts.exe")
    if hashlib.sha256((out / "run/Psychonauts.exe").read_bytes()).hexdigest() != GAME_SHA256:
        raise SystemExit("the copied executable is not the known Psychonauts.exe")
    # The loader does not search a UNC current directory or PATH entry for the game's DLLs
    # (the run ended with STATUS_DLL_NOT_FOUND for OPENAL32.DLL), so byte-identical copies of
    # the game folder's own DLLs go beside the executable copy.
    copied = {}
    for source in sorted((ROOT / "game").iterdir()):
        if source.is_file() and source.suffix.lower() == ".dll":
            target = out / "run" / source.name
            shutil.copyfile(source, target)
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise SystemExit("copy of %s differs" % source.name)
            copied[source.name] = digest
            target.chmod(target.stat().st_mode | 0o100)
    # The build folder is case-sensitive: give each DLL also the spelling its importers use.
    names = {name.lower(): name for name in copied}
    for binary in [out / "run/Psychonauts.exe", *(out / "run" / name for name in copied)]:
        for line in run(["objdump", "-p", binary]).splitlines():
            if "DLL Name:" in line:
                wanted = line.split("DLL Name:")[1].strip()
                if wanted.lower() in names and wanted not in copied and not (out / "run" / wanted).exists():
                    shutil.copyfile(out / "run" / names[wanted.lower()], out / "run" / wanted)
                    copied[wanted] = copied[names[wanted.lower()]]
    for path in (out / "launcher.exe", out / "run/Psychonauts.exe", out / "run/d3d9.dll"):
        path.chmod(path.stat().st_mode | 0o100)
    return copied


def port_adapter_profile():
    """What the port answers (runtime/guest/d3d9_identifier_fixture.h, d3d9_caps_fixture.h):
    identifier (1100 bytes), caps of the whole-game build (304), display mode (16)."""
    from tools.graphics.d3d9_caps import CORE2, MODE, caps_bytes
    identifier = bytearray(1100)
    for offset, text in ((0, b"psychonauts-nx-d3d9"), (512, b"Psychonauts-NX SDL/OpenGL compatibility adapter"),
                         (1024, b"PSYNX0")):
        identifier[offset:offset + len(text)] = text
    identifier[1080:1096] = bytes((0x81, 0x34, 0x4e, 0xd4, 0x47, 0x36, 0xc5, 0x50, 0x8b, 0xd0, 0x87, 0x6f, 0x46, 0x8f,
                                   0x8a, 0x67))
    return bytes(identifier) + caps_bytes(True, CORE2) + struct.pack("<4I", *MODE)


def tree_hashes(folder):
    return {str(p.relative_to(folder)): (p.stat().st_size, p.stat().st_mtime_ns)
            for p in sorted(folder.rglob("*")) if p.is_file()}


def png(path, width, height, rows):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    raw = b"".join(b"\0" + row for row in rows)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
                     chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def convert_frames(log):
    """present-N.bgra (16-byte header: width, height, format, pitch; then BGRA rows) -> RGB PNG."""
    frames = {}
    for raw in sorted(log.glob("present-*.bgra")):
        data = raw.read_bytes()
        width, height, fmt, _ = struct.unpack_from("<4I", data)
        rows = []
        for y in range(height):
            row = data[16 + 4 * width * y:16 + 4 * width * (y + 1)]
            rgb = bytearray(3 * width)
            rgb[0::3], rgb[1::3], rgb[2::3] = row[2::4], row[1::4], row[0::4]
            rows.append(bytes(rgb))
        target = raw.with_suffix(".png")
        png(target, width, height, rows)
        frames[raw.stem] = dict(width=width, height=height, format=fmt, bgra_sha256=hashlib.sha256(data[16:]).hexdigest())
        raw.unlink()
    return frames


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", type=Path)
    parser.add_argument("--first", type=int, default=4, help="capture each of the first N presents")
    parser.add_argument("--movie-frames", type=int, default=64,
                        help="capture the first present after each of the first N Bink copies")
    parser.add_argument("--stop-presents", type=int, default=600, help="end the game after N presents")
    parser.add_argument("--timeout", type=int, default=120, help="seconds before the launcher ends the game")
    parser.add_argument("--adapter", choices=("port", "windows"), default="port",
                        help="port: the adapter queries get the port's answers (identity, caps, one mode, no "
                             "multisampling) so the game makes the port's choices; windows: this machine's answers")
    parser.add_argument("--game", type=Path, default=WINDOWS_GAME, help="game folder (current directory of the run)")
    parser.add_argument("--every", type=int, default=0, help="also capture every Nth present")
    parser.add_argument("--keys", default="", help="PRESENT:SCAN[:COUNT],... key presses (scan codes in decimal)")
    arguments = parser.parse_args()
    out = arguments.out.resolve()
    game = arguments.game.resolve()
    out.mkdir(parents=True, exist_ok=False)
    game_dlls = build(out)
    if hashlib.sha256((game / "Psychonauts.exe").read_bytes()).hexdigest() != GAME_SHA256:
        raise SystemExit("the game folder does not hold the known Psychonauts.exe")
    before = tree_hashes(game)
    settings = dict(PSYNX_EXE=windows(out / "run/Psychonauts.exe"), PSYNX_CWD=windows(game),
                    PSYNX_TIMEOUT_MS=str(1000 * arguments.timeout), PSYNX_D3D9_LOG_DIR=windows(out / "log"),
                    PSYNX_D3D9_FIRST=str(arguments.first), PSYNX_D3D9_MOVIE_FRAMES=str(arguments.movie_frames),
                    PSYNX_D3D9_STOP_PRESENTS=str(arguments.stop_presents), PSYNX_D3D9_EVERY=str(arguments.every))
    if arguments.keys:
        settings["PSYNX_D3D9_KEYS"] = arguments.keys
    if arguments.adapter == "port":
        (out / "port-adapter.bin").write_bytes(port_adapter_profile())
        settings["PSYNX_D3D9_PROFILE"] = windows(out / "port-adapter.bin")
    environment = dict(os.environ, **settings, WSLENV=":".join(settings))
    done = subprocess.run([str(out / "launcher.exe")], env=environment, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=arguments.timeout + 60, cwd=out)
    launcher = json.loads(done.stdout) if done.stdout.strip().startswith("{") else dict(raw=done.stdout, error=done.stderr)
    after = tree_hashes(game)
    frames = convert_frames(out / "log")
    if not (out / "log/calls.bin").exists():
        raise SystemExit("no call log; launcher: %s" % json.dumps(launcher))
    stream = read_windows_log(out / "log/calls.bin")
    result = dict(
        executable_sha256=GAME_SHA256,
        logger_sha256=hashlib.sha256((out / "run/d3d9.dll").read_bytes()).hexdigest(),
        logger_source_sha256=hashlib.sha256((ROOT / "tools/windows/d3d9_logger.c").read_bytes()).hexdigest(),
        compiler=run([GCC, "--version"]).splitlines()[0], game_folder=str(game), command_line="Psychonauts.exe -nosound",
        adapter=arguments.adapter,
        settings={k: v for k, v in settings.items() if k.startswith("PSYNX_D3D9_") and k not in ("PSYNX_D3D9_LOG_DIR", "PSYNX_D3D9_PROFILE")},
        d3d_calls=[dict(name=c["name"], ret=hex(c["ret"]), args=[hex(a) for a in c["args"]], present=c["present"])
                   for c in stream["d3d_calls"]],
        game_dlls=game_dlls, launcher=launcher, game_folder_unchanged=before == after,
        device_calls=len(stream["calls"]), presents=stream["presents"], bink_copies=stream["copies"],
        create_device=stream["create_device"], ended=stream["ended"], frames=frames,
        captures=stream["captures"], keys=stream["keys"])
    (out / "reference.json").write_text(json.dumps(result, indent=1) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k not in ("frames", "captures")}, indent=1))
    if before != after:
        raise SystemExit("the game folder changed during the run")


if __name__ == "__main__":
    main()

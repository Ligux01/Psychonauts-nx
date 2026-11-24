#!/usr/bin/env python3
"""Capture what the game's own binkw32.dll does with one of its movies.

Usage (repository root, WSL with the Windows host tools the CRT captures use):
    python3 tools/windows/capture_bink_reference.py build/NEW-FOLDER [MOVIE.bik]

A small 32-bit program loads game/binkw32.dll, opens the movie as the game does
(BinkSetSoundTrack, BinkOpen with BINKNOSKIP | BINKSNDTRACK and no sound system), and for
chosen frames calls BinkDoFrame and BinkCopyToBuffer with the game's flags (0x80000003) into
a 640x480 32-bit buffer pre-filled with 0xA5. It writes to NEW-FOLDER:

    reference.json    the first 256 bytes of the BINK structure after BinkOpen and after each
                      captured frame, track ids, return values, and a SHA-256 per frame
    frame-NNNN.bgra   the raw buffer of each captured frame

Nothing of the game runs; only its Bink library decodes its own movie. The outputs are
derived from game data and stay under build/.
"""

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture_crt_sscanf import GCC, SUPPORT, wsl

ROOT = Path(__file__).resolve().parents[2]
FRAMES = [0, 1, 2, 30, 100, 200, 270]

SOURCE = r"""
#include <windows.h>
typedef void *(__stdcall *open_fn)(const char *, unsigned);
typedef void (__stdcall *track_fn)(unsigned, unsigned *);
typedef unsigned (__stdcall *id_fn)(void *, unsigned);
typedef int (__stdcall *frame_fn)(void *);
typedef int (__stdcall *copy_fn)(void *, void *, int, unsigned, unsigned, unsigned, unsigned);
typedef void (__stdcall *close_fn)(void *);

static unsigned char buffer[640 * 480 * 4];
static const unsigned wanted[] = {FRAME_LIST};
static HANDLE out;

static void put(const void *data, unsigned size)
{
    DWORD written;
    if (!WriteFile(out, data, size, &written, NULL) || written != size)
        ExitProcess(95);
}

void probe_entry(void)
{
    out = GetStdHandle(STD_OUTPUT_HANDLE);
    HMODULE bink = LoadLibraryA(DLL_PATH);
    if (!bink)
        ExitProcess(93);
    open_fn bink_open = (open_fn)GetProcAddress(bink, "_BinkOpen@8");
    track_fn bink_track = (track_fn)GetProcAddress(bink, "_BinkSetSoundTrack@8");
    id_fn bink_id = (id_fn)GetProcAddress(bink, "_BinkGetTrackID@8");
    frame_fn bink_do = (frame_fn)GetProcAddress(bink, "_BinkDoFrame@4");
    frame_fn bink_wait = (frame_fn)GetProcAddress(bink, "_BinkWait@4");
    frame_fn bink_next = (frame_fn)GetProcAddress(bink, "_BinkNextFrame@4");
    copy_fn bink_copy = (copy_fn)GetProcAddress(bink, "_BinkCopyToBuffer@28");
    close_fn bink_close = (close_fn)GetProcAddress(bink, "_BinkClose@4");
    if (!bink_open || !bink_track || !bink_id || !bink_do || !bink_wait || !bink_next || !bink_copy || !bink_close)
        ExitProcess(94);
    unsigned track = 0;
    bink_track(1, &track);
    unsigned *movie = bink_open(MOVIE_PATH, 0x84000);
    if (!movie)
        ExitProcess(96);
    put(movie, 256);
    unsigned ids[4];
    for (unsigned i = 0; i < 4; i++)
        ids[i] = i < movie[0xf0 / 4] ? bink_id(movie, i) : 0xffffffffu;
    put(ids, sizeof ids);
    unsigned next = 0;
    for (unsigned frame = 0; next < sizeof wanted / sizeof *wanted; frame++) {
        int results[4];
        results[0] = bink_wait(movie);
        results[1] = bink_do(movie);
        if (frame == wanted[next]) {
            for (unsigned i = 0; i < sizeof buffer; i++)
                buffer[i] = 0xa5;
            results[2] = bink_copy(movie, buffer, 640 * 4, 480, 0, 0, 0x80000003u);
            results[3] = (int)frame;
            put(results, sizeof results);
            put(movie, 256);
            put(buffer, sizeof buffer);
            next++;
        }
        bink_next(movie);
    }
    bink_close(movie);
    ExitProcess(0);
}
"""


def windows_path(path):
    return "\\\\wsl.localhost\\Ubuntu" + str(path).replace("/", "\\")


def main():
    out = Path(sys.argv[1]).resolve()
    movie = Path(sys.argv[2] if len(sys.argv) > 2 else ROOT / "game/WorkResource/Cutscenes/Prerendered/DFLogo.bik").resolve()
    out.mkdir(parents=True)
    dll = ROOT / "game/binkw32.dll"
    source = SOURCE.replace("FRAME_LIST", ", ".join(map(str, FRAMES)))
    source = source.replace("DLL_PATH", json.dumps(windows_path(dll))).replace("MOVIE_PATH", json.dumps(windows_path(movie)))
    (out / "probe.c").write_text(source)
    commands = [
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console",
         "--image-base", "0x10000000", "-o", str(out / "probe.exe"),
         str(out / "probe.o"), str(SUPPORT / "kernel32.a")],
    ]
    for command in commands:
        subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=True)
    done = subprocess.run([str(out / "probe.exe")], stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
    if done.returncode:
        raise SystemExit("probe exited %d" % done.returncode)
    data = done.stdout
    frame_bytes = 640 * 480 * 4
    opened = data[:256]
    ids = struct.unpack_from("<4I", data, 256)
    position = 272
    frames = []
    while position < len(data):
        wait, do, copy, number = struct.unpack_from("<4i", data, position)
        structure = data[position + 16:position + 272]
        pixels = data[position + 272:position + 272 + frame_bytes]
        if len(pixels) != frame_bytes:
            raise SystemExit("truncated probe output")
        (out / ("frame-%04d.bgra" % number)).write_bytes(pixels)
        frames.append(dict(frame=number, wait=wait, do_frame=do, copy=copy, structure=structure.hex(),
                           sha256=hashlib.sha256(pixels).hexdigest(),
                           fourth_bytes=sorted(set(pixels[3::4]))[:8]))
        position += 272 + frame_bytes
    result = dict(dll="game/binkw32.dll", dll_sha256=hashlib.sha256(dll.read_bytes()).hexdigest(),
                  movie=str(movie.relative_to(ROOT)), movie_sha256=hashlib.sha256(movie.read_bytes()).hexdigest(),
                  open_flags="0x84000", copy_flags="0x80000003", structure_after_open=opened.hex(),
                  track_ids=list(ids), frames=frames)
    (out / "reference.json").write_text(json.dumps(result, indent=1) + "\n")
    print(len(frames), "frames captured")


if __name__ == "__main__":
    main()

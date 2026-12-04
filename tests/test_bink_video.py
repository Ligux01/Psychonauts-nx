"""Bink movies (runtime/video): header fields and pictures against the game's own binkw32.dll.

The reference (manifests/windows/bink_dflogo_reference.json) holds what the DLL reported for
DFLogo.bik and a SHA-256 of seven of its pictures. The pictures here must be identical, from
the native build and (PSYCHONAUTS_RUN_ARM64_TESTS=1, aarch64 FFmpeg installed) the ARM64 build
under QEMU, which the gate's ARM64 configurations link.
"""
import hashlib
import json
import os
import sys
import shutil
import struct
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.graphics.native_host import ffmpeg_flags  # noqa: E402
MOVIE = ROOT / "game/WorkResource/Cutscenes/Prerendered/DFLogo.bik"
REFERENCE = ROOT / "manifests/windows/bink_dflogo_reference.json"
OUT = ROOT / "build/test-work/bink-video"
VIDEO = ROOT / "runtime/video"


def build(decoder, target="native"):
    """The probe program; for aarch64 a command that runs it under qemu-aarch64."""
    OUT.mkdir(parents=True, exist_ok=True)
    binary = OUT / ("probe-%s%s" % (decoder, "" if target == "native" else "-" + target))
    flags = ffmpeg_flags(target) if decoder == "ffmpeg" else ([], [])
    compiler = "gcc" if target == "native" else "aarch64-linux-gnu-gcc"
    subprocess.run([compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(VIDEO), *flags[0],
                    str(ROOT / "tests/recomp/bink_video_probe.c"), str(VIDEO / "bink_header.c"),
                    str(VIDEO / ("bink_video_%s.c" % decoder)), *flags[1], "-o", str(binary)], check=True)
    return [str(binary)] if target == "native" else [shutil.which("qemu-aarch64"), str(binary)]


@unittest.skipUnless(MOVIE.exists(), "needs the game's DFLogo.bik")
class BinkVideo(unittest.TestCase):
    def test_header_matches_what_the_dll_reported(self):
        reference = json.loads(REFERENCE.read_text())
        self.assertEqual(reference["movie_sha256"], hashlib.sha256(MOVIE.read_bytes()).hexdigest())
        words = struct.unpack("<64I", bytes.fromhex(reference["structure_after_open"]))
        done = subprocess.run([*build("none"), str(MOVIE)], capture_output=True, text=True, check=True)
        width, height, frames, rate, divider, size, tracks, first_track = map(int, done.stdout.split()[1:])
        # BINK structure: Width, Height, Frames at 0, 4, 8; FrameRate, FrameRateDiv at 0x14, 0x18; NumTracks at 0xF0.
        self.assertEqual((width, height, frames, rate, divider, tracks),
                         (words[0], words[1], words[2], words[5], words[6], words[0xF0 // 4]))
        self.assertEqual(size, MOVIE.stat().st_size)
        self.assertEqual(first_track, reference["track_ids"][0])

    def pictures_match(self, target):
        reference = json.loads(REFERENCE.read_text())
        arguments = []
        for row in reference["frames"]:
            arguments += [str(row["frame"]), str(OUT / ("frame-%s-%04d.bgra" % (target, row["frame"])))]
        done = subprocess.run([*build("ffmpeg", target), str(MOVIE), *arguments], capture_output=True, text=True,
                              timeout=600)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.splitlines()[-1], "done")
        self.assertEqual(len(reference["frames"]), 7)
        for row in reference["frames"]:
            pixels = (OUT / ("frame-%s-%04d.bgra" % (target, row["frame"]))).read_bytes()
            self.assertEqual(hashlib.sha256(pixels).hexdigest(), row["sha256"], "frame %d" % row["frame"])

    @unittest.skipUnless(shutil.which("pkg-config") and ffmpeg_flags(), "needs the FFmpeg development libraries")
    def test_pictures_are_identical_to_the_dll(self):
        self.pictures_match("native")

    @unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1", "ARM64 tests not requested")
    @unittest.skipUnless(shutil.which("pkg-config") and shutil.which("aarch64-linux-gnu-gcc") and
                         shutil.which("qemu-aarch64") and ffmpeg_flags("aarch64"),
                         "needs the aarch64 cross compiler, qemu-aarch64 and the aarch64 FFmpeg libraries")
    def test_arm64_pictures_are_identical_to_the_dll(self):
        self.pictures_match("aarch64")


if __name__ == "__main__":
    unittest.main()

"""Vorbis stream lifetime and metadata through the real decoder."""
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MUSIC = ROOT / "game/WorkResource/Sounds/lomusic.isb"


@unittest.skipUnless(MUSIC.is_file(), "needs the original sound bank")
class VorbisBridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = ROOT / "build/tmp"
        temporary.mkdir(parents=True, exist_ok=True)
        folder = Path(cls.enterClassContext(tempfile.TemporaryDirectory(dir=temporary)))
        # The sound bank embeds complete Ogg streams. Use its first one as input.
        bank = MUSIC.read_bytes()
        start = bank.index(b"OggS\x00\x02")
        page = start
        while bank[page:page + 5] == b"OggS\x00":
            header = page + 27
            segments = bank[page + 26]
            final = bank[page + 5] & 4
            page = header + segments + sum(bank[header:header + segments])
            if final:
                break
        else:
            raise AssertionError("The first Ogg stream has no end page")
        cls.stream = folder / "source.ogg"
        cls.stream.write_bytes(bank[start:page])
        cls.probe = folder / "vorbis-bridge-probe"
        flags = shlex.split(subprocess.check_output(["pkg-config", "--cflags", "--libs", "vorbisfile"], text=True))
        subprocess.run(["gcc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-Wno-unused-function", "-Iruntime/guest", "tests/recomp/vorbis_bridge_probe.c",
                        *flags, "-o", str(cls.probe)], cwd=ROOT, check=True, timeout=30)

    def run_probe(self, mode):
        result = subprocess.run([self.probe, mode, self.stream], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_metadata_and_decoding_survive_repeated_opens_and_release_their_copies(self):
        self.run_probe("lifetime")

    def test_successful_retry_has_its_own_close_callback(self):
        self.run_probe("retry")

    def test_failed_opens_do_not_consume_the_live_decoder_budget(self):
        self.run_probe("failed-batch")

    def test_finished_stream_preserves_the_callers_bitstream_index(self):
        self.run_probe("eof")

"""The in-process graphics host (runtime/d3d9/d3d9_host.c), with and without a GPU."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.graphics.native_host import SHADER_SOURCES, host_sources, sdl_flags

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/test-work/native-host"
PROBE = ROOT / "tests/recomp/d3d9_native_host_probe.c"


def run(command, **options):
    done = subprocess.run([str(c) for c in command], capture_output=True, text=True, **options)
    if done.returncode:
        raise AssertionError("%s\n%s%s" % (" ".join(map(str, command)), done.stdout, done.stderr))
    return done.stdout


def build(gpu, optimization="O2", defines=()):
    """Compile the probe against the host. Returns the binary."""
    folder = OUT / (("gpu" if gpu else "none") + "".join("-" + d.lower() for d in defines))
    folder.mkdir(parents=True, exist_ok=True)
    c_flags = ["-std=c11", "-" + optimization, "-Wall", "-Wextra", "-Werror", "-I", ROOT / "runtime/d3d9"]
    objects = []
    for source in [PROBE, *host_sources(gpu)]:
        target = folder / (source.stem + ".o")
        if source.suffix == ".cpp":
            run(["g++", "-std=c++17", "-" + optimization, "-fno-fast-math", "-ffp-contract=off", "-c", source, "-o", target])
        else:
            extra = (sdl_flags()[0] if gpu else ["-DPSYCH_D3D9_NO_GPU"]) + ["-D" + d for d in defines]
            run(["gcc", *c_flags, *extra, "-c", source, "-o", target])
        objects.append(target)
    binary = folder / "probe"
    linker = "g++" if gpu else "gcc"
    run([linker, *objects, *(sdl_flags()[1] if gpu else []), "-lpthread", "-lm", "-o", binary])
    return binary


class NativeGraphicsHost(unittest.TestCase):
    def test_requests_without_a_gpu(self):
        self.assertEqual(run([build(False)], timeout=30).strip(), "passed gpu=0")

    def test_menu_cursor_routes_stick_and_click_only_in_menus(self):
        environment = dict(os.environ, PSYNX_MENU_CURSOR="1", PSYNX_MOUSE_SCRIPT="",
                           PSYNX_PAD_SCRIPT="0:0x40:1:32767,1:0x40:1:5000,"
                                            "3:0x1041:1:32767:32767:1000,4:0x40:3,"
                                            "5:0:2:32767")
        self.assertEqual(run([build(False), "--menu-cursor"], timeout=30, env=environment).strip(),
                         "passed menu cursor")

    @unittest.skipUnless(shutil.which("sdl2-config") and os.environ.get("DISPLAY"), "needs SDL2 and a display")
    def test_uniform_upload_recovers_after_failed_mapping(self):
        binary = build(True)
        folder = OUT / "uniform-failure"
        folder.mkdir(exist_ok=True)
        interposer = folder / "uniform-failure.so"
        run(["gcc", "-std=c11", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", *sdl_flags()[0],
             PROBE.with_name("d3d9_uniform_failure.c"), "-ldl", "-o", interposer], timeout=30)

        environment = dict(os.environ, PSYCHONAUTS_WINDOW_HIDDEN="1", PSYNX_FRAME_LIMIT="16",
                           PSYNX_FRAME_EVERY="0", PSYNX_TEST_UNIFORM_WRAP="1", LD_PRELOAD=str(interposer))
        scratch = ROOT / "build/tmp"
        scratch.mkdir(parents=True, exist_ok=True)

        def capture(mode):
            with tempfile.TemporaryDirectory(prefix="uniform-frames-", dir=scratch) as frames:
                settings = dict(environment, PSYNX_FRAME_DIR=frames, PSYNX_TEST_UNIFORM_FAILURE=mode)
                settings.pop("PSYNX_TEST_UNIFORM_FRAME", None)
                done = subprocess.run([binary], env=settings, capture_output=True, text=True, timeout=60)
                return done, {p.name: p.read_bytes() for p in Path(frames).glob("frame-*.ppm")}

        reference, expected = capture("")
        self.assertEqual(reference.returncode, 0, reference.stderr)
        self.assertIn("frame-000001.ppm", expected)
        for mode in ("null", "oom", "orphan"):
            with self.subTest(mode=mode):
                result, rendered = capture(mode)
                fault = "orphan" if mode == "orphan" else f"{mode} map"
                failed = re.search(rf"test uniform fault: {fault} at present (\d+)", result.stderr)
                self.assertIsNotNone(failed, result.stderr)
                self.assertIn("using synchronized uploads", result.stderr)
                self.assertIn("test uniform upload: wrapped", result.stderr)
                resumed = re.search(r"test uniform upload: mapping resumed at present (\d+)", result.stderr)
                self.assertIsNotNone(resumed, result.stderr)
                self.assertGreater(int(resumed[1]), int(failed[1]))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(rendered.keys(), expected.keys())
                for name, pixels in rendered.items():
                    self.assertTrue(pixels == expected[name], name)

        for mode, failure in (("invalid", "mapping"), ("upload", "upload")):
            with self.subTest(mode=mode):
                result, _ = capture(mode)
                self.assertIn(f"test uniform fault: {mode} map", result.stderr)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"uniform buffer {failure} failed (GL 0x0501)", result.stderr)

    @unittest.skipUnless(shutil.which("sdl2-config") and os.environ.get("DISPLAY"), "needs SDL2 and a display")
    def test_requests_on_real_opengl(self):
        frames = OUT / "frames"
        if frames.exists():
            shutil.rmtree(frames)
        frames.mkdir(parents=True)
        environment = dict(os.environ, PSYCHONAUTS_WINDOW_HIDDEN="1", PSYNX_FRAME_DIR=str(frames))
        self.assertEqual(run([build(True)], timeout=60, env=environment).strip(), "passed gpu=1")
        # The presented frame: black, with the white block the probe cleared at (10, 20), 30x40.
        header, pixels = (frames / "frame-000000.ppm").read_bytes().split(b"\n255\n", 1)
        self.assertEqual(header, b"P6\n640 480")
        self.assertEqual(len(pixels), 640 * 480 * 3)

        def pixel(x, y):
            return tuple(pixels[(y * 640 + x) * 3:(y * 640 + x) * 3 + 3])

        self.assertEqual([pixel(10, 20), pixel(39, 59), pixel(25, 40)], [(255, 255, 255)] * 3)
        self.assertEqual([pixel(9, 20), pixel(10, 19), pixel(40, 59), pixel(39, 60), pixel(0, 0), pixel(639, 479)],
                         [(0, 0, 0)] * 6)

        # Frame 1, drawn: texture quadrants red, green / blue, white times yellow; texture row 0 at
        # the top. Of the two black triangles only the clockwise one (right) is drawn.
        header, pixels = (frames / "frame-000001.ppm").read_bytes().split(b"\n255\n", 1)
        self.assertEqual(header, b"P6\n640 480")
        self.assertEqual({"top left": pixel(40, 30), "top right": pixel(600, 30), "bottom left": pixel(100, 400),
                          "bottom right": pixel(540, 400), "culled": pixel(128, 96), "drawn": pixel(448, 96),
                          "corner": pixel(0, 0), "far corner": pixel(639, 479)},
                         {"top left": (255, 0, 0), "top right": (0, 255, 0), "bottom left": (0, 0, 0),
                          "bottom right": (255, 255, 0), "culled": (255, 0, 0), "drawn": (0, 0, 0),
                          "corner": (255, 0, 0), "far corner": (255, 255, 0)})

        # Frame 2, a cube texture through the ps_1_1 shader: left the top of +X; right the bottom
        # of +Y (Direct3D's face layout, rows top first), drawn over in black by a coplanar draw
        # that passes the "less" depth test only through its depth bias.
        header, pixels = (frames / "frame-000002.ppm").read_bytes().split(b"\n255\n", 1)
        self.assertEqual({"left": pixel(160, 240), "right": pixel(480, 240)},
                         {"left": (255, 0, 0), "right": (0, 0, 0)})

        # Frame 3, the frame-1 quad through the fixed-function stages: the same colours.
        header, pixels = (frames / "frame-000003.ppm").read_bytes().split(b"\n255\n", 1)
        self.assertEqual({"top left": pixel(40, 30), "top right": pixel(600, 30), "bottom left": pixel(100, 400),
                          "bottom right": pixel(540, 400)},
                         {"top left": (255, 0, 0), "top right": (0, 255, 0), "bottom left": (0, 0, 0),
                          "bottom right": (255, 255, 0)})

    @unittest.skipUnless(shutil.which("sdl2-config") and os.environ.get("DISPLAY"), "needs SDL2 and a display")
    def test_threaded_queue_orders_presents_and_reports_async_errors(self):
        frames = OUT / "queue-frames"
        frames.mkdir(parents=True, exist_ok=True)
        environment = dict(os.environ, PSYCHONAUTS_WINDOW_HIDDEN="1", PSYNX_FRAME_DIR=str(frames),
                           PSYNX_RENDER_THREAD="1")
        self.assertEqual(run([build(True), "--render-queue"], timeout=60, env=environment).strip(),
                         "passed threaded queue")
        expected = b"P6\n64 48\n255\n" + bytes((0x20, 0x60, 0xa0)) * (64 * 48)
        for number in (0, 1):
            self.assertEqual((frames / f"frame-{number:06d}.ppm").read_bytes(), expected)

    @unittest.skipUnless(shutil.which("sdl2-config") and os.environ.get("DISPLAY"), "needs SDL2 and a display")
    def test_full_program_and_fixed_function_tables_reuse_rows(self):
        # A long session keeps adding linked programs (shaders are never freed); a full
        # table must reuse a row, not stop the game. Two-row tables reach that quickly.
        frames = OUT / "budget-frames"
        if frames.exists():
            shutil.rmtree(frames)
        frames.mkdir(parents=True)
        environment = dict(os.environ, PSYCHONAUTS_WINDOW_HIDDEN="1", PSYNX_FRAME_DIR=str(frames))
        binary = build(True, defines=("PROGRAM_LIMIT=2u", "FFP_LIMIT=2u"))
        self.assertEqual(run([binary, "--budgets"], timeout=60, env=environment).strip(), "passed budgets")
        frame = [(frames / f"frame-{n:06d}.ppm").read_bytes() for n in range(8)]
        self.assertEqual(frame[3], frame[0])  # the first shader pair, relinked after eviction
        self.assertEqual(frame[7], frame[4])  # the first fixed-function setup, made again
        self.assertNotEqual(frame[5], frame[4])  # SELECTARG1 differs from MODULATE
        self.assertNotEqual(len(set(frame[0][15:])), 1)

    @unittest.skipUnless(shutil.which("g++"), "needs g++")
    def test_glsl_matches_the_python_translation(self):
        """The C++ OpenGL adjustments give the same text as tools/graphics/d3d9_shader.py."""
        from tools.graphics.d3d9_shader import translate
        from tools.graphics.shader_contract import bytecode
        self.assertTrue(all(source.exists() for source in SHADER_SOURCES))
        binary = build(True)
        reference = json.loads((ROOT / "manifests/windows/sm2_windows_reference.json").read_text())
        shaders = [bytecode(case[stage]) for case in reference["cases"] for stage in ("vs", "ps")]
        self.assertGreater(len(shaders), 20)
        sample = OUT / "sample.bin"
        compared = 0
        for code in dict.fromkeys(shaders):
            try:
                expected = translate(code).source.decode()
            except ValueError:
                continue
            sample.write_bytes(code)
            self.assertEqual(run([binary, "--glsl", sample], timeout=30), expected)
            compared += 1
        self.assertGreater(compared, 20)


if __name__ == "__main__":
    unittest.main()

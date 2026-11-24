"""Scenario files for tools/play.py (roadmap D12) are well formed."""
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

from tools.play import last_present, verdict

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "manifests/scenarios"
FIELDS = {"description", "input", "pad", "mouse", "userdata", "sound", "real_clock", "seconds",
          "frame_every", "environment", "expect"}
SCRIPTS = {
    "input": re.compile(r"^\d+:0x[0-9A-Fa-f]{2}(:\d+)?$"),
    "pad": re.compile(r"^\d+:0x[0-9A-Fa-f]{1,4}(:\d+(:-?\d+(:-?\d+)?)?)?$"),
    "mouse": re.compile(r"^\d+:-?\d+:-?\d+(:\d+(:\d+)?)?$"),
}


class Scenarios(unittest.TestCase):
    def test_every_scenario_is_well_formed(self):
        files = sorted(SCENARIOS.glob("*.json"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(scenario=path.stem):
                scenario = json.loads(path.read_text())
                self.assertIn("description", scenario)
                self.assertLessEqual(set(scenario), FIELDS)
                for key, pattern in SCRIPTS.items():
                    if key not in scenario:
                        continue
                    entries = scenario[key].split(",")
                    for entry in entries:
                        self.assertRegex(entry, pattern)
                    presents = [int(entry.split(":")[0]) for entry in entries]
                    self.assertEqual(presents, sorted(presents), "%s entries out of order" % key)
                expect = scenario.get("expect")
                if expect is not None:
                    self.assertEqual(len(expect), 1)
                    self.assertIn(next(iter(expect)), ("through_present", "stop", "present_within_seconds_of_timeout"))
                if "userdata" in scenario:
                    self.assertTrue(scenario["userdata"].startswith("build/"))

    def test_list_names_every_scenario(self):
        done = subprocess.run([sys.executable, str(ROOT / "tools/play.py"), "--list"], capture_output=True, text=True,
                              cwd=ROOT, env=dict(os.environ, PYTHONPATH=str(ROOT)), timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        listed = {line.split()[0] for line in done.stdout.splitlines() if line.strip()}
        self.assertEqual(listed, {path.stem for path in SCENARIOS.glob("*.json")})


class IdleScenario(unittest.TestCase):
    def test_uses_last_present_timestamp(self):
        log = "present 1 at 10.053 s; shaders 2\npresent 200 at 12.305 s; shaders 2\n"
        self.assertEqual(last_present(log), (200, 12.305))
        self.assertEqual(last_present("no frames"), (None, None))

    def test_requires_a_recent_present_at_timeout(self):
        expect = {"present_within_seconds_of_timeout": 15}
        live = {"timed_out": True, "stop": None, "last_present_age_seconds": 3.2}
        self.assertTrue(verdict(live, expect))
        for change in ({"timed_out": False}, {"stop": {"reason": 8}},
                       {"last_present_age_seconds": None}, {"last_present_age_seconds": 20}):
            with self.subTest(change=change):
                self.assertFalse(verdict(dict(live, **change), expect))


if __name__ == "__main__":
    unittest.main()


class WindowedCheckArguments(unittest.TestCase):
    """tools/replay/check.py refuses a window without a bounded length before recording anything."""

    def run_check(self, *extra):
        return subprocess.run([sys.executable, str(ROOT / "tools/replay/check.py"), str(ROOT / "build/tmp/never-made"),
                               *extra], capture_output=True, text=True, cwd=ROOT,
                              env=dict(os.environ, PYTHONPATH=str(ROOT)), timeout=60)

    def test_window_needs_a_bounded_length(self):
        for extra in (["--from", "1000"], ["--from", "1000", "--max-crossings", "14000001"],
                      ["--from-frame", "10", "--program"]):
            with self.subTest(extra=extra):
                done = self.run_check(*extra)
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertIn("--max-crossings of at most 14000000", done.stderr)
        self.assertFalse((ROOT / "build/tmp/never-made").exists())

    def test_frame_window_needs_the_game_program(self):
        done = self.run_check("--from-frame", "10", "--max-crossings", "1000")
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("--from-frame needs --program", done.stderr)


class CheckQueue(unittest.TestCase):
    """tools/replay/check_queue.py refuses malformed lists before running anything."""

    def run_queue(self, checks):
        import tempfile
        with tempfile.TemporaryDirectory(dir=ROOT / "build/tmp") as folder:
            listing = Path(folder) / "list.json"
            listing.write_text(json.dumps(checks))
            done = subprocess.run([sys.executable, str(ROOT / "tools/replay/check_queue.py"), str(listing), str(Path(folder) / "out")],
                                  capture_output=True, text=True, cwd=ROOT, env=dict(os.environ, PYTHONPATH=str(ROOT)),
                                  timeout=60)
            made = (Path(folder) / "out").exists()
        return done, made

    def test_refuses_bad_lists(self):
        for checks in ([], [{"scenario": "title"}], [{"scenario": "title", "frame": 1, "crossings": 2, "extra": 1}],
                       [{"scenario": "title", "frame": 1, "crossings": 2}, {"scenario": "title", "frame": 1, "crossings": 3}]):
            with self.subTest(checks=checks):
                done, made = self.run_queue(checks)
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertFalse(made)

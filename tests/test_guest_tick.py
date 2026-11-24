"""GetTickCount model: derived from the shared schedule without consuming samples."""
import unittest

from tools.contracts import guest_timing as G


class GuestTick(unittest.TestCase):
    def setUp(self):
        self.schedule = G.validate(G.profile("engine"))

    def test_starts_at_the_boot_epoch(self):
        self.assertEqual(G.tick_ms(self.schedule, 0), 1000)
        self.assertEqual(G.tick_ms(self.schedule, 1), 1000)

    def test_follows_consumed_samples_and_never_decreases(self):
        values = [G.tick_ms(self.schedule, n) for n in range(len(self.schedule["times_ns"]) + 3)]
        self.assertEqual(values, sorted(values))
        self.assertEqual(values[4], 1060)

    def test_exhausted_schedule_stays_at_the_last_sample(self):
        last = len(self.schedule["times_ns"])
        self.assertEqual(G.tick_ms(self.schedule, last + 50), G.tick_ms(self.schedule, last))

    def test_wraps_to_32_bits(self):
        schedule = dict(self.schedule, qpc_epoch=(1 << 32) * self.schedule["qpc_hz"] // 1000)
        self.assertLess(G.tick_ms(schedule, 0), 1 << 32)


if __name__ == "__main__":
    unittest.main()

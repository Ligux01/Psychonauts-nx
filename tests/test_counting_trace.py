"""The compact oracle trace answers the same questions as the full list."""
from collections import Counter
import unittest

from tools.contracts.crt_lock_contract import CountingTrace

ADDRESSES = [5, 9, 5, 5, 7, 9]


class CountingTraceTests(unittest.TestCase):
    def setUp(self):
        self.trace = CountingTrace()
        for address in ADDRESSES:
            self.trace.append(address)

    def test_counts_match_a_full_list(self):
        self.assertEqual(self.trace.counts, dict(Counter(ADDRESSES)))

    def test_total_and_distinct(self):
        self.assertEqual(len(self.trace), 6)
        self.assertEqual(set(self.trace), {5, 7, 9})

    def test_counts_convert_to_a_zero_defaulting_counter(self):
        hits = Counter(self.trace.counts)
        self.assertEqual((hits[5], hits[8]), (3, 0))

    def test_last_address_is_available(self):
        self.assertEqual(self.trace[-1], 9)
        with self.assertRaises(IndexError):
            self.trace[0]

    def test_membership(self):
        self.assertIn(7, self.trace)
        self.assertNotIn(8, self.trace)


if __name__ == "__main__":
    unittest.main()

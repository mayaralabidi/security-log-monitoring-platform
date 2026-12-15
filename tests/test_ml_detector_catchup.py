import unittest
from datetime import timedelta
from unittest import mock

from ml import features as F
from ml.detector import Detector
from test_ml_detector import BASE, BUNDLE, line


class CatchUpTests(unittest.TestCase):
    def test_long_gap_does_not_scan_empty_windows(self):
        d = Detector(BUNDLE)
        for t in range(10, 60):
            d.feed(line(t, action="login", status=401))
        d.tick()
        for t in range(3600, 3620):  # one hour later
            d.feed(line(t, ip="B"))
        with mock.patch.object(F, "featurize", wraps=F.featurize) as spy:
            d.tick()
        self.assertLess(spy.call_count, 30)

    def test_first_tick_after_a_backlog_covers_every_window(self):
        d = Detector(BUNDLE)
        for t in range(0, 120):
            d.feed(line(t, action="login", status=401))
        ends = sorted(a["window_end"] for a in d.tick())
        self.assertEqual(ends[0], BASE + timedelta(seconds=30))
        self.assertEqual(ends[-1], BASE + timedelta(seconds=110))
        self.assertEqual(len(ends), 9)


if __name__ == "__main__":
    unittest.main()

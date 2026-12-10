import unittest
from datetime import datetime, timedelta, timezone

from ml.episodes import group

T0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)


def doc(ip, t, score=0.8, status="new"):
    end = T0 + timedelta(seconds=t)
    return {"ip": ip, "window_end": end, "window_start": end - timedelta(seconds=60), "score": score,
            "threshold": 0.7656, "features": {"failed_logins": int(score * 50)}, "top_features": [],
            "status": status, "model_version": "v", "detected_at": end + timedelta(seconds=3)}


class EpisodeTests(unittest.TestCase):
    def test_consecutive_windows_make_one_episode(self):
        eps = group([doc("A", t) for t in (30, 0, 20, 10)])  # unsorted on purpose
        self.assertEqual(len(eps), 1)
        self.assertEqual(eps[0]["windows"], 4)
        self.assertEqual(eps[0]["first_window_end"], T0)
        self.assertEqual(eps[0]["last_window_end"], T0 + timedelta(seconds=30))

    def test_gap_over_300s_splits_newest_first(self):
        eps = group([doc("A", 0), doc("A", 10), doc("A", 311), doc("A", 321)])
        self.assertEqual(len(eps), 2)
        self.assertEqual(eps[0]["first_window_end"], T0 + timedelta(seconds=311))

    def test_gap_of_exactly_300s_does_not_split(self):
        self.assertEqual(len(group([doc("A", 0), doc("A", 300)])), 1)

    def test_ips_never_mix(self):
        eps = group([doc("A", 0), doc("B", 5), doc("A", 10)])
        self.assertEqual(sorted((e["ip"], e["windows"]) for e in eps), [("A", 2), ("B", 1)])

    def test_status_and_peak(self):
        done = [doc("A", 0, 0.78, "reviewed"), doc("A", 10, 0.90, "reviewed")]
        e = group(done)[0]
        self.assertEqual(e["status"], "reviewed")
        self.assertEqual(e["max_score"], 0.90)
        self.assertEqual(e["features"]["failed_logins"], 45)
        self.assertEqual(group(done + [doc("A", 20, 0.8, "new")])[0]["status"], "new")


if __name__ == "__main__":
    unittest.main()

import unittest
from datetime import datetime, timedelta, timezone

from ml import features as F

BASE = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)


def raw(t, ip="10.0.0.1", user="alice", action="web_request", status=200, path="/", label="normal"):
    ts = (BASE + timedelta(seconds=t)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return {"timestamp": ts, "source_ip": ip, "user": user, "action": action,
            "outcome": "success" if status < 400 else "failure", "status_code": status,
            "method": "GET", "path": path, "user_agent": "x", "attack_type": label}


def ev(t, **kw):
    return F.parse(raw(t, **kw))


class Guard(dict):
    """A raw event that fails the test if the code reads anything outside ALLOWED_FIELDS."""
    def __getitem__(self, k):
        if k not in F.ALLOWED_FIELDS:
            raise AssertionError(f"read forbidden field {k!r}")
        return super().__getitem__(k)

    def get(self, *a, **k):
        raise AssertionError("get() not allowed")

    def items(self):
        raise AssertionError("items() not allowed")

    def keys(self):
        raise AssertionError("keys() not allowed")

    def values(self):
        raise AssertionError("values() not allowed")

    def __iter__(self):
        raise AssertionError("iteration not allowed")


class LeakageTests(unittest.TestCase):
    def test_whitelist_has_no_label_or_derived_field(self):
        banned = {"attack_type", "log.level", "event.original", "outcome", "user_agent"}
        self.assertFalse(set(F.ALLOWED_FIELDS) & banned)

    def test_parse_keeps_only_whitelist(self):
        self.assertEqual(set(ev(0)), set(F.ALLOWED_FIELDS))

    def test_parse_never_reads_other_fields(self):
        self.assertIsNotNone(F.parse(Guard(raw(0, label="brute_force"))))

    def test_label_does_not_change_features(self):
        end = BASE + timedelta(seconds=60)
        a = [ev(5 * i + 1, label="normal") for i in range(10)]
        b = [ev(5 * i + 1, label="brute_force") for i in range(10)]
        self.assertEqual(F.featurize(a, end), F.featurize(b, end))


class ParseTests(unittest.TestCase):
    def test_bad_input_returns_none(self):
        good = raw(0)
        no_ts = {k: v for k, v in good.items() if k != "timestamp"}
        bad_status = dict(good, status_code="abc")
        bad_ts = dict(good, timestamp="yesterday")
        for bad in ['{"timestamp": "2026-12-10T12:00:00.000Z", "source_ip": "1.1', "[]", "null", b"\xff",
                    no_ts, bad_status, bad_ts]:
            self.assertIsNone(F.parse(bad), bad)


class FeatureTests(unittest.TestCase):
    END = BASE + timedelta(seconds=60)

    def test_keys_match_FEATURES(self):
        f = F.featurize([ev(t) for t in range(10, 20)], self.END)
        self.assertEqual(tuple(f), F.FEATURES)

    def test_brute_force_window(self):
        evs = [ev(t, user="admin", action="login", status=401, path="/login") for t in range(10, 60)]
        f = F.featurize(evs, self.END)
        self.assertEqual(f["failed_logins"], 50)
        self.assertEqual(f["distinct_users"], 1)
        self.assertEqual(f["ratio_4xx"], 1.0)
        self.assertEqual(f["ratio_5xx"], 0.0)
        self.assertEqual(f["distinct_paths"], 1)
        self.assertAlmostEqual(f["request_rate"], 50 / 60)

    def test_normal_window(self):
        evs = []
        for i, t in enumerate(range(5, 55, 5)):
            if i == 3:
                evs.append(ev(t, action="login", status=401, path="/login"))
            else:
                evs.append(ev(t, path="/" if i % 2 == 0 else "/reports"))
        f = F.featurize(evs, self.END)
        self.assertEqual(f["failed_logins"], 1)
        self.assertAlmostEqual(f["ratio_4xx"], 0.1)
        self.assertEqual(f["distinct_paths"], 3)

    def test_min_events(self):
        self.assertIsNone(F.featurize([ev(t) for t in (10, 20, 30, 40)], self.END))
        self.assertIsNotNone(F.featurize([ev(t) for t in (10, 20, 30, 40, 50)], self.END))

    def test_window_bounds(self):
        # t=0 is the open start (excluded), t=60 the closed end (included), t=61 is outside
        evs = [ev(t) for t in (0, 10, 20, 30, 40, 60, 61)]
        f = F.featurize(evs, self.END)
        self.assertEqual(round(f["request_rate"] * 60), 5)

    def test_iter_windows_grid(self):
        evs = [ev(t, ip="A") for t in range(0, 40, 2)] + [ev(t, ip="B") for t in (0, 5)]
        out = list(F.iter_windows(evs))
        self.assertTrue(out)
        self.assertEqual({ip for ip, _, _ in out}, {"A"})  # B never reaches MIN_EVENTS
        self.assertTrue(all(w.timestamp() % 10 == 0 for _, w, _ in out))


if __name__ == "__main__":
    unittest.main()

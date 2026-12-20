import math
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from ml import features as F1
from ml import features2 as F2

BASE = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
FORBIDDEN = ("attack_type", "log.level", "event.original", "label")


def raw(t, ip="10.0.0.1", user="alice", action="web_request", status=200, path="/", label="normal"):
    ts = (BASE + timedelta(seconds=t)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return {"timestamp": ts, "source_ip": ip, "user": user, "action": action,
            "outcome": "success" if status < 400 else "failure", "status_code": status,
            "method": "GET", "path": path, "user_agent": "x", "attack_type": label}


def ev(t, **kw):
    return F2.parse(raw(t, **kw))


class Guard(dict):
    """A raw event that fails the test if the code reads anything outside the whitelist."""
    def __getitem__(self, k):
        if k not in F1.ALLOWED_FIELDS:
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


def window(events, t_end):
    return F2.featurize(events, BASE + timedelta(seconds=t_end))


class LeakageGuard(unittest.TestCase):
    def test_parse_reads_only_whitelisted_fields(self):
        e = F2.parse(Guard(raw(0, label="sqli", path="/search?q=%27%20OR%201%3D1--")))
        self.assertIsNotNone(e)

    def test_parse_drops_labels_and_unused_fields(self):
        e = ev(0, label="sqli")
        for k in ("attack_type", "user_agent", "outcome", "method"):
            self.assertNotIn(k, e)

    def test_label_does_not_change_the_features(self):
        a = [ev(i, label="normal", path="/search?q=%27x", status=200 + 204 * (i % 2)) for i in range(8)]
        b = [ev(i, label="sqli", path="/search?q=%27x", status=200 + 204 * (i % 2)) for i in range(8)]
        self.assertEqual(window(a, 10), window(b, 10))

    def test_feature_names_never_mention_labels(self):
        for name in F2.FEATURES:
            for bad in FORBIDDEN:
                self.assertNotIn(bad, name)

    def test_v2_columns_start_with_the_v1_columns(self):
        evs = [ev(i, status=401 if i % 2 else 200, action="login", user=f"u{i % 3}", path=f"/p{i}") for i in range(8)]
        v2, v1 = window(evs, 10), F1.featurize(evs, BASE + timedelta(seconds=10))
        self.assertEqual(F2.vector(v2)[:len(F1.FEATURES)], F1.vector(v1))
        self.assertEqual(len(F2.vector(v2)), len(F2.FEATURES))


class Features(unittest.TestCase):
    def test_under_min_events_returns_none(self):
        self.assertIsNone(window([ev(i) for i in range(F1.MIN_EVENTS - 1)], 10))

    def test_smoothing_damps_a_sparse_window(self):
        evs = [ev(i, status=404 if i == 2 else 200) for i in range(5)]
        f = window(evs, 10)
        self.assertAlmostEqual(f["ratio_4xx"], 0.2)
        self.assertAlmostEqual(f["ratio_4xx_s"], (1 + 5 * 0.03) / 10)
        self.assertLess(f["ratio_4xx_s"], f["ratio_4xx"])

    def test_special_character_ratio_separates_payload_from_benign(self):
        benign = ev(0, path="/api/items?page=3&sort=price")
        name = ev(0, path="/search?q=O%27Brien%20contract")
        xss = ev(0, path="/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E")
        self.assertEqual(benign["special"], 0.0)
        self.assertLess(name["special"], 0.05)
        self.assertGreater(xss["special"], 0.1)

    def test_decoded_length_and_encoding_ratio(self):
        p = "/download?file=..%252f..%252fetc"
        e = ev(0, path=p)
        self.assertEqual(e["plen"], len(unquote(p)))
        self.assertGreater(e["pct"], 0)
        self.assertGreater(e["special"], 0)  # the second encoding layer leaves a '%'
        self.assertEqual(ev(0, path="/")["pct"], 0.0)

    def test_peak_rate_tells_a_burst_from_a_spread(self):
        burst = window([ev(i) for i in range(5)], 50)
        spread = window([ev(12 * i) for i in range(5)], 50)
        self.assertEqual(burst["n_events"], spread["n_events"])
        self.assertAlmostEqual(burst["peak_rate"], 0.5)
        self.assertAlmostEqual(spread["peak_rate"], 0.1)
        self.assertEqual(burst["request_rate"], spread["request_rate"])  # the v1 feature cannot tell them apart

    def test_users_per_failed_login(self):
        many = window([ev(i, action="login", status=401, user=f"u{i}") for i in range(6)], 10)
        one = window([ev(i, action="login", status=401, user="u0") for i in range(6)], 10)
        none = window([ev(i) for i in range(6)], 10)
        self.assertAlmostEqual(many["users_per_failed"], 1.0)
        self.assertAlmostEqual(one["users_per_failed"], 1 / 6)
        self.assertEqual(none["users_per_failed"], 0.0)

    def test_path_entropy(self):
        same = window([ev(i, path="/a") for i in range(5)], 10)
        diff = window([ev(i, path=f"/a{i}") for i in range(5)], 10)
        self.assertAlmostEqual(same["path_entropy"], 0.0)
        self.assertAlmostEqual(diff["path_entropy"], math.log2(5))

    def test_distinct_404_paths(self):
        f = window([ev(i, status=404, path=f"/x{i % 3}") for i in range(6)], 10)
        self.assertEqual(f["distinct_404_paths"], 3)

    def test_iter_windows_emits_windows_on_the_grid(self):
        evs = [ev(i * 2) for i in range(20)]
        rows = list(F2.iter_windows(evs))
        self.assertTrue(rows)
        for ip, end, f in rows:
            self.assertEqual(ip, "10.0.0.1")
            self.assertEqual(int(end.timestamp()) % 10, 0)
            self.assertEqual(set(f), set(F2.FEATURES))


if __name__ == "__main__":
    unittest.main()

"""Alert rules: validation, live evaluation (used by the worker) and history replay (used by the rule test).

No Flask in this module. Rules look at behaviour (counts, patterns, silence), never at the simulator's attack_type label.
"""
import ipaddress
import logging
import re
from datetime import datetime, timedelta, timezone

INDEX = "logs-security-*"
KINDS = ("threshold", "regex", "silence")
WINDOWS = (5, 15, 60, 1440)
SEVERITIES = ("low", "medium", "high", "critical")
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
OUTCOMES = ("success", "failure", "unknown")
SERVICES = ("auth", "webapp")
GROUPS = ("none", "source.ip", "user.name")
FIELDS = {"name", "description", "kind", "filters", "pattern", "group_by", "threshold",
          "window_minutes", "severity", "cooldown_minutes", "active", "block_ip"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/()'-]{2,79}$")
TOKEN_RE = re.compile(r"^[a-z_]{1,32}$")
ID_RE = re.compile(r"^[0-9a-f]{24}$")


def _int(d, key, default, lo, hi):
    v = d.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError(f"'{key}' must be a whole number from {lo} to {hi}.")
    return v


def clean_rule(d):
    """Validate a rule against allowlists. Returns the cleaned rule or raises ValueError."""
    if not isinstance(d, dict):
        raise ValueError("Expected a JSON object.")
    extra = set(d) - FIELDS
    if extra:
        raise ValueError("Unknown field: " + ", ".join(sorted(map(str, extra))) + ".")
    name = d.get("name")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name.strip()):
        raise ValueError("Name: 3 to 80 characters (letters, digits, spaces and . _ : / ( ) ' -).")
    desc = d.get("description", "")
    if not isinstance(desc, str) or len(desc) > 300:
        raise ValueError("Description: text of 300 characters at most.")
    kind = d.get("kind")
    if kind not in KINDS:
        raise ValueError("'kind' must be threshold, regex or silence.")

    raw = d.get("filters") or {}
    if not isinstance(raw, dict) or set(raw) - {"action", "outcome", "level", "service"}:
        raise ValueError("'filters' accepts only action, outcome, level and service.")
    flt = {}
    for k, v in raw.items():
        if v in (None, ""):
            continue
        if not isinstance(v, str):
            raise ValueError(f"filter '{k}' must be text.")
        if k == "action" and not TOKEN_RE.fullmatch(v):
            raise ValueError("filter 'action': lowercase letters and '_' only.")
        if k == "outcome" and v not in OUTCOMES:
            raise ValueError("filter 'outcome' must be success, failure or unknown.")
        if k == "level":
            v = v.upper()
            if v not in LEVELS:
                raise ValueError("filter 'level' must be one of: " + ", ".join(LEVELS) + ".")
        if k == "service":
            v = v.lower()
            if v not in SERVICES:
                raise ValueError("filter 'service' must be auth or webapp.")
        flt[k] = v

    pattern = d.get("pattern", "")
    if kind == "regex":
        if not isinstance(pattern, str) or not 1 <= len(pattern) <= 100 or "\x00" in pattern:
            raise ValueError("'pattern': 1 to 100 characters.")
    else:
        pattern = ""
    group = d.get("group_by", "none")
    if group not in GROUPS:
        raise ValueError("'group_by' must be none, source.ip or user.name.")
    if kind == "silence":
        group = "none"
    threshold = 1 if kind == "silence" else _int(d, "threshold", 1 if kind == "regex" else None, 1, 100000)
    window = d.get("window_minutes")
    if isinstance(window, bool) or window not in WINDOWS:
        raise ValueError("'window_minutes' must be 5, 15, 60 or 1440.")
    severity = d.get("severity")
    if severity not in SEVERITIES:
        raise ValueError("'severity' must be low, medium, high or critical.")
    cooldown = _int(d, "cooldown_minutes", 30, 1, 1440)
    active, block_ip = d.get("active", False), d.get("block_ip", False)
    if not isinstance(active, bool) or not isinstance(block_ip, bool):
        raise ValueError("'active' and 'block_ip' must be true or false.")
    if block_ip and group != "source.ip":
        raise ValueError("'block_ip' needs group_by source.ip.")
    return {"name": name.strip(), "description": desc.strip(), "kind": kind, "filters": flt, "pattern": pattern,
            "group_by": group, "threshold": threshold, "window_minutes": window, "severity": severity,
            "cooldown_minutes": cooldown, "active": active, "block_ip": block_ip}


def _iso(dt):
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def base_filters(rule, start, end):
    f = [{"range": {"@timestamp": {"gte": start, "lt": end}}}]
    flt = rule.get("filters") or {}
    for key, field in (("action", "event.action"), ("outcome", "event.outcome"),
                       ("level", "log.level"), ("service", "service.name")):
        if flt.get(key):
            f.append({"term": {field: flt[key]}})
    if rule["kind"] == "regex":
        f.append({"regexp": {"event.original": {"value": f".*({rule['pattern']}).*",
                                                "case_insensitive": True, "max_determinized_states": 10000}}})
    return {"bool": {"filter": f}}


def evaluate_live(es, rule):
    """What the rule finds in its last window: a list of {key, count}."""
    q = base_filters(rule, f"now-{rule['window_minutes']}m", "now")
    if rule["kind"] == "silence":
        n = es.count(index=INDEX, query=q)["count"]
        return [{"key": "all", "count": 0}] if n == 0 else []
    if rule["group_by"] == "none":
        n = es.count(index=INDEX, query=q)["count"]
        return [{"key": "all", "count": n}] if n >= rule["threshold"] else []
    r = es.search(index=INDEX, query=q, size=0, aggs={"g": {"terms": {
        "field": rule["group_by"], "size": 100, "min_doc_count": rule["threshold"]}}})
    return [{"key": str(b["key"]), "count": b["doc_count"]} for b in r["aggregations"]["g"]["buckets"]]


BLOCK_MINUTES = (60, 240, 1440)
_log = logging.getLogger("alerting")


def block_problem(ip):
    """None when the address can be blocked, else a message."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "Not a valid IP address."
    if a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local:
        return "This address cannot be blocked."
    return None


def record_block(col, ip, reason, source, by, minutes=60):
    """Record a block unless the address is already blocked. True when a new block was recorded."""
    if block_problem(ip):
        return False
    ip = str(ipaddress.ip_address(ip))
    now = datetime.now(timezone.utc)
    if col.find_one({"ip": ip, "released_at": None, "expires_at": {"$gt": now}}):
        return False
    col.insert_one({"ip": ip, "reason": reason[:100], "source": source, "blocked_by": by,
                    "created_at": now, "expires_at": now + timedelta(minutes=minutes),
                    "released_at": None, "released_by": None})
    return True


def fire(rds, alerts_col, rule, hit, blocked_col=None):
    """Raise an alert unless the cooldown for this rule and key is still running."""
    if not rds.set(f"alertcool:{rule['_id']}:{hit['key']}", "1", nx=True, ex=int(rule["cooldown_minutes"]) * 60):
        return False
    alerts_col.insert_one({
        "rule_id": str(rule["_id"]), "rule_name": rule["name"], "severity": rule["severity"],
        "key": hit["key"], "group_by": rule["group_by"], "count": hit["count"],
        "window_minutes": rule["window_minutes"], "status": "open", "block_ip": bool(rule.get("block_ip")),
        "raised_at": datetime.now(timezone.utc), "comments": []})
    if blocked_col is not None and rule.get("block_ip") and rule.get("group_by") == "source.ip":
        try:
            record_block(blocked_col, hit["key"], "Rule: " + rule["name"], "rule", "alert worker")
        except Exception:
            _log.exception("could not record the block for %s", hit["key"])
    return True


def run_once(es, rds, rules_col, alerts_col, blocked_col, log):
    fired = 0
    for rule in rules_col.find({"active": True}):
        rule["_id"] = str(rule["_id"])
        try:
            for hit in evaluate_live(es, rule):
                if fire(rds, alerts_col, rule, hit, blocked_col):
                    fired += 1
        except Exception:
            log.exception("rule %r failed", rule.get("name"))
    return fired


def _fires(times_ms, cooldown_min):
    out, last = [], None
    for t in sorted(times_ms):
        if last is None or t - last >= cooldown_min * 60_000:
            out.append(t)
            last = t
    return out


def simulate(es, rule, hours):
    """Replay a rule on the last `hours` hours, one fixed window at a time, with its cooldown.

    Approximate: windows are aligned to the clock, not sliding.
    """
    now = datetime.now(timezone.utc)
    start, end = _iso(now - timedelta(hours=hours)), _iso(now)
    q = base_filters(rule, start, end)
    w, cd = rule["window_minutes"], rule["cooldown_minutes"]
    hist = {"field": "@timestamp", "fixed_interval": f"{w}m"}
    if rule["kind"] == "silence":
        hist.update(min_doc_count=0, extended_bounds={"min": start, "max": end})
        r = es.search(index=INDEX, query=q, size=0, aggs={"h": {"date_histogram": hist}})
        empty = [b["key"] for b in r["aggregations"]["h"]["buckets"] if b["doc_count"] == 0]
        return {"hours": hours, "fired": len(_fires(empty, cd)), "details": [], "approximate": True}
    hist["min_doc_count"] = rule["threshold"]
    if rule["group_by"] == "none":
        r = es.search(index=INDEX, query=q, size=0, aggs={"h": {"date_histogram": hist}})
        groups = [("all", r["aggregations"]["h"]["buckets"])]
    else:
        r = es.search(index=INDEX, query=q, size=0, aggs={"g": {
            "terms": {"field": rule["group_by"], "size": 20}, "aggs": {"h": {"date_histogram": hist}}}})
        groups = [(str(b["key"]), b["h"]["buckets"]) for b in r["aggregations"]["g"]["buckets"]]
    details, total = [], 0
    for key, bks in groups:
        fires = _fires([b["key"] for b in bks], cd)
        if fires:
            total += len(fires)
            details.append({"key": key, "fired": len(fires), "peak": max(b["doc_count"] for b in bks)})
    details.sort(key=lambda x: -x["peak"])
    return {"hours": hours, "fired": total, "details": details[:10], "approximate": True}

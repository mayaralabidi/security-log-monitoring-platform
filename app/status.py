"""Ingestion status: shared/meta/<id>.json (expected) vs Elasticsearch (actual)."""
import json
import os
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ES_URL = os.getenv("ES_URL", "http://elasticsearch:9200").rstrip("/")
META = Path(os.getenv("SHARED_DIR", "/shared")) / "meta"
STALL_SECONDS = int(os.getenv("STALL_SECONDS", "60"))
STARTUP_SECONDS = int(os.getenv("STARTUP_SECONDS", "180"))

# upload_id -> (last_total, time of last change). In memory: fine for one worker.
_progress = {}


def _query(uid):
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"minimum_should_match": 1, "should": [
            {"term": {"upload_id": uid}},
            {"term": {"upload_id.keyword": uid}},
        ]}},
    }


def _hits(resp):
    return resp.get("hits", {}).get("total", {}).get("value", 0) if "error" not in resp else 0


def es_counts(ids):
    """{upload_id: (indexed, rejected)} using a single _msearch call."""
    lines = []
    for uid in ids:
        q = json.dumps(_query(uid))
        lines += [json.dumps({"index": "logs-security-*", "ignore_unavailable": True}), q,
                  json.dumps({"index": "logs-errors*", "ignore_unavailable": True}), q]
    req = urllib.request.Request(
        f"{ES_URL}/_msearch", data=("\n".join(lines) + "\n").encode(),
        headers={"Content-Type": "application/x-ndjson"})
    with urllib.request.urlopen(req, timeout=5) as r:
        responses = json.load(r)["responses"]
    return {uid: (_hits(responses[2 * i]), _hits(responses[2 * i + 1]))
            for i, uid in enumerate(ids)}


def load_metas(limit=20):
    metas = []
    for p in META.glob("*.json"):
        try:
            metas.append(json.loads(p.read_text()))
        except (OSError, ValueError):
            continue
    metas.sort(key=lambda m: m.get("confirmed_at", ""), reverse=True)
    return metas[:limit]


def _state(meta, indexed, rejected, now):
    uid, expected = meta["upload_id"], meta["expected_events"]
    total = indexed + rejected
    confirmed = datetime.fromisoformat(meta["confirmed_at"]).timestamp()

    last_total, last_change = _progress.get(uid, (None, confirmed))
    if total != last_total:
        last_total, last_change = total, now if last_total is not None else last_change
        if total > 0:
            last_change = now
    _progress[uid] = (last_total, last_change)

    if total >= expected:
        return "done"
    if total == 0:
        return "failed" if now - confirmed > STARTUP_SECONDS else "uploaded"
    return "failed" if now - last_change > STALL_SECONDS else "processing"


def statuses(limit=20):
    metas = load_metas(limit)
    now = time.time()
    try:
        counts = es_counts([m["upload_id"] for m in metas]) if metas else {}
        ok = True
    except Exception:
        counts, ok = {}, False

    out = []
    for m in metas:
        expected = m["expected_events"]
        row = {"upload_id": m["upload_id"], "filename": m["filename"], "ext": m["ext"],
               "expected": expected, "confirmed_at": m["confirmed_at"]}
        if ok:
            indexed, rejected = counts[m["upload_id"]]
            total = indexed + rejected
            row.update(indexed=indexed, rejected=rejected,
                       percent=min(100, round(total * 100 / expected)) if expected else 0,
                       state=_state(m, indexed, rejected, now))
        else:
            row.update(indexed=None, rejected=None, percent=0, state="unknown")
        out.append(row)
    return out


def status_for(upload_id):
    meta_file = META / f"{upload_id}.json"
    if not meta_file.exists():
        return None
    return next((s for s in statuses(limit=1000) if s["upload_id"] == upload_id), None)

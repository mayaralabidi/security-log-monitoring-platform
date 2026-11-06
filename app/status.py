"""Ingestion status: upload records (MongoDB) vs. event counts (Elasticsearch)."""
import json
import os
import re
import time
import urllib.request

from db import uploads

ES_URL = os.getenv("ES_URL", "http://elasticsearch:9200").rstrip("/")
STALL_SECONDS = int(os.getenv("STALL_SECONDS", "60"))
STARTUP_SECONDS = int(os.getenv("STARTUP_SECONDS", "180"))
MAX_SCAN = 500   # uploads examined when filtering by state

SORTS = {"date": "confirmed_at", "name": "filename", "expected": "expected_events", "size": "size"}
EXTS = {"csv", "json", "txt"}
STATES = {"uploaded", "processing", "done", "failed", "unknown"}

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


def _state(meta, indexed, rejected, now):
    uid, expected = meta["upload_id"], meta["expected_events"]
    total = indexed + rejected
    confirmed = meta["confirmed_at"].timestamp()

    last_total, last_change = _progress.get(uid, (None, confirmed))
    if total != last_total:
        last_total = total
        if total > 0:
            last_change = now
    _progress[uid] = (last_total, last_change)

    if total >= expected:
        return "done"
    if total == 0:
        return "failed" if now - confirmed > STARTUP_SECONDS else "uploaded"
    return "failed" if now - last_change > STALL_SECONDS else "processing"


def _freeze(uid, indexed, rejected):
    """Store the final counts so a finished upload is never re-counted."""
    try:
        uploads().update_one({"upload_id": uid}, {"$set": {"final": {
            "indexed": indexed, "rejected": rejected, "state": "done"}}})
    except Exception:
        pass


def _rows(metas):
    """Attach live counts and state. One _msearch for the unfinished uploads."""
    now = time.time()
    pending = [m["upload_id"] for m in metas if not m.get("final")]
    try:
        counts = es_counts(pending) if pending else {}
        ok = True
    except Exception:
        counts, ok = {}, False

    rows = []
    for m in metas:
        uid, expected = m["upload_id"], m["expected_events"]
        if m.get("final"):
            indexed, rejected, state = m["final"]["indexed"], m["final"]["rejected"], "done"
        elif ok:
            indexed, rejected = counts[uid]
            state = _state(m, indexed, rejected, now)
            if state == "done":
                _freeze(uid, indexed, rejected)
        else:
            indexed = rejected = None
            state = "unknown"
        total = (indexed or 0) + (rejected or 0)
        rows.append({
            "upload_id": uid, "filename": m["filename"], "ext": m["ext"],
            "size": m.get("size"), "expected": expected,
            "confirmed_at": m["confirmed_at"].isoformat(),
            "indexed": indexed, "rejected": rejected, "state": state,
            "percent": min(100, round(total * 100 / expected)) if expected and indexed is not None else 0,
        })
    return rows


def list_uploads(q="", ext="", state="", sort="date", order="desc", page=1, per_page=10):
    col = uploads()
    flt = {}
    if q:
        flt["filename"] = {"$regex": re.escape(q), "$options": "i"}
    if ext in EXTS:
        flt["ext"] = ext
    spec = [(SORTS.get(sort, "confirmed_at"), 1 if order == "asc" else -1), ("upload_id", 1)]
    page, per_page = max(1, page), min(max(1, per_page), 50)

    if state in STATES:
        # State is only known after counting in Elasticsearch, so count then filter.
        metas = list(col.find(flt, {"_id": 0}).sort(spec).limit(MAX_SCAN))
        matching = [r for r in _rows(metas) if r["state"] == state]
        total = len(matching)
        rows = matching[(page - 1) * per_page: page * per_page]
    else:
        total = col.count_documents(flt)
        metas = list(col.find(flt, {"_id": 0}).sort(spec)
                     .skip((page - 1) * per_page).limit(per_page))
        rows = _rows(metas)

    return {"uploads": rows, "total": total, "page": page,
            "pages": max(1, -(-total // per_page)), "per_page": per_page}


def status_for(upload_id):
    doc = uploads().find_one({"upload_id": upload_id}, {"_id": 0})
    return _rows([doc])[0] if doc else None

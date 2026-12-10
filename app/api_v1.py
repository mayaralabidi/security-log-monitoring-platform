"""REST API v1 (read-only): /logs, /logs/<id>, /files, /stats."""
import csv
import difflib
import functools
import hashlib
import io
import ipaddress
import math
import os
import re
import time
from datetime import datetime, timezone

import redis
from elasticsearch import ApiError, Elasticsearch, TransportError
from flask import Blueprint, Response, current_app, g, jsonify, request
from pymongo.errors import PyMongoError

import streaming
from db import searches, uploads
from status import list_uploads

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

INDEX = "logs-security-*"
LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
SERVICES = ["auth", "webapp"]
SORTS = {"time": "@timestamp", "level": "log.level", "service": "service.name"}
ID_RE = re.compile(r"^[A-Za-z0-9_-]{10,40}$")
MAX_PER_PAGE = 100
MAX_WINDOW = 10000  # ES default max_result_window
_es = None


_redis = None
CACHE_MAX_BYTES = 1_000_000


def rds():
    global _redis
    if _redis is None:
        _redis = redis.Redis.from_url(os.environ["REDIS_URL"], socket_connect_timeout=1, socket_timeout=1)
    return _redis


def bump_cache():
    """New data arrived: every cached result of the previous version is now unreachable."""
    try:
        rds().incr("cache:ver")
    except Exception:
        pass


RATE_LIMIT = int(os.getenv("RATE_LIMIT_PER_MIN", "120"))


@bp.before_request
def rate_limit():
    """Fixed one-minute window per client IP, counted in Redis. Redis down: let the request through."""
    if request.endpoint == "api_v1.deps_health":
        return None
    try:
        key = f"rate:{request.remote_addr}:{int(time.time() // 60)}"
        pipe = rds().pipeline()
        pipe.incr(key)
        pipe.expire(key, 70)
        count = pipe.execute()[0]
    except Exception:
        return None
    g.rate_remaining = max(0, RATE_LIMIT - count)
    if count > RATE_LIMIT:
        resp = jsonify(error="Too many requests. Try again shortly.")
        resp.status_code = 429
        resp.headers["Retry-After"] = str(60 - int(time.time()) % 60)
        return resp
    return None


@bp.after_request
def rate_headers(resp):
    resp.headers["X-RateLimit-Limit"] = str(RATE_LIMIT)
    if hasattr(g, "rate_remaining"):
        resp.headers["X-RateLimit-Remaining"] = str(g.rate_remaining)
    return resp


def cached(ttl):
    """Cache the JSON answer of a GET route in Redis. A Redis failure never breaks the request."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            key = None
            try:
                ver = (rds().get("cache:ver") or b"0").decode()
                raw = request.path + "?" + "&".join(f"{k}={v}" for k, v in sorted(request.args.items(multi=True)))
                key = f"cache:{ver}:" + hashlib.sha256(raw.encode()).hexdigest()
                hit = rds().get(key)
                if hit is not None:
                    return Response(hit, mimetype="application/json", headers={"X-Cache": "HIT"})
            except Exception:
                key = None  # Redis unavailable: answer from Elasticsearch
            resp = current_app.make_response(fn(*a, **kw))
            if key and resp.status_code == 200 and len(resp.get_data()) <= CACHE_MAX_BYTES:
                try:
                    rds().setex(key, ttl, resp.get_data())
                except Exception:
                    pass
            resp.headers["X-Cache"] = "MISS"
            return resp
        return wrapper
    return deco


class BadParam(Exception):
    pass


def es():
    global _es
    if _es is None:
        _es = Elasticsearch(os.getenv("ES_URL", "http://elasticsearch:9200"), request_timeout=10)
    return _es


def err(message, status):
    return jsonify(error=message), status


@bp.errorhandler(BadParam)
def _bad(e):
    return err(str(e), 400)


@bp.errorhandler(TransportError)
@bp.errorhandler(ApiError)
def _es_down(e):
    current_app.logger.error("Elasticsearch error: %s", e)
    return err("The search service is unavailable.", 503)


@bp.errorhandler(PyMongoError)
def _mongo_down(e):
    current_app.logger.error("MongoDB error: %s", e)
    return err("The metadata database is unavailable.", 503)


def num(name, default, lo=1, hi=None):
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        v = int(raw)
    except ValueError:
        raise BadParam(f"'{name}' must be an integer.")
    if v < lo:
        raise BadParam(f"'{name}' must be at least {lo}.")
    return min(v, hi) if hi else v


def date_arg(name):
    raw = request.args.get(name, "").strip()
    if not raw:
        return None
    try:
        d = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        raise BadParam(f"'{name}' must be an ISO date, e.g. 2026-11-04 or 2026-11-04T12:00:00Z.")
    if len(raw) == 10:
        return raw
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.isoformat()


MAX_TOKENS = 10


def tokens(q):
    """Split the keyword box into (text, is_phrase). Quoted phrases stay exact."""
    out = []
    for m in re.finditer(r'"([^"]+)"|(\S+)', q):
        if len(out) >= MAX_TOKENS:
            break
        text = m.group(1) if m.group(1) is not None else m.group(2).strip('"')
        if text:
            out.append((text, m.group(1) is not None))
    return out


def fuzzy_word(w):
    """Only plain words of 4+ letters tolerate typos. IPs, ids and short words stay exact."""
    return w.isalpha() and len(w) >= 4


def closest(w):
    """Known level or service closest to a (possibly mistyped) word, or None."""
    lv = difflib.get_close_matches(w.upper(), LEVELS, n=1, cutoff=0.75)
    if lv:
        return ("level", lv[0])
    sv = difflib.get_close_matches(w.lower(), SERVICES, n=1, cutoff=0.75)
    if sv:
        return ("service", sv[0])
    return None


def text_clauses(q, live=False):
    clauses = []
    toks = tokens(q)
    for i, (text, phrase) in enumerate(toks):
        if phrase:
            clauses.append({"match_phrase": {"message": text}})
            continue
        should = []
        if live and i == len(toks) - 1 and len(text) >= 2:
            # the word still being typed also matches as a prefix
            should.append({"match_phrase_prefix": {"message": {"query": text, "max_expansions": 20}}})
            lv = [x for x in LEVELS if x.startswith(text.upper())]
            sv = [x for x in SERVICES if x.startswith(text.lower())]
            if lv:
                should.append({"terms": {"log.level": lv}})
            if sv:
                should.append({"terms": {"service.name": sv}})
        if fuzzy_word(text):
            should.append({"match": {"message": {
                "query": text, "fuzziness": "AUTO", "prefix_length": 1, "max_expansions": 20}}})
            hit = closest(text)
            if hit:
                should.append({"term": {"log.level" if hit[0] == "level" else "service.name": hit[1]}})
        else:
            should.append({"match": {"message": {"query": text, "operator": "and"}}})
            try:
                ipaddress.ip_network(text, strict=False)
                should.append({"term": {"source.ip": text}})
            except ValueError:
                pass
        clauses.append({"bool": {"should": should, "minimum_should_match": 1}})
    return clauses


def did_you_mean(q, suggest):
    """Corrected keyword string, or None when nothing looks mistyped."""
    sugg = {}
    for entry in (suggest or {}).get("s", []):
        if entry.get("options"):
            sugg[entry["text"]] = entry["options"][0]["text"]
    out, changed = [], False
    for text, phrase in tokens(q):
        if phrase:
            out.append('"' + text + '"')
            continue
        new = text
        if fuzzy_word(text) and text.upper() not in LEVELS and text.lower() not in SERVICES:
            hit = closest(text)
            if hit:
                new = hit[1].lower() if hit[0] == "level" else hit[1]
            elif text.lower() in sugg:
                new = sugg[text.lower()]
        changed = changed or new != text
        out.append(new)
    return " ".join(out) if changed else None


def build_query():
    q = request.args.get("q", "").strip()
    if len(q) > 200:
        raise BadParam("'q' is limited to 200 characters.")
    must, filt = [], []
    if q:
        must.extend(text_clauses(q, request.args.get("live") == "1"))
    level = request.args.get("level", "").upper()
    if level:
        if level not in LEVELS:
            raise BadParam(f"'level' must be one of: {', '.join(LEVELS)}.")
        filt.append({"term": {"log.level": level}})
    service = request.args.get("service", "").lower()
    if service:
        if service not in SERVICES:
            raise BadParam(f"'service' must be one of: {', '.join(SERVICES)}.")
        filt.append({"term": {"service.name": service}})
    rng = {}
    start, end = date_arg("from"), date_arg("to")
    if start:
        rng["gte"] = start
    if end:
        rng["lte"] = end
    if rng:
        filt.append({"range": {"@timestamp": rng}})
    return {"bool": {"must": must or [{"match_all": {}}], "filter": filt}}


def row(hit):
    s = hit["_source"]
    return {
        "id": hit["_id"],
        "time": s.get("@timestamp"),
        "level": s.get("log", {}).get("level"),
        "service": s.get("service", {}).get("name"),
        "event": s.get("event", {}).get("action"),
        "outcome": s.get("event", {}).get("outcome"),
        "ip": s.get("source", {}).get("ip"),
        "user": s.get("user", {}).get("name"),
        "country": s.get("source", {}).get("geo", {}).get("country_name"),
        "message": s.get("message"),
    }


@bp.get("/logs")
@cached(60)
def logs():
    sort = request.args.get("sort", "time")
    if sort not in SORTS:
        raise BadParam(f"'sort' must be one of: {', '.join(SORTS)}.")
    order = request.args.get("order", "desc").lower()
    if order not in ("asc", "desc"):
        raise BadParam("'order' must be asc or desc.")
    page = num("page", 1)
    per = num("per_page", 50, hi=MAX_PER_PAGE)
    if page * per > MAX_WINDOW:
        raise BadParam("Too deep. Narrow your filters instead of paging further.")
    query = build_query()
    q = request.args.get("q", "").strip()
    kw = {}
    words = [t.lower() for t, ph in tokens(q) if not ph and fuzzy_word(t)]
    if words:
        kw["suggest"] = {"s": {"text": " ".join(words),
                               "term": {"field": "message", "suggest_mode": "missing", "size": 1}}}
    resp = es().search(
        index=INDEX, query=query, sort=[{SORTS[sort]: {"order": order}}],
        from_=(page - 1) * per, size=per, track_total_hits=True, **kw)
    total = resp["hits"]["total"]["value"]
    return jsonify(total=total, page=page, per_page=per, pages=max(1, math.ceil(total / per)),
                   took_ms=resp["took"], did_you_mean=did_you_mean(q, resp.body.get("suggest")),
                   logs=[row(h) for h in resp["hits"]["hits"]])


EXPORT_MAX = 10000
EXPORT_COLS = ["time", "level", "service", "event", "outcome", "ip", "country", "user", "message"]


def safe_cell(v):
    """Neutralise CSV/formula injection: Excel runs cells starting with = + - @ (or tab/CR)."""
    if v is None:
        return ""
    v = str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


@bp.get("/logs/export.csv")
def export_csv():
    query = build_query()  # same validated filters as /logs
    sort = request.args.get("sort", "time")
    if sort not in SORTS:
        raise BadParam(f"'sort' must be one of: {', '.join(SORTS)}.")
    order = request.args.get("order", "desc").lower()
    if order not in ("asc", "desc"):
        raise BadParam("'order' must be asc or desc.")
    sort_spec = [{SORTS[sort]: {"order": order}}, {"@timestamp": {"order": "desc"}}]

    # Fetch before streaming so an ES failure returns a clean 503, not a broken file.
    rows, after = [], None
    while len(rows) < EXPORT_MAX:
        kw = {"search_after": after} if after else {}
        resp = es().search(index=INDEX, query=query, sort=sort_spec + [{"_doc": "asc"}],
                           size=min(1000, EXPORT_MAX - len(rows)), **kw)
        hits = resp["hits"]["hits"]
        if not hits:
            break
        rows.extend(row(h) for h in hits)
        after = hits[-1]["sort"]

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(EXPORT_COLS)
    for r in rows:
        w.writerow([safe_cell(r.get(c)) for c in EXPORT_COLS])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="logs-{stamp}.csv"',
        "X-Export-Rows": str(len(rows)), "X-Export-Truncated": str(len(rows) >= EXPORT_MAX).lower()})


@bp.get("/logs/<log_id>")
def log_detail(log_id):
    if not ID_RE.fullmatch(log_id):
        raise BadParam("Invalid log id.")
    resp = es().search(index=INDEX, query={"ids": {"values": [log_id]}}, size=1)
    hits = resp["hits"]["hits"]
    if not hits:
        return err("Log not found.", 404)
    h = hits[0]
    return jsonify(**row(h), index=h["_index"],
                   raw=h["_source"].get("event", {}).get("original"), source=h["_source"])


@bp.get("/files")
def files():
    return jsonify(list_uploads(
        q=request.args.get("q", "").strip()[:100],
        ext=request.args.get("ext", ""),
        state=request.args.get("state", ""),
        sort=request.args.get("sort", "date"),
        order=request.args.get("order", "desc"),
        page=num("page", 1),
        per_page=num("per_page", 10, hi=MAX_PER_PAGE)))


UPLOAD_RE = re.compile(r"^[0-9a-f]{12}$")


@bp.get("/files/<upload_id>/preview")
def file_preview(upload_id):
    if not UPLOAD_RE.fullmatch(upload_id):
        raise BadParam("Invalid upload id.")
    doc = uploads().find_one({"upload_id": upload_id}, {
        "_id": 0, "filename": 1, "ext": 1, "source": 1, "tag": 1, "expected_events": 1, "preview": 1})
    if doc is None:
        return err("Upload not found.", 404)
    pv = doc.get("preview")
    return jsonify(upload_id=upload_id, filename=doc.get("filename"), ext=doc.get("ext"),
                   source=doc.get("source"), tag=doc.get("tag"), expected=doc.get("expected_events"),
                   available=pv is not None, columns=(pv or {}).get("columns", []),
                   rows=(pv or {}).get("rows", []))


@bp.get("/stats")
@cached(30)
def stats():
    hours = num("hours", 24, hi=720)
    interval = "1h" if hours <= 72 else "1d"
    since = f"now-{hours}h"
    aggs = {
        "today": {"filter": {"range": {"@timestamp": {"gte": "now/d"}}}},
        "errors": {"filter": {"terms": {"log.level": ["ERROR", "CRITICAL"]}}},
        "logins": {"filter": {"term": {"event.action": "login"}},
                   "aggs": {"outcome": {"terms": {"field": "event.outcome", "size": 5}}}},
        "failing": {
            "filter": {"bool": {"filter": [{"term": {"event.action": "login"}},
                                           {"term": {"event.outcome": "failure"}}]}},
            "aggs": {"ips": {"terms": {"field": "source.ip", "size": 5},
                             "aggs": {"country": {"terms": {"field": "source.geo.country_name", "size": 1}}}}}},
        "window": {
            "filter": {"range": {"@timestamp": {"gte": since}}},
            "aggs": {"h": {"date_histogram": {
                "field": "@timestamp", "fixed_interval": interval, "min_doc_count": 0,
                "extended_bounds": {"min": since, "max": "now"}}}}},
    }
    resp = es().search(index=INDEX, size=0, track_total_hits=True, aggs=aggs)
    a = resp["aggregations"]
    n_login = a["logins"]["doc_count"]
    ok = next((b["doc_count"] for b in a["logins"]["outcome"]["buckets"] if b["key"] == "success"), 0)
    try:
        n_files = uploads().count_documents({})
    except PyMongoError:
        n_files = None
    return jsonify(
        total_logs=resp["hits"]["total"]["value"],
        logs_today=a["today"]["doc_count"],
        error_logs=a["errors"]["doc_count"],
        files_uploaded=n_files,
        auth_success_rate=round(100 * ok / n_login, 1) if n_login else None,
        top_failing_ips=[{
            "ip": b["key"],
            "country": b["country"]["buckets"][0]["key"] if b["country"]["buckets"] else None,
            "failures": b["doc_count"]} for b in a["failing"]["ips"]["buckets"]],
        logs_per_hour={"window_hours": hours, "interval": interval,
                       "buckets": [{"t": b["key_as_string"], "count": b["doc_count"]}
                                   for b in a["window"]["h"]["buckets"]]})


@bp.get("/stream/status")
@cached(5)
def stream_status():
    return jsonify(streaming.status(es(), INDEX))


FILTER_KEYS = ("q", "level", "service", "from", "to")


def clean_filters(data):
    """Allowlist keys, check types and values. Anything else is rejected, never stored."""
    if not isinstance(data, dict):
        raise BadParam("Expected a JSON object.")
    unknown = set(data) - set(FILTER_KEYS)
    if unknown:
        raise BadParam("Unknown filter: " + ", ".join(sorted(map(str, unknown))) + ".")
    out = {}
    for k in FILTER_KEYS:
        v = data.get(k)
        if v in (None, ""):
            continue
        if not isinstance(v, str):
            raise BadParam(f"'{k}' must be a string.")
        v = v.strip()
        if k == "q" and len(v) > 200:
            raise BadParam("'q' is limited to 200 characters.")
        if k == "level":
            v = v.upper()
            if v not in LEVELS:
                raise BadParam(f"'level' must be one of: {', '.join(LEVELS)}.")
        if k == "service":
            v = v.lower()
            if v not in SERVICES:
                raise BadParam(f"'service' must be one of: {', '.join(SERVICES)}.")
        if k in ("from", "to"):
            try:
                datetime.fromisoformat(v.replace("Z", "+00:00"))
            except ValueError:
                raise BadParam(f"'{k}' must be an ISO date.")
            if len(v) > 40:
                raise BadParam(f"'{k}' is too long.")
        if v:
            out[k] = v
    return out


@bp.post("/searches")
def save_search():
    f = clean_filters(request.get_json(silent=True))
    if not f:
        raise BadParam("Nothing to save: no filter given.")
    col = searches()
    last = col.find_one(sort=[("$natural", -1)])
    if last and last.get("filters") == f:
        return jsonify(saved=False), 200
    col.insert_one({"filters": f, "created_at": datetime.now(timezone.utc)})
    return jsonify(saved=True), 201


@bp.get("/searches")
def list_searches():
    limit = num("limit", 20, hi=100)
    docs = searches().find({}, {"_id": 0}).sort("$natural", -1).limit(limit)
    return jsonify(searches=[{"filters": d["filters"], "created_at": d["created_at"].isoformat()} for d in docs])


@bp.get("/health")
def deps_health():
    """Dependency check used by the footer. Details are never returned, only up/down."""
    svc = {}
    try:
        svc["elasticsearch"] = "up" if es().ping() else "down"
    except Exception:
        svc["elasticsearch"] = "down"
    try:
        uploads().database.client.admin.command("ping")
        svc["mongodb"] = "up"
    except Exception:
        svc["mongodb"] = "down"
    ok = all(v == "up" for v in svc.values())
    return jsonify(status="healthy" if ok else "degraded", services=svc), (200 if ok else 503)

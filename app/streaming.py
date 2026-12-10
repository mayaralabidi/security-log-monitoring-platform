"""Status of the Kafka path, computed from Elasticsearch only (no Flask, no Kafka client)."""
from datetime import datetime, timedelta, timezone

WINDOW_MINUTES = 15
ACTIVE_SECONDS = 60


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def status(client, index="logs-security-*", errors_index="logs-errors*", now=None):
    """What the stream delivered: state, last event, counts, events per minute, rejected messages."""
    now = now or datetime.now(timezone.utc)
    first = now.replace(second=0, microsecond=0) - timedelta(minutes=WINDOW_MINUTES - 1)
    resp = client.search(
        index=index, size=0, track_total_hits=True,
        query={"term": {"source_format": "stream"}},
        aggs={
            "last": {"max": {"field": "event.ingested"}},
            "hour": {"filter": {"range": {"event.ingested": {"gte": iso(now - timedelta(hours=1))}}}},
            "recent": {"filter": {"range": {"event.ingested": {"gte": iso(first)}}},
                       "aggs": {"m": {"date_histogram": {"field": "event.ingested", "fixed_interval": "1m"}}}},
        })
    a = resp["aggregations"]

    last_ms = a["last"].get("value")
    last = datetime.fromtimestamp(last_ms / 1000, tz=timezone.utc) if last_ms else None
    age = max(0, int((now - last).total_seconds())) if last else None
    state = "none" if last is None else ("active" if age <= ACTIVE_SECONDS else "quiet")

    counts = {b["key"]: b["doc_count"] for b in a["recent"]["m"]["buckets"]}
    per_minute = []
    for i in range(WINDOW_MINUTES):  # fill the minutes without events with 0
        t = first + timedelta(minutes=i)
        per_minute.append({"t": iso(t), "count": counts.get(int(t.timestamp() * 1000), 0)})

    rejected = client.count(
        index=errors_index, ignore_unavailable=True,
        query={"bool": {"filter": [{"term": {"source_format": "stream"}},
                                   {"range": {"@timestamp": {"gte": iso(now - timedelta(hours=1))}}}]}})["count"]
    return {"state": state, "last_event": iso(last) if last else None, "seconds_since_last": age,
            "total": resp["hits"]["total"]["value"], "last_hour": a["hour"]["doc_count"],
            "last_15_min": a["recent"]["doc_count"], "rejected_last_hour": rejected,
            "window_minutes": WINDOW_MINUTES, "per_minute": per_minute}

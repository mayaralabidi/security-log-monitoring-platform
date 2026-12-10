"""MongoDB access: `uploads` (one record per confirmed upload) and `searches` (capped search history)."""
import os

from pymongo import MongoClient
from pymongo.errors import CollectionInvalid

_cache = {}


def _db():
    db = _cache.get("db")
    if db is None:
        client = MongoClient(os.environ["MONGO_URI"], tz_aware=True, serverSelectionTimeoutMS=3000)
        db = client[os.getenv("MONGO_DB", "logs_platform")]
        _cache["db"] = db
    return db


def uploads():
    col = _cache.get("uploads")
    if col is None:
        col = _db()["uploads"]
        col.create_index("upload_id", unique=True)
        col.create_index([("confirmed_at", -1)])
        _cache["uploads"] = col
    return col


def searches():
    """Capped collection: keeps the latest 200 searches, oldest are dropped by MongoDB itself."""
    col = _cache.get("searches")
    if col is None:
        try:
            _db().create_collection("searches", capped=True, size=1_000_000, max=200)
        except CollectionInvalid:
            pass  # already exists
        col = _db()["searches"]
        _cache["searches"] = col
    return col


def users():
    """Accounts: unique username, hashed password, role."""
    col = _cache.get("users")
    if col is None:
        col = _db()["users"]
        col.create_index("username", unique=True)
        _cache["users"] = col
    return col


def audit():
    """Security events: logins, failures, lockouts, logouts."""
    col = _cache.get("audit")
    if col is None:
        col = _db()["audit"]
        col.create_index([("ts", -1)])
        _cache["audit"] = col
    return col



def rules():
    """Alert rules. One document per rule, unique by lowercase name."""
    col = _cache.get("rules")
    if col is None:
        col = _db()["rules"]
        col.create_index("name_key", unique=True)
        _cache["rules"] = col
    return col


def alerts():
    """Alerts raised by the worker."""
    col = _cache.get("alerts")
    if col is None:
        col = _db()["alerts"]
        col.create_index([("status", 1), ("raised_at", -1)])
        col.create_index("rule_id")
        _cache["alerts"] = col
    return col


def blocked_ips():
    """IP addresses blocked by a rule or by an admin. A block is a record, not a firewall rule."""
    col = _cache.get("blocked_ips")
    if col is None:
        col = _db()["blocked_ips"]
        col.create_index([("ip", 1), ("expires_at", -1)])
        col.create_index([("created_at", -1)])
        _cache["blocked_ips"] = col
    return col


def anomalies():
    """Anomalies scored by the ML worker (one document per source IP and window)."""
    col = _cache.get("anomalies")
    if col is None:
        col = _db()["anomalies"]
        col.create_index([("detected_at", -1)])
        col.create_index([("ip", 1), ("window_end", -1)], unique=True)
        col.create_index([("status", 1), ("score", -1)])
        _cache["anomalies"] = col
    return col


def ml_status():
    """One heartbeat document written by the ML worker at every tick (_id 'ml-worker')."""
    col = _cache.get("ml_status")
    if col is None:
        col = _db()["ml_status"]
        _cache["ml_status"] = col
    return col

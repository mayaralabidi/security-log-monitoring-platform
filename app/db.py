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

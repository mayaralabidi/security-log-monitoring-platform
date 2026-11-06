"""MongoDB access: one `uploads` collection with a record per confirmed upload."""
import os

from pymongo import MongoClient

_cache = {}


def uploads():
    col = _cache.get("col")
    if col is None:
        client = _cache.get("client") or MongoClient(
            os.environ["MONGO_URI"], tz_aware=True, serverSelectionTimeoutMS=3000)
        _cache["client"] = client
        col = client[os.getenv("MONGO_DB", "logs_platform")]["uploads"]
        col.create_index("upload_id", unique=True)
        col.create_index([("confirmed_at", -1)])
        _cache["col"] = col
    return col

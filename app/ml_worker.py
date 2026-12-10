"""ML worker: reads logs.raw with its own consumer group, scores per-IP windows, stores anomalies in Mongo."""
import logging
import os
import signal
import time
from datetime import datetime, timezone

import joblib
from confluent_kafka import Consumer, KafkaError
from pymongo.errors import PyMongoError

import db
from ml.detector import Detector

BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
TOPIC = os.getenv("KAFKA_TOPIC", "logs.raw")
GROUP = os.getenv("ML_GROUP", "ml-anomaly")
MODEL = os.getenv("MODEL_PATH", "ml/models/iforest.joblib")
TICK = 5  # seconds between evaluations
log = logging.getLogger("ml-worker")
stop = False


def _stop(*_):
    global stop
    stop = True


def save(found):
    """Upsert on (ip, window_end): replaying Kafka never creates a duplicate. Returns the number of new documents."""
    col = db.anomalies()
    now = datetime.now(timezone.utc)
    new = 0
    for a in found:
        r = col.update_one({"ip": a["ip"], "window_end": a["window_end"]},
                           {"$setOnInsert": {**a, "status": "new", "detected_at": now}}, upsert=True)
        new += r.upserted_id is not None
    return new


def heartbeat(bundle, read, bad, stored, watermark):
    """One status document, so Flask (which cannot load the model) can show version, threshold and liveness."""
    try:
        db.ml_status().update_one({"_id": "ml-worker"}, {"$set": {
            "version": bundle["version"], "trained_at": bundle["trained_at"], "threshold": bundle["threshold"],
            "features": list(bundle["features"]), "train_windows": bundle["train_windows"],
            "last_tick": datetime.now(timezone.utc), "read": read, "unusable": bad, "stored": stored,
            "watermark": watermark}}, upsert=True)
    except PyMongoError as e:
        log.warning("status write failed: %s", e)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        bundle = joblib.load(MODEL)
    except FileNotFoundError:
        log.error("model file %s not found: train it first (python -m ml.train ...)", MODEL)
        raise SystemExit(1)
    log.info("model %s, threshold %.4f, group %s, topic %s at %s",
             bundle["version"], bundle["threshold"], GROUP, TOPIC, BOOTSTRAP)
    consumer = Consumer({"bootstrap.servers": BOOTSTRAP, "group.id": GROUP, "client.id": "ml-worker",
                         "auto.offset.reset": "latest", "enable.auto.commit": True})
    consumer.subscribe([TOPIC])
    det = Detector(bundle)
    last, read, bad, stored = time.monotonic(), 0, 0, 0
    try:
        while not stop:
            msg = consumer.poll(1.0)
            if msg is not None:
                if msg.error():
                    if msg.error().code() != KafkaError._PARTITION_EOF:
                        log.warning("kafka: %s", msg.error())
                elif det.feed(msg.value()):
                    read += 1
                else:
                    bad += 1
            if time.monotonic() - last >= TICK:
                last = time.monotonic()
                found = det.tick()
                if found:
                    try:
                        stored += save(found)
                        log.info("%d anomalous window(s): %s", len(found), sorted({a["ip"] for a in found}))
                    except PyMongoError as e:
                        log.error("mongo write failed, %d anomalies of this tick are lost: %s", len(found), e)
                heartbeat(bundle, read, bad, stored, det.watermark)
    finally:
        consumer.close()
        log.info("stopped: read %d, unusable %d, new anomaly documents %d", read, bad, stored)


if __name__ == "__main__":
    main()

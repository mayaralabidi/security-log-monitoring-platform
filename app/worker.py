"""Alert worker: checks every active rule once a minute. Runs as its own container."""
import logging
import os
import signal
import time

import redis
from elasticsearch import Elasticsearch

from alerting import run_once
from db import alerts, blocked_ips, rules

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("worker")
INTERVAL = 60
stop = False


def _stop(*_):
    global stop
    stop = True


def main():
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    es = Elasticsearch(os.environ["ES_URL"], request_timeout=15)
    rds = redis.Redis.from_url(os.environ["REDIS_URL"], socket_timeout=3, socket_connect_timeout=3)
    log.info("worker started, checking every %s s", INTERVAL)
    while not stop:
        started = time.time()
        try:
            fired = run_once(es, rds, rules(), alerts(), blocked_ips(), log)
            rds.set("worker:heartbeat", str(int(time.time())), ex=300)
            log.info("cycle done, %d alert(s) raised", fired)
        except Exception:
            log.exception("cycle failed")
        while not stop and time.time() < started + INTERVAL:
            time.sleep(1)
    log.info("worker stopped")


if __name__ == "__main__":
    main()

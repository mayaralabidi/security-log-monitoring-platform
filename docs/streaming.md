# Streaming path: Kafka to Elasticsearch

Events reach the platform in two ways. Uploading a file is the batch path, described in
[pipelines.md](pipelines.md). This page describes the streaming path: a producer publishes events to
Kafka, Logstash consumes them and writes them to the same indices. Search, dashboards, alert rules and
the ML worker therefore treat a streamed event and an uploaded event identically.

## Where it sits

Both paths end in the same indices with the same ECS field names. `source_format` tells them apart
(`stream`, `csv`, `json`, `txt`, `log`).

## Components

| Part | What it does |
|---|---|
| `simulator/stream.py` | Publishes live events. Normal traffic at a steady rate, attack episodes scheduled at their own timestamps (a brute force lasts one to two minutes). The producer is idempotent. The message key is the source IP, so one IP stays on one partition and keeps its order. |
| Topic `logs.raw` | 3 partitions, replication factor 1, 24 h retention, automatic topic creation off (a typo in a name fails instead of creating a new topic). Created by `scripts/kafka-init.sh`. |
| `logstash/pipeline/kafka.conf` | Same 11 stages and ECS mapping as `json.conf`, plus `event.ingested`. Consumer group `logstash-indexer`, one thread per partition, persistent queue. |
| `logs-errors` | Dead-letter store. A malformed message gets an `error_reason` and never stops the stream. |

Two timestamps are kept: `@timestamp` is the event time, `event.ingested` is the time Logstash received
the event. Anything that follows the stream (the Live page, the stream status) uses `event.ingested`,
otherwise a late event would be skipped.

## Why Kafka sits in the middle

- **A restart of the indexer loses nothing.** The producer keeps publishing and Kafka keeps the backlog.
- **A burst of attack traffic is buffered** instead of hitting Elasticsearch directly.
- **Several consumers can read the same stream**, each with its own position: Logstash for indexing,
  the ML worker for scoring.

## Delivery guarantees

Delivery is at-least-once: after a crash a message can be read again. It is made harmless for
Elasticsearch by a deterministic document id, `topic-partition-offset`, with `action => create`. A
replayed message is rejected as already existing instead of being counted twice.

## Gate tests

`scripts/test-stream.sh` runs four checks and takes about 6 minutes, because Logstash is stopped and
restarted twice. Result of the run of 2026-12-07: 8 passed, 0 failed.

| Check | Result |
|---|---|
| Delivery | 300 produced, 300 indexed |
| Latency, producer to Logstash, warm pipeline, 300 events | p50 0.27 s, p95 0.66 s, max 0.78 s |
| Resilience: Logstash stopped, 500 events produced | 0 indexed while it was down, exactly 500 after restart |
| Idempotence: consumer offsets rewound, 1000 messages replayed | 0 duplicates, 1000 rejected writes logged by Logstash |
| Bad data: 200 messages, 15 % malformed | 169 indexed, 31 in `logs-errors` (9 `json_parse_failure`, 22 `missing_fields`) |

The first latency measured after a Logstash restart was higher (p50 1.2 s, max 2.5 s): the pipeline was
cold. The figures above are from a warm pipeline. They do not include Elasticsearch's refresh delay.

## How to run

```bash
scripts/kafka-init.sh                      # creates the topic (--reset deletes it first)
source simulator/.venv/bin/activate
python simulator/stream.py                 # 5 normal events per second, an attack about every 60 s
python simulator/stream.py --count 500 --attack-every 0      # a finite run
python simulator/stream.py --bad-rate 0.1  # 10 % malformed messages
scripts/test-stream.sh                     # the gate tests
```

Other options: `--rate`, `--duration`, `--seed`, `--bootstrap`, `--truth`. The ground truth (which IP
attacked, when, how) goes to `simulator/output/ground_truth.jsonl` and never travels in the stream.

## Known limits

- One broker, no replication: no tolerance to a broker failure. The broker has no authentication and is
  only reachable on `127.0.0.1`.
- The resilience tests stop Logstash cleanly. A hard crash between reading a message and writing it is
  covered by the design (persistent queue, deterministic ids) but is not tested.
- Retention is 24 hours. Events older than that cannot be replayed.
- The document id is the Kafka position, so a producer that publishes the same line twice creates two
  documents. The idempotent producer prevents this on retries, not on a deliberate second publish.
- The upload path has no such protection: a file read again after a Logstash restart during a read is
  indexed twice.
- The producer is simulated. The `attack_type` label travels in the event because the level mapping uses
  it (as in the batch path), so `log.level` and `attack_type` must not be used as inputs by a detector.
- The status tab shows what reached Elasticsearch. It does not show the consumer lag, which would need a
  Kafka admin client in Flask.

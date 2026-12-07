#!/usr/bin/env python3
"""Live producer: publishes simulated security events to Kafka (topic logs.raw).

It reuses the generators of simulate.py, so streamed and uploaded events look the same.
Normal traffic arrives at a steady rate. Attack episodes are scheduled at their own timestamps,
so a brute force really lasts a minute or two. The ground truth (which IP attacked, when, how)
goes to a separate file and never travels in the stream, so a detector cannot read it.
"""
import argparse, heapq, itertools, json, random, signal, sys, time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import simulate as sim
from confluent_kafka import Producer

EPISODES = [(sim.brute_force, "brute_force", 3), (sim.sqli, "sqli", 3), (sim.forbidden_country, "forbidden_country", 4)]


def now():
    return datetime.now(timezone.utc)


def main():
    p = argparse.ArgumentParser(description="Publish live simulated events to Kafka")
    p.add_argument("--bootstrap", default="localhost:9094", help="broker address as seen from the host")
    p.add_argument("--topic", default="logs.raw")
    p.add_argument("--rate", type=float, default=5.0, help="normal events per second")
    p.add_argument("--attack-every", type=float, default=60.0, help="mean seconds between attack episodes (0 = none)")
    p.add_argument("--bad-rate", type=float, default=0.0, help="fraction of malformed messages (0 to 1)")
    p.add_argument("--count", type=int, default=0, help="stop after this many messages (0 = until Ctrl+C)")
    p.add_argument("--duration", type=float, default=0, help="stop after this many seconds (0 = no limit)")
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--truth", default="simulator/output/ground_truth.jsonl")
    a = p.parse_args()
    if a.rate <= 0 or not 0 <= a.bad_rate <= 1 or a.attack_every < 0:
        p.error("rate must be > 0, bad-rate between 0 and 1, attack-every >= 0")

    if a.seed is not None:
        random.seed(a.seed)
        sim.Faker.seed(a.seed)
    users = [("admin", sim.fake.ipv4_public(), sim.fake.user_agent())]
    users += [(sim.fake.user_name(), sim.fake.ipv4_public(), sim.fake.user_agent()) for _ in range(25)]

    stats = Counter()

    def on_delivery(err, msg):
        stats["failed" if err else "delivered"] += 1
        if err:
            print("delivery failed:", err, file=sys.stderr)

    # An idempotent producer never writes the same message twice when it retries
    prod = Producer({"bootstrap.servers": a.bootstrap, "enable.idempotence": True,
                     "linger.ms": 20, "client.id": "sim-producer"})
    Path(a.truth).parent.mkdir(parents=True, exist_ok=True)
    truth = open(a.truth, "a", encoding="utf-8")

    heap, seq = [], itertools.count()  # (due time, tie-breaker, event): the counter avoids comparing dicts

    def push(e):
        due = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
        heapq.heappush(heap, (due, next(seq), e))

    def publish(key, text):
        while True:
            try:
                prod.produce(a.topic, value=text.encode(), key=key.encode() if key else None, on_delivery=on_delivery)
                return
            except BufferError:  # local queue full: let the client drain it
                prod.poll(0.5)

    def emit(e):
        text = json.dumps(e)
        if random.random() < a.bad_rate:
            stats["bad"] += 1
            if random.random() < 0.5:
                publish(None, text[: len(text) // 2])  # truncated JSON -> json_parse_failure
            else:
                publish(None, json.dumps({k: v for k, v in e.items() if k != "timestamp"}))  # -> missing_fields
        else:
            stats["good"] += 1
            publish(e["source_ip"], text)  # same key = same partition = order kept per IP
        stats["sent"] += 1

    def schedule_attack(t):
        gen, label, _ = random.choices(EPISODES, weights=[w for _, _, w in EPISODES])[0]
        evs = gen(t)
        for e in evs:
            push(e)
        truth.write(json.dumps({"ip": evs[0]["source_ip"], "attack_type": label, "start": evs[0]["timestamp"],
                                "end": evs[-1]["timestamp"], "events": len(evs)}) + "\n")
        truth.flush()
        stats["episodes_" + label] += 1

    stop = False

    def on_signal(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    t0 = time.monotonic()
    t = now()
    next_normal = t
    gap = lambda: timedelta(seconds=random.expovariate(1 / a.attack_every))
    next_attack = t + gap() if a.attack_every > 0 else None
    print(f"producing to {a.topic} at {a.bootstrap}: {a.rate}/s normal, attack every ~{a.attack_every}s, "
          f"bad rate {a.bad_rate}. Ctrl+C to stop.", file=sys.stderr)
    while not stop:
        t = now()
        if a.duration and time.monotonic() - t0 >= a.duration:
            break
        while next_normal <= t:
            push(sim.normal_event(next_normal, users))
            next_normal += timedelta(seconds=random.expovariate(a.rate))
        if next_attack and t >= next_attack:
            schedule_attack(t)
            next_attack = t + gap()
        while heap and heap[0][0] <= t:
            emit(heapq.heappop(heap)[2])
            if a.count and stats["sent"] >= a.count:
                stop = True
                break
        prod.poll(0)
        time.sleep(0.05)

    left = prod.flush(30)
    if left:
        print(f"{left} message(s) not delivered", file=sys.stderr)
        stats["failed"] += left
    truth.close()
    print("SUMMARY " + json.dumps(dict(stats)))
    return 1 if stats["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())

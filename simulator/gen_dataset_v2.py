"""Offline dataset v2 (SCRUM-104): virtual clock, fixed seed, hard-negative normal traffic, 8 attack families.

Writes <name>.jsonl (events), <name>.truth.jsonl (attack episodes, same format as v1) and <name>.profiles.json
(normal IP -> profile, for the analysis of false positives). Detectors must read only the events.
"""
import argparse, json, random
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import scenarios as sc
import simulate as sim

START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def generate(seed, hours, attack_every, regular, crawlers, offices, apis):
    random.seed(seed)
    sim.Faker.seed(seed)
    end = START + timedelta(hours=hours)
    events, profiles = sc.population(START, end, regular, crawlers, offices, apis)
    truth = []
    t = START
    while attack_every > 0:
        t += timedelta(seconds=random.expovariate(1 / attack_every))
        if t > end:
            break
        gen, label, _ = random.choices(sc.EPISODES, weights=[w for _, _, w in sc.EPISODES])[0]
        evs = sorted(gen(t), key=lambda e: e["timestamp"])  # complete episode, even if it runs past the end
        if evs[0]["source_ip"] in profiles:
            continue  # never let an attacker share an IP with normal traffic
        events.extend(evs)
        truth.append({"ip": evs[0]["source_ip"], "attack_type": label, "start": evs[0]["timestamp"],
                      "end": evs[-1]["timestamp"], "events": len(evs)})
    events.sort(key=lambda e: e["timestamp"])
    return events, truth, profiles


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--hours", type=float, default=2)
    p.add_argument("--attack-every", type=float, default=60, help="mean seconds between episodes (0 = none)")
    p.add_argument("--regular", type=int, default=100)
    p.add_argument("--crawlers", type=int, default=5)
    p.add_argument("--offices", type=int, default=6)
    p.add_argument("--apis", type=int, default=4)
    p.add_argument("--name", required=True)
    p.add_argument("--out", default="simulator/output/ml2")
    a = p.parse_args()
    events, truth, profiles = generate(a.seed, a.hours, a.attack_every, a.regular, a.crawlers, a.offices, a.apis)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{a.name}.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    (out / f"{a.name}.truth.jsonl").write_text("".join(json.dumps(t) + "\n" for t in truth), encoding="utf-8")
    (out / f"{a.name}.profiles.json").write_text(json.dumps(profiles), encoding="utf-8")
    print(a.name, "seed", a.seed, "events", len(events), "normal IPs", dict(Counter(profiles.values())),
          "episodes", dict(Counter(t["attack_type"] for t in truth)))


if __name__ == "__main__":
    main()

"""Offline dataset with a virtual clock: no waiting, no Kafka, fixed seed. Reuses the simulator generators."""
import argparse, json, random
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import simulate as sim

EPISODES = [(sim.brute_force, "brute_force", 3), (sim.sqli, "sqli", 3), (sim.forbidden_country, "forbidden_country", 4)]
START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def generate(seed, hours, rate, attack_every):
    random.seed(seed)
    sim.Faker.seed(seed)
    users = [("admin", sim.fake.ipv4_public(), sim.fake.user_agent())]
    users += [(sim.fake.user_name(), sim.fake.ipv4_public(), sim.fake.user_agent()) for _ in range(25)]
    end = START + timedelta(hours=hours)
    events, truth = [], []
    t = START
    while True:
        t += timedelta(seconds=random.expovariate(rate))
        if t > end:
            break
        events.append(sim.normal_event(t, users))
    t = START
    while attack_every > 0:
        t += timedelta(seconds=random.expovariate(1 / attack_every))
        if t > end:
            break
        gen, label, _ = random.choices(EPISODES, weights=[w for _, _, w in EPISODES])[0]
        evs = gen(t)  # complete episode, even if it runs past the end
        events.extend(evs)
        truth.append({"ip": evs[0]["source_ip"], "attack_type": label, "start": evs[0]["timestamp"],
                      "end": evs[-1]["timestamp"], "events": len(evs)})
    events.sort(key=lambda e: e["timestamp"])
    return events, truth


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--hours", type=float, default=1)
    p.add_argument("--rate", type=float, default=5.0)
    p.add_argument("--attack-every", type=float, default=0, help="mean seconds between episodes (0 = none)")
    p.add_argument("--name", required=True)
    p.add_argument("--out", default="simulator/output/ml")
    a = p.parse_args()
    events, truth = generate(a.seed, a.hours, a.rate, a.attack_every)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / f"{a.name}.jsonl", "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps(e) + "\n" for e in events)
    with open(out / f"{a.name}.truth.jsonl", "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps(t) + "\n" for t in truth)
    print(a.name, "seed", a.seed, "events", len(events), dict(Counter(t["attack_type"] for t in truth)))


if __name__ == "__main__":
    main()

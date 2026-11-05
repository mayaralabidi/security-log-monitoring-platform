#!/usr/bin/env python3
"""Attack log simulator (SCRUM-77). Writes CSV, JSON (one object per line) and TXT files."""
import argparse, csv, io, json, random
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote
from faker import Faker

fake = Faker()
FIELDS = ["timestamp", "source_ip", "user", "action", "outcome",
          "status_code", "method", "path", "user_agent", "attack_type"]
PAGES = ["/", "/dashboard", "/reports", "/profile", "/api/items", "/api/orders", "/static/app.js"]
SQLI = ["' OR '1'='1", "' OR 1=1--", "1; DROP TABLE users--",
        "' UNION SELECT username,password FROM users--", "admin'--", "1' AND SLEEP(5)--"]


def ev(ts, ip, user, action, status, method, path, ua, label):
    return {
        "timestamp": ts.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "source_ip": ip, "user": user, "action": action,
        "outcome": "success" if status < 400 else "failure",
        "status_code": status, "method": method, "path": path,
        "user_agent": ua, "attack_type": label,
    }


def forbidden_ip():
    # 175.45.176.0/22 is a North Korean block. Confirm it resolves with your GeoIP database (SCRUM-78).
    return f"175.45.{random.randint(176, 179)}.{random.randint(1, 254)}"


def normal_event(ts, users):
    user, ip, ua = random.choice(users)
    r = random.random()
    if r < 0.15:
        return ev(ts, ip, user, "login", 200, "POST", "/login", ua, "normal")
    if r < 0.20:
        return ev(ts, ip, user, "login", 401, "POST", "/login", ua, "normal")  # a typo
    status = 404 if random.random() < 0.03 else 200
    return ev(ts, ip, user, "web_request", status, "GET", random.choice(PAGES), ua, "normal")


def brute_force(start):
    ip, ua = fake.ipv4_public(), fake.user_agent()
    target = random.choice(["admin", "root", "administrator", "postgres"])
    t, out = start, []
    for _ in range(random.randint(40, 120)):
        t += timedelta(seconds=random.uniform(0.2, 1.5))
        out.append(ev(t, ip, target, "login", 401, "POST", "/login", ua, "brute_force"))
    if random.random() < 0.4:  # the attacker finally gets in
        t += timedelta(seconds=1)
        out.append(ev(t, ip, target, "login", 200, "POST", "/login", ua, "brute_force"))
    return out


def sqli(start):
    ip, ua = fake.ipv4_public(), fake.user_agent()
    t, out = start, []
    for _ in range(random.randint(5, 25)):
        t += timedelta(seconds=random.uniform(1, 5))
        path = random.choice(["/search?q=", "/api/items?id=", "/login?user="]) + quote(random.choice(SQLI))
        status = random.choices([200, 403, 500], [3, 5, 2])[0]
        out.append(ev(t, ip, "anonymous", "web_request", status, "GET", path, ua, "sqli"))
    return out


def forbidden_country(start):
    ip, ua = forbidden_ip(), fake.user_agent()
    user = random.choice(["admin", "root", fake.user_name()])
    t, out = start, []
    for _ in range(random.randint(1, 4)):
        t += timedelta(seconds=random.uniform(2, 20))
        status = random.choices([200, 401], [7, 3])[0]
        out.append(ev(t, ip, user, "login", status, "POST", "/login", ua, "forbidden_country"))
    return out


def to_csv(e):
    buf = io.StringIO()
    csv.writer(buf).writerow([e[f] for f in FIELDS])
    return buf.getvalue().strip("\r\n")


def to_json(e):
    return json.dumps(e)


def to_txt(e):
    return (f'{e["timestamp"]} {e["source_ip"]} {e["user"]} {e["method"]} {e["path"]} '
            f'{e["status_code"]} "{e["user_agent"]}" action={e["action"]} '
            f'outcome={e["outcome"]} label={e["attack_type"]}')


def corrupt(fmt, line):
    if fmt == "csv":
        return ",".join(line.split(",")[:-3])      # missing columns
    if fmt == "json":
        return line[: len(line) // 2]               # truncated object
    return "### corrupted entry ###"                # does not match the grok pattern


def main():
    p = argparse.ArgumentParser(description="Security log simulator")
    p.add_argument("--count", type=int, default=2000, help="normal events")
    p.add_argument("--hours", type=int, default=24, help="time window ending now")
    p.add_argument("--brute", type=int, default=3, help="brute force episodes")
    p.add_argument("--sqli", type=int, default=3, help="SQL injection episodes")
    p.add_argument("--forbidden", type=int, default=5, help="forbidden country episodes")
    p.add_argument("--bad", type=int, default=0, help="lines to corrupt on purpose")
    p.add_argument("--format", choices=["csv", "json", "txt", "all"], default="all")
    p.add_argument("--out", default="simulator/output")
    p.add_argument("--seed", type=int, default=None)
    a = p.parse_args()

    if a.seed is not None:
        random.seed(a.seed)
        Faker.seed(a.seed)

    now = datetime.now(timezone.utc)
    window = a.hours * 3600
    rand_start = lambda: now - timedelta(seconds=random.uniform(0, window))

    users = [("admin", fake.ipv4_public(), fake.user_agent())]
    users += [(fake.user_name(), fake.ipv4_public(), fake.user_agent()) for _ in range(25)]

    events = [normal_event(rand_start(), users) for _ in range(a.count)]
    for _ in range(a.brute):
        events += brute_force(rand_start())
    for _ in range(a.sqli):
        events += sqli(rand_start())
    for _ in range(a.forbidden):
        events += forbidden_country(rand_start())
    events.sort(key=lambda e: e["timestamp"])

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    writers = {"csv": to_csv, "json": to_json, "txt": to_txt}
    formats = list(writers) if a.format == "all" else [a.format]

    for fmt in formats:
        lines = [writers[fmt](e) for e in events]
        for i in random.sample(range(len(lines)), min(a.bad, len(lines))):
            lines[i] = corrupt(fmt, lines[i])
        if fmt == "csv":
            lines.insert(0, ",".join(FIELDS))
        path = out / f"security_sim.{fmt}"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"{path}: {len(events)} events, {a.bad} corrupted")

    print("Ground truth:", dict(Counter(e["attack_type"] for e in events)))


if __name__ == "__main__":
    main()
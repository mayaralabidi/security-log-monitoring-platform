"""Simulator v2 scenarios (SCRUM-104): hard-negative normal traffic and more attack families.

Same event format as simulate.py (sim.ev). Uses the global random and Faker seeds, so a seed reproduces a
dataset. attack_type in an event is the simulator label that detectors must never read; the ground truth is
written by gen_dataset_v2.py to a separate file.
"""
import random
from datetime import timedelta
from urllib.parse import quote

import simulate as sim

fake = sim.fake

# ---------------------------------------------------------------- normal traffic (hard negatives)
QUERIES = ["laptop", "invoice 2026", "holiday calendar", "O'Brien contract", "budget report q3", "meeting notes",
           "union station timetable", "select committee minutes", "drop shipping rates", "update billing address",
           "delete account help", "order by date", "insert coin arcade", "café menu", "50% discount", "a&b catalogue",
           "how to reset password", "price < 100", "1+1", "annual report (final)", "x=1 or y=2 solver"]
STATUS = [200, 304, 404, 403, 500]
STATUS_W = [93, 2, 3, 0.8, 1.2]
BOT_UA = ["Googlebot/2.1 (+http://www.google.com/bot.html)", "bingbot/2.0", "AhrefsBot/7.0", "Mozilla/5.0 (compatible; Yandex)"]


def benign_path():
    r = random.random()
    if r < 0.45:
        return random.choice(sim.PAGES)
    if r < 0.70:
        return "/search?q=" + quote(random.choice(QUERIES))
    if r < 0.85:
        return f"/api/items?page={random.randint(1, 40)}&sort={random.choice(['price', 'date', 'name'])}"
    if r < 0.95:
        return f"/api/orders?id={random.randint(1000, 99999)}"
    return f"/reports?from=2026-11-{random.randint(1, 28):02d}&to=2026-12-{random.randint(1, 17):02d}"


def poisson(rate, t0, t1):
    t = t0
    while True:
        t += timedelta(seconds=random.expovariate(rate))
        if t > t1:
            return
        yield t


def normal_req(t, ip, user, ua):
    if random.random() < 0.12:
        status = 200 if random.random() < 0.92 else 401
        return sim.ev(t, ip, user, "login", status, "POST", "/login", ua, "normal")
    return sim.ev(t, ip, user, "web_request", random.choices(STATUS, STATUS_W)[0], "GET", benign_path(), ua, "normal")


def typo_cluster(t, ip, user, ua):
    out = []
    for _ in range(random.randint(3, 6)):
        t += timedelta(seconds=random.uniform(2, 8))
        out.append(sim.ev(t, ip, user, "login", 401, "POST", "/login", ua, "normal"))
    t += timedelta(seconds=random.uniform(2, 8))
    out.append(sim.ev(t, ip, user, "login", 200, "POST", "/login", ua, "normal"))
    return out


def regular(t0, t1):
    ip, ua, user = fake.ipv4_public(), fake.user_agent(), fake.user_name()
    out = [normal_req(t, ip, user, ua) for t in poisson(random.uniform(0.06, 0.2), t0, t1)]
    for t in poisson(1 / 7200, t0, t1):  # about one password typo cluster per 2 hours
        out += typo_cluster(t, ip, user, ua)
    return ip, out


def session_bounds(t0, t1, lo, hi):
    length = min(random.uniform(lo, hi), (t1 - t0).total_seconds())
    s0 = t0 + timedelta(seconds=random.uniform(0, (t1 - t0).total_seconds() - length))
    return s0, s0 + timedelta(seconds=length)


def crawler(t0, t1):
    ip, ua = fake.ipv4_public(), random.choice(BOT_UA)
    s0, s1 = session_bounds(t0, t1, 900, 2700)
    out = []
    for t in poisson(random.uniform(1, 3), s0, s1):
        path = random.choice([f"/products/{random.randint(1, 5000)}", f"/category/{random.randint(1, 60)}?page={random.randint(1, 30)}",
                              f"/articles/{random.randint(1, 900)}", "/sitemap.xml"])
        out.append(sim.ev(t, ip, "anonymous", "web_request", random.choices([200, 404, 301], [90, 7, 3])[0], "GET", path, ua, "normal"))
    return ip, out


def office(t0, t1):
    ip, ua = fake.ipv4_public(), fake.user_agent()
    users = [fake.user_name() for _ in range(random.randint(10, 25))]
    out = []
    for t in poisson(random.uniform(0.5, 1.2), t0, t1):
        out.append(normal_req(t, ip, random.choice(users), ua))
    return ip, out


def api_client(t0, t1):
    ip, ua, user = fake.ipv4_public(), "python-requests/2.31", "svc-" + fake.user_name()
    s0, s1 = session_bounds(t0, t1, 600, 3600)
    out = []
    for t in poisson(random.uniform(2, 5), s0, s1):
        path = f"/api/items?id={random.randint(1, 20000)}" if random.random() < 0.9 else f"/api/orders?id={random.randint(1, 20000)}"
        out.append(sim.ev(t, ip, user, "web_request", random.choices([200, 429, 401, 500], [95, 3, 1, 1])[0], "GET", path, ua, "normal"))
    return ip, out


def population(t0, t1, regular_n=100, crawlers=5, offices=6, apis=4):
    events, profiles = [], {}
    for name, fn, n in (("regular", regular, regular_n), ("crawler", crawler, crawlers),
                        ("office", office, offices), ("api_client", api_client, apis)):
        for _ in range(n):
            ip, evs = fn(t0, t1)
            if ip in profiles:
                continue
            profiles[ip] = name
            events += evs
    return events, profiles


# ---------------------------------------------------------------- attack families
def mix_case(s):
    return "".join(c.upper() if random.random() < 0.5 else c.lower() for c in s)


def encode(s):
    """Plain, single or double URL encoding."""
    r = random.random()
    if r < 0.3:
        return quote(quote(s, safe=""), safe="")
    return quote(s, safe="")


SQLI_BASE = list(sim.SQLI) + ["1 OR 1=1", "1 OR 2>1", "1 AND 1=2 UNION SELECT username,password FROM users",
                              "1 AND (SELECT COUNT(*) FROM users)>0", "' OR 1=1#", "') OR ('a'='a", "1 AND BENCHMARK(5000000,MD5(1))",
                              "1 UNION ALL SELECT NULL,NULL,version()--"]


def sqli_payload():
    s = random.choice(SQLI_BASE)
    if random.random() < 0.5:
        s = mix_case(s)
    if random.random() < 0.4:
        s = s.replace(" ", "/**/")
    return encode(s)


XSS_BASE = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\"><svg/onload=alert(1)>", "javascript:alert(document.cookie)",
            "<body onload=alert('xss')>", "<iframe src=javascript:alert(1)>", "'-alert(1)-'"]


def xss_payload():
    s = random.choice(XSS_BASE)
    if random.random() < 0.4:
        s = mix_case(s)
    return encode(s)


TRAV_BASE = ["../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd", "%2e%2e/%2e%2e/%2e%2e/etc/passwd", "....//....//....//etc/passwd",
             "..\\..\\..\\windows\\win.ini", "/etc/shadow", "../../../../proc/self/environ", "..%252f..%252f..%252fetc%252fpasswd"]


def traversal_payload():
    return quote(random.choice(TRAV_BASE), safe="/%.")


SQLI_MODES = {"vulnerable": ([200, 500, 400], [70, 20, 10]), "waf": ([403, 200, 400], [75, 15, 10]), "hardened": ([200, 404, 400], [60, 20, 20])}
XSS_MODES = {"reflected": ([200, 400], [85, 15]), "waf": ([403, 200], [80, 20]), "hardened": ([200, 400, 404], [50, 30, 20])}
TRAV_MODES = {"hardened": ([404, 400, 403], [50, 30, 20]), "waf": ([403, 400, 404], [70, 20, 10]), "vulnerable": ([200, 404, 403], [30, 50, 20])}


def web_attack(start, label, endpoints, payload, modes):
    """Payload requests with a target behaviour (status mix), slow or fast pace, and 0 to 40% benign requests mixed in."""
    ip, ua = fake.ipv4_public(), fake.user_agent()
    statuses, weights = modes[random.choice(list(modes))]
    mix = random.choice([0, 0, 0.2, 0.4])
    n, gap = ((30, 150), (0.1, 0.6)) if random.random() < 0.4 else ((5, 40), (0.8, 5))
    t, out = start, []
    for _ in range(random.randint(*n)):
        t += timedelta(seconds=random.uniform(*gap))
        if random.random() < mix:
            out.append(sim.ev(t, ip, "anonymous", "web_request", 200, "GET", benign_path(), ua, label))
        else:
            out.append(sim.ev(t, ip, "anonymous", "web_request", random.choices(statuses, weights)[0], "GET",
                              random.choice(endpoints) + payload(), ua, label))
    return out


def sqli(start):
    return web_attack(start, "sqli", ["/search?q=", "/api/items?id=", "/login?user=", "/reports?from="], sqli_payload, SQLI_MODES)


def xss(start):
    return web_attack(start, "xss", ["/search?q=", "/profile?name=", "/comment?text="], xss_payload, XSS_MODES)


def path_traversal(start):
    return web_attack(start, "path_traversal", ["/static/", "/download?file=", "/api/files?path="], traversal_payload, TRAV_MODES)


SCAN = ["/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/.git/config", "/backup.zip", "/config.php", "/server-status",
        "/api/v1/users", "/console", "/manager/html", "/.DS_Store", "/robots.txt", "/xmlrpc.php", "/cgi-bin/test.cgi", "/old", "/dev"]


def scanner(start):
    ip, ua = fake.ipv4_public(), fake.user_agent()
    t, out = start, []
    for _ in range(random.randint(100, 300)):
        t += timedelta(seconds=random.uniform(0.07, 0.2))
        if random.random() < 0.6:
            path = random.choice(SCAN)
        else:
            path = "/" + "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=random.randint(4, 10))) + random.choice(["", ".php", ".bak", ".zip", "/"])
        out.append(sim.ev(t, ip, "anonymous", "web_request", random.choices([404, 403, 200, 301], [85, 8, 5, 2])[0], "GET", path, ua, "scanner"))
    return out


def credential_stuffing(start):
    ip, ua = fake.ipv4_public(), fake.user_agent()
    users = [fake.user_name() for _ in range(random.randint(60, 200))]
    t, out = start, []
    for u in users:
        for _ in range(random.choice([1, 1, 2])):
            t += timedelta(seconds=random.uniform(0.3, 1.0))
            out.append(sim.ev(t, ip, u, "login", random.choices([401, 200], [96, 4])[0], "POST", "/login", ua, "credential_stuffing"))
    return out


def slow_brute_force(start):
    """One attempt every 35 to 90 s: stays under 10 failures in 5 minutes."""
    ip, ua = fake.ipv4_public(), fake.user_agent()
    target = random.choice(["admin", "root", "administrator", "postgres"])
    t, out = start, []
    for _ in range(random.randint(25, 50)):
        t += timedelta(seconds=random.uniform(35, 90))
        out.append(sim.ev(t, ip, target, "login", 401, "POST", "/login", ua, "slow_brute_force"))
    return out


# generator, label, weight
EPISODES = [(sim.brute_force, "brute_force", 3), (sqli, "sqli", 4), (xss, "xss", 2), (path_traversal, "path_traversal", 2),
            (scanner, "scanner", 2), (credential_stuffing, "credential_stuffing", 2), (slow_brute_force, "slow_brute_force", 1),
            (sim.forbidden_country, "forbidden_country", 2)]

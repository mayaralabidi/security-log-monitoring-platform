"""Pre-ingestion validation and normalisation of uploaded log files.

Block only when nothing useful can be done (empty file, unreadable, no timestamp,
no recognisable structure). Everything else is a warning: columns are matched to
our fields by name, missing ones are derived or left empty, and unparseable lines
still go to Logstash, which stores them in logs-errors.
"""
import csv
import io
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

PREVIEW_ROWS = 10
MAX_COLUMNS = 50
CELL_MAX = 300
COLUMNS = ["timestamp", "source_ip", "user", "action", "outcome",
           "status_code", "method", "path", "user_agent", "attack_type"]

ALIASES = {
    "timestamp": ("timestamp", "time", "datetime", "date_time", "@timestamp", "ts", "date",
                  "event_time", "created_at", "logged_at"),
    "source_ip": ("source_ip", "src_ip", "srcip", "ip", "client_ip", "clientip", "remote_addr",
                  "remote_ip", "source.ip", "source_address", "ip_address"),
    "user": ("user", "username", "user_name", "user.name", "account", "uid"),
    "action": ("action", "event", "event_type", "event_action", "event.action", "activity"),
    "outcome": ("outcome", "result", "event_outcome", "event.outcome"),
    "status_code": ("status_code", "status", "http_status", "response_code", "statuscode",
                    "http.response.status_code"),
    "method": ("method", "http_method", "request_method", "verb", "http.request.method"),
    "path": ("path", "url", "uri", "request_path", "url.path", "endpoint"),
    "user_agent": ("user_agent", "useragent", "agent", "ua", "user_agent.original"),
    "attack_type": ("attack_type", "label", "attack", "threat", "category"),
}
_LOOKUP = {a: f for f, names in ALIASES.items() for a in names}
IMPACT = {
    "source_ip": "no map and no top failing IPs",
    "user": "the user is shown empty",
    "action": "derived from the method and path, or set to 'unknown'",
    "outcome": "derived from the status code, or set to 'unknown'",
    "status_code": "levels based on HTTP errors are not available",
    "method": "left empty",
    "path": "left empty",
    "user_agent": "left empty",
    "attack_type": "not needed, the level is computed from the other columns",
}
_OK = {"ok", "success", "succeeded", "successful", "accepted", "allowed", "pass", "passed", "granted"}
_KO = {"fail", "failed", "failure", "denied", "rejected", "error", "blocked", "invalid", "refused"}
_TS_FORMATS = ("%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%d/%m/%Y %H:%M")

_TS = (r"\d{4}-\d{2}-\d{2}[T ]\d{2}:?\d{2}(?::?\d{2}(?:[.,]\d+)?)?"
       r"(?:Z|[+-]\d{2}(?::?\d{2})?)?")
# Same structure as the grok pattern in logstash/pipeline/txt.conf
TXT_RE = re.compile(
    rf'(?P<timestamp>{_TS}) (?P<source_ip>\S+) (?P<user>\S+) (?P<method>\w+) '
    rf'(?P<path>\S+) (?P<status_code>[+-]?\d+) "(?P<user_agent>.*?)" '
    rf'action=(?P<action>\w+) outcome=(?P<outcome>\w+) label=(?P<attack_type>\w+)'
)
TXT_FORMAT = ('timestamp ip user METHOD path status "user agent" '
              'action=X outcome=Y label=Z')


def cut(v):
    return str(v)[:CELL_MAX]


def norm_name(s):
    return re.sub(r"[\s\-]+", "_", str(s).strip().lower())


def detect_mapping(names):
    """Our field (or None) for each column name, in order. First match wins."""
    used, fields = set(), []
    for n in names:
        f = _LOOKUP.get(norm_name(n))
        if f and f not in used:
            used.add(f)
            fields.append(f)
        else:
            fields.append(None)
    return fields


def detect_delimiter(header_line):
    counts = {d: header_line.count(d) for d in (",", ";", "\t", "|")}
    best = max(counts, key=counts.get)
    return best if counts[best] > 0 else ","


def read_text(path):
    """Decode as UTF-8, else Latin-1 with a warning. Returns (text, warning or None)."""
    with open(path, "rb") as fh:
        raw = fh.read()
    try:
        return raw.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return raw.decode("latin-1"), ("The file is not UTF-8. It was read as Latin-1, "
                                       "so some accented characters may differ.")


def parse_ts(value):
    """ISO 8601 UTC string, or None when the value is not a recognisable date."""
    v = str(value if value is not None else "").strip()
    if not v:
        return None
    dt = None
    if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", v):
        sec = float(v) / (1000 if len(v.split(".")[0]) == 13 else 1)
        dt = datetime.fromtimestamp(sec, timezone.utc)
    else:
        try:
            dt = datetime.fromisoformat(v.replace(",", ".").replace("Z", "+00:00"))
        except ValueError:
            for f in _TS_FORMATS:
                try:
                    dt = datetime.strptime(v, f)
                    break
                except ValueError:
                    pass
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def canon_record(rec, stats):
    """rec: {our field: raw value}. Returns all 10 fields as strings ('' = absent)."""
    out = {c: ("" if rec.get(c) is None else str(rec.get(c)).strip()) for c in COLUMNS}
    raw_ts = out["timestamp"]
    iso = parse_ts(raw_ts)
    if iso:
        out["timestamp"] = iso
    elif raw_ts:
        stats["bad_timestamp"] += 1  # kept as is: Logstash rejects it into logs-errors
    else:
        stats["no_timestamp"] += 1
    if out["source_ip"]:
        try:
            ipaddress.ip_address(out["source_ip"])
        except ValueError:
            stats["bad_ip"] += 1
            out["source_ip"] = ""
    if out["status_code"] and not re.fullmatch(r"\d{1,3}", out["status_code"]):
        stats["bad_status"] += 1
        out["status_code"] = ""
    o = out["outcome"].lower()
    if not o:
        stats["derived_outcome"] += 1
        o = ("success" if int(out["status_code"]) < 400 else "failure") if out["status_code"] else "unknown"
    elif o in _OK:
        o = "success"
    elif o in _KO:
        o = "failure"
    out["outcome"] = o
    if not out["action"]:
        stats["derived_action"] += 1
        out["action"] = "web_request" if (out["method"] or out["path"]) else "unknown"
    if not out["attack_type"]:
        out["attack_type"] = "unknown"
    return {k: v.replace("\r", " ").replace("\n", " ") for k, v in out.items()}


def flatten(obj, prefix="", depth=0):
    out = {}
    for k, v in obj.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict) and depth < 3:
            out.update(flatten(v, key + ".", depth + 1))
        elif isinstance(v, (dict, list)):
            out[key] = json.dumps(v, ensure_ascii=False)
        else:
            out[key] = "" if v is None else str(v)
    return out


def _result(ext, columns, rows, errors, warnings, total, mapping=None, note=None, is_array=False):
    if total == 0 and not errors:
        errors = ["The file contains no records."]
    return {"valid": not errors, "ext": ext, "columns": columns, "rows": rows,
            "errors": errors, "warnings": warnings, "mapping": mapping or [],
            "total_records": total, "note": note, "is_array": is_array}


def _mapping_view(names, fields):
    return [{"source": cut(n) or "(unnamed)", "field": f} for n, f in zip(names, fields)][:MAX_COLUMNS]


def _warnings(fields, names, stats, total, what):
    w = []
    for f in COLUMNS:
        if f not in ("timestamp", "attack_type") and f not in fields:
            w.append(f"No '{f}' column: {IMPACT[f]}.")
    ignored = [n or "(unnamed)" for n, f in zip(names, fields) if f is None]
    if ignored:
        w.append("Columns not used (not stored): " + ", ".join(cut(i) for i in ignored[:10])
                 + (" ..." if len(ignored) > 10 else "") + ".")
    if stats["short_rows"]:
        w.append(f"{stats['short_rows']} rows have fewer cells than the header; missing cells were left empty.")
    if stats["long_rows"]:
        w.append(f"{stats['long_rows']} rows have more cells than the header; the extra cells were dropped.")
    if stats["unparseable"]:
        w.append(f"{stats['unparseable']} lines are not JSON objects; they will be stored as rejected lines.")
    if stats["bad_ip"]:
        w.append(f"{stats['bad_ip']} {what} have an invalid source IP; the IP was left empty.")
    if stats["bad_status"]:
        w.append(f"{stats['bad_status']} {what} have a status code that is not a number up to 999; it was left empty.")
    if stats["derived_outcome"] and "outcome" in fields:
        w.append(f"{stats['derived_outcome']} {what} had no outcome; it was derived from the status code or set to 'unknown'.")
    if stats["derived_action"] and "action" in fields:
        w.append(f"{stats['derived_action']} {what} had no action; it was derived from the method and path or set to 'unknown'.")
    return w


def _ts_check(stats, total, errors, warnings, what):
    bad = stats["bad_timestamp"] + stats["no_timestamp"]
    if total and bad * 2 > total:
        errors.append(f"{bad} of {total} {what} have no readable timestamp. Supported: ISO 8601, "
                      "DD/MM/YYYY HH:MM:SS, Unix seconds or milliseconds.")
    elif bad:
        warnings.append(f"{bad} {what} have an empty or unreadable timestamp; they will be stored as rejected lines.")


def _no_timestamp_error(names):
    return ("No timestamp column found. Rename one column to 'timestamp', 'time', 'datetime' or 'date'. "
            "Columns found: " + ", ".join(cut(n) for n in names[:15]) + ".")


def _process_csv(path, out):
    text, enc_warn = read_text(path)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return _result("csv", [], [], ["The file is empty."], [], 0)
    reader = csv.reader(io.StringIO(text), delimiter=detect_delimiter(lines[0]))
    header = None
    for r in reader:
        if r:
            header = [h.strip() for h in r]
            break
    if not header:
        return _result("csv", [], [], ["The file has no header line."], [], 0)
    fields = detect_mapping(header)
    mapping = _mapping_view(header, fields)
    warnings = [enc_warn] if enc_warn else []
    width = len(header)
    preview, stats, total = [], Counter(), 0
    if "timestamp" not in fields:
        for row in reader:
            if any(c.strip() for c in row):
                preview.append([cut(c) for c in row[:width]])
            if len(preview) >= PREVIEW_ROWS:
                break
        return _result("csv", [cut(h) for h in header][:MAX_COLUMNS], preview,
                       [_no_timestamp_error(header)], warnings, len(preview), mapping=mapping)
    fh = open(out, "w", encoding="utf-8", newline="") if out else None
    try:
        writer = csv.writer(fh, lineterminator="\n") if fh else None
        if writer:
            writer.writerow(COLUMNS)
        for row in reader:
            if not any(c.strip() for c in row):
                continue
            total += 1
            if len(row) < width:
                stats["short_rows"] += 1
            elif len(row) > width:
                stats["long_rows"] += 1
            if len(preview) < PREVIEW_ROWS:
                cells = [cut(c) for c in row[:width]]
                preview.append((cells + [""] * (width - len(cells)))[:MAX_COLUMNS])
            rec = {f: row[i] for i, f in enumerate(fields) if f and i < len(row)}
            c = canon_record(rec, stats)
            if writer:
                writer.writerow([c[k] for k in COLUMNS])
    finally:
        if fh:
            fh.close()
    errors = []
    warnings += _warnings(fields, header, stats, total, "rows")
    _ts_check(stats, total, errors, warnings, "rows")
    return _result("csv", [cut(h) for h in header][:MAX_COLUMNS], preview, errors, warnings, total, mapping=mapping)


def _process_json(path, out):
    text, enc_warn = read_text(path)
    is_array = text.lstrip()[:1] == "["
    items = []
    if is_array:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            return _result("json", [], [], [f"Invalid JSON array (line {e.lineno}, column {e.colno}): {e.msg}"], [], 0)
        items = [(d, json.dumps(d, ensure_ascii=False)) for d in data]
    else:
        for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            if not line.strip():
                continue
            try:
                items.append((json.loads(line), line))
            except json.JSONDecodeError:
                items.append((None, line))
    flat = [flatten(d) if isinstance(d, dict) else None for d, _ in items]
    keys = []
    for f in flat[:200]:  # column detection looks at the first 200 records
        for k in (f or {}):
            if k not in keys and len(keys) < MAX_COLUMNS:
                keys.append(k)
    fields = detect_mapping(keys)
    kmap = dict(zip(keys, fields))
    mapping = _mapping_view(keys, fields)
    warnings = [enc_warn] if enc_warn else []
    note = "JSON array detected. It is converted to one object per line." if is_array else None
    total = len(items)
    preview = []
    for (d, raw), f in list(zip(items, flat))[:PREVIEW_ROWS]:
        if f is None:
            preview.append(([cut(raw)] + [""] * len(keys))[:max(len(keys), 1)])
        else:
            preview.append([cut(f.get(k, "")) for k in keys])
    if total and "timestamp" not in fields:
        return _result("json", keys, preview, [_no_timestamp_error(keys)], warnings, total,
                       mapping=mapping, note=note, is_array=is_array)
    stats = Counter()
    fh = open(out, "w", encoding="utf-8", newline="") if out else None
    try:
        for (d, raw), f in zip(items, flat):
            if f is None:
                stats["unparseable"] += 1
                if fh:
                    fh.write(raw + "\n")  # Logstash rejects it into logs-errors
                continue
            c = canon_record({kmap[k]: v for k, v in f.items() if kmap.get(k)}, stats)
            if fh:
                fh.write(json.dumps({k: v for k, v in c.items() if v != ""}, ensure_ascii=False) + "\n")
    finally:
        if fh:
            fh.close()
    errors = []
    warnings += _warnings(fields, keys, stats, total, "records")
    _ts_check(stats, total, errors, warnings, "records")
    return _result("json", keys, preview, errors, warnings, total, mapping=mapping, note=note, is_array=is_array)


def _process_txt(path, out):
    text, enc_warn = read_text(path)
    lines = [ln for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if ln.strip()]
    total, matched, first_bad, rows = len(lines), 0, None, []
    for n, ln in enumerate(lines, 1):
        m = TXT_RE.fullmatch(ln)
        if m:
            matched += 1
            if len(rows) < PREVIEW_ROWS:
                rows.append([cut(m.group(c)) for c in COLUMNS])
        elif first_bad is None:
            first_bad = n
    errors, warnings = [], [enc_warn] if enc_warn else []
    if "\r" in text:
        warnings.append("Windows line endings (CRLF) were converted to Unix line endings.")
    if total and matched == 0:
        errors.append(f"No line matches the expected format: {TXT_FORMAT}")
    elif total and matched * 2 < total:
        errors.append(f"Only {matched} of {total} lines match the expected format: {TXT_FORMAT}")
    elif matched < total:
        warnings.append(f"{total - matched} of {total} lines do not match the expected format "
                        f"(first: record {first_bad}); they will be stored as rejected lines.")
    if out and not errors:
        with open(out, "w", encoding="utf-8", newline="") as fh:
            fh.write("\n".join(lines) + "\n")
    return _result("txt", COLUMNS, rows, errors, warnings, total)


# ---- .log files: platform format, Apache/Nginx combined access, sshd syslog ----
ACCESS_RE = re.compile(
    r'(?P<source_ip>[0-9A-Fa-f:.]+) \S+ (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) HTTP/[\d.]+" (?P<status_code>\d{3}) (?:\d+|-)'
    r'(?: "[^"]*" "(?P<user_agent>[^"]*)")?'
)
SSHD_RE = re.compile(
    r'(?P<timestamp>[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: '
    r'(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?'
    r'(?P<user>\S+) from (?P<source_ip>\S+) port \d+(?: ssh2)?'
)
LOG_NAMES = {"ours": "platform format", "access": "Apache/Nginx access log",
             "sshd": "sshd authentication log"}


def _iso(dt):
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _syslog_ts(value):
    # No year in syslog: assume the current one, or the previous one if that would be in the future
    now = datetime.now(timezone.utc)
    try:
        dt = datetime.strptime(f"{now.year} {' '.join(value.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    dt = dt.replace(tzinfo=timezone.utc)
    if dt > now + timedelta(days=1):
        dt = dt.replace(year=now.year - 1)
    return _iso(dt)


def _log_record(line):
    """(kind, record) for a supported line, or None. Mirrors logstash/pipeline/log.conf."""
    m = TXT_RE.fullmatch(line)
    if m:
        kind, r = "ours", m.groupdict()
        ts = parse_ts(r["timestamp"])
    else:
        m = ACCESS_RE.fullmatch(line)
        if m:
            kind, r = "access", m.groupdict()
            try:
                ts = _iso(datetime.strptime(r["timestamp"], "%d/%b/%Y:%H:%M:%S %z"))
            except ValueError:
                ts = None
            r["action"] = "web_request"
            r["outcome"] = ""
            r["attack_type"] = ""
            r["user"] = "" if r["user"] == "-" else r["user"]
        else:
            m = SSHD_RE.fullmatch(line)
            if not m:
                return None
            kind, r = "sshd", m.groupdict()
            ts = _syslog_ts(r["timestamp"])
            r["action"] = "login"
            r["outcome"] = "success" if r.pop("result") == "Accepted" else "failure"
    if not ts:
        return None
    try:
        ipaddress.ip_address(r["source_ip"])
    except ValueError:
        return None
    r["timestamp"] = ts
    return kind, r


def _process_log(path, out):
    text, enc_warn = read_text(path)
    lines = [ln for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if ln.strip()]
    total, kinds, rows, stats, first_bad = len(lines), Counter(), [], Counter(), None
    for n, ln in enumerate(lines, 1):
        res = _log_record(ln)
        if res is None:
            if first_bad is None:
                first_bad = n
            continue
        kinds[res[0]] += 1
        if len(rows) < PREVIEW_ROWS:
            c = canon_record(res[1], stats)
            rows.append([cut(c[k]) for k in COLUMNS])
    matched = sum(kinds.values())
    errors, warnings = [], ([enc_warn] if enc_warn else [])
    hint = ("Supported: the platform format, Apache/Nginx combined access log, "
            "and sshd 'Failed/Accepted password' lines.")
    if total and matched == 0:
        errors.append("No line matches a supported .log format. " + hint)
    elif total and matched * 2 < total:
        errors.append(f"Only {matched} of {total} lines match a supported .log format. " + hint)
    elif kinds:
        warnings.append("Formats detected: " + ", ".join(
            f"{LOG_NAMES[k]} ({v})" for k, v in kinds.items()) + ".")
        if matched < total:
            warnings.append(f"{total - matched} of {total} lines do not match a supported format "
                            f"(first: record {first_bad}); they will be stored as rejected lines.")
    if kinds.get("sshd") and not errors:
        warnings.append("Syslog lines have no year or timezone: the current year and UTC were assumed.")
    if "\r" in text:
        warnings.append("Windows line endings (CRLF) were converted to Unix line endings.")
    if out and not errors:
        with open(out, "w", encoding="utf-8", newline="") as fh:
            fh.write("\n".join(lines) + "\n")
    return _result("log", COLUMNS, rows, errors, warnings, total)


_PROCESSORS = {"csv": _process_csv, "json": _process_json, "txt": _process_txt, "log": _process_log}


def validate(path, ext, out=None):
    """Read the whole file once. Writes the normalised copy to `out` when given."""
    try:
        return _PROCESSORS[ext](path, out)
    except csv.Error as e:
        return _result(ext, [], [], [f"The CSV could not be parsed: {e}"], [], 0)

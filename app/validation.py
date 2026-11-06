"""Pre-ingestion validation of uploaded log files.

The rules mirror the Logstash pipelines in logstash/pipeline/, so a file
accepted here parses there. Only the first PREVIEW_ROWS records are checked;
a bad line further down is still caught by Logstash and lands in logs-errors.
"""
import csv
import ipaddress
import json
import re
from datetime import datetime

PREVIEW_ROWS = 10
COLUMNS = ["timestamp", "source_ip", "user", "action", "outcome",
           "status_code", "method", "path", "user_agent", "attack_type"]
REQUIRED_JSON_KEYS = ("timestamp", "source_ip")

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


def _result(ext, rows, errors, total, note=None, is_array=False):
    if total == 0 and not errors:
        errors = ["The file contains no records."]
    return {"valid": not errors, "ext": ext, "columns": COLUMNS, "rows": rows,
            "errors": errors, "total_records": total, "note": note,
            "is_array": is_array}


def _check_values(rec):
    """Semantic checks shared by all formats. Returns an error string or None."""
    ts = str(rec.get("timestamp", "")).replace(",", ".")
    try:
        datetime.fromisoformat(ts)
    except ValueError:
        return f"invalid timestamp '{rec.get('timestamp')}'"
    try:
        ipaddress.ip_address(str(rec.get("source_ip", "")))
    except ValueError:
        return f"invalid source_ip '{rec.get('source_ip')}'"
    status = str(rec.get("status_code", ""))
    if status != "" and not re.fullmatch(r"[+-]?\d+", status):
        return f"status_code '{status}' is not an integer"
    return None


def _validate_csv(path):
    errors, rows, total = [], [], 0
    with open(path, encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if not header:
            return _result("csv", [], ["The file has no header line."], 0)
        if header != COLUMNS:
            if len(header) != len(COLUMNS):
                why = f"the header has {len(header)} columns, expected {len(COLUMNS)}"
            else:
                why = "the header column names or order do not match"
            return _result("csv", [], [f"Line 1: {why}. Expected: {','.join(COLUMNS)}"], 0)
        for row in reader:
            if not row:
                continue
            total += 1
            if total > PREVIEW_ROWS:
                continue
            line = reader.line_num
            if len(row) != len(COLUMNS):
                errors.append(f"Line {line} has {len(row)} columns, expected {len(COLUMNS)}")
                continue
            rows.append(row)
            problem = _check_values(dict(zip(COLUMNS, row)))
            if problem:
                errors.append(f"Line {line}: {problem}")
    return _result("csv", rows, errors, total)


def _cell(v):
    return "" if v is None else str(v)


def _check_json_record(rec, label, errors, rows):
    if not isinstance(rec, dict):
        errors.append(f"{label} is not a JSON object")
        return
    missing = [k for k in REQUIRED_JSON_KEYS if k not in rec]
    if missing:
        errors.append(f"{label} is missing required key(s): {', '.join(missing)}")
        return
    rows.append([_cell(rec.get(c)) for c in COLUMNS])
    problem = _check_values(rec)
    if problem:
        errors.append(f"{label}: {problem}")


def _validate_json(path):
    errors, rows, total = [], [], 0
    with open(path, encoding="utf-8") as fh:
        first = fh.read(4096).lstrip()[:1]
        fh.seek(0)
        if first == "[":
            try:
                data = json.load(fh)
            except json.JSONDecodeError as e:
                return _result("json", [], [
                    f"Invalid JSON array (line {e.lineno}, column {e.colno}): {e.msg}"], 0)
            for i, rec in enumerate(data[:PREVIEW_ROWS], 1):
                _check_json_record(rec, f"Record {i}", errors, rows)
            note = ("JSON array detected. It will be converted to one object "
                    "per line before ingestion.")
            return _result("json", rows, errors, len(data), note=note, is_array=True)
        for n, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            total += 1
            if total > PREVIEW_ROWS:
                continue
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError as e:
                errors.append(f"Line {n} is not valid JSON: {e.msg} (column {e.colno})")
                continue
            _check_json_record(rec, f"Line {n}", errors, rows)
    return _result("json", rows, errors, total)


def _validate_txt(path):
    errors, rows, total = [], [], 0
    crlf_reported = False
    # newline="\n": keep any \r so CRLF files are detected like Logstash sees them
    with open(path, encoding="utf-8", newline="\n") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            total += 1
            if total > PREVIEW_ROWS:
                continue
            if line.endswith("\r"):
                if not crlf_reported:
                    errors.append(f"Line {n} ends with a Windows line break (CRLF), "
                                  "and so do the other lines. Convert the file to "
                                  "Unix line endings (LF).")
                    crlf_reported = True
                continue
            m = TXT_RE.fullmatch(line)
            if not m:
                errors.append(f"Line {n} does not match the expected format: {TXT_FORMAT}")
                continue
            rec = m.groupdict()
            rows.append([rec[c] for c in COLUMNS])
            problem = _check_values(rec)
            if problem:
                errors.append(f"Line {n}: {problem}")
    return _result("txt", rows, errors, total)


_VALIDATORS = {"csv": _validate_csv, "json": _validate_json, "txt": _validate_txt}


def validate(path, ext):
    try:
        return _VALIDATORS[ext](path)
    except UnicodeDecodeError:
        return _result(ext, [], ["The file is not valid UTF-8 text."], 0)
    except csv.Error as e:
        return _result(ext, [], [f"The CSV could not be parsed: {e}"], 0)

# Logstash pipelines

## Where they sit

```mermaid
flowchart LR
  U[Browser upload] --> F[Flask: validate, preview, normalise]
  F -->|metadata and preview| M[(MongoDB)]
  F -->|atomic rename| I[shared ingest folder]
  I --> P1[csv pipeline]
  I --> P2[json pipeline]
  I --> P3[txt pipeline]
  I --> P4[log pipeline]
  P1 & P2 & P3 & P4 --> E[(Elasticsearch)]
  E --> A[Flask API and pages]
  E --> K[Kibana]
```

Flask validates the file and writes a normalised copy into the ingest folder with an atomic rename, so Logstash never reads a half-written file. Logstash picks it up, parses every line and writes to Elasticsearch.

## What happens to one line (same for all four pipelines)

```mermaid
flowchart TD
  A[read one line] --> B[upload id from the file name]
  B --> C{parse ok?}
  C -- no --> X[logs-errors: parse failure]
  C -- yes --> D{timestamp readable?}
  D -- no --> Y[logs-errors: invalid timestamp or missing]
  D -- yes --> E[types and ECS field names]
  E --> G[GeoIP enrichment]
  G --> H[keep the raw line]
  H --> I[level, service and readable message]
  I --> Z[logs-security-YYYY.MM.dd]
```

## The four pipelines

| Pipeline | Reads | Parsing filter | Rejection reasons |
|---|---|---|---|
| csv | `*.csv` | `csv` with the 10 platform columns | `csv_parse_failure`, `missing_columns` (no timestamp), `invalid_timestamp` |
| json | `*.json` | `json`, one object per line | `json_parse_failure`, `missing_fields` (no timestamp), `invalid_timestamp` |
| txt | `*.txt` | `grok`, one pattern | `grok_parse_failure`, `invalid_timestamp` |
| log | `*.log` | `grok`, three patterns tried in order (platform, Apache/Nginx access, sshd) | `grok_parse_failure`, `invalid_timestamp` |

## The stages and why each exists

| Stage | Filter | Why |
|---|---|---|
| 1 Input | `file`, read mode | Each upload is processed once; the file is deleted after reading and no sincedb is kept, because inode numbers are reused and Logstash would silently skip new uploads |
| 2 Upload id | `ruby` | The name is `<upload_id>__<name>`; the id on each event lets the status page count indexed and rejected events per upload |
| 3 Parse | `csv`, `json` or `grok` | Turns a text line into fields |
| 4 Timestamp | `date` | Sets `@timestamp` in UTC; unreadable values are rejected, not guessed |
| 5 Types | `mutate convert` | Status code becomes a number so Elasticsearch can filter 4xx and 5xx |
| 6 ECS names | `mutate rename` | Standard field names (`source.ip`, `user.name`) shared by the template, the API and Kibana |
| 7 GeoIP | `geoip` | Country, city and map location for the map and the country indicators |
| 8 Raw line | `mutate copy` | The original line stays in `event.original` for the detail view |
| 9 Derived fields | `ruby` | `log.level`, `service.name` and a readable message, computed once so every format filters the same way |
| 10 Error routing | conditionals | Every failure gets an `error_reason`, so no line is lost silently |
| 11 Output | `elasticsearch` | Good events go to the daily index, rejected ones to `logs-errors` |

## Why this design

- **One pipeline per format.** Each parsing rule stays short and testable, and a problem in one format cannot stop the others.
- **Flask normalises before Logstash.** Uploaded files can have other column names, delimiters or date formats. Flask matches them to the platform fields and writes the fixed layout, so the pipelines stay simple.
- **Nothing is dropped.** A bad line is stored in `logs-errors` with its reason, so a file can finish as `done` with rejected lines instead of failing as a whole.

## Level mapping (stage 9)

| Condition | Level |
|---|---|
| attack type `sqli` | CRITICAL |
| attack type `brute_force` or `forbidden_country`, or HTTP 5xx | ERROR |
| failed login, or HTTP 4xx | WARNING |
| anything else | INFO |

DEBUG exists in the filters but this data never produces it. The attack type is a label written by the simulator. Real logs do not have it, so alert rules must rely on behaviour (failed logins per IP), not on that label.

## Known limits

- A Logstash restart while a file is being read re-reads that file, which duplicates its events.
- `.log` supports three layouts; other syslog lines and multi-line entries are rejected.
- Syslog timestamps have no year or timezone: the current year and UTC are assumed.
- A source host written as a name, not an IP, is rejected because `source.ip` is typed as `ip`.

## Presenting it in two minutes

1. The browser uploads a file; Flask validates it, shows a preview and hands it over safely.
2. Logstash has one pipeline per format. Show the stages in one file (`csv.conf`) and say the others follow the same ten stages.
3. Every line ends up in exactly one place: the daily index or `logs-errors` with a reason.
4. Show a rejected line in the upload details, and the readable message next to the raw line.

See also: [the streaming path (Kafka)](streaming.md).

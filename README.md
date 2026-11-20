# security-log-monitoring-platform

## Kibana dashboard

The dashboard is saved in `kibana/dashboard.ndjson` (data view `logs-security-*`, a timeline of failed logins,
a map of suspicious connections and the top 10 IPs with failures).

To restore it on a new machine: open Kibana (http://localhost:5601), go to Stack Management, Saved Objects,
click Import, choose `kibana/dashboard.ndjson` and keep the default options.

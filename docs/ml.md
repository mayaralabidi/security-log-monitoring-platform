# ML anomaly detection (SCRUM-99, SCRUM-104)

## Pre-registered success criteria for v2 (written 19 December 2026, before the final seeds were generated)

Judged once, on final seeds 61 to 65, each run for 6 simulated hours with attack episodes. Targets, not promises.

- S1 Coverage: IP-level recall of at least 90% on sqli variants, and at least 80% on two more attack families where at
  least one rule baseline scores under 50%. Every episode counts in the denominator, including those that never reach
  MIN_EVENTS. Families: brute_force, sqli, xss, path_traversal, scanner, credential_stuffing.
- S2 Noise: at most 1 false IP per 100 normal IP-days on the hard-negative normal traffic (115 normal IPs per seed,
  about 144 IP-days over the five final seeds). The result is a point estimate with its exact 95% interval. With under
  300 IP-days a rate this small cannot be certified, and the report says so.
- S3 Speed: median time to detect of at most 60 s from the first malicious event, for attacks that last 60 s or more.
- S4 Integrity: no use of attack_type, log.level or event.original (unit test stays green); ground truth only in a
  separate file; final seeds opened once; thresholds fixed on data the models never saw.

## Scope decisions made after the v1 diagnosis

- forbidden_country (no geography in raw Kafka messages) and slow_brute_force (one attempt every 35 to 90 s, so no
  60 s window reaches MIN_EVENTS) are out of ML scope. They are rule problems, handled in the alerting module.
- Decision unit: one window above a calibrated threshold, because episodes last only 4 to 7 windows. Persistence rules
  (k windows) were measured and lose recall without removing the noise.
- Hybrid: a Random Forest (supervised: learns request content and known behaviours) plus an Isolation Forest
  (unsupervised: novelty in volume and shape). An IP is flagged if either exceeds its threshold.

## Protocol

Seeds 21 to 25 and 41 to 45 are used up. Development seeds 51 to 55 (attacks) train and tune freely. Seeds 56 to 59
(6 h, normal only) calibrate the two thresholds on data the models never saw. Final seeds 61 to 65 are run once and
reported whatever comes out. If S1 to S3 are not met, the result is frozen and reported as it is.

## Amendment, 19 December 2026 (before any final seed exists)

S1 says "two more families where at least one rule baseline scores under 50%". Read literally this is vacuous: the SQL
regex scores 0% on every non-SQL family, so brute force would count as a family the rules do not cover although the
failed-login rule catches all of it. The criterion is applied as: the best of the three rule baselines (R1 failed
logins in 5 min, R2 SQL regex, R3 failed logins in 24 h) scores under 50% on that family.

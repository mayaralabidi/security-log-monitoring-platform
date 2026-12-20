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

## Results on the final seeds (run once, 19 December 2026)

Model 20261218-233012, frozen at tag `ml-v2-frozen`: Random Forest and Isolation Forest on the 17 v2 features, trained on
development seeds 51 to 55, thresholds t_rf 0.9366 and t_if 0.7235 set on the normal-only seeds 56 to 59. Evaluated on
seeds 61 to 65, 6 simulated hours each: 575 normal IPs (143.8 IP-days) and 616 attack episodes. 38 unit tests passed
before the final seeds were generated. Every episode counts in the denominators.

| Family | Episodes | Hybrid | R1 failed logins 5 min | R2 SQL regex | R3 failed logins 24 h |
| --- | --- | --- | --- | --- | --- |
| brute_force | 106 | 100.0% | 100.0% | 0.0% | 100.0% |
| credential_stuffing | 63 | 100.0% | 100.0% | 0.0% | 100.0% |
| sqli | 136 | 99.3% | 0.0% | 100.0% | 0.0% |
| xss | 76 | 98.7% | 0.0% | 0.0% | 0.0% |
| path_traversal | 74 | 98.6% | 0.0% | 0.0% | 0.0% |
| scanner | 60 | 100.0% | 0.0% | 0.0% | 0.0% |
| forbidden_country (rule scope) | 68 | 0.0% | 0.0% | 0.0% | 0.0% |
| slow_brute_force (rule scope) | 33 | 0.0% | 0.0% | 0.0% | 100.0% |

False IPs on normal traffic per 100 IP-days (exact 95% interval): hybrid 0 (0 to 2.57), R1 23.65 (16.38 to 33.05), R2 0
(0 to 2.57), R3 368.70 (337.98 to 401.46). Time to detect, hybrid, six families, attacks of 60 s or more: median 11.0 s,
p90 21.5 s (offline, 10 s window grid, without Kafka and worker latency).

Criteria: S1 met (sqli 99.3%; scanner, xss and path_traversal at 98.6% or more where the best rule scores 0%). S2: 0
observed false IPs; the sample cannot certify the target of 1 per 100 IP-days (upper bound 2.57). S3 met. S4 met.

What this does not show. On sqli the regex rule is as good as the hybrid. The final seeds use the same generators and
payload lists as the development seeds, so the test is on unseen episodes, not unseen attack strings; leave-one-family-out
on development data gave 88 to 92% on injection families left out of training and 0% for a scanner left out of the
Random Forest, which the Isolation Forest half detects at 80%. A purpose-written rule for scanner or xss was not
measured. All traffic is simulated.

## Live integration (19 December 2026)

The ml-worker loads the frozen bundle (model 20261218-233012, hash recorded in the tag `ml-v2-frozen`) and a sidecar
file `hybrid_v2.explain.json` holding the mean and standard deviation of each feature over normal development windows,
used only for the explanation. A window is flagged when the Random Forest probability exceeds t_rf (0.9366) or the
Isolation Forest score exceeds t_if (0.7235), as in the evaluation. The stored `score` is the larger of rf/t_rf and
if/t_if, with `threshold` 1.0, so the Anomalies tab needed no change; rf_score, if_score and detected_by are stored as
well. Smoothed ratios are left out of the explanation because they repeat the raw ratio.

Checks. Inside the offline range the streaming hybrid flags exactly the same windows as the offline evaluation (536 of
536 on one development seed); it also evaluates the 50 s after an attack ends, which the offline helper skips. Live runs
with `stream.py`: seed 72 (900 events) flagged both sqli attackers and neither forbidden_country source, with no IP
outside the truth file; seed 71 flagged the brute-force and the sqli attacker. The worker uses about 96 MiB and 0.2% CPU
when idle. The Anomalies tab was checked in the browser (dark, light reported): episode list, scores against the
threshold 1.00, explanation chips, model card. Not clicked in a browser: the Review and Dismiss buttons (the API review
flow has its own tests).

Retraining: `python -m ml.train2`, `python -m ml.calibrate` on fresh normal-only seeds, `python -m ml.make_explain`
(commands in the header of each script), then a new evaluation on new seeds. The results above belong to the frozen
model only.

## Limits to report

- All data is simulated by the project's own generators; the results measure the method against these scenarios, not
  against real intrusions. Payload lists are shared by development and final seeds. Leave-one-family-out gave 88 to 92%
  on injection families left out of training and 0% for a scanner left out of the Random Forest.
- The thresholds are calibrated on one normal-traffic profile. The older simulator profile (one 2-hour run, 26 IPs) gave
  no false IP against the frozen model; no other profile was tested.
- The false-IP target cannot be certified: 0 observed in 143.8 IP-days, upper bound 2.57 per 100 IP-days.
- On sqli the SQL regex rule is as good as the model; the model's value is the families without a signature rule.
- Event-time watermark: windows advance only when events arrive, so the last windows of an attack on a fully idle
  system wait for the next event (seen once: three attack IPs were stored after a data reset, when the next stream
  started). Detection of an ongoing attack is not delayed. After a data reset, restart the worker.
- forbidden_country (no geography in the raw messages) and slow_brute_force (its windows never reach 5 events) belong
  to the alert rules, not to the model.
- The pickle depends on scikit-learn 1.5.2, the version in both the worker image and the development environment.

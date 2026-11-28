# Decisions, trade-offs and things found along the way

## Partition by entity, not by source

Events are keyed by user (else host, else IP). Stateful detections are
per entity (brute force per user, egress per host), so co-locating an
entity's events on one partition gives ordering and single-writer state
without distributed locks. Cost: a hot entity can skew a partition, and
detections that group by a different field than the key (password spray
groups by source IP) still need shared state, which is why windows live in
Redis rather than worker memory.

## At least once plus idempotency, not exactly once

Kafka transactions could make consume-process-produce exactly once, but the
side effects that matter here (Redis windows, ClickHouse rows) sit outside
Kafka's transaction. Instead every step is idempotent (see architecture).
Simpler to operate, and the failure benchmark verifies it.

## Event time everywhere

Windows, suppression and baselines use the event timestamp. Replaying a
day of historical logs then yields the same alerts as live processing.
Cost: a source with a skewed clock can open or close windows early; ingest
rejects events more than 15 minutes in the future.

## State cache flushed per batch

The first version read and wrote Redis for every anomaly update. A batch
took about 1 s because each partition goroutine did several sequential
round trips per event, and detection p95 was around 5 s. Reads now hit a
per-worker cache, writes go out in one pipeline per batch before the
commit, and the cache is dropped on rebalance. Together with smaller polls
(500 records), p95 detection latency fell to about 25 ms at 10k eps.

## Isolation Forest needs an envelope guard

Measured, not assumed: a 2.4 GB upload scored like a 99.9th-percentile
benign flow for every `max_samples` from 256 to 4096. Tree ensembles split
within the training range, so far-out points are isolated at the same depth
as the most extreme benign point. The exporter records each feature's
training range, and points beyond range + 25% score as maximally anomalous.
The forest still handles unusual combinations inside the range. The per-host
egress z-score catches the same exfiltration independently.

## Sigma, not a custom DSL

Writing rules in Sigma means community rules run unchanged (five vendored
SigmaHQ rules prove it) and analysts can read them. Correlation uses Sigma
v2 meta-rules rather than an invented syntax.

## Deterministic investigation fallback

The LLM investigator is optional. Without a model, or when the model's
answer fails citation validation, a deterministic summariser builds the
report from the same evidence. The dashboard labels which mode produced a
report. A summary that cannot point to evidence is treated as worse than
no summary.

## Benchmark realism bugs that were fixed, not tuned away

- With 200 users at 5,000 eps each simulated person logged in several times
  a second, so the 3% typo rate produced real brute-force-then-success
  patterns (53 "false positives"). The benchmark org now scales users with
  event rate, and logins are 3% of traffic.
- Every user worked 07:00–19:00 UTC, so a live run at midday had no valid
  off-hours victim. Users now work local hours by city time zone.
- A scenario reused the same off-hours victim twice; the first odd login was
  (correctly) folded into the baseline, which hid the second.
- Correlation evidence lists were capped but not windowed, so alerts showed
  logins from days earlier. Evidence entries now carry timestamps and are
  filtered to the window.

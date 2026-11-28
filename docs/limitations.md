# Limitations

## Validation

- **The scenario generator and most rules come from the same author.**
  18/18 detection shows the pipeline, windows, chaining and failover behave
  as designed. It is not evidence of how the rules perform on real attacker
  behaviour. External checks so far: five SigmaHQ rules run unchanged and
  match realistic command lines, and the Isolation Forest is trained on a
  different generator seed than the benchmark. Replaying public datasets
  (OTRF Security-Datasets, Splunk attack_data) through the field mapping is
  the next step.
- False-positive counts are on synthetic benign traffic, which is far more
  regular than real enterprise telemetry.

## Benchmarks

- One laptop (Apple M3, 8 GB) runs Kafka (single broker, replication 1),
  ClickHouse, Redis, ingest, three detectors, two sinks and the load
  generator. The 10k eps target was met with that contention. It does not
  establish a ceiling, and replication 1 means "acknowledged" survives
  process crashes, not broker disk loss. The Terraform config uses
  replication 3 and `min.insync.replicas=2`.
- Detection latency is ingestion-to-alert for scenario alerts. It excludes
  how long a source takes to ship logs to ingest.

## Functional gaps

- Sigma modifiers `base64`, `base64offset`, `expand` and field references
  are not supported (rules using them fail to compile rather than silently
  not matching). Placeholders and pipelines (field mapping configs) are not
  implemented; the event model resolves common field aliases instead.
- Correlations re-fire at most once per window per group. A sustained
  attack produces one alert per window, not an incident timeline. Grouping
  related alerts into incidents is not implemented.
- Anomaly state for an entity seen on two partitions (a host used by two
  users) can lose a concurrent update. Only the running baseline is
  affected, by one sample.
- The API has no authentication; it is meant to sit behind an SSO proxy.
  AgentShield (the companion project) shows the tenant and RBAC model this
  would use.
- Terraform is validated, never applied.

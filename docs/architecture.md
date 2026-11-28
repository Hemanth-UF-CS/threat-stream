# Architecture

```mermaid
flowchart LR
    subgraph Sources
        S1[Endpoint · Sysmon]
        S2[Auth · Okta / Windows]
        S3[Network · Zeek]
        S4[Cloud · CloudTrail]
    end
    S1 & S2 & S3 & S4 -->|NDJSON over HTTP| I[ingest ×N]
    I -->|key = entity, acks=all| K[(Kafka · ts.events<br/>12 partitions)]
    K -->|group ts-detector| D[detector ×N<br/>Sigma · correlation · anomaly]
    D <-->|windows, baselines| R[(Redis)]
    D -->|alerts| KA[(Kafka · ts.alerts)]
    D -->|poison / failed| DLQ[(ts.events.dlq)]
    K -->|group ts-sink| SK[sink ×N]
    KA --> SK
    SK -->|batched inserts| CH[(ClickHouse)]
    KA -->|live tail| API[api]
    CH --> API
    API --> UI[SOC dashboard]
    API -->|evidence-cited prompt| LLM[LLM · optional]
```

## Data flow and guarantees

| Stage | What it does | Guarantee |
|---|---|---|
| ingest | Validates, normalises, assigns a content-hash id, produces keyed by entity (user, else host, else IP) | `202` only after Kafka acks every accepted event (acks=all, idempotent producer). `429 Retry-After` when in-flight produces exceed the limit |
| ts.events | 12 partitions, keyed by entity | Per-entity order; a user's events always reach one worker |
| detector | Sigma match → correlation → anomaly → alerts | At least once: offsets committed only after alerts and state are durable |
| sink | Batches up to 20k records into ClickHouse | Commits only after insert succeeds; retries forever with backoff |
| ClickHouse | `ReplacingMergeTree` keyed by event / alert id | Redelivered duplicates collapse to one row |

### Why redelivery is safe

A worker can crash anywhere between poll and commit, and the batch is
redelivered to whoever owns the partition next. Each piece is idempotent:

- **Event ids** are content hashes, so retried ingests are the same events.
- **Correlation windows** are sets keyed by event id (event_count) or value
  (value_count), so re-adding the same event changes nothing.
- **Alert ids** are deterministic: `hash(rule, event)` for single-event
  rules, `hash(window key, triggering event)` for correlations.
- **Suppression** (one alert per rule × entity per window) records which
  event fired. The same event re-fires on redelivery instead of being
  swallowed by its own suppression record. This case was found while
  designing the crash path and is covered by a test.

The failure benchmark checks all of this end to end: SIGKILL a detector and a
sink mid-stream, then verify every acknowledged event id is in ClickHouse
and every scenario still produced its alert.

## Detection

```mermaid
flowchart TB
    E[event] --> LS[logsource mapping<br/>category · product · service]
    LS --> IDX[rule index]
    IDX --> M{Sigma match}
    M -->|alerting rule| SUP[suppression<br/>rule × entity × window]
    M -->|referenced by correlation| C[correlator]
    C -->|event_count · value_count · temporal| C2{threshold?}
    C2 -->|chained| C
    C2 --> A[alert]
    SUP --> A
    E --> AN[anomaly detectors]
    AN --> SUP2[suppression] --> A
```

**Sigma engine** (`internal/sigma`). Rules are compiled once into matcher
trees and indexed by logsource, so an event is checked only against
applicable rules (about 1 µs per event against the vendored SigmaHQ set).
It supports value lists, wildcards, `null`, the full condition grammar and
the modifiers real rules use: `contains`, `startswith`, `endswith`, `all`,
`re`, `cidr`, numeric comparisons, `exists`, `windash`. Unsupported
modifiers fail compilation loudly rather than never matching. Five SigmaHQ
rules are vendored unchanged as a compatibility check.

**Correlation** (`internal/correlate`). Sigma correlation rules over
sliding event-time windows, with state in Redis sorted sets updated by
atomic Lua scripts. Chaining (a correlation referencing a correlation) is
supported and checked for cycles; "brute-force burst, then success" is built
that way so single typos followed by a login never fire.

**Anomaly** (`internal/anomaly`):

| Detector | Method | State |
|---|---|---|
| Impossible travel | Haversine distance / time between consecutive successful logins; > 900 km/h and > 500 km | last login per user |
| Login hour | Smoothed per-user hour histogram with exponential decay; fires below 1% after 20 logins | 24 counters per user |
| Egress | Welford mean/variance of log(bytes) per host; z ≥ 6 after 30 flows; outliers excluded from the update | 3 floats per host |
| Isolation Forest | 100 trees trained in scikit-learn on benign flows, scored in Go; plus a training-envelope guard | model file |

Anomaly state is read through a per-worker cache and flushed to Redis once
per batch, before offsets are committed. The cache is dropped on every
partition rebalance. This cut per-batch time by about 4× (see decisions).

## Scaling

- Ingest is stateless; scale on CPU.
- Detectors scale up to the partition count (12). Cooperative-sticky
  rebalancing moves only the partitions that change owner.
- Redis carries roughly one correlation script call per event (measured
  with `INFO commandstats` on a 205k-event run: about 228k `EVALSHA` calls,
  38 µs each inside Redis). At much higher rates Redis Cluster, keyed by
  the same entity, would be the next step.
- ClickHouse ingest is batched (20k rows); the events table is partitioned
  by day with a 30-day TTL and bloom-filter indexes on user, host and id
  for evidence lookups.

# ThreatStream

A distributed threat detection pipeline. Security telemetry (endpoint,
authentication, network, cloud) flows through Kafka to stateless Go
workers that run **Sigma rules**, **sliding-window correlations** and
**ML/statistical anomaly detectors**, raise ATT&CK-mapped alerts, and store
everything in ClickHouse. Analysts work alerts in a SOC dashboard with
**evidence-cited incident summaries**.

![Alert queue with investigation](docs/screenshots/investigation.png)

## Results

Machine-generated reports are in [`benchmarks/results/`](benchmarks/results/),
reproducible with `benchmarks/run.sh`. One machine (Apple M3, 8 GB) runs
everything: Kafka, ClickHouse, Redis, ingest, three detector workers, two
sinks and the load generator.

| | Normal run | With failures |
|---|---|---|
| Events (benign + 54 injected attack runs) | 1,001,110 | 1,001,110 |
| Throughput through ingest → Kafka → workers → ClickHouse | **9,973 eps** | **9,966 eps** |
| Detection latency, ingest → alert, p50 / p95 | **12 / 56 ms** | **12 / 37 ms** (p99 613 ms during rebalance) |
| Acknowledged events missing from storage | **0** | **0** |
| Attack scenarios detected (18 types × 3 runs) | **18 / 18** | **18 / 18** |
| False-positive alerts on 1M benign events | 28 | 28 |

The failure run sends `SIGKILL` to one of three detector workers and one of
two sinks 30 s into the stream, then restarts the detector 20 s later.

Other numbers: Sigma matching about 1 µs per event against the vendored
SigmaHQ rules; 102 automated tests (98 Go including Redis and ClickHouse
integration, 4 dashboard), plus a CI job that runs the full pipeline on
real Kafka/ClickHouse/Redis at reduced scale.

## Architecture

```mermaid
flowchart LR
    SRC[Sysmon · Okta · Zeek · CloudTrail] -->|NDJSON| I[ingest]
    I -->|keyed by entity, acks=all| K[(Kafka)]
    K --> D[detector workers]
    D <-->|windows · baselines| R[(Redis)]
    D -->|alerts| K
    D -->|poison events| DLQ[(DLQ)]
    K --> S[sink] --> CH[(ClickHouse)]
    CH --> A[api] --> UI[SOC dashboard]
    A -.->|evidence-cited prompt| L[LLM, optional]
```

Delivery is **at least once with idempotent effects**: content-hash event
ids, deterministic alert ids, set-based windows, and `ReplacingMergeTree`
storage. Offsets are committed only after alerts and state are durable.
Details in [architecture](docs/architecture.md), with
[decisions and trade-offs](docs/decisions.md) and
[limitations](docs/limitations.md).

## Detection

| Layer | What | Examples |
|---|---|---|
| Sigma | Compiled matcher trees indexed by logsource; modifiers incl. `windash`, `cidr`, `re`, numeric; five SigmaHQ rules vendored unchanged | Mimikatz command line, certutil download, CloudTrail StopLogging, encoded PowerShell, shadow-copy deletion |
| Correlation | Sigma `event_count`, `value_count`, `temporal`, plus chaining; event-time windows in Redis via atomic Lua | brute force, password spray, burst-then-success, port scan, lateral movement, DNS tunnelling, mass encryption |
| Anomaly | Impossible travel; per-user login-hour baseline; per-host egress z-score; Isolation Forest (scikit-learn, scored natively in Go) | data exfiltration, off-hours logins, logins from two continents |

Every alert carries ATT&CK techniques and tactics, the triggering entity,
evidence event ids and its detection latency.

**Investigation.** `POST /api/alerts/{id}/investigate` gathers the alert's
evidence and the entity's surrounding events, numbers them `E1..En`, and
asks any OpenAI-compatible model (for example through the
[AgentShield](https://github.com/Hemanth-UF-CS/agent-shield) gateway) for a
JSON report. Every statement must cite evidence; uncited or unknown
citations are dropped. Without an LLM, or if validation leaves nothing, a
deterministic summariser produces the report from the same evidence.

![ATT&CK coverage](docs/screenshots/attack-matrix.png)

## Run it

**Docker Compose** (everything, one command):

```bash
docker compose -f deploy/docker-compose.yml up --build
# dashboard + API http://localhost:8090 · ingest http://localhost:8081/v1/events · Grafana http://localhost:3000
```

**Native** (what the benchmarks use; macOS with Homebrew):

```bash
brew install kafka redis && brew install --cask clickhouse
kafka-storage format -t $(kafka-storage random-uuid) -c deploy/local/kafka.properties
kafka-server-start deploy/local/kafka.properties &
clickhouse server --config-file=deploy/local/clickhouse/config.xml &
(cd services && go build -o ../bin/ ./cmd/...)
deploy/local/stack.sh start 3 2           # ingest, 3 detectors, 2 sinks
(cd services && ../bin/bench -events 100000 -eps 5000)
TS_RULES_DIR=rules TS_DASHBOARD_DIR=dashboard/dist ./bin/api   # http://localhost:8090
```

Send your own events:

```bash
curl -s localhost:8081/v1/events -d '{"ts":"2026-11-28T12:00:00Z","category":"process","source":"sysmon",
  "host":"ws-1","user":"alice","action":"process_start",
  "fields":{"Image":"C:\\Windows\\System32\\vssadmin.exe","CommandLine":"vssadmin delete shadows /all"}}'
```

The ingest endpoint accepts JSON arrays and newline-delimited JSON. Requests
are limited to 16 MiB. An NDJSON line over 1 MiB is rejected by physical line
number, and valid lines later in the same request are still sent to Kafka. A
`202` acknowledges the accepted records, so check the response for rejected
lines before treating the whole batch as accepted.

**Kubernetes**: `kubectl apply -k deploy/k8s/overlays/kind` (restricted pods,
HPAs capped at the partition count, PDB for detectors).
**AWS**: `deploy/terraform/aws` (VPC, EKS, MSK with RF 3 / min ISR 2,
ElastiCache); validated in CI, not applied.

## Repository layout

```
services/   Go: ingest, detector, sink, api, bench; Sigma engine, correlation, anomaly, store
rules/      ThreatStream rules and vendored SigmaHQ rules (Sigma YAML)
ml/         Isolation Forest training and export (scikit-learn); exported model
dashboard/  React + TypeScript SOC console
deploy/     Compose, Kubernetes, Terraform (AWS), local Kafka/ClickHouse configs, Grafana
benchmarks/ run.sh and committed results
docs/       architecture, decisions, limitations, screenshots
```

## License

MIT. Files in `rules/sigmahq/` are under the Detection Rule License 1.1 (see the notice there).

#!/usr/bin/env bash
# Reproduces benchmarks/results/pipeline_1m.json and pipeline_1m_failure.json.
# Needs Kafka, ClickHouse and Redis running locally (see README) and built binaries in bin/.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
reset() {
  "$ROOT"/deploy/local/stack.sh stop >/dev/null || true
  redis-cli -n "${TS_REDIS_DB:-2}" flushdb >/dev/null
  clickhouse client --multiquery -q "TRUNCATE TABLE IF EXISTS threatstream.events; TRUNCATE TABLE IF EXISTS threatstream.alerts"
  "$ROOT"/deploy/local/stack.sh start 3 2 >/dev/null
  sleep 5
}
cd services
reset
../bin/bench -events 1000000 -eps 10000 -rounds 3 -out ../benchmarks/results/pipeline_1m.json
reset
../bin/bench -events 1000000 -eps 10000 -rounds 3 \
  -chaos "../deploy/local/stack.sh kill-detector 2; ../deploy/local/stack.sh kill-sink 1; sleep 20; ../deploy/local/stack.sh start-detector 2" \
  -chaos-at 30s -out ../benchmarks/results/pipeline_1m_failure.json

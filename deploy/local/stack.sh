#!/usr/bin/env bash
# Local process supervisor for development, benchmarks and failure tests.
#   deploy/local/stack.sh start [detectors] [sinks]
#   deploy/local/stack.sh stop
#   deploy/local/stack.sh kill-detector N   (SIGKILL worker N, simulating a crash)
#   deploy/local/stack.sh start-detector N
# Expects Kafka on :9092, ClickHouse on :9000, Redis on :6379 (see README).
set -euo pipefail
cd "$(dirname "$0")/../.."
RUN=.data/run
mkdir -p "$RUN"
export TS_KAFKA_BROKERS=${TS_KAFKA_BROKERS:-localhost:9092}
export TS_REDIS_DB=${TS_REDIS_DB:-2}
export TS_RULES_DIR=rules TS_IFOREST=ml/models/iforest.json

start_one() { # name admin-port cmd...
  local name=$1 port=$2; shift 2
  TS_ADMIN_ADDR=":$port" nohup "$@" > "$RUN/$name.log" 2>&1 &
  echo $! > "$RUN/$name.pid"
  echo "started $name (pid $!, metrics :$port)"
}

case "${1:-}" in
  start)
    nd=${2:-3}; ns=${3:-2}
    start_one ingest 9101 bin/ingest
    for i in $(seq 1 "$nd"); do start_one "detector-$i" $((9110 + i)) bin/detector; done
    for i in $(seq 1 "$ns"); do start_one "sink-$i" $((9130 + i)) bin/sink; done
    ;;
  start-detector) start_one "detector-$2" $((9110 + $2)) bin/detector ;;
  start-sink) start_one "sink-$2" $((9130 + $2)) bin/sink ;;
  kill-detector) kill -9 "$(cat "$RUN/detector-$2.pid")" && echo "SIGKILL detector-$2" ;;
  kill-sink) kill -9 "$(cat "$RUN/sink-$2.pid")" && echo "SIGKILL sink-$2" ;;
  stop)
    for f in "$RUN"/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; rm -f "$f"; done
    echo stopped
    ;;
  *) echo "usage: $0 start [detectors] [sinks] | stop | kill-detector N | start-detector N | kill-sink N | start-sink N"; exit 2 ;;
esac

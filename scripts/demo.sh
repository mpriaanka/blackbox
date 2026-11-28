#!/usr/bin/env bash
# Live expo demo: starts the recorder, injects a REAL (bounded) fault, shows the report.
# usage: scripts/demo.sh [io|cpu|mem]      (default: io)   - run from the project root
set -euo pipefail
KIND="${1:-io}"
export PYTHONPATH="${PYTHONPATH:-src}"
PY="${PY:-python3}"
DIR="$(mktemp -d /tmp/blackbox-demo.XXXXXX)"
trap 'kill ${REC:-0} 2>/dev/null || true; wait 2>/dev/null || true' EXIT

# demo-sized thresholds so a short, safe stress is enough to trip them
read -r AVAIL_PCT TOTAL_MB < <($PY - <<'PY'
import re
m=dict((l.split(":")[0],int(l.split()[1])) for l in open("/proc/meminfo"))
print(round(100*m["MemAvailable"]/m["MemTotal"],1), m["MemTotal"]//1024)
PY
)
MEM_CRIT=$($PY -c "print(max(6.0, round($AVAIL_PCT-15,1)))")
LEAVE_MB=$($PY -c "print(int($TOTAL_MB*($MEM_CRIT-3)/100))")
cat > "$DIR/demo.toml" <<TOML
data_dir = "$DIR/data"
interval = 0.5
pre_s = 8
post_s = 3
cooldown_s = 30
mem_avail_pct_crit = $MEM_CRIT
psi_io_full_crit = 8
psi_cpu_some_crit = 60
sched_delay_ms_crit = 400
TOML

echo ">> recorder starting (data in $DIR)"
$PY -m blackbox record --config "$DIR/demo.toml" > "$DIR/record.log" 2>&1 &
REC=$!
# Wait until the recorder is really running (with eBPF it first compiles a kernel program, which
# can take a minute on a small VM). Injecting the fault before that would starve the recorder.
for _ in $(seq 1 240); do
  grep -q "recording every" "$DIR/record.log" 2>/dev/null && break
  kill -0 $REC 2>/dev/null || { echo "recorder exited early:"; cat "$DIR/record.log"; exit 1; }
  sleep 0.5
done
echo ">> recorder ready; recording a calm baseline"
sleep 10                                  # let it record a calm baseline
echo ">> injecting fault: $KIND"
$PY -m blackbox stress "$KIND" --seconds 14 --leave-mb "$LEAVE_MB" --scratch "$DIR/scratch" ${BB_WORKERS:+--workers "$BB_WORKERS"}
echo ">> fault over; waiting for the report"
sleep 5
kill -INT $REC; wait $REC 2>/dev/null || true; REC=0
cat "$DIR/record.log" | grep -v '^\[blackbox\] \(recording\|stopped\)' || true
echo
echo ">> HTML report: $(ls "$DIR"/data/reports/*.html 2>/dev/null | tail -1)"
echo ">> browse:      $PY -m blackbox serve --dir $DIR/data/reports"
trap - EXIT

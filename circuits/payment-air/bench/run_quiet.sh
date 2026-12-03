#!/usr/bin/env bash
# Like run.sh, but before every run wait until the 1-minute load average is below $MAXLOAD
# (default 4), at most $MAXWAIT seconds (default 1800); the load at start is recorded.
# Usage: bench/run_quiet.sh "<mode> <N> <log_stacked>" ...
set -uo pipefail
cd "$(dirname "$0")/.."
MAXLOAD=${MAXLOAD:-4}
MAXWAIT=${MAXWAIT:-1800}
for spec in "$@"; do
  waited=0
  while awk -v m="$MAXLOAD" '{exit !($1 >= m)}' /proc/loadavg && [ "$waited" -lt "$MAXWAIT" ]; do
    sleep 10
    waited=$((waited + 10))
  done
  load=$(cut -d' ' -f1 /proc/loadavg)
  out=$(nice ./target/release/bench $spec 2>&1 | tail -1)
  echo "${out%\}},\"load1\":$load,\"waited_s\":$waited}"
done

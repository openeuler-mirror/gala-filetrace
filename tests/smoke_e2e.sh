#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILETRACE_BIN="${FILETRACE_BIN:-$REPO_ROOT/filetrace}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: tests/smoke_e2e.sh requires root privileges to load eBPF programs." >&2
    exit 1
fi

if [ ! -x "$FILETRACE_BIN" ]; then
    echo "ERROR: executable not found: $FILETRACE_BIN (run 'make filetrace' first)" >&2
    exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: curl is required for tests/smoke_e2e.sh" >&2
    exit 1
fi

pick_free_port() {
    local fallback="$1"
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
    else
        echo "$fallback"
    fi
}

HTTP_PORT="${HTTP_PORT:-$(pick_free_port 18090)}"
METRICS_PORT="${METRICS_PORT:-$(pick_free_port 19190)}"
if [ "$METRICS_PORT" = "$HTTP_PORT" ]; then
    METRICS_PORT=$((HTTP_PORT + 1))
fi

TMPDIR="$(mktemp -d /tmp/gala_e2e_XXXXXX)"
WATCHDIR="$TMPDIR/watch"
mkdir -p "$WATCHDIR"
FT_PID=""

cleanup() {
    if [ -n "$FT_PID" ] && kill -0 "$FT_PID" 2>/dev/null; then
        kill -INT "$FT_PID" 2>/dev/null || true
        wait "$FT_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

cat > "$TMPDIR/cfg.json" <<JSON
{
  "log_level": "info",
  "log_file": "$TMPDIR/filetrace.log",
  "log_size": 100,
  "host_id": "e2e-host",
  "domain_name": "e2e-zone",
  "cluster_id": "e2e-cluster",
  "skip_processes_list": ["systemd", "kthreadd"],
  "config_list": ["$WATCHDIR/a.txt", "$WATCHDIR/b.txt"],
  "publish": true,
  "ragdoll_api": "http://127.0.0.1:18099/conftrace/data",
  "node_name": "e2e-node",
  "server": "127.0.0.1",
  "port": $HTTP_PORT,
  "exporter_address": "127.0.0.1:$METRICS_PORT",
  "cache_data": true,
  "cache_timeout_seconds": 30,
  "max_dir_level": 4,
  "max_event_queue_size": 1000
}
JSON

"$FILETRACE_BIN" -c "$TMPDIR/cfg.json" >"$TMPDIR/stdout.log" 2>"$TMPDIR/stderr.log" &
FT_PID=$!

READY=0
for _ in $(seq 1 40); do
    if curl -sf "http://127.0.0.1:$HTTP_PORT/filetrace" >/dev/null 2>&1 \
        && curl -sf "http://127.0.0.1:$METRICS_PORT/metrics" >/dev/null 2>&1; then
        READY=1
        break
    fi
    if ! kill -0 "$FT_PID" 2>/dev/null; then
        break
    fi
    sleep 0.3
done

if [ "$READY" -ne 1 ]; then
    echo "FAIL: filetrace HTTP/metrics endpoints did not become ready" >&2
    cat "$TMPDIR/stderr.log" >&2 || true
    cat "$TMPDIR/filetrace.log" >&2 || true
    exit 1
fi

echo "=== 1. GET /filetrace ==="
CFG_RESP="$(curl -sf "http://127.0.0.1:$HTTP_PORT/filetrace")"
echo "$CFG_RESP" | grep -q "$WATCHDIR/a.txt"
echo "$CFG_RESP" | grep -q "$WATCHDIR/b.txt"

echo "=== 2. Trigger real kernel file events ==="
echo "hello e2e" > "$WATCHDIR/a.txt"
chmod 600 "$WATCHDIR/a.txt"
chown "$(id -u):$(id -g)" "$WATCHDIR/a.txt"
truncate -s 4 "$WATCHDIR/a.txt"
mv "$WATCHDIR/a.txt" "$WATCHDIR/b.txt"
rm -f "$WATCHDIR/b.txt"
sleep 1

echo "=== 3. GET /monitor_file_status ==="
EVENTS_RESP="$(curl -sf "http://127.0.0.1:$HTTP_PORT/monitor_file_status?count=50")"
echo "$EVENTS_RESP" | grep -q 'sys_enter_write'
echo "$EVENTS_RESP" | grep -q 'sys_enter_chmod'
echo "$EVENTS_RESP" | grep -q 'sys_enter_chown'
echo "$EVENTS_RESP" | grep -q 'sys_enter_truncate'
echo "$EVENTS_RESP" | grep -qE 'sys_enter_rename|sys_enter_renameat|sys_enter_renameat2'
echo "$EVENTS_RESP" | grep -q 'sys_enter_unlinkat'

echo "=== 4. GET /metrics ==="
METRICS_RESP="$(curl -sf "http://127.0.0.1:$METRICS_PORT/metrics")"
echo "$METRICS_RESP" | grep -q "filetrace_info_record.*$WATCHDIR"
echo "$METRICS_RESP" | grep -q "filetrace_info_last_access_seconds.*$WATCHDIR"

echo "=== 5. Hot-path INFO log noise check ==="
if grep -E 'API server is disabled|Generating proc trace|Comparing config file|Constructed full path|Constructed old full path|Getting dir level' "$TMPDIR/filetrace.log"; then
    echo "FAIL: hot-path INFO log noise found in $TMPDIR/filetrace.log" >&2
    exit 1
fi

echo "=== 6. Graceful SIGINT shutdown ==="
kill -INT "$FT_PID"
wait "$FT_PID"
FT_PID=""

echo "PASS: E2E smoke test succeeded ($(uname -r), HTTP=$HTTP_PORT, METRICS=$METRICS_PORT)"

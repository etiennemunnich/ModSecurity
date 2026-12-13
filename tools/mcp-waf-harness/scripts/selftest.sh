#!/usr/bin/env bash
# Self-test without containers: runs three MCP servers with npx on the host, puts the
# mock WAF (harness/dev/mock_waf.py) in front of them, and drives the runner through
# both phases. Verifies the harness itself, not ModSecurity. Needs node 18+ and python3.
#   scripts/selftest.sh [--mode crs|tuned|detect] [--keep]
set -euo pipefail
HARNESS_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MODE=crs; KEEP=0
while [ $# -gt 0 ]; do case "$1" in --mode) MODE="$2"; shift 2;; --keep) KEEP=1; shift;; *) shift;; esac; done
WORK="${SELFTEST_WORK:-$(mktemp -d)}"; mkdir -p "$WORK"
case "$MODE" in
  crs)    RULESET=crs-defaults;  ENGINE=On ;;
  tuned)  RULESET=mcp-tuned; ENGINE=On ;;
  detect) RULESET=crs-defaults;  ENGINE=DetectionOnly ;;
  *) echo "unknown --mode $MODE" >&2; exit 2 ;;
esac
OUT="$HARNESS_DIR/reports/selftest-$(date -u +%Y%m%dT%H%M%SZ)-$MODE"; mkdir -p "$OUT/raw" "$OUT/config/ruleset"
# The report phase reads what ran from <out>/config/. Here "what ran" is the mock WAF.
cp "$HARNESS_DIR/rules/$RULESET/"* "$OUT/config/ruleset/"
cat > "$OUT/config/run-config.json" <<JSON
{"ruleset": "$RULESET", "engine": "$ENGINE", "paranoia": "1", "waf_image": "mock_waf.py (selftest; not ModSecurity)",
 "runtime": "none", "label": "selftest-$MODE"}
JSON
PIDS=()
cleanup() { [ "$KEEP" = 1 ] || for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

start() { "$@" >"$WORK/$1.log" 2>&1 & PIDS+=($!); }
echo "[selftest] starting MCP servers (npx) and mock WAFs in $WORK" >&2
HOST=127.0.0.1 PORT=3001 npx -y @modelcontextprotocol/server-everything@2.4.1 streamableHttp >"$WORK/everything.log" 2>&1 & PIDS+=($!)
npx -y supergateway@4.4.0 --stdio "npx -y @modelcontextprotocol/server-filesystem@2.4.3 $WORK" --outputTransport streamableHttp --port 8000 --host 127.0.0.1 --streamableHttpPath /mcp >"$WORK/filesystem.log" 2>&1 & PIDS+=($!)
npx -y @playwright/mcp@latest --port 8931 --host 127.0.0.1 --allowed-hosts '*' >"$WORK/playwright.log" 2>&1 & PIDS+=($!)
printf 'Hello from the selftest.\n' > "$WORK/sample.txt"
for spec in "everything 18081 3001" "filesystem 18082 8000" "playwright 18083 8931"; do
  set -- $spec
  python3 -I "$HARNESS_DIR/harness/dev/mock_waf.py" --listen "$2" --backend "http://127.0.0.1:$3" --mode "$MODE" \
    >"$OUT/raw/$1.waf.stdout.log" 2>"$OUT/raw/$1.waf.stderr.log" & PIDS+=($!)
done
cat > "$WORK/servers.json" <<JSON
{
 "everything": {"title": "everything (selftest)", "endpoint": "/mcp", "host_ports": {"waf": 18081, "direct": 3001},
   "legit_tool": {"name": "echo", "arguments": {"message": "hello"}}, "probe": {"tool": "echo", "argument": "message"}},
 "filesystem": {"title": "filesystem via supergateway (selftest)", "endpoint": "/mcp", "host_ports": {"waf": 18082, "direct": 8000},
   "legit_tool": {"name": "read_text_file", "arguments": {"path": "$WORK/sample.txt"}}, "probe": {"tool": "read_text_file", "argument": "path"}},
 "playwright": {"title": "playwright (selftest)", "endpoint": "/mcp", "host_ports": {"waf": 18083, "direct": 8931},
   "legit_tool": {"name": "browser_navigate", "arguments": {"url": "about:blank"}}, "probe": {"tool": "browser_navigate", "argument": "url"},
   "denylisted_tool": "browser_evaluate"}
}
JSON
python3 -I "$HARNESS_DIR/harness/runner.py" --servers everything,filesystem,playwright \
  --servers-file "$WORK/servers.json" --out "$OUT" --phase requests --wait 120 --network-mode host
sleep 1
python3 -I "$HARNESS_DIR/harness/runner.py" --servers everything,filesystem,playwright \
  --servers-file "$WORK/servers.json" --out "$OUT" --phase report
echo "[selftest] report: $OUT/report.md" >&2

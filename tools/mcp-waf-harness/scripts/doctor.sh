#!/usr/bin/env bash
# Preflight: runtime, VM state, architecture, ports, python, compose file.
set -euo pipefail
. "$(dirname "$0")/lib/runtime.sh"
load_env_file
detect_runtime
log "runtime: $RUNTIME ($(command -v "$RUNTIME"))"
ensure_runtime_ready
compose version >/dev/null 2>&1 && log "compose: $(compose version 2>/dev/null | head -1)" || die "'$RUNTIME compose' not available"
log "host: $(uname -sm)"
for p in 8081 8082 8083 8084 8085 9081 9082 9083 9084 9085; do
  if command -v lsof >/dev/null 2>&1 && lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1; then
    if ! "$RUNTIME" ps --format '{{.Ports}}' 2>/dev/null | grep -q ":$p->"; then warn "port $p is in use by something other than this harness"; fi
  fi
done
if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
  log "python3: $(python3 --version 2>&1)"
else
  warn "python3 >= 3.9 not found; run.sh will use --in-container (compare.sh and matrix.sh need host python3)"
fi
resolve_ruleset crs-defaults; build_waf_env
compose config --quiet && log "compose file: ok"
log "rule sets: $(cd "$HARNESS_DIR/rules" && ls -d */ | tr -d / | grep -v '^_' | tr '\n' ' ')"

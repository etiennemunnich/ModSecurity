#!/usr/bin/env bash
# Start the stack with a rule set, for manual poking (curl, MCP Inspector, your own client).
#   scripts/up.sh [--ruleset NAME|PATH] [--paranoia N] [--engine On|DetectionOnly] [--build] [server ...]
# WAF on 127.0.0.1:808x, unprotected server on 908x. Audit log: scripts/logs.sh waf-<name> -f
set -euo pipefail
. "$(dirname "$0")/lib/runtime.sh"
load_env_file
RULESET="${RULESET:-}"; ENGINE="${ENGINE:-}"; PARANOIA="${PARANOIA:-}"; BUILD=""; SERVERS_ARG=()
while [ $# -gt 0 ]; do
  case "$1" in
    --ruleset) RULESET="$2"; shift 2 ;;
    --mode) apply_mode_preset "$2"; shift 2 ;;
    --paranoia) PARANOIA="$2"; shift 2 ;;
    --engine) ENGINE="$2"; shift 2 ;;
    --image) export WAF_IMAGE_OVERRIDE="$2"; shift 2 ;;
    --build) BUILD="--build"; shift ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) SERVERS_ARG+=("$1"); shift ;;
  esac
done
detect_runtime; ensure_runtime_ready
resolve_ruleset "${RULESET:-crs-defaults}"; build_waf_env
SERVERS="${SERVERS_ARG[*]:-${SERVERS:-$(default_servers)}}"
log "rule set=$RULESET_NAME engine=$HARNESS_ENGINE paranoia=$WAF_PARANOIA servers: $SERVERS"
# shellcheck disable=SC2046
compose up -d --remove-orphans $BUILD $(for s in $SERVERS; do printf 'mcp-%s ' "$s"; done)
# shellcheck disable=SC2046
compose rm -s -f $(waf_services_for $SERVERS) >/dev/null 2>&1 || true
# shellcheck disable=SC2046
compose up -d $(waf_services_for $SERVERS)
log "up. Try: curl -s -X POST http://127.0.0.1:8081/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}'"

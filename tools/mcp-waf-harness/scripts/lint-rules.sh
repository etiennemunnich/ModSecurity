#!/usr/bin/env bash
# Check that a rule set loads: starts the CRS image with the rule set mounted and runs
# `nginx -t`, which makes ModSecurity parse every rule. Catches syntax errors and
# duplicate rule IDs before a full run.
#   scripts/lint-rules.sh [NAME|PATH] [--paranoia N]
set -euo pipefail
. "$(dirname "$0")/lib/runtime.sh"
load_env_file
RULESET="crs-defaults"; export PARANOIA=""  # read by build_waf_env
while [ $# -gt 0 ]; do
  case "$1" in --paranoia) PARANOIA="$2"; shift 2 ;; -h|--help) sed -n '2,6p' "$0"; exit 0 ;; *) RULESET="$1"; shift ;; esac
done
detect_runtime; ensure_runtime_ready
resolve_ruleset "$RULESET"; build_waf_env
log "linting $RULESET_NAME with $WAF_IMAGE"
set +e
OUTPUT="$("$RUNTIME" run --rm --env-file "$WAF_ENV_FILE" -e BACKEND=http://127.0.0.1:9 -e PORT=8080 \
  -v "$RULESET_DIR/before-crs.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro" \
  -v "$RULESET_DIR/after-crs.conf:/etc/modsecurity.d/owasp-crs/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf:ro" \
  -v "$RULESET_DIR:/etc/modsecurity.d/harness-ruleset:ro" \
  -v "$WAF_SETUP_TEMPLATE:$WAF_SETUP_TEMPLATE_TARGET:ro" \
  "$WAF_IMAGE" nginx -t 2>&1)"
RC=$?
set -e
echo "$OUTPUT" | grep -E "rules loaded|emerg|error|test is successful|test failed" | grep -v "ssl_stapling" >&2 || true
if [ $RC -eq 0 ] && echo "$OUTPUT" | grep -q "test is successful"; then
  log "ok: $RULESET_NAME loads"
else
  echo "$OUTPUT" | tail -20 >&2
  die "$RULESET_NAME failed to load (exit $RC)"
fi

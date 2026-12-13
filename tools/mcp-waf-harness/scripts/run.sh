#!/usr/bin/env bash
# Run the MCP test corpus through ModSecurity with a given rule set and write reports.
#
#   scripts/run.sh [--ruleset NAME|PATH] [--paranoia 1-4] [--engine On|DetectionOnly]
#                  [--servers a,b] [--image TAG] [--out DIR] [--no-baseline]
#                  [--keep-up] [--in-container] [--build] [--fail-on-fail]
#   scripts/run.sh --mode crs|tuned|detect      presets for the bundled rule sets
#
# The rule set is a folder with before-crs.conf and after-crs.conf (see rules/_template).
# Reports land in reports/<timestamp>-<ruleset>-pl<N>/ ; reports/latest points at the newest.
set -euo pipefail
. "$(dirname "$0")/lib/runtime.sh"
load_env_file
RULESET="${RULESET:-}"; ENGINE="${ENGINE:-}"; PARANOIA="${PARANOIA:-${WAF_PARANOIA_FLAG:-}}"
KEEP_UP=0; IN_CONTAINER=0; BUILD=""; OUT=""; SERVERS_CSV=""; MODE=""; EXTRA=()
while [ $# -gt 0 ]; do
  case "$1" in
    --ruleset) RULESET="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --paranoia) PARANOIA="$2"; shift 2 ;;
    --engine) ENGINE="$2"; shift 2 ;;
    --image) export WAF_IMAGE_OVERRIDE="$2"; shift 2 ;;
    --servers) SERVERS_CSV="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --no-baseline) EXTRA+=("--no-baseline"); shift ;;
    --fail-on-fail) FAIL_ON_FAIL=1; shift ;;
    --keep-up) KEEP_UP=1; shift ;;
    --in-container) IN_CONTAINER=1; shift ;;
    --build) BUILD="--build"; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done
case "${PARANOIA:-1}" in 1|2|3|4) ;; *) die "--paranoia must be 1-4" ;; esac
case "${ENGINE:-On}" in On|DetectionOnly) ;; *) die "--engine must be On or DetectionOnly" ;; esac
[ -n "$MODE" ] && apply_mode_preset "$MODE"
detect_runtime; ensure_runtime_ready
resolve_ruleset "${RULESET:-crs-defaults}"
build_waf_env
if [ -n "$SERVERS_CSV" ]; then SERVERS="${SERVERS_CSV//,/ }"; else SERVERS="${SERVERS:-$(default_servers)}"; fi
command -v python3 >/dev/null 2>&1 || IN_CONTAINER=1

if [ -z "$OUT" ]; then OUT="$HARNESS_DIR/reports/$(date -u +%Y%m%dT%H%M%SZ)-$(run_label)"; fi
mkdir -p "$OUT/raw"; OUT="$(cd "$OUT" && pwd)"
case "$OUT" in "$HARNESS_DIR"/*) OUT_REL="${OUT#"$HARNESS_DIR"/}" ;; *) OUT_REL=""; [ "$IN_CONTAINER" = 1 ] && die "--in-container needs --out inside $HARNESS_DIR" ;; esac
snapshot_config "$OUT"

log "rule set: $RULESET_NAME ($RULESET_DIR)"
log "engine=$HARNESS_ENGINE paranoia=$WAF_PARANOIA image=$WAF_IMAGE servers=[$SERVERS]"
# shellcheck disable=SC2046
compose up -d --remove-orphans $BUILD $(for s in $SERVERS; do printf 'mcp-%s ' "$s"; done)
# WAF containers are always recreated: rule files may have changed under the same path,
# and a fresh container means its whole log belongs to this run.
# shellcheck disable=SC2046
compose rm -s -f $(waf_services_for $SERVERS) >/dev/null 2>&1 || true
# shellcheck disable=SC2046
compose up -d $(waf_services_for $SERVERS)

run_runner() {
  if [ "$IN_CONTAINER" = 1 ]; then
    compose run --rm runner --servers "${SERVERS// /,}" --out "/harness/$OUT_REL" --network-mode compose --wait 180 "$@"
  else
    python3 -I "$HARNESS_DIR/harness/runner.py" --servers "${SERVERS// /,}" --out "$OUT" --network-mode host --wait 180 "$@"
  fi
}

run_runner --phase requests ${EXTRA[@]+"${EXTRA[@]}"} || warn "some targets were not ready; see report"
sleep 2
for s in $SERVERS; do
  "$RUNTIME" logs "mcpwaf-waf-$s" > "$OUT/raw/$s.waf.stdout.log" 2> "$OUT/raw/$s.waf.stderr.log" || true
  if ! grep -q '^{' "$OUT/raw/$s.waf.stdout.log" 2>/dev/null; then
    warn "no audit entries from waf-$s. Rule load error? Check $OUT/raw/$s.waf.stderr.log or run scripts/lint-rules.sh $RULESET_NAME"
  fi
done
RC=0
run_runner --phase report ${FAIL_ON_FAIL:+--fail-on-fail} || RC=$?

case "$OUT" in "$HARNESS_DIR/reports/"*) ln -sfn "${OUT#"$HARNESS_DIR/reports/"}" "$HARNESS_DIR/reports/latest" ;; esac
log "report: $OUT/report.md (also report.html, report.json)"
if [ "$KEEP_UP" = 0 ]; then
  log "stopping stack (use --keep-up to leave it running)"
  compose down --remove-orphans >/dev/null 2>&1 || true
fi
exit $RC

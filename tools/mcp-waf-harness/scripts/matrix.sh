#!/usr/bin/env bash
# Run several rule sets (and paranoia levels) back to back and compare each with the first.
#   scripts/matrix.sh --rulesets crs-only,mcp-tuned,my-rules [--paranoia 1,2] [--engine On]
#                     [--servers a,b] [--build]
# The MCP servers stay up between runs; only the WAF containers are recreated.
# Output: reports/matrix-<timestamp>/ with one folder per run, compare-*/ and index.md.
set -euo pipefail
. "$(dirname "$0")/lib/runtime.sh"
RULESETS="crs-only,mcp-tuned"; PARANOIAS="1"; ENGINE_ARG=(); PASS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --rulesets) RULESETS="$2"; shift 2 ;;
    --paranoia) PARANOIAS="$2"; shift 2 ;;
    --engine) ENGINE_ARG=(--engine "$2"); shift 2 ;;
    --servers|--image) PASS+=("$1" "$2"); shift 2 ;;
    --build|--no-baseline|--in-container) PASS+=("$1"); shift ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done
M="$HARNESS_DIR/reports/matrix-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$M"
RUNS=()
for r in ${RULESETS//,/ }; do
  for p in ${PARANOIAS//,/ }; do
    name="$(basename "$r")-pl$p"
    log "=== matrix run: $name"
    "$(dirname "$0")/run.sh" --ruleset "$r" --paranoia "$p" ${ENGINE_ARG[@]+"${ENGINE_ARG[@]}"} \
       --out "$M/$name" --keep-up ${PASS[@]+"${PASS[@]}"} || warn "run $name exited non-zero"
    RUNS+=("$name")
    # --build only needed once
    NP=(); for a in ${PASS[@]+"${PASS[@]}"}; do [ "$a" = "--build" ] || NP+=("$a"); done; PASS=(${NP[@]+"${NP[@]}"})
  done
done
{
  echo "# MCP WAF matrix $(basename "$M")"; echo
  echo "Baseline: \`${RUNS[0]}\`. Each later run is compared with it."; echo
  echo "| Run | Pass | Fail | TP | FN | FP | TN | Regressed vs baseline | Fixed vs baseline |"
  echo "|---|---:|---:|---:|---:|---:|---:|---:|---:|"
} > "$M/index.md"
for name in "${RUNS[@]}"; do
  reg="-"; fix="-"
  if [ "$name" != "${RUNS[0]}" ]; then
    python3 -I "$HARNESS_DIR/harness/runner.py" compare "$M/${RUNS[0]}" "$M/$name" --out "$M/compare-${RUNS[0]}-vs-$name" >/dev/null || true
    reg="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["regressed"])' "$M/compare-${RUNS[0]}-vs-$name/compare.json" 2>/dev/null || echo "?")"
    fix="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["fixed"])' "$M/compare-${RUNS[0]}-vs-$name/compare.json" 2>/dev/null || echo "?")"
  fi
  python3 - "$M/$name/report.json" "$name" "$reg" "$fix" >> "$M/index.md" <<'PY' || echo "| $name | report missing |" >> "$M/index.md"
import json, sys
s = json.load(open(sys.argv[1]))["summary"]
print("| [%s](%s/report.md) | %d | %d | %d | %d | %d | %d | %s | %s |" % (sys.argv[2], sys.argv[2], s["pass"], s["fail"], s["TP"], s["FN"], s["FP"], s["TN"], sys.argv[3], sys.argv[4]))
PY
done
ln -sfn "$(basename "$M")" "$HARNESS_DIR/reports/latest-matrix"
compose down --remove-orphans >/dev/null 2>&1 || true
log "matrix summary: $M/index.md"
cat "$M/index.md"

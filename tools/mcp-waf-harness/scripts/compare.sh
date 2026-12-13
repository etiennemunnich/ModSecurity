#!/usr/bin/env bash
# Compare two runs. A is the baseline; B is the candidate.
#   scripts/compare.sh <report-dir-A> <report-dir-B> [--out DIR] [--fail-on-regression]
# Writes compare.md/html/json (default: into B's folder, as compare-vs-<A name>/).
set -euo pipefail
HARNESS_DIR="$(cd "$(dirname "$0")/.." && pwd)"
[ $# -ge 2 ] || { sed -n '2,4p' "$0"; exit 2; }
A="$1"; B="$2"; shift 2
OUT=""; ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --fail-on-regression) ARGS+=("--fail-on-regression"); shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ -n "$OUT" ] || OUT="$B/compare-vs-$(basename "$(cd "$A" && pwd)")"
python3 -I "$HARNESS_DIR/harness/runner.py" compare "$A" "$B" --out "$OUT" ${ARGS[@]+"${ARGS[@]}"}
echo "[harness] comparison: $OUT/compare.md" >&2

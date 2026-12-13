#!/usr/bin/env bash
# Create rules/<name>/ from the template, or as a copy of an existing rule set.
#   scripts/new-ruleset.sh <name> [--from crs-defaults|mcp-tuned|<path>]
set -euo pipefail
HARNESS_DIR="$(cd "$(dirname "$0")/.." && pwd)"
[ $# -ge 1 ] || { sed -n '2,3p' "$0"; exit 2; }
NAME="$1"; shift; FROM="$HARNESS_DIR/rules/_template"
[ "${1:-}" = "--from" ] && { FROM="$2"; [ -d "$FROM" ] || FROM="$HARNESS_DIR/rules/$2"; }
case "$NAME" in *[!A-Za-z0-9._-]*|"") echo "name may contain letters, digits, . _ - only" >&2; exit 2 ;; esac
DEST="$HARNESS_DIR/rules/$NAME"
[ -e "$DEST" ] && { echo "$DEST already exists" >&2; exit 1; }
[ -d "$FROM" ] || { echo "no rule set at $FROM" >&2; exit 1; }
cp -R "$FROM" "$DEST"
echo "[harness] created $DEST (from $(basename "$FROM"))" >&2
echo "[harness] edit before-crs.conf / after-crs.conf, then: scripts/lint-rules.sh $NAME && scripts/run.sh --ruleset $NAME" >&2

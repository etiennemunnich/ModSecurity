#!/usr/bin/env bash
# Shared helpers for the harness scripts. Source, do not execute.
#
# Container runtime: Finch first, Docker as fallback.
#   CONTAINER_RUNTIME=finch|docker   force one
#
# WAF configuration precedence (lowest to highest):
#   rules/defaults.env  <  <ruleset>/waf.env  <  script flags (--paranoia, --engine)

set -o pipefail

HARNESS_DIR="${HARNESS_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
COMPOSE_FILE="${COMPOSE_FILE:-$HARNESS_DIR/compose.yaml}"
STATE_DIR="$HARNESS_DIR/.state"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-mcpwaf}"

log()  { printf '\033[1;34m[harness]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[harness] warning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[harness] error:\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- runtime
detect_runtime() {
  if [ -n "${CONTAINER_RUNTIME:-}" ]; then
    RUNTIME="$CONTAINER_RUNTIME"
  elif command -v finch >/dev/null 2>&1; then
    RUNTIME=finch
  elif command -v docker >/dev/null 2>&1; then
    RUNTIME=docker
  else
    die "neither finch nor docker found on PATH. Install Finch (brew install --cask finch) or Docker Desktop."
  fi
  command -v "$RUNTIME" >/dev/null 2>&1 || die "runtime '$RUNTIME' not found on PATH"
  COMPOSE=("$RUNTIME" compose -f "$COMPOSE_FILE")
  export RUNTIME
}

# Finch runs containers in a VM that must be initialised once and started per boot.
ensure_runtime_ready() {
  case "$RUNTIME" in
    finch)
      local status
      status="$(finch vm status 2>/dev/null || true)"
      case "$status" in
        Running) ;;
        Stopped) log "finch VM is stopped; starting it"; finch vm start >/dev/null || die "finch vm start failed" ;;
        Nonexistent|"") die "finch VM not initialised. Run once: finch vm init" ;;
        *) warn "finch vm status: $status" ;;
      esac
      case "$HARNESS_DIR" in
        "$HOME"/*) ;;
        *) warn "harness is outside \$HOME ($HARNESS_DIR). Finch bind-mounts only \$HOME by default; add the path to additional_directories in ~/.finch/finch.yaml." ;;
      esac
      ;;
    docker)
      docker info >/dev/null 2>&1 || die "docker daemon not reachable. Start Docker Desktop, or install Finch."
      ;;
  esac
}

compose() { "${COMPOSE[@]}" "$@"; }

load_env_file() {
  if [ -f "$HARNESS_DIR/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    . "$HARNESS_DIR/.env"
    set +a
  fi
}

# ---------------------------------------------------------------- servers
default_servers() {
  local s="everything filesystem playwright github"
  [ -n "${CONTEXT7_API_KEY:-}" ] && s="$s context7"
  echo "$s"
}

services_for() {
  local out=""
  for s in "$@"; do out="$out mcp-$s waf-$s"; done
  echo "$out"
}

waf_services_for() {
  local out=""
  for s in "$@"; do out="$out waf-$s"; done
  echo "$out"
}

# ---------------------------------------------------------------- rule sets
# --mode presets kept for convenience; they only pick a rule set and engine.
apply_mode_preset() {
  case "$1" in
    crs)    RULESET="${RULESET:-crs-defaults}" ;;
    tuned)  RULESET="${RULESET:-mcp-tuned}" ;;
    detect) RULESET="${RULESET:-crs-defaults}"; ENGINE="${ENGINE:-DetectionOnly}" ;;
    *) die "unknown --mode '$1' (crs|tuned|detect); or use --ruleset <name|path>" ;;
  esac
}

# Sets RULESET_NAME and RULESET_DIR (absolute) from a name under rules/ or a path.
resolve_ruleset() {
  local r="${1:-crs-defaults}"
  if [ -d "$r" ]; then
    RULESET_DIR="$(cd "$r" && pwd)"
  elif [ -d "$HARNESS_DIR/rules/$r" ]; then
    RULESET_DIR="$HARNESS_DIR/rules/$r"
  else
    die "rule set '$r' not found (looked for a folder at '$r' and rules/$r). Create one with scripts/new-ruleset.sh $r"
  fi
  RULESET_NAME="$(basename "$RULESET_DIR")"
  local f
  for f in before-crs.conf after-crs.conf; do
    [ -f "$RULESET_DIR/$f" ] || die "rule set $RULESET_NAME is missing $f (an empty file is fine)"
  done
  if [ "${RUNTIME:-}" = finch ]; then
    case "$RULESET_DIR" in "$HOME"/*) ;; *) warn "rule set $RULESET_DIR is outside \$HOME; Finch may not be able to mount it." ;; esac
  fi
  # A rule set with its own setup.conf.template replaces the image's include list.
  if [ -f "$RULESET_DIR/setup.conf.template" ]; then
    WAF_SETUP_TEMPLATE="$RULESET_DIR/setup.conf.template"
    WAF_SETUP_TEMPLATE_TARGET=/etc/nginx/templates/modsecurity.d/setup.conf.template
  else
    WAF_SETUP_TEMPLATE="$HARNESS_DIR/images/waf/setup.conf.unused"
    WAF_SETUP_TEMPLATE_TARGET=/opt/harness/setup.conf.unused
  fi
  # CRS is loaded unless that template leaves the CRS rules out (paranoia then does not apply).
  HARNESS_CRS=1
  if [ -f "$RULESET_DIR/setup.conf.template" ] && ! grep -qE '^[[:space:]]*Include[[:space:]].*owasp-crs/rules' "$RULESET_DIR/setup.conf.template"; then
    HARNESS_CRS=0
  fi
  export WAF_RULESET_DIR="$RULESET_DIR" HARNESS_RULESET="$RULESET_NAME" HARNESS_RULESET_DIR="$RULESET_DIR" \
         WAF_SETUP_TEMPLATE WAF_SETUP_TEMPLATE_TARGET HARNESS_CRS
}

# Reads KEY=VALUE lines (comments and blanks ignored) and prints them normalised.
_env_lines() { [ -f "$1" ] && grep -E '^[A-Za-z_][A-Za-z0-9_]*=' "$1" || true; }

# Merge defaults.env, the rule set's waf.env, and flag overrides into .state/waf.env.
# Exports WAF_ENV_FILE, WAF_IMAGE, HARNESS_ENGINE, WAF_PARANOIA for compose and the runner.
build_waf_env() {
  mkdir -p "$STATE_DIR"
  local merged="$STATE_DIR/waf.env" tmp
  tmp="$(mktemp)"
  {
    _env_lines "$HARNESS_DIR/rules/defaults.env"
    _env_lines "$RULESET_DIR/waf.env"
    [ -n "${PARANOIA:-}" ] && printf 'BLOCKING_PARANOIA=%s\nDETECTION_PARANOIA=%s\n' "$PARANOIA" "$PARANOIA"
    [ -n "${ENGINE:-}" ] && printf 'MODSEC_RULE_ENGINE=%s\n' "$ENGINE"
  } > "$tmp"
  # last assignment wins, original order of first appearance kept
  awk -F= '{ k=$1; v=substr($0, length(k)+2); if (!(k in seen)) { order[++n]=k; seen[k]=1 } val[k]=v }
           END { for (i=1;i<=n;i++) print order[i] "=" val[order[i]] }' "$tmp" > "$merged.all"
  rm -f "$tmp"
  # WAF_* and HARNESS_* keys are for the scripts, not the container
  grep -v -E '^(WAF_|HARNESS_)' "$merged.all" > "$merged" || true   # may be empty: pure defaults
  WAF_IMAGE="$({ grep -E '^WAF_IMAGE=' "$merged.all" || true; } | tail -1 | cut -d= -f2-)"
  [ -n "${WAF_IMAGE_OVERRIDE:-}" ] && WAF_IMAGE="$WAF_IMAGE_OVERRIDE"
  # Unset means the image default (engine on, paranoia level 1).
  HARNESS_ENGINE="$({ grep -E '^MODSEC_RULE_ENGINE=' "$merged" || true; } | tail -1 | cut -d= -f2-)"
  case "$HARNESS_ENGINE" in ""|on|ON) HARNESS_ENGINE=On ;; detectiononly|DETECTIONONLY) HARNESS_ENGINE=DetectionOnly ;; esac
  WAF_PARANOIA="$({ grep -E '^BLOCKING_PARANOIA=' "$merged" || true; } | tail -1 | cut -d= -f2-)"
  WAF_PARANOIA="${WAF_PARANOIA:-1}"
  [ "${HARNESS_CRS:-1}" = 0 ] && WAF_PARANOIA="n/a"
  export WAF_ENV_FILE="$merged" WAF_IMAGE HARNESS_ENGINE WAF_PARANOIA
}

# Short label used in report folder names: <ruleset>-pl<N>[-detect]
run_label() {
  local l="${RULESET_NAME}-pl${WAF_PARANOIA:-1}"
  [ "${HARNESS_CRS:-1}" = 0 ] && l="$RULESET_NAME"
  [ "${HARNESS_ENGINE:-On}" = "DetectionOnly" ] && l="$l-detect"
  echo "$l"
}

# Copy exactly what the WAF ran with into <report>/config/ for provenance and comparison.
snapshot_config() {
  local out="$1/config"
  mkdir -p "$out/ruleset"
  cp "$WAF_ENV_FILE" "$out/waf.env"
  (cd "$RULESET_DIR" && find . -type f \( -name '*.conf' -o -name '*.env' -o -name '*.json' -o -name '*.data' -o -name '*.template' \) -print | while read -r f; do
      mkdir -p "$out/ruleset/$(dirname "$f")"; cp "$f" "$out/ruleset/$f"; done)
  local digest
  _j() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
  digest="$("$RUNTIME" image inspect --format '{{index .RepoDigests 0}}' "$WAF_IMAGE" 2>/dev/null | head -1 || true)"
  printf '{"ruleset": "%s", "ruleset_dir": "%s", "engine": "%s", "paranoia": "%s", "waf_image": "%s", "waf_image_digest": "%s", "runtime": "%s"}\n' \
    "$(_j "$RULESET_NAME")" "$(_j "$RULESET_DIR")" "$(_j "$HARNESS_ENGINE")" "$(_j "$WAF_PARANOIA")" "$(_j "$WAF_IMAGE")" "$(_j "$digest")" "$RUNTIME" > "$out/run-config.json"
}

#!/usr/bin/env bash
# Stop and remove the harness containers.
set -euo pipefail
. "$(dirname "$0")/lib/runtime.sh"
load_env_file; detect_runtime; ensure_runtime_ready
resolve_ruleset crs-defaults; build_waf_env
compose down --remove-orphans "$@"

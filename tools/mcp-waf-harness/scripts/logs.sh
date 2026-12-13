#!/usr/bin/env bash
# Show a service's logs. WAF audit entries are one JSON object per line on stdout.
#   scripts/logs.sh waf-everything [-f]
set -euo pipefail
. "$(dirname "$0")/lib/runtime.sh"
load_env_file; detect_runtime; ensure_runtime_ready
[ $# -ge 1 ] || die "usage: scripts/logs.sh <service> [compose logs args]"
resolve_ruleset crs-defaults; build_waf_env
compose logs --no-color "$@"

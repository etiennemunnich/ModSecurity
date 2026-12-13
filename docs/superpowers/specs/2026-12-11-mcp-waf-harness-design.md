# MCP WAF test harness: design

Date: 2026-12-11. Status: implemented in `tools/mcp-waf-harness/`.

## Intent

Measure how ModSecurity v3 + OWASP CRS behaves in front of real Model Context
Protocol (MCP) servers speaking Streamable HTTP: what legitimate MCP traffic it
breaks (false positives), what hostile payloads it stops (true positives), and
what MCP-specific controls CRS does not provide and a custom rule set must add.
Runs on a Mac with Finch first, Docker as fallback, producing scripts and
reports that can be re-run against any rule set change.

## Goals

- One command brings up four popular open source MCP servers, each behind its
  own ModSecurity/CRS reverse proxy, plus a direct (unprotected) port for a
  baseline.
- One command runs a fixed corpus of legitimate, protocol-edge and attack
  requests against every server through the WAF and directly, correlates each
  request with the ModSecurity JSON audit log, and writes JSON, Markdown and
  HTML reports.
- Three WAF modes selectable per run: `crs` (vanilla CRS, paranoia 1),
  `tuned` (CRS plus MCP-specific rules and exclusions), `detect`
  (DetectionOnly: nothing blocked, everything scored).
- Finch and Docker both work from the same compose file and scripts.
- No host dependencies beyond the container runtime; the runner uses only the
  Python standard library and also runs inside a container when no host Python
  is present.

## Non-goals

- Not a fuzzer or a CRS regression suite (CRS has go-ftw for that).
- Not a benchmark; latency is recorded as a side effect, not a target.
- Not a build of libmodsecurity from this checkout. The WAF image is the
  official CRS image `ghcr.io/coreruleset/modsecurity-crs:nginx-alpine`
  (ghcr, because Docker Hub rate-limits anonymous pulls); `--image` or
  `WAF_IMAGE_OVERRIDE` can point at a locally built image when that is wanted.

## Anti-goals

- Reports that cannot be traced: every verdict must cite matched rule IDs and
  the raw audit entry.
- Hidden state: no daemons, no host installs, no writes outside the harness
  directory.

## Constraints

- Finch compose is nerdctl compose: avoid `profiles`, `depends_on` conditions,
  and healthcheck gating. The runner waits for readiness itself.
- Finch on macOS bind-mounts only `$HOME` by default; the harness must live
  under the home directory or `additional_directories` must be set.
- The CRS container runs unprivileged (nginx uid 101); audit log goes to
  stdout and is collected with `<runtime> logs`, not a bind-mounted file.
- Apple silicon needs arm64 images: verified for the CRS image, Playwright MCP,
  github-mcp-server and node:22-alpine.

## Server selection (why these four)

Popularity source: the official `modelcontextprotocol/servers` repository is
the most-starred MCP repository (about 85k stars, May 2026 snapshot), the
GitHub and Playwright servers are the most-starred single-vendor servers, and
the filesystem reference server is the most-used stdio server. Verified here
on 2026-12-11 by starting each one and completing an `initialize` over HTTP:

| Server | Transport | Image / package | Endpoint |
|---|---|---|---|
| `everything` (reference) | native Streamable HTTP | `@modelcontextprotocol/server-everything` 2.4.1 on node:22-alpine | `/mcp` |
| `filesystem` (reference) | stdio bridged by `supergateway` 4.4.0 | `@modelcontextprotocol/server-filesystem` 2.4.3 | `/mcp` |
| `playwright` | native (`--port`) | `mcr.microsoft.com/playwright/mcp` | `/mcp` |
| `github` | native (`http` subcommand) | `ghcr.io/github/github-mcp-server` | `/` |

Optional fifth: `context7` (`@upstash/context7-mcp` 4.9.9, `--transport http`);
it now requires an API key, so it is off by default and enabled with
`CONTEXT7_API_KEY`.

Two reference servers are deliberate: `filesystem` exercises the stdio-to-HTTP
bridge pattern that roughly 60% of public MCP servers need, and it is the
server whose tool arguments (paths) CRS path-traversal rules are relevant to.

## Approaches considered

1. **One CRS container per MCP server (chosen).** Each `waf-<name>` proxies to
   one backend via `BACKEND`. Simple, matches how the image is designed, each
   audit log is already per-server.
2. One nginx+ModSecurity container with one vhost per server. Fewer containers
   but requires a custom nginx template and loses the image's env-driven
   configuration; audit logs need splitting by Host.
3. Build libmodsecurity + modsecurity-nginx from this checkout. Right for
   testing a fork, slow (15+ min first build) and out of scope; left as a
   `WAF_IMAGE` override.

## Decisions

- **Topology**: `waf-<name>` on host ports 8081..8085, backends directly on
  9081..9085. Runner sends `Host: <name>.mcp.local` so Host-is-IP rules
  (920350) do not fire from the connection address.
- **Correlation**: every request carries `X-Harness-Test-Id: <uuid>`;
  `MODSEC_AUDIT_ENGINE=On` so allowed requests are logged too, which gives
  anomaly scores and matched rules for false-positive tuning.
- **Verdicts**: `blocked` when the WAF answered 403, or 400/413 with a
  ModSecurity deny rule (2000xx, 920xxx body/limit rules) in the audit entry.
  Each case has a category (`legit`, `protocol`, `attack`) and one intended
  outcome (`allow`, `block`, `either`) that does not depend on the rule set:
  the question is "is this rule set right?", not "did it do what it did last
  time?". A rule set may override intent in its `expect.json`. Under
  `DetectionOnly`, "would-block" is derived from the audit entry's rule ids
  (949110/959100 anomaly scoring, 2000xx body errors, or a custom rule below
  900000 with CRITICAL/ERROR severity). Report gives TP/FP/TN/FN for legit and
  attack cases and a hardening score for protocol cases.
- **Tiers, not opinions.** Testing is discovery against published
  configurations first. `engine-only` (ModSecurity's published config, no
  CRS), then `crs-defaults` (the CRS image's published defaults, unchanged) at
  PL1-4, then CRS plus MCP rules. `rules/defaults.env` sets nothing but the
  image tag. Harness plumbing (audit logging of every transaction, ports, SSE
  timeouts) lives in `compose.yaml` and never changes a decision. The first
  version had non-default limits in `defaults.env`, which made "vanilla CRS"
  results partly the harness's own hardening. That was the reason for this
  rule.
- **Every case states its basis.** `mcp-spec` (quoted MUST/SHOULD),
  `published-default`, `crs-family`, `realistic-traffic` or `harness`.
  Results are split by basis.
- **False positives are explained, not just counted.** Each hit on legitimate
  traffic records rule id, paranoia-level tag, score, rule file and line,
  operator, matched variable and value. Sub-threshold hits are kept as well.
  `matrix.sh` aggregates them per run into `catalog.md`.
- **MCP rules are headed for a CRS plugin.** CRS 4.31's
  `docs/PLUGIN-CONTRACT.md` has a sanctioned way to extend allow-lists
  (`tx.plugin_allowed_methods_<id>`). The image auto-loads plugins from
  `/opt/owasp-crs/plugins/`. Scoring instead of direct deny, paranoia-level
  gating and endpoint scoping are to be decided from the discovery data.
- **Rule sets** are directories (`rules/<name>/` or any path) holding
  `before-crs.conf` and `after-crs.conf` (mounted over the CRS BEFORE/AFTER
  exclusion files), optional `waf.env` (image env overrides) and optional
  `expect.json`. Env is merged `rules/defaults.env` < `<ruleset>/waf.env` <
  flags (`--paranoia`, `--engine`). Each run snapshots the merged env, the rule
  files with sha256 and the image digest into `<report>/config/`, so two
  reports can be diffed (`compare.sh`) and a sweep over rule sets x paranoia
  levels is one command (`matrix.sh`). `lint-rules.sh` runs `nginx -t` in the
  WAF image so a broken rule fails with file and line before a run.
- **MCP-specific rules** (`rules/mcp-tuned`): allow DELETE on the MCP endpoint
  (session termination), require `application/json` on POST, require JSON-RPC
  2.0 shape, reject JSON-RPC batch arrays (removed in spec 2025-06-18),
  constrain `Mcp-Session-Id` to visible ASCII, deny-list tool names by regex,
  block cloud metadata SSRF targets in tool arguments, and log (not block)
  prompt-injection phrases to show the limit of pattern matching.
- **Reports**: `reports/<timestamp>-<ruleset>-pl<N>[-detect]/{report.json,report.md,report.html}`
  plus `config/` and `raw/<server>.{requests.jsonl,waf.stdout.log,waf.stderr.log}`;
  `reports/latest` symlink. WAF containers are recreated per run, so whole
  container logs belong to the run (no timestamp windowing, no clock skew).
- **Outbound coverage** is reported, not assumed: most MCP responses are
  `text/event-stream`, which is deliberately left out of
  `MODSEC_RESP_BODY_MIMETYPE` (buffering a stream breaks it), so CRS
  RESPONSE-95x rules do not see most tool results. The report counts them.
- **Runner**: Python 3.9+ standard library only (`urllib`, `json`, `http`),
  so macOS's bundled interpreter works; `--in-container` runs it in
  `python:3.12-alpine` on the compose network.

## Left to the builder

Exact test corpus wording, HTML styling, and readiness timeouts.

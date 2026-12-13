# mcp-tuned

CRS plus the MCP rules that discovery showed are needed (FINDINGS.md
section 6). Each rule covers a request that passes the published defaults
**and** that at least one real server acted on. Checks the servers already
enforce, or that CRS PL1 already catches, are deliberately left out.

| ID | Rule | Gap it closes |
|---|---|---|
| 100100 | `tx.mcp_allowed_origin_hosts` defaults to the request's own Host | configuration for 100122 |
| 100110 | access token in the query string → 400 | everything, filesystem, github accept it |
| 100120 | malformed `Origin` (`null`, a path) → 403 | filesystem, github, playwright accept it |
| 100121/100122 | `Origin` host not allowed → 403 | as above, including look-alike hosts |
| 100130 | more than one `params.name` → 400 | duplicate keys defeat tool-scoped rules and exclusions |
| 100131 | top-level batch array → 400 | everything, filesystem, playwright (legacy); passes PL3 |
| 100132 | JSON body without `method` (a client-sent response) → 400 | github returns 202 to a response |
| 100140 | tool deny-list (harness policy, not spec) | an example capability control |
| after-crs | `SecRuleUpdateTargetById 932350 "!ARGS_NAMES:json.id"` | PL3+ blocks every request on the key name `id` |

`waf.env` allows DELETE for the legacy session end. It assumes a dedicated
MCP virtual host; on a shared host, scope the rules and DELETE to the
endpoint path (see the header of `before-crs.conf`).

Per-tool content exclusions are a disabled template at the end of
`before-crs.conf`. Runtime `ctl:` exclusions must run before CRS, and must
require a single `params.name`.

Run it in `DetectionOnly` before blocking: `scripts/run.sh --ruleset mcp-tuned --engine DetectionOnly`.

# MCP WAF harness

Puts ModSecurity v3 + OWASP CRS 4 in front of four popular open-source MCP
servers. Each run replays a fixed corpus of MCP traffic through the WAF and
produces a report saying which requests were blocked, by which rule, and
whether that was right. Its purpose is iterating on **your own ModSecurity
rules**: write a rule set, lint it, run it, and compare it with the last run.

```
runner ──► waf-<server> (nginx + ModSecurity + CRS, port 808x) ──► mcp-<server> (port 908x)
   └──────────────────────────── direct (baseline) ───────────────────────┘
```

Every request carries `X-Harness-Test-Id`. Audit logging is on for all
requests, so allowed requests also show their anomaly score and matched rules.

## Quickstart on a Mac

You need Finch **or** Docker. The scripts prefer Finch when it is installed;
set `CONTAINER_RUNTIME=docker` to override.

**Finch**

```sh
brew install --cask finch
finch vm init            # once; later: finch vm start
```

Finch only shares `$HOME` with its VM by default, so keep this repo under your
home directory. `scripts/doctor.sh` checks this for you.

**Docker** (Docker Desktop, OrbStack, Colima…): it just needs to be running.

Then:

```sh
cd tools/mcp-waf-harness
scripts/doctor.sh                       # runtime, VM, ports, python3
scripts/run.sh                          # published CRS defaults (rules/crs-defaults), PL1
open reports/latest/report.html
```

The first run builds three small Node images and pulls the CRS, Playwright
and GitHub images. This takes a few minutes. Later runs take about a minute.
All images exist for arm64 and amd64.

If you are behind a corporate TLS-intercepting proxy and `npm install` fails
with `SELF_SIGNED_CERT_IN_CHAIN`, drop the proxy's CA as a `.crt` file in
`images/certs/` and rebuild with `scripts/run.sh --build`. TLS verification
stays on.

## The servers

| Name | Project | How it is served |
|---|---|---|
| `everything` | [`@modelcontextprotocol/server-everything`](https://github.com/modelcontextprotocol/servers/tree/main/src/everything) 2.4.1 | Native Streamable HTTP |
| `filesystem` | [`@modelcontextprotocol/server-filesystem`](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) 2.4.3 | stdio bridged by `supergateway` 4.4.0 |
| `playwright` | [Microsoft Playwright MCP](https://github.com/microsoft/playwright-mcp) (`mcr.microsoft.com/playwright/mcp`) | Native HTTP, headless Chromium |
| `github` | [GitHub MCP Server](https://github.com/github/github-mcp-server) v2.3.0, `--read-only` | Native HTTP |
| `context7` (opt-in) | [`@upstash/context7-mcp`](https://github.com/upstash/context7) 4.9.9 | Native HTTP. Needs `CONTEXT7_API_KEY`. |

Popularity comes from [best-of-mcp-servers](https://github.com/tolkonepiu/best-of-mcp-servers),
[mcp.directory](https://mcp.directory/blog/most-popular-mcp-tools-2026),
[zplatform.ai](https://zplatform.ai/best-mcp-servers/) and
[this 2026 guide](https://dev.to/nishilbhave/mcp-servers-in-2026-complete-model-context-protocol-guide-52le).
Filesystem, GitHub and Playwright rank near the top of all of them.
`everything` is the protocol's reference server. Its tools are harmless, so it
serves as the control.

GitHub works without a token. A placeholder bearer token is sent, which
covers `initialize` and `tools/list`, and that is all the corpus needs. Set
`GITHUB_PERSONAL_ACCESS_TOKEN` in `.env` if you want tool calls to reach the
GitHub API. Copy `.env.example` to `.env` to set any of these options.

## Testing your rules

A **rule set** is a folder:

| File | Required | What it is |
|---|---|---|
| `before-crs.conf` | yes | Mounted as CRS `REQUEST-900-…BEFORE-CRS.conf`. Your rules, `ctl:` exclusions. |
| `after-crs.conf` | yes | Mounted as CRS `RESPONSE-999-…AFTER-CRS.conf`. `SecRuleRemoveById`, `SecRuleUpdateTargetById`. |
| `waf.env` | no | Image settings that override `rules/defaults.env`: paranoia, methods, limits, `WAF_IMAGE`. |
| `expect.json` | no | Override a case's intended outcome for this rule set. |
| `setup.conf.template` | no | Replaces the image's ModSecurity include list. `engine-only` uses it to load the engine without CRS. |

The shipped rule sets are tiers, each answering one question:

| Rule set | What it is | Question |
|---|---|---|
| `engine-only` | ModSecurity with the image's published config (from `modsecurity.conf-recommended`), **no CRS**. Run once; paranoia does not apply. | What does the engine do on its own? |
| `crs-defaults` | The CRS image's **published defaults**, unchanged. `rules/defaults.env` sets nothing but the image tag. | What does CRS do, and not do, for MCP at each paranoia level? |
| `mcp-tuned` | Early MCP-aware rules (allow DELETE, JSON-RPC 2.0 shape, no batches, session-id and protocol-version checks, tool block list, metadata-SSRF, prompt-injection logging). | Being reworked as a CRS plugin, driven by the discovery results. |

Rules in your own rule sets go in IDs 10000–89999.

```sh
scripts/new-ruleset.sh my-rules --from mcp-tuned   # copy a starting point to rules/my-rules/
$EDITOR rules/my-rules/before-crs.conf
scripts/lint-rules.sh my-rules                     # nginx -t in the WAF image: file:line on error
scripts/run.sh --ruleset my-rules                  # every request also goes direct (no WAF) as a baseline
scripts/compare.sh reports/<run A> reports/<run B> [--fail-on-regression]
scripts/matrix.sh --rulesets engine-only,crs-defaults,my-rules --paranoia 1,2,3,4   # + catalog.md
```

`--ruleset` also takes a path, so a rule set can live in another repo. Other
`run.sh` flags:

| Flag | Effect |
|---|---|
| `--paranoia N` | Paranoia level 1–4 (blocking and detection) |
| `--engine DetectionOnly` | Nothing is blocked. The report scores "would-block" from the audit log. |
| `--image REF` | A different WAF image, for example a local ModSecurity build |
| `--servers a,b` | A subset of the servers |
| `--in-container` | Run the runner on the compose network instead of with your python3 |
| `--fail-on-fail` | Exit non-zero if any case fails (for CI) |
| `--keep-up` | Leave the stack running. Then use `scripts/logs.sh` and `scripts/down.sh`. |
| `--build` | Rebuild the Node images |
| `--no-baseline` | Skip the direct-to-backend requests |

`make run RULESET=my-rules PARANOIA=2` and `make matrix RULESETS=a,b` run the
same commands. Each WAF container is recreated per run, so a run's logs
belong to that run only.

## Reading a report

`reports/<UTC time>-<ruleset>-pl<N>[-detect]/` contains:

- `report.html` / `report.md` / `report.json`: the results.
- `config/`: the merged env, your rule files with sha256, and the image digest.
- `raw/`: the requests sent, plus the WAF's stdout (JSON audit) and stderr logs.

Each case has a category and one intended outcome. The intent does not
depend on the rule set, so a report answers "is this rule set right?":

| Category | Intended | Scored as |
|---|---|---|
| `legit`: real MCP traffic (initialize, tools/list, tools/call, SSE GET, DELETE, code snippets in arguments…) | allow | blocked = **FP**, allowed = TN |
| `attack`: SQLi, XSS, traversal, command injection, SSRF to metadata, Log4Shell, a deny-listed tool, oversized/deep JSON… | block | blocked = TP, allowed = **FN** |
| `protocol`: malformed MCP (non-JSON-RPC, v1, batch, bad session id, bad protocol version, wrong content type) | block | hardening score |

Every case also records its **basis**: what the intended outcome rests on.
The report splits pass/fail by basis, so a failure against the spec is not
mixed up with a failure against my opinion:

| Basis | Meaning |
|---|---|
| `mcp-spec` | Quotes a MUST/SHOULD from MCP specification 2025-11-25 (or its changelog) |
| `published-default` | A published default setting: `modsecurity.conf-recommended` or CRS `crs-setup.conf` |
| `crs-family` | An attack class CRS has rules for (942 SQLi, 941 XSS, 930 LFI, 932 RCE…) |
| `realistic-traffic` | Content agents really send to tools (code, SQL for DB tools, shell for terminal tools, paths, Markdown, base64…) |
| `harness` | My judgement; no standard behind it |

Each report has a **False positives: deep-dive** section. It lists every rule
that contributed to blocking a legitimate request, with its paranoia-level
tag, score, rule file and line, operator, the variable it matched
(`ARGS:json.params.arguments.<name>`) and the matched value. A
**Sub-threshold matches** section lists rules that matched legitimate traffic
without blocking it. Those are the false positives you get next if the
threshold drops or other rules add to the same score.

`matrix.sh` also writes `catalog.md`: one table of these hits across all
runs, so you can see at which paranoia level each one starts. It also shows
which rules caught each attack and protocol violation per run. "Exposed"
counts misses where the MCP server *also* accepted the request (no WAF), as
opposed to misses the server refused by itself.

`either` cases (prompt injection, missing Accept) are reported but not
scored. Pattern matching cannot judge them reliably, and the report says so.
Every row shows the status, the response the WAF and backend gave, the
anomaly score, the matched rule IDs and the deny reason. `blocked_by` says
whether ModSecurity blocked the request or nginx rejected it before
ModSecurity saw it.

**Outbound gap.** At the published default, `MODSEC_RESP_BODY_MIMETYPE` is
`text/plain text/html text/xml`. MCP answers are `application/json` or
`text/event-stream`, so CRS response rules see no JSON-RPC response (only plain-text or HTML error pages).
Adding `text/event-stream` is not a fix: buffering a stream breaks it. The
report counts these responses per server.

## What the shipped rule sets found

The numbers are from a run on docker, across all four servers, at paranoia 1
(see Verification):

| Run | Pass | Fail | TP | FN | FP | Protocol hardening |
|---|---:|---:|---:|---:|---:|---:|
| `crs-only` | 124 | 28 | 48 | 4 | 8 | 24/40 |
| `mcp-tuned` | 148 | 4 | 52 | 0 | 4 | 40/40 |
| `mcp-tuned` `--engine DetectionOnly` | 148 | 4 | 52 | 0 | 4 | 40/40 (would-block) |

Matrix on `everything`: going to PL2 adds 3 false positives under both rule
sets.

- **Vanilla CRS blocks session termination.** `DELETE` is not in the default
  allowed methods, so rule 911100 rejects the spec's session-termination
  request.
- **Vanilla CRS is blind to MCP's shape.** Batches, bad `Mcp-Session-Id`,
  bad `MCP-Protocol-Version`, a deny-listed tool name and, on filesystem and
  github, non-JSON-RPC bodies all pass through to the backend.
- **An accidental outbound block.** For `everything` and `playwright`,
  non-JSON-RPC requests are "blocked" only on the way out: rule 953100 (PHP
  error leakage) matches the SDK's `Parse error` JSON-RPC reply. This is an
  outbound false positive that happens to give the right result.
  `mcp-tuned` blocks these requests on the way in (10012/10013).
- **A false positive that remains in both rule sets.** Rule 930120 fires on a
  legitimate tool argument whose prose mentions `/var/log/...`. This is
  normal for code or ops content in tool arguments.
  `rules/mcp-tuned/after-crs.conf` has a commented, scoped exclusion. It is
  left disabled so the finding stays visible.
- **CRS catches metadata SSRF at PL1** (931100, 934110) even without the
  custom rule.
- **Prompt injection passes every rule set.** Rule 10050 only logs it. Don't
  treat a WAF as a defence against it.

## Layout

```
compose.yaml            stack (project "mcpwaf"); no profiles/init, so nerdctl compose (Finch) works
images/                 Node images for everything, filesystem, context7; certs/ for extra CAs
rules/defaults.env      WAF env shared by every rule set
rules/<name>/           rule sets (engine-only, crs-defaults, mcp-tuned, _template)
cases/*.json            corpus: legit, protocol, attack (placeholders filled per server)
harness/servers.json    per-server endpoint, ports, a legit tool call, the probe tool
harness/runner.py       stdlib-only Python 3.9+: MCP client, log correlation, scoring, reports, compare
harness/dev/mock_waf.py fake WAF for scripts/selftest.sh (no containers; checks the harness itself)
scripts/                run, up, down, logs, lint-rules, new-ruleset, compare, matrix, doctor, selftest
```

## Verification

| Check | Result |
|---|---|
| Full runs: `crs-only`, `mcp-tuned` On and DetectionOnly, `compare.sh`, a 2×2 `matrix.sh`, `--in-container`, `lint-rules.sh` (including a deliberately broken rule) | **Verified** on Docker 29 on Linux amd64 |
| `scripts/selftest.sh` (npx and the mock WAF) | **Verified** |
| Shell scripts | Pass `shellcheck -S warning` |
| **Finch and Apple Silicon** | **Not tested.** The harness uses only standard nerdctl-compatible compose and multi-arch images, but `scripts/doctor.sh` is the first thing to run there. |

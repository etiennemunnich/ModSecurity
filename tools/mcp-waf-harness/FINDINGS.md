# Discovery findings: ModSecurity + CRS published defaults in front of MCP servers

**Question.** What do ModSecurity and CRS, at their *published defaults*, do and
not do for MCP traffic at each paranoia level? Where do they block legitimate
MCP traffic, and why?

**Run.** `reports/matrix-20261213T033007Z` (reports are not committed; reproduce
with `scripts/matrix.sh`, which is the default matrix).

| | |
|---|---|
| WAF image | `ghcr.io/coreruleset/modsecurity-crs:nginx-alpine`, digest `sha256:fb4fa74b2388…f586` |
| CRS | 4.31.0 (`SecComponentSignature` in `REQUEST-901`) |
| Connector | ModSecurity-nginx v1.0.4 (nginx startup log) |
| Configuration | Image defaults unchanged. `rules/defaults.env` sets only the image tag. |
| Servers | everything, filesystem (via supergateway), playwright, github (read-only) |
| Corpus | 63 cases per server: 35 legitimate, 14 protocol, 14 attack. Each case records its basis. |
| Host | Docker 29 on Linux amd64. Finch and Apple Silicon were not tested. |

## 1. Results per tier

| Run | Legit cases blocked (of 35) | Attack cases missed (of 13 scored) | Protocol cases blocked (of 12 scored) |
|---|---:|---:|---:|
| `engine-only` (ModSecurity, no CRS) | 0 | 13 | 3 |
| `crs-defaults` PL1 | **12** | 1 | 5 |
| `crs-defaults` PL2 | 21 | 1 | 5 |
| `crs-defaults` PL3 | 34 | 0\* | 10\* |
| `crs-defaults` PL4 | 35 (all) | 0\* | 12\* |

\* Inflated. At PL3 and PL4 *every* JSON-RPC request is blocked, legitimate or
not (sections 3.3 and 3.4). The figures in the table are distinct cases;
multiply by four for requests, as every case ran against all four servers.

What each tier contributes:

- **The engine on its own** (`modsecurity.conf`, which follows
  `modsecurity.conf-recommended`) stops only what fails body parsing or
  limits. That is invalid JSON, JSON nested more than 512 deep (`SecRequestBodyJsonDepthLimit`)
  and bodies over 128 KiB (`SecRequestBodyNoFilesLimit`), all via rule 200002.
  It blocks no attack payload and no legitimate request.
- **CRS at PL1** catches all 12 textbook attacks that belong to a CRS family:
  SQLi, XSS, LFI/traversal, RCE, Log4Shell, metadata SSRF and scanner User-Agent.
  The cost is blocking 12 of the 35 legitimate cases (section 3.1). The one miss
  is a block-listed tool name, which has a `harness` basis: no standard asks a
  WAF for it.
- **PL2** catches no more attacks in this corpus and blocks 9 more legitimate
  cases.
- **PL3 and PL4 cannot run in front of MCP without exclusions.** One rule at
  PL3, and one at PL4, match the JSON-RPC envelope itself.

## 2. MCP protocol: what CRS enforces, and what is exposed

CRS has no notion of JSON-RPC or MCP. Of the 12 scored protocol cases (8 rest on the MCP spec, 4 on published defaults), CRS
at PL1 blocks only those that generic HTTP rules cover: PUT (911100), a
`text/plain` body (920420), and the engine's three body cases.

"Exposed" means the WAF let the request through **and** the MCP server accepted
it with no WAF in front (status below 400):

| Spec requirement (MCP 2025-11-25) | Servers that accept the violation |
|---|---|
| "Servers MUST validate the `Origin` header … If present and invalid … MUST respond with HTTP 403" (transports) | filesystem, playwright†, github |
| "The body of the POST request MUST be a single JSON-RPC request, notification, or response" (transports); batching removed in 2025-06-18 | everything, filesystem, playwright |
| "The session ID MUST only contain visible ASCII characters (0x21 to 0x7E)" (transports) | filesystem, github |
| JSON-RPC 2.0 shape, `jsonrpc` version, "the ID MUST NOT be null" (basic), invalid `MCP-Protocol-Version` → 400 (transports) | none: every server rejects these itself |

† The harness starts Playwright MCP with `--allowed-hosts *`, which may
switch off its own checks. That result reflects this harness's configuration,
not Playwright's default.

**Implication.** The spec rules worth enforcing at a WAF are Origin
validation and single-message bodies. In this sample both have real exposure.
Session-id charset checks matter less: the two servers that accept bad ids
appear to run stateless, which I have not verified. JSON-RPC shape checks
would only be defence in depth, because the servers already enforce them.

## 3. False positives: deep-dive

Every row was read from the audit log's `details.match` (operator, variable,
value) and checked against the rule source in the image. The variable is
`ARGS:json.params.arguments.<name>`: libmodsecurity's JSON body processor
names arguments `json.<path>`. The argument name differs per server (`message`,
`path`, `url`, `query`); the rule and the matched data do not.

Classes used below:

- **Structural**: matches every request, or a request type the MCP spec
  defines. It is independent of what the tool argument says.
- **Right pattern, wrong context**: the argument really is code, shell, SQL or
  HTML, because that is what the tool is for. The rule is doing its job; only
  the context makes it legitimate.
- **Prose**: natural language or documentation that mentions a pattern. These
  are the PL1 false positives CRS asks users to report.

### 3.1 PL1 (12 cases)

| Case | Rule(s) | File:line | What matched | Class |
|---|---|---|---|---|
| `legit-session-delete` | 911100 | REQUEST-911:28 | `DELETE` not in `tx.allowed_methods` default `GET HEAD POST OPTIONS` | **Structural.** The spec says clients SHOULD send DELETE to end a session. |
| `legit-tool-text-code-snippet` | 930120 | REQUEST-930:104 | `var/log` (from `lfi-os-files.data`) in "ls -la /var/log" | Prose |
| `legit-content-shell-redirect` | 930120, 932230, 932250 | REQUEST-930:104, 932:134, 932:465 | `package.json` (line 812 of `lfi-os-files.data`); `\| jq … > /tmp/deps.json && wc` | Right pattern, wrong context (terminal tool). The `package.json` hit would fire on prose too. |
| `legit-content-shell-pipeline` | 932235, 932260 | 932:168, 932:498 | `\| sort`; `grep ` at start of the value | Right pattern, wrong context (terminal tool) |
| `legit-content-python` | 932370, 942151 | 932:852, 942:110 | newline + indented `print`; `endswith(` | Right pattern, wrong context (code tool) |
| `legit-content-javascript` | 932130, 933135, 941390 | 932:284, 933:183, 941:828 | `${res.status}` (template literal); `fetch(` | Right pattern, wrong context (code tool) |
| `legit-content-sql-query` | 942100 | 942:46 | libinjection fingerprint `Enknk` on a `SELECT … WHERE … LIMIT` | Right pattern, wrong context (database tool) |
| `legit-content-html-template` | 941100, 941120, 941160 | 941:83, 941:153, 941:253 | `onclick="` in an HTML template | Right pattern, wrong context (code-editing tool) |
| `legit-content-diff` | 932260 | 932:498 | `diff ` at the start of the value | Right pattern, wrong context (git tool) |
| `legit-content-markdown` | 932235, 932370 | 932:168, 932:852 | ```` ```bash ```` code fence: a backtick followed by `bash` | **Prose.** A Markdown code fence is read as a command after a backtick. |
| `legit-content-regex` | 932280 | 932:410 | `{2,}` quantifier read as shell brace expansion | Prose (a regex for a search tool) |
| `legit-content-security-prose` | 941100, 941110, 941160 | 941:83, 941:110, 941:253 | the word `<script>` in a question about XSS | Prose |

The engine and CRS can't tell an attacker's `$(…)` from a code tool's
`${…}`, because the bytes are the same. MCP does carry something a generic
web app lacks: **the tool name is in the body** (`ARGS:json.params.name`). An
MCP-aware exclusion can therefore be scoped to "tool X, argument Y, rule
family Z" instead of disabling a rule for the whole endpoint.

### 3.2 PL2 (9 more cases)

CRS documents that "PL2 comes with some FPs which you need to handle"
(`crs-setup.conf`). New rules on legitimate traffic, each with its tag
`paranoia-level/2`:

| Rule | Cases | What matched | Class |
|---|---|---|---|
| 931130 RFI off-domain | `legit-tool-text-url`, `legit-content-url-query`, **`legit-resources-read`** | any `https://…` URL, and the `file:///data/sample.txt` URI of `resources/read` | **Structural for `resources/read`**: URIs are its parameter (spec, server/resources) |
| 932240 Unix command evasion | `legit-content-apostrophes`, `legit-content-windows-path`, `legit-content-log-lines` | apostrophes in English prose, `C:\Users\…`, a log line | Prose |
| 942131, 942380, 942200, 942370, 942430, 942520… (SQLi) | `legit-tool-text-sql-words`, `legit-tool-text-html`, `legit-content-json-string` | "order by" in prose; `<strong` read as a boolean expression; JSON text inside a string | Prose |
| 941320 HTML tag handler | `legit-tool-text-html` | `<strong>` | Prose |
| 920230 multiple URL encoding, 932200 RCE bypass | `legit-content-url-query` | `%20` in a query string | Right pattern, wrong context |

### 3.3 PL3: one rule blocks every JSON-RPC request (13 more cases)

| Rule | What matched | Cause |
|---|---|---|
| **932350** "Direct Unix Command Execution" (REQUEST-932:1844, tag `paranoia-level/3`) | `ARGS_NAMES:json.id`, value `json.id` | The regex begins `(?:^(?:json\.\|\x5c)?…`. It deliberately skips libmodsecurity's `json.` prefix, so the key name `id` is matched as the Unix command `id` with no arguments, and the rule's own comment says it "is meant to block the execution of commands with no arguments when it's possible to meaningfully do so." Every JSON-RPC request has an `"id"` key, so `ping`, `initialize`, `tools/list` and the rest are all blocked. |
| 920272, 942431, 942460 | non-ASCII text; counts of special characters in arguments | Documented PL3 behaviour |

**Confirmed by experiment.** At PL3 on `everything`, adding only
`SecRuleUpdateTargetById 932350 "!ARGS_NAMES:json.id"` cut false positives from
34 to 22. Every protocol-envelope case passed again, and the attacks caught
fell from 13 to 12. So the PL3 "100% caught" figure was this rule blocking everything.

This is not MCP-specific. It applies to **any JSON API whose body has an `id`
key**, at PL3 and above. It is the strongest candidate for an upstream CRS
report. A web search found no existing report, but that search is not
conclusive, so check the CRS issue tracker before filing.

### 3.4 PL4: every JSON body is rejected (the last case)

920273 (REQUEST-920:1898, `paranoia-level/4`) applies `@validateByteRange` to
`REQUEST_BODY` with a very strict set. JSON's own `{`, `"` and `:` fall
outside it, so even `{"jsonrpc": "2.0", "method": "notifications/initialized"}`
matches. This is by design: CRS describes PL4 as "further restricts special
characters" and "will likely produce a very high number of FPs". It is not a
bug, and not MCP-specific.

### 3.5 Sub-threshold matches

None. No rule matched a legitimate request without reaching the threshold.
At PL1 a single CRITICAL match (score 5) equals the default inbound
threshold of 5, so every hit becomes a block.

## 4. Outbound

At the published default, `MODSEC_RESP_BODY_MIMETYPE` is
`text/plain text/html text/xml`. MCP answers are `application/json` or
`text/event-stream`, so CRS response rules (RESPONSE-95x) inspected no
JSON-RPC response in any run. The first version of this harness added
`application/json`. That produced an outbound false positive (953100, "PHP
error", on the SDK's `Parse error` reply) which does not exist at defaults.

## 5. What this means for the MCP rules (next tier)

Ordered by what the data shows, not by my earlier proposal:

1. **Allow DELETE on the MCP endpoint**: structural, affects all four servers
   at PL1. Use CRS 4.31's plugin contract
   (`tx.plugin_allowed_methods_<rule id>=|DELETE|`, phase 1, scoped to the
   endpoint path) rather than overwriting `tx.allowed_methods`.
2. **Validate `Origin`** (spec MUST; three of four servers exposed). Return 403.
3. **Reject batch arrays** (spec MUST; three of four servers exposed).
4. **Per-tool content exclusions**, keyed on `ARGS:json.params.name` plus the
   argument, for tools whose purpose is code, shell, SQL or HTML. This is the
   only way to keep 930/932/941/942 protection on every other tool.
5. **For PL3+ deployments**: exclude `ARGS_NAMES:json.id` from 932350, and report
   it upstream (3.3). Also treat `resources/read` URIs under 931130 (PL2).
6. Session-id charset and JSON-RPC shape: low priority, because the servers
   already reject them.

The prose false positives (3.1 "Prose", most of 3.2) are CRS behaviour on
natural language. They are candidates for upstream reports, starting with
the Markdown code fence (932235/932370 at PL1) and `package.json` in
`lfi-os-files.data` (930120 at PL1). Before filing, reproduce each one as a
CRS regression test (go-ftw format), not as a harness run.

Still open, and testable with this harness:
- **Score or deny.** Build the plugin both ways and compare them under
  `DetectionOnly`, a raised threshold, and `tx.detection_paranoia_level`.
  This data does not decide it.
- **Realistic tool corpora.** The probe tools here are generic (`echo`,
  `read_text_file`, `browser_navigate`, `search_repositories`). A terminal
  server or a database server would show the "right pattern, wrong context"
  class at full strength.

## 6. Limits of this run

- Attack cases are textbook payloads, one per class. They show that CRS
  recognises each class inside MCP JSON, not how well it resists evasion.
- One corpus, written by the harness author. The `realistic-traffic` basis is
  a judgement about what agents send, not a measured sample.
- Docker on Linux amd64 only. Finch and Apple Silicon were not run.
- The Playwright Origin result depends on the harness's `--allowed-hosts *`.

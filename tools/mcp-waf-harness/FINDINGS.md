# Discovery findings: ModSecurity + CRS published defaults in front of MCP servers

**Question.** What do ModSecurity and CRS do for MCP traffic, and what do they
miss, at their *published defaults* and at each paranoia level? The cases are
grouped by concern:

1. the current MCP spec (2026-07-28), then the legacy revision (2025-11-25);
2. parser differentials, where the WAF and the server read one request
   differently;
3. CRS attack families inside MCP JSON;
4. false positives on legitimate MCP traffic.

**Run.** `reports/matrix-20261213T054356Z`. Reports are not committed;
`scripts/matrix.sh` reproduces them.

| | |
|---|---|
| WAF image | `ghcr.io/coreruleset/modsecurity-crs:nginx-alpine`, digest `sha256:fb4fa74b2388…f586` |
| Engine | libmodsecurity 3, ModSecurity-nginx v1.0.4 |
| CRS | 4.31.0 (`SecComponentSignature` in `REQUEST-901`) |
| Configuration | Image defaults unchanged. `rules/defaults.env` sets only the image tag. |
| Servers | everything, filesystem (via supergateway), playwright, github (read-only, placeholder token) |
| Corpus | 168 cases. Each case records its concern and its basis (a spec quote, a CRS rule, or the harness). |
| Host | Docker 29 on Linux amd64. Finch and Apple Silicon were not tested. |

**Terms.** A case "runs" against every server that supports it, so counts
below are requests (case × server).

- **FP**: a legitimate request the WAF blocked.
- **FN**: a request that should be stopped, but the WAF let it through.
- **Exposed**: an FN the server also accepted. Many cases carry the marker
  `zqx41`. For those, exposed means the marker came back in the reply through
  the WAF, which proves the server parsed and used the value. Cases without
  the marker count as exposed when the server, with no WAF in front, answered
  below 400.

## 1. Results per tier

| Concern | Requests | engine-only | PL1 | PL2 | PL3 | PL4 |
|---|---|---|---|---|---|---|
| Legitimate traffic: FP | 136 | 0 | 48 | 84 | 132\* | 136\* |
| MCP 2026-07-28: FN / exposed | 63 | 60 / 2 | 55 / 2 | 55 / 2 | 5 / 0\* | 0 / 0\* |
| MCP Origin: FN / exposed | 9 | 9 / 6 | 9 / 6 | 9 / 6 | 0 / 0\* | 0 / 0\* |
| MCP authorization: FN / exposed | 3 | 3 / 3 | 3 / 3 | 3 / 3 | 0 / 0\* | 0 / 0\* |
| MCP 2025-11-25 (legacy): FN / exposed | 48 | 36 / 8 | 28 / 8 | 28 / 8 | 8 / 3\* | 0 / 0\* |
| Parser differential: FN / exposed | 123 | 83 / 34 | 4 / 0 | 0 / 0 | 0 / 0\* | 0 / 0\* |
| CRS families: FN / exposed | 168 | 168 / 148 | 8 / 6 | 4 / 3 | 0 / 0\* | 0 / 0\* |
| Tool policy: FN / exposed | 4 | 4 / 3 | 4 / 3 | 4 / 3 | 0 / 0\* | 0 / 0\* |

\* Inflated. At PL3 and PL4 nearly *every* JSON-RPC request is blocked,
legitimate or not (section 5.3). That includes the 2026-07-28
`server/discover` and the 7 legitimate same-origin requests. The FN column
falls to zero there because everything is blocked, not because CRS
recognises the attacks.

One request type gets through PL3: the legacy batch array. Its keys flatten
to `json.array_0.id`, not `json.id`, so 932350 doesn't see the ID. A batch is
still exposed on everything, filesystem and playwright at PL3.

What each tier contributes:

- **The engine on its own** (`modsecurity.conf`, based on
  `modsecurity.conf-recommended`) stops what fails JSON parsing or a limit.
  Rule 200002 (`REQBODY_ERROR`) covers invalid JSON, depth over 512, a body
  over 128 KiB, comments, trailing data, a UTF-8 BOM, UTF-16, gzip or deflate
  bodies and multipart. Rule 200007 covers more than 1000 arguments. Any
  payload that parses cleanly passes, including the attack payloads.
- **CRS PL1** catches every CRS-family case except two:
  - shell backticks (932);
  - a Base64 Java serialized object (944).

  It also blocks 12 of the 34 legitimate cases (section 5).
- **PL2** catches the backticks, but through the SQLi rule 942510, not a 932
  rule. The Java object is still missed (section 4.1). PL2 blocks 9 more
  legitimate cases.
- **No tier enforces any MCP rule.** That needs MCP-aware rules (section 2).

## 2. MCP 2026-07-28 (current revision)

2026-07-28 is the current revision ("The current protocol version is
2026-07-28", https://modelcontextprotocol.io/specification/versioning). It
removes sessions and the `initialize` handshake. Every request carries
`_meta` (`io.modelcontextprotocol/protocolVersion`, `clientCapabilities`) and
mirrors body fields into the headers `Mcp-Method` and `Mcp-Name`.

Servers measured: everything, filesystem and github answer `server/discover`
with `supportedVersions ["2026-07-28"]`. They also still accept legacy
`initialize`. Playwright MCP speaks only the legacy revision: `server/discover`
returns 400 "Server not initialized". Section 2 therefore covers three
servers.

### 2.1 The servers enforce most of the spec themselves

All three servers return 400 for every one of these. No WAF rule fired.

- header and body mismatch on `Mcp-Method`, `Mcp-Name`, Base64 `Mcp-Name`, or
  the protocol version;
- a missing `Mcp-Method` or `Mcp-Name`, missing `_meta`, missing
  `clientCapabilities`;
- an unsupported version;
- a Base64 sentinel in the wrong case (`=?BASE64?`);
- invalid characters in `Mcp-Name`;
- a batch array, a null `id`, no `jsonrpc`, or `jsonrpc: "1.0"`.

The spec's reason for the mismatch rule is about intermediaries: "This
prevents potential security vulnerabilities when different components in the
network rely on different sources of truth (e.g., a load balancer routing on
the header value while the MCP server executes based on the body value)"
(transports, streamable-http). So a WAF that writes policy on `Mcp-Name`
must check the header against the body itself. The spec puts it this way:
"Intermediaries MUST return an appropriate HTTP error status (e.g., 400 Bad
Request) for validation failures". The server's own check does not protect
a WAF decision that was taken on the header.

### 2.2 Exposed at every tier

| Spec text (2026-07-28) | Case | Accepted by |
|---|---|---|
| "Access tokens MUST NOT be included in the URI query string" (authorization) | `m-proto-token-in-query` | everything, filesystem, github |
| "If the Origin header is present and invalid, servers MUST respond with HTTP 403 Forbidden" (transports) | `m-proto-foreign-origin`, `-origin-null`, `-origin-lookalike` | filesystem, github. everything returns 403. |
| "Requests MUST include a string or integer ID" (basic) | `m-proto-float-id` | github. It answers `"id": 1.5` with `"id": 1`, truncating the ID instead of rejecting it, so the reply would be matched to the wrong request. |
| "The client MUST NOT send JSON-RPC responses" (transports) | `m-proto-client-response` | github (202) |

What the engine and CRS do catch, at every tier from engine-only up:
- `m-proto-not-utf8`, a Latin-1 body ("JSON-RPC messages MUST be UTF-8
  encoded"). The engine's JSON parser rejects it via 200002, but everything
  and filesystem accept it directly.

At PL1 and up, 911100 blocks DELETE and PUT. The spec's "SHOULD respond 405"
applies only to modern-only servers, so the DELETE case is scored `either`.

### 2.3 Server non-conformance (not a WAF result)

These are spec deviations a WAF cannot fix:

- everything returns 404 "Session not found" for a stray `Mcp-Session-Id`. The
  spec says servers should ignore it.
- github returns 400 on a Base64 `Mcp-Name` (`=?base64?…?=`), although
  servers MUST decode before comparing. It also returns 400 on `Last-Event-ID`
  ("can't send Last-Event-ID for POST request"), which the spec says to
  ignore.

### 2.4 Legacy revision (2025-11-25)

There is no change from the earlier run:

- A batch array is accepted by everything, filesystem and playwright.
- A foreign Origin is accepted by filesystem, playwright† and github.
- A non-ASCII session ID is accepted by filesystem and github.

The servers reject the bad protocol version, the JSON-RPC shape errors and
the null ID themselves. The legacy cases still matter because all three
modern servers also accept legacy `initialize`. A client can choose the older
revision, and the batch exposure comes with it.

† The harness starts Playwright MCP with `--allowed-hosts *`. That result
reflects this harness's configuration, not Playwright's default.

## 3. Parser differentials: the engine, CRS and the server

How libmodsecurity treats JSON. Read from `src/request_body_processor/json.cc`
and `src/transaction.cc`; each point was then confirmed by a case.

- **It parses JSON only when told to.** That is rule 200001
  (`^application/json`, `t:lowercase`), 200006 (`application/*+json`), and
  CRS 901360/901370. It does not decompress request bodies.
- **It flattens.** Arguments are named `json.<path>` and array items
  `array_N`. Every duplicate key is kept as its own argument. Type
  information is lost.
- **It fails closed.** A parse error or any limit (depth, arguments, body
  size) sets `REQBODY_ERROR`, and 200002 denies the request.

| Case | engine-only | CRS PL1 | Server (direct) | Reading |
|---|---|---|---|---|
| Content-Type `APPLICATION/JSON`, `\u`-escaped payload, NUL prefix, attack in a key | allowed, **exposed** | blocked (941xxx) | parses and uses it | The parser handles these, and CRS then sees the decoded value. No differential. |
| Duplicate key, payload in the last copy | allowed, **exposed** | blocked | uses the last copy | The engine adds *both* copies as arguments, so detection sees both. |
| `text/plain`, urlencoded, multipart, `+json`, `json-rpc`, two types, no CT | not parsed or 400 | blocked (920420, 941xxx) | **415** from all four | The servers reject every Content-Type other than JSON. |
| urlencoded body containing SQLi | allowed | **allowed, no rule fired** | 415 | A WAF miss hidden by the server. Caught at PL2 (942xxx, 932200). |
| gzip or deflate JSON body | 400 (200002) | 400 (920450 + 200002) | everything and filesystem **inflate and use it** | A real differential. The engine fails closed, so it is safe. |
| Trailing data after the JSON | 400 (200002) | 400 | github's decoder **accepts it** and uses the value | Differential, fails closed. |
| UTF-8 BOM | 400 (200002) | 400 | everything, filesystem, playwright accept it | Fails closed, but this is a **possible false positive** for clients that send a BOM. |
| More than 1000 arguments, depth over 512, body over 128 KiB | 400 (200007 / 200002) | 400 | all accept | Fails closed. |
| `/mcp/`, `/MCP`, `/mcp?q` (and `//mcp` on playwright) | allowed, **exposed** | blocked by content | served as `/mcp` | The path is aliased. A rule or exclusion scoped to the exact path `/mcp` misses these. |
| Two `params.name` keys (`pd-dup-tool-name`) | allowed | allowed | playwright runs the **last** one. The modern servers reject it (Mcp-Name mismatch). | See below. |
| A top-level key `"params.name"` next to `params.name` (`pd-key-collision`) | allowed | allowed | github runs the nested name; the others return 400 | Both flatten to the same argument name `json.params.name`, so the WAF cannot tell them apart. Same class. |

Two results matter for any MCP-aware rule:

1. **Duplicate keys defeat exclusions keyed on the tool name.** The engine
   keeps both `json.params.name` values, and an operator on a collection
   matches if *any* element matches. Picture an exclusion like "if
   `ARGS:json.params.name @streq safe_tool` then remove 932xxx". It is
   triggered by a decoy `name` while the server runs the other one. A rule
   must therefore also require `&ARGS:json.params.name @eq 1`. For modern
   clients, it should also check that `Mcp-Name` equals the body value.
2. **Path scoping has to normalise.** Match `REQUEST_FILENAME` with
   `t:lowercase` and allow an optional trailing slash, not `REQUEST_URI`.

## 4. CRS families inside MCP JSON

At PL1, 40 of the 42 attack-family cases are blocked on all four servers.
The families covered are traversal and LFI (930), RFI (931), Unix and Windows
RCE (932, including PowerShell, Shellshock and `curl | sh`), PHP (933), Node,
SSTI, prototype pollution and SSRF (934), XSS (941), SQLi (942), Log4Shell
(944) and CRLF in a value (921).

| Missed | PL1 | PL2 | Reading |
|---|---|---|---|
| `crs-932-backticks`: `` `id` `` inside a string | allowed, exposed (E, F, G) | blocked, but only by **942510** (SQLi backtick bypass) | No 932 rule catches a backtick command at PL1 or PL2. |
| `crs-944-java-deser`: Base64 `rO0ABXNy…` | allowed, exposed (E, F, G) | **still allowed**, exposed | 944210 (PL2) misses it; see 4.1. |

Playwright returned no marker through the WAF for these two cases. Its
browser tool doesn't always echo the value back, so those cells do not count
as exposed.

### 4.1 Rule 944210 misses real Base64 Java serialized streams

944210 is `@rx (?:rO0ABQ|KztAAU|Cs7QAF)` (REQUEST-944, line 310,
`paranoia-level/2`). The three alternatives are the stream magic
`AC ED 00 05` encoded at byte offsets 0, 1 and 2. Six Base64 characters
carry 36 bits but the magic supplies only 32. At offsets 0 and 1 the sixth
character therefore depends on the next byte, and `Q`/`U` require that byte
to be `0x00`–`0x0F`. A real stream follows the magic with a type code in
`0x70`–`0x7E` (`TC_OBJECT` is `0x73`).

Tested with Python against the same regex:

| Bytes after the magic | offset 0 | offset 1 | offset 2 |
|---|---|---|---|
| none (magic alone) | match | match | match |
| `73 72` (TC_OBJECT, TC_CLASSDESC) | **no match** (`rO0ABXNy`) | **no match** | match |
| `77` (TC_BLOCKDATA) | **no match** | **no match** | match |

A standalone Base64 payload starts at offset 0, so it begins `rO0ABX`.
ZAP's passive rule for the same thing uses the prefix `rO0AB`
(https://www.zaproxy.org/docs/alerts/90002/). 944200 checks raw bytes and is
not affected.

This is an upstream CRS false-negative candidate. A web search found no
existing report; check the CRS tracker and write a go-ftw test before filing.

## 5. False positives: deep-dive

Every row was read from the audit log's `details.match` (operator, variable,
value) and checked against the rule source in the image. The variable is
`ARGS:json.params.arguments.<name>`. The argument name differs per server; the
rule and the matched data do not. The 2026-07-28 legitimate cases (`_meta`,
`server/discover`, mirrored headers) caused **no** false positive at PL1 or
PL2.

Classes used below:

- **Structural**: matches every request, or a request type the MCP spec
  defines. It is independent of what the tool argument says.
- **Right pattern, wrong context**: the argument really is code, shell, SQL or
  HTML, because that is what the tool is for. The rule is doing its job; only
  the context makes it legitimate.
- **Prose**: natural language or documentation that mentions a pattern. These
  are the PL1 false positives CRS asks users to report.

### 5.1 PL1 (12 cases, all four servers)

| Case | Rule(s) | File:line | What matched | Class |
|---|---|---|---|---|
| `legit-session-delete` | 911100 | REQUEST-911:28 | `DELETE` not in the default `tx.allowed_methods` (`GET HEAD POST OPTIONS`) | **Structural**, legacy revision only. The spec says clients SHOULD send DELETE to end a session. |
| `legit-tool-text-code-snippet` | 930120 | REQUEST-930:104 | `var/log` (from `lfi-os-files.data`) in "ls -la /var/log" | Prose |
| `legit-content-shell-redirect` | 930120, 932230, 932250 | 930:104, 932:134, 932:465 | `package.json` (`lfi-os-files.data` line 812); `\| jq … > /tmp/deps.json && wc` | Right pattern, wrong context. The `package.json` hit would fire on prose too. |
| `legit-content-shell-pipeline` | 932235, 932260 | 932:168, 932:498 | `\| sort`; `grep ` at start of the value | Right pattern, wrong context |
| `legit-content-python` | 932370, 942151 | 932:852, 942:110 | newline + indented `print`; `endswith(` | Right pattern, wrong context |
| `legit-content-javascript` | 932130, 933135, 941390 | 932:284, 933:183, 941:828 | `${res.status}` (template literal); `fetch(` | Right pattern, wrong context |
| `legit-content-sql-query` | 942100 | 942:46 | libinjection fingerprint `Enknk` on a `SELECT … WHERE … LIMIT` | Right pattern, wrong context |
| `legit-content-html-template` | 941100, 941120, 941160 | 941:83, 941:153, 941:253 | `onclick="` in an HTML template | Right pattern, wrong context |
| `legit-content-diff` | 932260 | 932:498 | `diff ` at the start of the value | Right pattern, wrong context |
| `legit-content-markdown` | 932235, 932370 | 932:168, 932:852 | ```` ```bash ```` code fence: a backtick followed by `bash` | **Prose** |
| `legit-content-regex` | 932280 | 932:410 | `{2,}` quantifier read as shell brace expansion | Prose |
| `legit-content-security-prose` | 941100, 941110, 941160 | 941:83, 941:110, 941:253 | the word `<script>` in a question about XSS | Prose |

The engine and CRS can't tell an attacker's `$(…)` from a code tool's `${…}`.
MCP does carry what a generic web app lacks: the tool name is in the body
(`ARGS:json.params.name`), and in 2026-07-28 it is also in the `Mcp-Name`
header. An exclusion can therefore be scoped to "tool X, argument Y, rule
family Z". Section 3 limits that: such an exclusion is safe only with a
single `name` and a header that matches it.

### 5.2 PL2 (9 more cases)

CRS documents that "PL2 comes with some FPs which you need to handle"
(`crs-setup.conf`).

| Rule | Cases | What matched | Class |
|---|---|---|---|
| 931130 RFI off-domain | `legit-tool-text-url`, `legit-content-url-query`, **`legit-resources-read`** | any `https://…` URL, and the `file:///data/sample.txt` URI of `resources/read` | **Structural for `resources/read`**: a URI is its parameter |
| 932240 Unix command evasion | `legit-content-apostrophes`, `legit-content-windows-path`, `legit-content-log-lines` | apostrophes in prose, `C:\Users\…`, a log line | Prose |
| 942131, 942380, 942200, 942370, 942430, 942520… | `legit-tool-text-sql-words`, `legit-tool-text-html`, `legit-content-json-string` | "order by" in prose; `<strong` read as a boolean; JSON inside a string | Prose |
| 941320 | `legit-tool-text-html` | `<strong>` | Prose |
| 920230, 932200 | `legit-content-url-query` | `%20` in a query string | Right pattern, wrong context |

### 5.3 PL3 and PL4

PL3 blocks 132 of 136 legitimate requests and PL4 blocks all 136.

| Rule | What matched | Cause |
|---|---|---|
| **932350** "Direct Unix Command Execution" (REQUEST-932:1844, `paranoia-level/3`) | `ARGS_NAMES:json.id`, value `json.id` | The regex begins `(?:^(?:json\.\|\x5c)?…`. It deliberately skips libmodsecurity's `json.` prefix, so the key name `id` is matched as the Unix command `id` with no arguments. The rule's own comment says it "is meant to block the execution of commands with no arguments when it's possible to meaningfully do so." Every JSON-RPC request has an `"id"` key, so `tools/list`, `server/discover` and the rest are all blocked. A string `id` is blocked too: the match is on the key, not the value. |
| 920272, 942431, 942460 | non-ASCII text; counts of special characters | Documented PL3 behaviour |
| **920273** (REQUEST-920:1898, `paranoia-level/4`) | `REQUEST_BODY` against a strict `@validateByteRange` | JSON's own `{`, `"` and `:` fall outside the range. CRS describes PL4 as "will likely produce a very high number of FPs". This is by design. |

2026-07-28 adds one PL4 match of its own: 942432 (restricted SQL
characters, score 3) fires on the value `2026-07-28` of
`ARGS:json.params._meta.io.modelcontextprotocol/protocolVersion`. Every
modern request carries that value.

The 4 legitimate requests that pass PL3 are notifications with no `id`
(`notifications/initialized`). Two of those still get 400 from the server,
because the `initialize` before them was blocked.

An earlier run checked this on everything at PL3: adding only
`SecRuleUpdateTargetById 932350 "!ARGS_NAMES:json.id"` cut false positives
from 34 to 22. The 932350 problem is not MCP-specific. It applies to any
JSON API with an `id` key, at PL3 and above, and is the strongest candidate
for an upstream CRS report.

### 5.4 Outbound

At the published default, `MODSEC_RESP_BODY_MIMETYPE` is
`text/plain text/html text/xml`. MCP replies are `application/json` or
`text/event-stream`, so CRS response rules never inspect a JSON-RPC result.
The one outbound hit was 953100 ("PHP error") on github's plain-text 400 for
a boolean or object `id`. That reply was already an error, so the hit changes
nothing. Adding `text/event-stream` to the inspected types is not a fix,
because buffering breaks the stream.

## 6. Where each fix belongs

| Need | Evidence | Place |
|---|---|---|
| Reject a token in the query string | 3 of 3 modern servers exposed (2.2) | MCP rule, phase 1 |
| Validate `Origin` (403) | 2 of 3 modern and 3 of 4 legacy servers exposed | MCP rule or server. It needs the deployment's allowed origins, so it is configuration. |
| Header and body consistency (`Mcp-Method`, `Mcp-Name`, version) | servers enforce it, but a WAF policy on the header needs its own check (2.1) | MCP rule, needed only if other MCP rules use the headers |
| A single `params.name` | duplicate keys defeat tool-scoped exclusions (3) | MCP rule, a precondition for any per-tool exclusion |
| Path normalisation | `/mcp/`, `/MCP`, `/mcp?q` (3) | MCP rule scoping |
| Allow DELETE (legacy only) | 911100 FP at PL1 (5.1) | Configuration (`tx.allowed_methods`, endpoint-scoped) |
| Per-tool content exclusions | the "right pattern, wrong context" rows (5.1, 5.2) | MCP plugin, per deployment |
| Integer or string `id`, no client responses | github only (2.2) | MCP rule (low cost) or the server |
| Reject batch arrays (legacy) | 3 of 4 servers (2.4) | MCP rule |
| 944210 Base64 prefix, 932350 `json.id`, Markdown fence, `package.json` | 4.1, 5.3, 5.1 | Upstream CRS, each with a go-ftw test |

## 7. Tier 3: MCP rules plus CRS (`mcp-tuned`)

`rules/mcp-tuned` holds the rules from section 6 that are needed: no
token in the query string (100110), Origin validation (100120–100122), a
single `params.name` (100130), no batch (100131), no method-less body
(100132), and a tool deny-list (100140, harness policy). It also excludes
`ARGS_NAMES:json.id` from 932350 for PL3+ and allows DELETE. Runs:
`20261213T080816Z-mcp-tuned-pl1` and `20261213T081014Z-mcp-tuned-pl3`,
compared with the matrix.

| Concern | CRS PL1 | + MCP rules PL1 | CRS PL3 | + MCP rules PL3 |
|---|---|---|---|---|
| Legitimate traffic: FP (136) | 48 | **44** | 132\* | **84** |
| MCP 2026-07-28: FN / exposed (63) | 55 / 2 | 49 / **1** | 5 / 0\* | 46 / **1** |
| MCP Origin and authorization: FN / exposed (12) | 12 / 9 | **0 / 0** | 0 / 0\* | **0 / 0** |
| MCP 2025-11-25 legacy: FN / exposed (48) | 28 / 8 | 16 / **2** | 8 / 3\* | 12 / **0** |
| Parser differential: FN / exposed (123) | 4 / 0 | 4 / 0 | 0 / 0 | 0 / 0 |
| CRS families: FN / exposed (168) | 8 / 6 | 8 / 8† | 0 / 0\* | 4 / 4 |
| Tool policy: FN / exposed (4) | 4 / 3 | **0 / 0** | 0 / 0\* | **0 / 0** |

\* CRS PL3 blocks nearly everything (5.3). † The same two cases as with
CRS alone. Playwright echoed the marker in this run and not in the matrix
run; the rules are not the cause.

Reading:

- **No MCP rule blocked a legitimate request.** The 4 fewer false positives
  at PL1 are DELETE.
- **The 932350 exclusion makes PL3 usable for the protocol.** The 21
  legitimate cases still blocked at PL3 are all content (code, shell, SQL,
  HTML, prose), not the JSON-RPC envelope. What remains is the
  per-tool exclusion problem, not a protocol problem. The exclusion costs
  nothing in this corpus: the only CRS-family miss at PL3 is the Java object
  (4.1), which 932350 never caught.
- **What is still exposed, and why it stays:**
  - The float `id` (github). It cannot be enforced in the WAF: the JSON
    processor flattens values to strings, so the number 1.5 and the string
    "1.5" are the same argument.
  - The legacy non-ASCII session ID (filesystem, github). It is left out on
    purpose: both servers ignore the ID.
  - Backticks at PL1, and the Base64 Java object at every level. Both are
    CRS detection gaps and belong upstream (4.1), not in MCP rules.
- **Flattening shaped the rules twice.** A client-sent response with
  `"result": {}` produces no argument at all, so 100132 tests for a missing
  `method` instead. And types are lost, which rules out the `id` check.

Placement, from this evidence:

- The MCP rules are protocol-specific and need deployment input (allowed
  origins, a tool policy). That makes them a CRS plugin, like the WordPress
  and Nextcloud exclusion plugins.
- The 932350 exclusion and the 944210 fix are generic. They belong in CRS
  itself.

## 8. Limits of this run

- The attack cases are one or a few payloads per class. They show that CRS
  recognises each class inside MCP JSON, not how well it resists evasion.
- The corpus was written by the harness author. The `realistic-traffic` basis
  is a judgement about what agents send, not a measured sample.
- `m-legit-same-origin` gets 403 from everything through the WAF. That is
  everything's own localhost-only Origin check: behind the WAF, the origin is
  `everything.mcp.local`. This comes from the harness topology and is not a
  WAF false positive.
- Python's urllib capitalises header names, so the "lowercase header names"
  case only tests non-canonical case.
- The github token is a placeholder. Its tools return errors, but the marker
  still came back in those errors, so the marker test is valid for github.
- Docker on Linux amd64 only. Finch and Apple Silicon were not run.

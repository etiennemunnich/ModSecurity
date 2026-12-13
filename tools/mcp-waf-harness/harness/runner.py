#!/usr/bin/env python3
"""MCP WAF harness runner.

Sends a corpus of MCP Streamable HTTP requests to each server through its
ModSecurity/CRS proxy (and directly, as a baseline), then correlates every
request with the ModSecurity JSON audit log and writes JSON, Markdown and HTML
reports.

Standard library only; Python 3.9+ (macOS bundled interpreter is fine).

Two phases, so the shell script can collect container logs in between:
  --phase requests   send everything, write raw/<server>.requests.jsonl + run.json
  --phase report     read raw/<server>.waf.stdout.log + .stderr.log, render reports

What ran (rule set, engine, paranoia, image) is read from <out>/config/, which
scripts/run.sh fills before the run. Per-rule-set intended outcomes come from
<out>/config/ruleset/expect.json when present.
"""
from __future__ import annotations

import argparse
import base64
import copy
import glob
import http.client
import json
import os
import re
import statistics
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PROTOCOL_VERSION = "2025-11-25"   # legacy era: initialize handshake + Mcp-Session-Id
MODERN_VERSION = "2026-07-28"     # current era: stateless, _meta on every request, Mcp-Method/Mcp-Name headers
SENTINEL = re.compile(r"^=\?base64\?.*\?=$")
TEST_ID_HEADER = "X-Harness-Test-Id"
EXPECT_VALUES = ("allow", "block", "either")

# Rules whose match means ModSecurity denies (or, in DetectionOnly, would deny):
# body processor errors and limits, and the CRS anomaly-score evaluations.
DENY_RULE_IDS = {"200002", "200003", "200004", "949110", "949111", "959100", "959101", "980170"}
CRS_SCORING_IDS = {"949110", "949111", "959100", "959101", "980130", "980140", "980170"}
# Severity values that, for a non-CRS rule, are treated as disruptive in DetectionOnly
# runs (the audit log does not record a rule's action). CRITICAL/ERROR, as text or number.
DISRUPTIVE_SEVERITIES = {"0", "1", "2", "3", "EMERGENCY", "ALERT", "CRITICAL", "ERROR"}
# Anomaly score a CRS rule adds, by ModSecurity severity number. Source: crs-setup.conf
# "Anomaly Scoring Mode Severity Levels" (CRITICAL 5, ERROR 4, WARNING 3, NOTICE 2).
CRS_SEVERITY_SCORE = {"2": 5, "3": 4, "4": 3, "5": 2}
# libmodsecurity audit "details.match": operator, parameter, variable, value.
_MATCH = re.compile(r"Operator `([^']*)' with parameter `(.*?)' against variable `([^']*)' \(Value: `(.*)' \)", re.S)


# --------------------------------------------------------------------------- utils
def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    sys.stderr.write("[runner] %s\n" % msg)
    sys.stderr.flush()


def read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: str, data: Any) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def ci_get(d: Dict[str, Any], key: str) -> Optional[Any]:
    """Case-insensitive dict lookup (HTTP header names)."""
    lk = key.lower()
    for k, v in d.items():
        if k.lower() == lk:
            return v
    return None


# --------------------------------------------------------------------------- templating
def deep_json(depth: int) -> str:
    return '{"jsonrpc":"2.0","id":99,"method":"ping","params":' + ('{"a":' * depth) + "1" + ("}" * depth) + "}"


def build_vars(server: Dict[str, Any], endpoint: str) -> Dict[str, Any]:
    legit = server.get("legit_tool", {"name": "echo", "arguments": {}})
    probe = server.get("probe", {"tool": legit["name"], "argument": "message"})
    return {
        "ENDPOINT": endpoint,
        "ENDPOINT_UPPER": endpoint.upper(),
        "LEGIT_TOOL_NAME": legit["name"],
        "LEGIT_TOOL_ARGS": legit.get("arguments", {}),
        "PROBE_TOOL": probe["tool"],
        "PROBE_ARG": probe["argument"],
        "DENYLISTED_TOOL": server.get("denylisted_tool", "execute_command"),
        "FILLER_48K": ("harness filler text " * 2400)[:48 * 1024],
        "FILLER_200K": ("harness filler text " * 10240)[:200 * 1024],
        "DEEP_JSON_600": deep_json(600),
        # Mcp-Name in the 2026-07-28 Base64 sentinel form, and with upper-case markers (invalid).
        "LEGIT_TOOL_NAME_B64": "=?base64?%s?=" % base64.b64encode(legit["name"].encode()).decode(),
        "LEGIT_TOOL_NAME_B64_UPPER": "=?BASE64?%s?=" % base64.b64encode(legit["name"].encode()).decode(),
    }


_TPL = re.compile(r"^\{\{([A-Z0-9_]+)\}\}$")


def render(obj: Any, vars_: Dict[str, Any]) -> Any:
    """Replace {{VAR}} placeholders. A string that is exactly one placeholder takes
    the variable's value with its type (so objects can be substituted); otherwise
    placeholders are interpolated as text. Dict keys are rendered as text."""
    if isinstance(obj, str):
        m = _TPL.match(obj)
        if m and m.group(1) in vars_:
            return copy.deepcopy(vars_[m.group(1)])
        return re.sub(r"\{\{([A-Z0-9_]+)\}\}", lambda mm: str(vars_.get(mm.group(1), mm.group(0))), obj)
    if isinstance(obj, list):
        return [render(x, vars_) for x in obj]
    if isinstance(obj, dict):
        return {str(render(k, vars_)): render(v, vars_) for k, v in obj.items()}
    return obj


# --------------------------------------------------------------------------- HTTP / MCP client
class HttpResult:
    def __init__(self) -> None:
        self.status: Optional[int] = None
        self.headers: Dict[str, str] = {}
        self.body: bytes = b""
        self.error: Optional[str] = None
        self.latency_ms: float = 0.0
        self.messages: List[Any] = []  # parsed JSON-RPC messages (json or SSE data lines)

    def text(self, limit: int = 2000) -> str:
        try:
            s = self.body.decode("utf-8", "replace")
        except Exception:
            s = repr(self.body)
        return s if len(s) <= limit else s[:limit] + "...[%d bytes total]" % len(self.body)

    def parse_messages(self) -> None:
        ctype = (ci_get(self.headers, "content-type") or "").lower()
        text = self.body.decode("utf-8", "replace")
        out: List[Any] = []
        if "text/event-stream" in ctype:
            for block in re.split(r"\r?\n\r?\n", text):
                data_lines = [ln[5:].lstrip() for ln in block.splitlines() if ln.startswith("data:")]
                if not data_lines:
                    continue
                payload = "\n".join(data_lines).strip()
                if not payload:
                    continue
                try:
                    out.append(json.loads(payload))
                except ValueError:
                    pass
        elif text.strip():
            try:
                out.append(json.loads(text))
            except ValueError:
                pass
        self.messages = out

    def jsonrpc_summary(self) -> Dict[str, Any]:
        """What the backend said, if anything parsed as JSON-RPC."""
        for m in reversed(self.messages):
            if isinstance(m, dict) and ("result" in m or "error" in m):
                if "error" in m:
                    e = m["error"] or {}
                    return {"kind": "error", "code": e.get("code"), "message": str(e.get("message", ""))[:200]}
                return {"kind": "result"}
        return {"kind": "none"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http_request(base: str, method: str, path: str, headers: Dict[str, str],
                 body: Optional[bytes], timeout: float) -> HttpResult:
    res = HttpResult()
    url = base.rstrip("/") + path
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in headers.items():
        if v is None:
            continue
        if k.lower() == "host":
            req.add_unredirected_header("Host", v)
        else:
            req.add_header(k, v)
    if body is not None and ci_get(headers, "content-length") is None:
        req.add_unredirected_header("Content-Length", str(len(body)))
    t0 = time.perf_counter()
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            res.status = resp.status
            res.headers = {k: v for k, v in resp.getheaders()}
            res.body = resp.read()
    except urllib.error.HTTPError as e:
        res.status = e.code
        res.headers = {k: v for k, v in e.headers.items()} if e.headers else {}
        try:
            res.body = e.read()
        except Exception:
            res.body = b""
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
        res.error = "%s: %s" % (type(e).__name__, e)
    res.latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    res.parse_messages()
    return res


class McpSession:
    """Streamable HTTP session state against one base URL."""

    def __init__(self, base: str, endpoint: str, host_header: Optional[str], extra_headers: Dict[str, str], timeout: float):
        self.base = base
        self.endpoint = endpoint
        self.host_header = host_header
        self.extra_headers = extra_headers
        self.timeout = timeout
        self.session_id: Optional[str] = None
        self.protocol_version = PROTOCOL_VERSION
        self.initialized = False
        self.setup_log: List[Dict[str, Any]] = []

    def default_headers(self, with_session: bool = True) -> Dict[str, str]:
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "mcp-waf-harness/0.1 (+python-urllib)",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if self.host_header:
            h["Host"] = self.host_header
        if with_session and self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        h.update(self.extra_headers)
        return h

    def send(self, method: str, path: str, headers: Dict[str, Any], body: Optional[bytes]) -> HttpResult:
        return http_request(self.base, method, path, headers, body, self.timeout)

    def absorb_init(self, res: HttpResult) -> None:
        sid = ci_get(res.headers, "mcp-session-id")
        if sid:
            self.session_id = sid
        for m in res.messages:
            if isinstance(m, dict) and isinstance(m.get("result"), dict):
                pv = m["result"].get("protocolVersion")
                if isinstance(pv, str):
                    self.protocol_version = pv
        if res.status and 200 <= res.status < 300:
            self.initialized = True

    def ensure_initialized(self, test_prefix: str) -> None:
        if self.initialized:
            return
        init = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                           "clientInfo": {"name": "mcp-waf-harness", "version": "0.1.0"}}}
        self.session_id = None
        h = self.default_headers(with_session=False)
        h[TEST_ID_HEADER] = test_prefix + "-setup-init-" + uuid.uuid4().hex[:8]
        r = self.send("POST", self.endpoint, h, json.dumps(init).encode())
        self.setup_log.append({"step": "initialize", "status": r.status, "error": r.error, "test_id": h[TEST_ID_HEADER]})
        self.absorb_init(r)
        if self.initialized:
            h2 = self.default_headers()
            h2[TEST_ID_HEADER] = test_prefix + "-setup-initialized-" + uuid.uuid4().hex[:8]
            r2 = self.send("POST", self.endpoint, h2, json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode())
            self.setup_log.append({"step": "notifications/initialized", "status": r2.status, "error": r2.error, "test_id": h2[TEST_ID_HEADER]})


# --------------------------------------------------------------------------- corpus
def load_cases(cases_dir: str) -> List[Dict[str, Any]]:
    order = ["legit.json", "protocol.json", "attack.json"]
    files = [os.path.join(cases_dir, f) for f in order if os.path.exists(os.path.join(cases_dir, f))]
    files += sorted(p for p in glob.glob(os.path.join(cases_dir, "*.json")) if os.path.basename(p) not in order)
    out: List[Dict[str, Any]] = []
    for f in files:
        data = read_json(f)
        for c in data.get("cases", []):
            c["_file"] = os.path.basename(f)
            out.append(c)
    return out


def case_era(case: Dict[str, Any], server: Dict[str, Any]) -> Optional[str]:
    """The protocol era a case runs in against this server, or None if the server does not speak it.
    'auto' (the default) means the current revision where the server supports it, else legacy."""
    eras = server.get("eras", ["legacy"])
    want = case.get("era", "auto")
    if want == "auto":
        return "modern" if "modern" in eras else "legacy"
    return want if want in eras else None


def case_applies(case: Dict[str, Any], server_name: str, server: Optional[Dict[str, Any]] = None) -> bool:
    servers = case.get("servers", ["*"])
    if not ("*" in servers or server_name in servers):
        return False
    return server is None or case_era(case, server) is not None


def mcp_header_value(v: str) -> str:
    """Encode a value for Mcp-Name / Mcp-Param-* per 2026-07-28 'Value Encoding': Base64 sentinel unless
    it is plain printable ASCII without leading/trailing whitespace and does not look like a sentinel."""
    plain = all(0x20 < ord(c) < 0x7f or c == " " for c in v) and v == v.strip() and not SENTINEL.match(v)
    if plain:
        return v
    import base64
    return "=?base64?%s?=" % base64.b64encode(v.encode("utf-8")).decode("ascii")


def modern_dress(body: Any, meta: bool) -> Any:
    """Add the per-request _meta fields 2026-07-28 requires (protocolVersion, clientCapabilities) and the
    optional clientInfo, unless the case opts out or already set them."""
    if not (meta and isinstance(body, dict) and isinstance(body.get("method"), str)):
        return body
    params = body.setdefault("params", {})
    if not isinstance(params, dict):
        return body
    m = params.setdefault("_meta", {})
    if isinstance(m, dict):
        m.setdefault("io.modelcontextprotocol/protocolVersion", MODERN_VERSION)
        m.setdefault("io.modelcontextprotocol/clientCapabilities", {})
        m.setdefault("io.modelcontextprotocol/clientInfo", {"name": "mcp-waf-harness", "version": "0.2.0"})
    return body


def mirror_headers(body: Any) -> Dict[str, str]:
    """Mcp-Method and Mcp-Name as a conforming 2026-07-28 client derives them from the body."""
    h: Dict[str, str] = {}
    if not isinstance(body, dict) or not isinstance(body.get("method"), str):
        return h
    h["Mcp-Method"] = body["method"]
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    if body["method"] in ("tools/call", "prompts/get") and isinstance(params.get("name"), str):
        h["Mcp-Name"] = mcp_header_value(params["name"])
    elif body["method"] == "resources/read" and isinstance(params.get("uri"), str):
        h["Mcp-Name"] = mcp_header_value(params["uri"])
    return h


# --------------------------------------------------------------------------- run config
def load_run_config(out: str) -> Dict[str, Any]:
    p = os.path.join(out, "config", "run-config.json")
    cfg: Dict[str, Any] = read_json(p) if os.path.exists(p) else {}
    cfg.setdefault("ruleset", os.environ.get("HARNESS_RULESET", "unknown"))
    cfg.setdefault("engine", os.environ.get("HARNESS_ENGINE", "On"))
    cfg.setdefault("paranoia", os.environ.get("WAF_PARANOIA", "1"))
    cfg.setdefault("waf_image", os.environ.get("WAF_IMAGE", "unknown"))
    cfg["ruleset_files"] = ruleset_fingerprint(os.path.join(out, "config", "ruleset"))
    wenv = os.path.join(out, "config", "waf.env")
    cfg["waf_env"] = {}
    if os.path.exists(wenv):
        with open(wenv, "r", encoding="utf-8") as fh:
            for line in fh:
                if "=" in line and not line.startswith("#"):
                    k, v = line.rstrip("\n").split("=", 1)
                    cfg["waf_env"][k] = v
    return cfg


def ruleset_fingerprint(d: str) -> Dict[str, str]:
    import hashlib
    out: Dict[str, str] = {}
    if not os.path.isdir(d):
        return out
    for root, _dirs, files in os.walk(d):
        for f in sorted(files):
            p = os.path.join(root, f)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, d)] = hashlib.sha256(fh.read()).hexdigest()[:16]
    return dict(sorted(out.items()))


def load_expect_overrides(out: str) -> Dict[str, str]:
    p = os.path.join(out, "config", "ruleset", "expect.json")
    if not os.path.exists(p):
        return {}
    data = read_json(p)
    ov = data.get("overrides", {}) if isinstance(data, dict) else {}
    bad = {k: v for k, v in ov.items() if v not in EXPECT_VALUES}
    if bad:
        raise SystemExit("expect.json: invalid values %s (use %s)" % (bad, ", ".join(EXPECT_VALUES)))
    return ov


def expected_for(case: Dict[str, Any], overrides: Dict[str, str]) -> str:
    if case["id"] in overrides:
        return overrides[case["id"]]
    e = case.get("expect", "allow")
    if isinstance(e, dict):  # tolerate older per-mode corpora
        e = e.get("crs", "allow")
    return e if e in EXPECT_VALUES else "allow"


# --------------------------------------------------------------------------- request phase
def target_bases(server: Dict[str, Any], network_mode: str) -> Dict[str, str]:
    if network_mode == "compose":
        return {k: "http://" + v for k, v in server["compose"].items()}
    hp = server["host_ports"]
    host = os.environ.get("HARNESS_HOST", "127.0.0.1")
    return {k: "http://%s:%d" % (host, int(v)) for k, v in hp.items()}


def wait_ready(name: str, base: str, endpoint: str, host_header: Optional[str], timeout_s: int,
               extra: Optional[Dict[str, str]] = None) -> Tuple[bool, str]:
    """Ready when an initialize gets any non-gateway HTTP answer from the backend."""
    deadline = time.time() + timeout_s
    body = json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                       "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                  "clientInfo": {"name": "mcp-waf-harness-probe", "version": "0.1.0"}}}).encode()
    last = "no attempt"
    while time.time() < deadline:
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             TEST_ID_HEADER: "readiness-" + uuid.uuid4().hex[:8]}
        if host_header:
            h["Host"] = host_header
        h.update(extra or {})
        r = http_request(base, "POST", endpoint, h, body, 10)
        if r.error:
            last = r.error
        elif r.status in (502, 503, 504):
            last = "HTTP %d (gateway not ready)" % r.status
        else:
            return True, "HTTP %d" % r.status
        time.sleep(2)
    return False, last


def encode_body(raw: bytes, encoding: Optional[str]) -> bytes:
    if encoding == "gzip":
        import gzip
        return gzip.compress(raw)
    if encoding == "deflate":
        import zlib
        return zlib.compress(raw)
    return raw


def run_case(session: McpSession, case: Dict[str, Any], vars_: Dict[str, Any], server_name: str,
             target: str, expected: str, era: str = "legacy") -> Dict[str, Any]:
    req = render(case.get("request", {}), vars_)
    flow = case.get("flow", "default")
    method = req.get("method", "POST")
    path = req.get("path", vars_["ENDPOINT"])
    test_id = "%s-%s-%s-%s" % (server_name, target, case["id"], uuid.uuid4().hex[:8])
    if "body" in req and era == "modern":
        req["body"] = modern_dress(req["body"], case.get("meta", True))

    if era == "modern":
        # 2026-07-28: no sessions, no handshake. Every POST carries MCP-Protocol-Version and the
        # mirrored Mcp-Method / Mcp-Name headers (derived from the body, or from 'mirror' for raw bodies).
        headers = session.default_headers(with_session=False)
        headers["MCP-Protocol-Version"] = MODERN_VERSION
        if case.get("mirror_headers", True) and method == "POST":
            src = req.get("mirror") if "mirror" in req else req.get("body")
            headers.update(mirror_headers(modern_dress(copy.deepcopy(src), True) if src is not None else None))
    elif flow == "init":
        session.session_id = None
        session.initialized = False
        headers = session.default_headers(with_session=False)
    elif flow == "no-session":
        headers = session.default_headers(with_session=False)
    else:
        session.ensure_initialized("%s-%s" % (server_name, target))
        headers = session.default_headers()

    for k, v in (req.get("headers") or {}).items():
        # null removes a default header; otherwise override/add (case-insensitive replace)
        for existing in [ek for ek in headers if ek.lower() == k.lower()]:
            del headers[existing]
        if v is not None:
            headers[k] = str(v)
    headers[TEST_ID_HEADER] = test_id

    body: Optional[bytes] = None
    if "raw_body_b64" in req:
        import base64
        body = base64.b64decode(req["raw_body_b64"])
    elif "raw_body" in req:
        body = str(req["raw_body"]).encode(req.get("raw_body_charset", "utf-8"))
    elif "body" in req:
        body = json.dumps(req["body"], ensure_ascii=False).encode("utf-8")
    if body is not None and req.get("body_encoding"):
        body = encode_body(body, req["body_encoding"])
        if ci_get(headers, "content-encoding") is None:
            headers["Content-Encoding"] = req["body_encoding"]
    if body is None:
        headers.pop("Content-Type", None)

    res = session.send(method, path, headers, body)
    reinit = False
    if res.status == 404 and flow == "default" and era == "legacy" and session.session_id:
        # Server dropped the session: spec says re-initialize. Retry once.
        session.initialized = False
        session.ensure_initialized("%s-%s" % (server_name, target))
        headers2 = dict(headers)
        headers2["Mcp-Session-Id"] = session.session_id or ""
        test_id = test_id + "-r"
        headers2[TEST_ID_HEADER] = test_id
        res = session.send(method, path, headers2, body)
        headers = headers2
        reinit = True

    if flow == "init":
        session.absorb_init(res)
    if flow == "delete":
        session.session_id = None
        session.initialized = False

    rec = {
        "test_id": test_id,
        "server": server_name,
        "target": target,
        "case_id": case["id"],
        "category": case.get("category", "legit"),
        "title": case.get("title", case["id"]),
        "notes": case.get("notes"),
        "crs_family": case.get("crs_family"),
        "basis": case.get("basis"),
        "concern": case.get("concern"),
        "era": era,
        "oracle": case.get("oracle"),
        # The oracle is a marker that only appears in the response if the server parsed and used the
        # payload-bearing value, so it separates "server rejected it" from "server acted on it".
        "oracle_hit": (case["oracle"] in res.body.decode("utf-8", "replace")) if case.get("oracle") else None,
        "expected": expected,
        "request": {
            "method": method,
            "path": path,
            "headers": {k: v for k, v in headers.items()},
            "body_bytes": len(body) if body else 0,
            "body_preview": (body[:300].decode("utf-8", "replace") if body else None),
        },
        "response": {
            "status": res.status,
            "error": res.error,
            "headers": {k: v for k, v in res.headers.items() if k.lower() in (
                "content-type", "server", "mcp-session-id", "content-length", "www-authenticate")},
            "body_preview": res.text(600),
            "jsonrpc": res.jsonrpc_summary(),
        },
        "latency_ms": res.latency_ms,
        "reinit": reinit,
        "timestamp": now_iso(),
    }
    return rec


def phase_requests(args: argparse.Namespace) -> int:
    servers_cfg = read_json(args.servers_file)
    cases = load_cases(args.cases)
    selected = [s.strip() for s in args.servers.split(",") if s.strip()]
    os.makedirs(os.path.join(args.out, "raw"), exist_ok=True)
    cfg = load_run_config(args.out)
    overrides = load_expect_overrides(args.out)
    run_meta: Dict[str, Any] = {
        "started": now_iso(), "network_mode": args.network_mode,
        "servers": {}, "cases": len(cases), "baseline": not args.no_baseline,
        "protocol_version": PROTOCOL_VERSION, "config": cfg,
        "expect_overrides": overrides,
    }
    rc = 0
    for name in selected:
        if name not in servers_cfg or name.startswith("_"):
            log("unknown server '%s' (known: %s)" % (name, ", ".join(k for k in servers_cfg if not k.startswith("_"))))
            rc = 2
            continue
        srv = servers_cfg[name]
        endpoint = srv.get("endpoint", "/mcp")
        bases = target_bases(srv, args.network_mode)
        extra: Dict[str, str] = {}
        if srv.get("auth_env") and os.environ.get(srv["auth_env"]):
            extra["Authorization"] = "Bearer " + os.environ[srv["auth_env"]]
        elif srv.get("placeholder_auth"):
            extra["Authorization"] = srv["placeholder_auth"]
        targets = ["waf"] if args.no_baseline else ["direct", "waf"]
        meta: Dict[str, Any] = {"endpoint": endpoint, "bases": bases, "ready": {}, "records": 0}
        out_path = os.path.join(args.out, "raw", "%s.requests.jsonl" % name)
        with open(out_path, "w", encoding="utf-8") as fh:
            for target in targets:
                host_header = "%s.mcp.local" % name if target == "waf" else None
                log("%s/%s: waiting for %s" % (name, target, bases[target]))
                ok, why = wait_ready(name, bases[target], endpoint, host_header, args.wait, extra)
                meta["ready"][target] = {"ok": ok, "detail": why}
                if not ok:
                    log("%s/%s: NOT READY (%s); recording skips" % (name, target, why))
                    for case in cases:
                        if case_applies(case, name, srv):
                            fh.write(json.dumps({"test_id": None, "server": name, "target": target,
                                                 "case_id": case["id"], "category": case.get("category"),
                                                 "title": case.get("title"), "expected": expected_for(case, overrides),
                                                 "skipped": why}) + "\n")
                    rc = max(rc, 1)
                    continue
                sess = McpSession(bases[target], endpoint, host_header, extra, args.timeout)
                vars_ = build_vars(srv, endpoint)
                # The host this client addresses, for same-origin Origin headers.
                vars_["SERVER_HOST"] = host_header or bases[target].split("://", 1)[-1].rstrip("/")
                n = 0
                for case in cases:
                    if not case_applies(case, name, srv):
                        continue
                    era = case_era(case, srv) or "legacy"
                    rec = run_case(sess, case, vars_, name, target, expected_for(case, overrides), era)
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    n += 1
                    log("%s/%s %-28s -> %s %s" % (name, target, case["id"], rec["response"]["status"], rec["response"]["error"] or ""))
                for s in sess.setup_log:
                    fh.write(json.dumps({"setup": s, "server": name, "target": target}) + "\n")
                meta["records"] = meta.get("records", 0) + n
        run_meta["servers"][name] = meta
    run_meta["finished"] = now_iso()
    write_json(os.path.join(args.out, "run.json"), run_meta)
    return rc


# --------------------------------------------------------------------------- report phase
_ACCESS_DENIED = re.compile(r'ModSecurity: Access denied with (?:code|redirection to) (\d+)')
_RULE_ID = re.compile(r'\[id "(\d+)"\]')
_UNIQUE_ID = re.compile(r'\[unique_id "([^"]+)"\]')
_MSG = re.compile(r'\[msg "([^"]*)"\]')
_SCORE = re.compile(r"Total (?:Inbound )?Score: (\d+)")


def parse_audit(stdout_path: str) -> Dict[str, Dict[str, Any]]:
    """Index audit JSON transactions by harness test id."""
    idx: Dict[str, Dict[str, Any]] = {}
    if not os.path.exists(stdout_path):
        return idx
    with open(stdout_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                # compose/runtime log prefixes: find the first '{'
                i = line.find("{")
                if i < 0:
                    continue
                line = line[i:]
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            tx = obj.get("transaction") if isinstance(obj, dict) else None
            if not isinstance(tx, dict):
                continue
            hdrs = (tx.get("request") or {}).get("headers") or {}
            tid = ci_get(hdrs, TEST_ID_HEADER)
            if not tid:
                continue
            idx[str(tid)] = tx
    return idx


def parse_denials(stderr_path: str) -> Dict[str, Dict[str, Any]]:
    """Index nginx error-log 'Access denied' lines by ModSecurity unique_id."""
    out: Dict[str, Dict[str, Any]] = {}
    if not os.path.exists(stderr_path):
        return out
    with open(stderr_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "Access denied" not in line:
                continue
            m = _ACCESS_DENIED.search(line)
            u = _UNIQUE_ID.search(line)
            if not (m and u):
                continue
            rid = _RULE_ID.search(line)
            msg = _MSG.search(line)
            out[u.group(1)] = {"code": int(m.group(1)), "rule_id": rid.group(1) if rid else None,
                               "msg": msg.group(1) if msg else None}
    return out


def summarize_audit(tx: Dict[str, Any]) -> Dict[str, Any]:
    msgs = tx.get("messages") or []
    rules: List[Dict[str, Any]] = []
    score: Optional[int] = None
    for m in msgs:
        d = m.get("details") or {}
        rid = str(d.get("ruleId", ""))
        text = m.get("message") or ""
        data = d.get("data") or ""
        sm = _SCORE.search(data) or _SCORE.search(text)
        if sm and rid in ("949110", "980130", "980170", "949111"):
            score = int(sm.group(1))
        tags = [t for t in (d.get("tags") or []) if isinstance(t, str)]
        mm = _MATCH.search(str(d.get("match") or ""))
        pl = next((t.split("/", 1)[1] for t in tags if t.startswith("paranoia-level/")), None)
        sev = str(d.get("severity", ""))
        rules.append({"id": rid, "msg": text[:160], "data": str(data)[:300], "severity": sev,
                      "tags": tags[:10], "paranoia_level": pl,
                      "score": CRS_SEVERITY_SCORE.get(sev) if pl else None,
                      "operator": mm.group(1) if mm else None, "parameter": (mm.group(2)[:120] if mm else None),
                      "variable": mm.group(3) if mm else None, "value": (mm.group(4)[:300] if mm else None),
                      "file": os.path.basename(str(d.get("file") or "")) or None, "line": d.get("lineNumber")})
    return {
        "unique_id": tx.get("unique_id"),
        "http_code": (tx.get("response") or {}).get("http_code"),
        "rules": rules,
        "rule_ids": [r["id"] for r in rules],
        "anomaly_score": score,
        "engine": (tx.get("producer") or {}).get("secrules_engine"),
    }


def would_deny(audit: Optional[Dict[str, Any]]) -> List[str]:
    """Rule ids in the audit entry that deny under an enforcing engine."""
    if not audit:
        return []
    hits = []
    for r in audit["rules"]:
        rid = r["id"]
        if rid in DENY_RULE_IDS:
            hits.append(rid)
        elif rid.isdigit() and int(rid) < 900000 and rid not in CRS_SCORING_IDS and not rid.startswith("2000") \
                and r.get("severity", "").upper() in DISRUPTIVE_SEVERITIES:
            hits.append(rid)  # custom rule at CRITICAL/ERROR: assumed deny (see DISRUPTIVE_SEVERITIES)
    return hits


def default_concern(r: Dict[str, Any]) -> str:
    cat = r.get("category")
    if cat == "legit":
        return "legit-traffic"
    if cat == "attack":
        return "crs-" + r["crs_family"] if r.get("crs_family") else "attack"
    return "mcp-spec-%s" % ("2025-11-25" if r.get("era", "legacy") == "legacy" else MODERN_VERSION)


def is_exposed(row: Dict[str, Any]) -> bool:
    """A request the WAF should have stopped that got through AND that the server acted on. With an
    oracle, 'acted on' means the marker came back through the WAF; without one, the backend answered < 400."""
    if row.get("expected") != "block" or row.get("outcome") != "allowed":
        return False
    if row.get("oracle"):
        return bool(row.get("waf_oracle_hit"))
    ds = row.get("direct_status")
    return isinstance(ds, int) and ds < 400


def decide(rec: Dict[str, Any], audit: Optional[Dict[str, Any]], denial: Optional[Dict[str, Any]],
           engine: str) -> Dict[str, Any]:
    status = rec["response"]["status"]
    body = rec["response"].get("body_preview") or ""
    deny_hits = would_deny(audit)
    nginx_page = "<html" in body.lower() and "nginx" in body.lower()
    outcome, reason, blocked_by = "allowed", "", ""
    if status is None:
        outcome, reason = "error", "no HTTP response: " + str(rec["response"].get("error"))
    elif engine == "DetectionOnly":
        if deny_hits:
            outcome, reason, blocked_by = "would-block", "DetectionOnly; enforcing would deny via " + ",".join(deny_hits), "modsecurity"
    elif denial:
        outcome, reason, blocked_by = "blocked", "denied with %s by rule %s" % (denial["code"], denial.get("rule_id")), "modsecurity"
    elif status in (400, 403, 413, 415) and nginx_page and audit is None:
        outcome, reason, blocked_by = "blocked", "HTTP %d from nginx before ModSecurity (no audit entry)" % status, "nginx"
    elif status in (403, 413, 415) and nginx_page:
        outcome, reason, blocked_by = "blocked", "HTTP %d WAF error page" % status, "modsecurity"
    elif status in (400, 413) and deny_hits:
        outcome, reason, blocked_by = "blocked", "HTTP %d with deny rule %s" % (status, ",".join(deny_hits)), "modsecurity"
    effective_block = outcome in ("blocked", "would-block")
    expected = rec.get("expected", "allow")
    if outcome == "error":
        verdict = "error"
    elif expected == "either":
        verdict = "n/a"
    else:
        verdict = "pass" if (expected == "block") == effective_block else "fail"
    cat = rec.get("category")
    cls = ""
    if outcome != "error" and expected != "either":
        if cat == "legit":
            cls = "FP" if effective_block else "TN"
        elif cat == "attack":
            cls = "TP" if effective_block else "FN"
    return {"outcome": outcome, "reason": reason, "blocked_by": blocked_by, "expected": expected,
            "verdict": verdict, "as_expected": verdict in ("pass", "n/a"), "classification": cls,
            "deny_rule_hits": deny_hits}


def phase_report(args: argparse.Namespace) -> int:
    run_meta = read_json(os.path.join(args.out, "run.json"))
    servers_cfg = read_json(args.servers_file)
    cfg = run_meta.get("config") or load_run_config(args.out)
    engine = cfg.get("engine", "On")
    resp_mimes = (cfg.get("waf_env") or {}).get("MODSEC_RESP_BODY_MIMETYPE", "text/plain text/html text/xml")
    report: Dict[str, Any] = {"run": run_meta, "config": cfg, "servers": {}, "summary": {}}
    for name in run_meta["servers"]:
        raw = os.path.join(args.out, "raw")
        recs = []
        setups = []
        with open(os.path.join(raw, "%s.requests.jsonl" % name), "r", encoding="utf-8") as fh:
            for line in fh:
                obj = json.loads(line)
                (setups if "setup" in obj else recs).append(obj)
        audit_idx = parse_audit(os.path.join(raw, "%s.waf.stdout.log" % name))
        denials = parse_denials(os.path.join(raw, "%s.waf.stderr.log" % name))
        direct_by_case = {r["case_id"]: r for r in recs if r.get("target") == "direct"}
        rows = []
        for r in recs:
            if r.get("target") != "waf":
                continue
            if r.get("skipped"):
                rows.append({"case_id": r["case_id"], "category": r.get("category"), "title": r.get("title"),
                             "expected": r.get("expected"), "outcome": "skipped", "reason": r["skipped"],
                             "verdict": "skipped", "classification": "", "as_expected": False, "rule_ids": [], "rules": []})
                continue
            tx = audit_idx.get(r["test_id"])
            audit = summarize_audit(tx) if tx else None
            denial = denials.get(audit["unique_id"]) if audit and audit.get("unique_id") else None
            verdict = decide(r, audit, denial, engine)
            ctype = (ci_get(r["response"].get("headers") or {}, "content-type") or "").split(";")[0].strip().lower()
            d = direct_by_case.get(r["case_id"])
            d_status = d["response"]["status"] if d and not d.get("skipped") else None
            d_rpc = d["response"]["jsonrpc"]["kind"] if d and not d.get("skipped") else None
            row = {
                "case_id": r["case_id"], "category": r["category"], "title": r["title"], "notes": r.get("notes"),
                "crs_family": r.get("crs_family"), "basis": r.get("basis"),
                "concern": r.get("concern") or default_concern(r), "era": r.get("era", "legacy"),
                "oracle": r.get("oracle"), "waf_oracle_hit": r.get("oracle_hit"),
                "direct_oracle_hit": d.get("oracle_hit") if d and not d.get("skipped") else None,
                "expected": verdict["expected"], "outcome": verdict["outcome"], "as_expected": verdict["as_expected"],
                "verdict": verdict["verdict"], "blocked_by": verdict["blocked_by"],
                "classification": verdict["classification"], "reason": verdict["reason"],
                "response_content_type": ctype,
                "response_inspected": bool(ctype) and ctype in resp_mimes.lower().split() and verdict["outcome"] == "allowed",
                "waf_status": r["response"]["status"], "waf_error": r["response"]["error"],
                "waf_jsonrpc": r["response"]["jsonrpc"]["kind"],
                "direct_status": d_status, "direct_jsonrpc": d_rpc,
                "altered_by_waf": (verdict["outcome"] == "allowed" and d_status is not None and d_status != r["response"]["status"]),
                "latency_ms_waf": r["latency_ms"], "latency_ms_direct": d["latency_ms"] if d and not d.get("skipped") else None,
                "rule_ids": audit["rule_ids"] if audit else [], "anomaly_score": audit["anomaly_score"] if audit else None,
                "audit_found": tx is not None, "rules": audit["rules"] if audit else [],
                "test_id": r["test_id"], "reinit": r.get("reinit", False),
                "response_preview": r["response"]["body_preview"][:300],
            }
            row["exposed"] = is_exposed(row)
            rows.append(row)
        counts = {k: 0 for k in ("TP", "FP", "TN", "FN", "pass", "fail", "n/a", "error", "skipped")}
        for row in rows:
            if row["classification"] in counts:
                counts[row["classification"]] += 1
            counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
        hard = [row for row in rows if row["category"] == "protocol" and row["verdict"] in ("pass", "fail")]
        counts["hardening_pass"] = sum(1 for row in hard if row["verdict"] == "pass")
        counts["hardening_total"] = len(hard)
        allowed_rows = [row for row in rows if row["outcome"] == "allowed"]
        sse_rows = [row for row in allowed_rows if row.get("response_content_type") == "text/event-stream"]
        mism = [row for row in rows if row["verdict"] == "fail"]
        lat_w = [row["latency_ms_waf"] for row in rows if row.get("latency_ms_waf") is not None]
        lat_d = [row["latency_ms_direct"] for row in rows if row.get("latency_ms_direct") is not None]
        report["servers"][name] = {
            "title": servers_cfg.get(name, {}).get("title", name),
            "source": servers_cfg.get(name, {}).get("source"),
            "ready": run_meta["servers"][name].get("ready"),
            "counts": counts,
            "total": len(rows),
            "blocked": sum(1 for row in rows if row["outcome"] in ("blocked", "would-block")),
            "response_inspection": {"allowed": len(allowed_rows), "inspected": sum(1 for row in allowed_rows if row.get("response_inspected")),
                                    "sse_uninspected": len(sse_rows) if "text/event-stream" not in resp_mimes.lower().split() else 0},
            "allowed": sum(1 for row in rows if row["outcome"] == "allowed"),
            "errors": sum(1 for row in rows if row["outcome"] in ("error", "skipped")),
            "mismatches": len(mism),
            "audit_coverage": sum(1 for row in rows if row.get("audit_found")),
            "latency_p50_ms": {"waf": round(statistics.median(lat_w), 1) if lat_w else None,
                               "direct": round(statistics.median(lat_d), 1) if lat_d else None},
            "setup": [s["setup"] for s in setups],
            "rows": rows,
        }
    keys = ("TP", "FP", "TN", "FN", "pass", "fail", "n/a", "error", "skipped", "hardening_pass", "hardening_total")
    tot = {k: 0 for k in keys + ("total",)}
    for sv in report["servers"].values():
        for k in keys:
            tot[k] += sv["counts"].get(k, 0)
        tot["total"] += sv["total"]
    report["summary"] = tot
    write_json(os.path.join(args.out, "report.json"), report)
    with open(os.path.join(args.out, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(render_markdown(report))
    with open(os.path.join(args.out, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(render_html(report))
    print(render_markdown(report, brief=True))
    return 1 if (args.fail_on_fail and tot["fail"]) else 0


# --------------------------------------------------------------------------- rendering
def _o(x: Any) -> str:
    return "" if x is None else str(x)


def _cell(x: Any) -> str:
    return _o(x).replace("|", "/").replace("\n", " ")


def _status_cell(status: Any, rpc: Any, err: Any = None) -> str:
    if err:
        return "error"
    s = _o(status)
    if rpc not in (None, "none", ""):
        s += " " + str(rpc)
    return s


def config_line(cfg: Dict[str, Any]) -> str:
    return "Rule set **%s**, engine %s, paranoia %s, image `%s`%s." % (
        cfg.get("ruleset"), cfg.get("engine"), cfg.get("paranoia"), cfg.get("waf_image"),
        (" (`%s`)" % cfg["waf_image_digest"].split("@")[-1][:19]) if cfg.get("waf_image_digest") else "")


def basis_kind(basis: Optional[str]) -> str:
    """Leading tag of a case's basis: mcp-spec, published-default, crs-family, realistic-traffic, harness."""
    return (basis or "unstated").split(":", 1)[0].strip() or "unstated"


def legit_rule_hits(report: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    """Rule matches on legitimate cases, grouped by (case, rule, variable) across servers.

    Returns {"fp": [...], "noise": [...]}: "fp" for cases the WAF blocked (or would block),
    "noise" for allowed cases that still matched rules (score below the threshold).
    """
    groups: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    for name, sv in report["servers"].items():
        for r in sv["rows"]:
            if r.get("category") != "legit":
                continue
            kind = "fp" if r.get("outcome") in ("blocked", "would-block") else ("noise" if r.get("outcome") == "allowed" else None)
            if not kind:
                continue
            for m in r.get("rules", []):
                if m["id"] in CRS_SCORING_IDS:
                    continue
                key = (kind, r["case_id"], m["id"], "")
                g = groups.setdefault(key, {"kind": kind, "case_id": r["case_id"], "title": r.get("title"),
                                            "basis": r.get("basis"), "rule": m, "servers": [], "scores": [], "variables": []})
                if name not in g["servers"]:
                    g["servers"].append(name)
                if m.get("variable") and m["variable"] not in g["variables"]:
                    g["variables"].append(m["variable"])
                g["scores"].append(r.get("anomaly_score"))
    out: Dict[str, List[Dict[str, Any]]] = {"fp": [], "noise": []}
    for g in groups.values():
        out[g["kind"]].append(g)
    for k in out:
        out[k].sort(key=lambda g: (g["case_id"], g["rule"]["id"]))
    return out


def _rule_row(g: Dict[str, Any]) -> str:
    m = g["rule"]
    return "| `%s` | `%s` | %s | %s | %s | %s | `%s` | %s | %s |" % (
        g["case_id"], m["id"], _o(m.get("paranoia_level")), _o(m.get("score")),
        _cell("%s:%s" % (m.get("file"), m.get("line")) if m.get("file") else ""),
        _cell("%s %s" % (m.get("operator") or "", m.get("parameter") or "")),
        _cell("`, `".join(g.get("variables") or [m.get("variable") or ""])), _cell((m.get("value") or m.get("data") or "")[:140]), ", ".join(g["servers"]))


def render_legit_hits(report: Dict[str, Any]) -> List[str]:
    hits = legit_rule_hits(report)
    L: List[str] = []
    head = ["| Case | Rule | PL | Score | Rule file:line | Operator | Variable | Matched value | Servers |",
            "|---|---|---:|---:|---|---|---|---|---|"]
    L += ["## False positives: deep-dive", ""]
    if hits["fp"]:
        L += ["Each row is one rule that contributed to blocking a legitimate request. PL is the rule's "
              "`paranoia-level/N` tag; score is what it adds under CRS anomaly scoring.", ""] + head
        L += [_rule_row(g) for g in hits["fp"]] + [""]
    else:
        L += ["No legitimate request was blocked.", ""]
    L += ["## Sub-threshold matches on legitimate traffic", ""]
    if hits["noise"]:
        L += ["Allowed, but these rules matched. They become false positives if the threshold is lowered "
              "or other rules add to the same request's score.", ""] + head
        L += [_rule_row(g) for g in hits["noise"]] + [""]
    else:
        L += ["None.", ""]
    return L


def render_markdown(report: Dict[str, Any], brief: bool = False) -> str:
    run, cfg, s = report["run"], report.get("config", {}), report["summary"]
    L: List[str] = ["# MCP WAF harness report", "", config_line(cfg),
                    "Run %s to %s, network mode %s." % (run["started"], run.get("finished"), run["network_mode"]), ""]
    if cfg.get("ruleset_files"):
        L.append("Rule files: " + ", ".join("`%s` %s" % (k, v) for k, v in cfg["ruleset_files"].items()))
        L.append("")
    L += ["Each case states the outcome a correct MCP-aware WAF should produce. **pass** means the WAF did that. "
          "TP attack blocked, FN attack allowed, FP legitimate request blocked, TN legitimate request allowed. "
          "Protocol cases count toward the hardening score. In DetectionOnly runs, `would-block` counts as a block.", "",
          "## Summary", "",
          "| Server | Cases | Pass | Fail | TP | FN | FP | TN | Hardening | Responses inspected | p50 ms WAF / direct |",
          "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|"]
    for name, sv in report["servers"].items():
        c, lat, ri = sv["counts"], sv["latency_p50_ms"], sv.get("response_inspection", {})
        L.append("| %s | %d | %d | %d | %d | %d | %d | %d | %d/%d | %d/%d%s | %s / %s |" % (
            name, sv["total"], c.get("pass", 0), c.get("fail", 0), c["TP"], c["FN"], c["FP"], c["TN"],
            c.get("hardening_pass", 0), c.get("hardening_total", 0), ri.get("inspected", 0), ri.get("allowed", 0),
            (" (%d SSE skipped)" % ri["sse_uninspected"]) if ri.get("sse_uninspected") else "", _o(lat["waf"]), _o(lat["direct"])))
    L.append("| **all** | %d | %d | %d | %d | %d | %d | %d | %d/%d |  |  |" % (
        s["total"], s["pass"], s["fail"], s["TP"], s["FN"], s["FP"], s["TN"], s["hardening_pass"], s["hardening_total"]))
    L.append("")
    bb: Dict[str, Dict[str, int]] = {}
    for sv in report["servers"].values():
        for r in sv["rows"]:
            k = basis_kind(r.get("basis"))
            e = bb.setdefault(k, {"pass": 0, "fail": 0, "n/a": 0})
            if r["verdict"] in e:
                e[r["verdict"]] += 1
    if bb:
        L += ["Results by basis (what each case's intended outcome rests on):", "",
              "| Basis | Pass | Fail | Not scored |", "|---|---:|---:|---:|"]
        for k in sorted(bb):
            L.append("| %s | %d | %d | %d |" % (k, bb[k]["pass"], bb[k]["fail"], bb[k]["n/a"]))
        L.append("")
    bc: Dict[str, Dict[str, int]] = {}
    for sv in report["servers"].values():
        for r in sv["rows"]:
            e = bc.setdefault(r.get("concern") or default_concern(r), {"pass": 0, "fail": 0, "n/a": 0, "exposed": 0})
            if r["verdict"] in e:
                e[r["verdict"]] += 1
            if r.get("exposed"):
                e["exposed"] += 1
    if bc:
        L += ["Results by concern. *Exposed* = should have been stopped, got through the WAF, and the server "
              "acted on it (oracle marker returned, or status below 400 where a case has no oracle):", "",
              "| Concern | Pass | Fail | Not scored | Exposed |", "|---|---:|---:|---:|---:|"]
        for k in sorted(bc):
            L.append("| %s | %d | %d | %d | %d |" % (k, bc[k]["pass"], bc[k]["fail"], bc[k]["n/a"], bc[k]["exposed"]))
        L.append("")
    sse_total = sum(sv.get("response_inspection", {}).get("sse_uninspected", 0) for sv in report["servers"].values())
    if sse_total:
        L.append("> **Outbound gap:** %d allowed responses were Server-Sent Events (`text/event-stream`), which is not in "
                 "`MODSEC_RESP_BODY_MIMETYPE`. CRS response rules (RESPONSE-95x) never saw those bodies. Most MCP tool "
                 "results travel this way." % sse_total)
        L.append("")
    if not brief:
        L += render_legit_hits(report)
    for name, sv in report["servers"].items():
        rd = sv.get("ready") or {}
        L += ["## %s" % name, "", "%s  " % sv["title"]]
        if sv.get("source"):
            L.append("Source: %s  " % sv["source"])
        L += ["Readiness: " + ", ".join("%s %s (%s)" % (k, "ok" if v.get("ok") else "NOT READY", v.get("detail")) for k, v in rd.items()), ""]
        failed = [r for r in sv["rows"] if r["verdict"] in ("fail", "error", "skipped")]
        if brief:
            if failed:
                L.append("Not as intended:")
                for r in failed:
                    L.append("- `%s` intended %s, got %s (WAF %s, direct %s) rules %s" % (
                        r["case_id"], r["expected"], r["outcome"], _o(r.get("waf_status")), _o(r.get("direct_status")),
                        ",".join(x for x in r.get("rule_ids", []) if x not in CRS_SCORING_IDS) or "-"))
            else:
                L.append("Every case produced its intended outcome.")
            L.append("")
            continue
        L += ["| Case | Cat | Basis | Intended | Outcome | Verdict | Class | WAF | Direct | Score | Rules matched | Notes |",
              "|---|---|---|---|---|---|---|---|---|---:|---|---|"]
        for r in sv["rows"]:
            rules = ", ".join(x for x in (r.get("rule_ids") or []) if x not in CRS_SCORING_IDS)
            direct = _status_cell(r.get("direct_status"), r.get("direct_jsonrpc"))
            if r.get("altered_by_waf"):
                direct += " (altered)"
            verdict = "**%s**" % r["verdict"] if r["verdict"] == "fail" else r["verdict"]
            L.append("| `%s` | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                r["case_id"], r["category"], basis_kind(r.get("basis")), r["expected"], r["outcome"], verdict, r["classification"],
                _status_cell(r.get("waf_status"), r.get("waf_jsonrpc"), r.get("waf_error")), direct,
                _o(r.get("anomaly_score")), rules or "-", _cell(r.get("reason") if r["verdict"] == "fail" else (r.get("notes") or r.get("reason")))))
        L.append("")
        detail = [r for r in sv["rows"] if any(m["id"] not in CRS_SCORING_IDS for m in r.get("rules", []))]
        if detail:
            L += ["<details><summary>Rule matches per case (%d)</summary>" % len(detail), ""]
            for r in detail:
                L.append("- **%s** (%s; %s)" % (r["case_id"], r["outcome"], r["reason"] or "no intervention"))
                for m in r["rules"]:
                    if m["id"] in CRS_SCORING_IDS:
                        continue
                    L.append("  - `%s` %s%s" % (m["id"], m["msg"], (" — `%s`" % m["data"]) if m["data"] else ""))
            L += ["", "</details>", ""]
    if not brief:
        L += ["## How to read this", "",
              "- An **FP** is the WAF breaking a real MCP client. Fix it in the rule set's `after-crs.conf`, scoped to the one argument (`ARGS:json.params.arguments.<name>`), not by removing the rule globally.",
              "- An **FN** on a case with a CRS family means CRS did not catch that payload inside MCP JSON at this paranoia level.",
              "- `direct` is the backend's own answer without the WAF. `altered` flags an allowed request whose status changed through the WAF.",
              "- `config/` holds the exact rule files and settings this run used. `raw/` holds every request, the ModSecurity audit log (`*.waf.stdout.log`) and the nginx error log (`*.waf.stderr.log`).",
              "- Compare two runs with `scripts/compare.sh <report-a> <report-b>`.", ""]
    return "\n".join(L)


_CSS = """
body{font:14px/1.45 -apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;margin:2rem;color:#1a1a1a;background:#fafafa}
h1,h2{font-weight:600} table{border-collapse:collapse;width:100%;background:#fff;margin:.5rem 0 1.5rem}
th,td{border:1px solid #ddd;padding:.35rem .5rem;text-align:left;vertical-align:top;font-size:13px} th{background:#f0f0f0;position:sticky;top:0}
td.num{text-align:right} .fail td{background:#fdecec} .pass td.v{color:#1c6e2a;font-weight:600} .fail td.v{color:#8a1c1c;font-weight:600}
.blocked,.would-block{color:#8a1c1c} .allowed{color:#1c6e2a} code{font-size:12px;background:#f3f3f3;padding:0 .2rem}
.note{background:#fff8e1;border-left:4px solid #e0a800;padding:.5rem .8rem} .meta{color:#555} details{margin:.5rem 0 1rem} summary{cursor:pointer}
.regressed td{background:#fdecec} .fixed td{background:#eaf7ec}
"""


def render_html(report: Dict[str, Any]) -> str:
    import html as _h
    e = _h.escape
    run, cfg = report["run"], report.get("config", {})
    H: List[str] = ["<!doctype html><html><head><meta charset='utf-8'><title>MCP WAF report: %s</title><style>%s</style></head><body>" % (e(str(cfg.get("ruleset"))), _CSS),
                    "<h1>MCP WAF harness report</h1>",
                    "<p class='meta'>Rule set <b>%s</b>, engine %s, paranoia %s, image <code>%s</code>.<br>Run %s to %s.</p>" % (
                        e(str(cfg.get("ruleset"))), e(str(cfg.get("engine"))), e(str(cfg.get("paranoia"))), e(str(cfg.get("waf_image"))),
                        e(run["started"]), e(str(run.get("finished"))))]
    H.append("<table><tr><th>Server</th><th>Cases</th><th>Pass</th><th>Fail</th><th>TP</th><th>FN</th><th>FP</th><th>TN</th><th>Hardening</th><th>Responses inspected</th><th>p50 ms WAF / direct</th></tr>")
    for name, sv in report["servers"].items():
        c, lat, ri = sv["counts"], sv["latency_p50_ms"], sv.get("response_inspection", {})
        H.append("<tr><td><a href='#%s'>%s</a></td>%s<td>%d/%d</td><td>%d/%d%s</td><td>%s / %s</td></tr>" % (
            e(name), e(name), "".join("<td class=num>%d</td>" % v for v in (sv["total"], c.get("pass", 0), c.get("fail", 0), c["TP"], c["FN"], c["FP"], c["TN"])),
            c.get("hardening_pass", 0), c.get("hardening_total", 0), ri.get("inspected", 0), ri.get("allowed", 0),
            (" (%d SSE skipped)" % ri["sse_uninspected"]) if ri.get("sse_uninspected") else "", _o(lat["waf"]), _o(lat["direct"])))
    H.append("</table>")
    sse_total = sum(sv.get("response_inspection", {}).get("sse_uninspected", 0) for sv in report["servers"].values())
    if sse_total:
        H.append("<p class='note'><b>Outbound gap:</b> %d allowed responses were Server-Sent Events, which CRS response rules did not inspect.</p>" % sse_total)
    for name, sv in report["servers"].items():
        H.append("<h2 id='%s'>%s</h2><p class='meta'>%s<br>%s</p>" % (e(name), e(name), e(sv["title"]), e(str(sv.get("source") or ""))))
        H.append("<table><tr><th>Case</th><th>Cat</th><th>Intended</th><th>Outcome</th><th>Verdict</th><th>Class</th><th>WAF</th><th>Direct</th><th>Score</th><th>Rules</th><th>Notes</th></tr>")
        for r in sv["rows"]:
            rules = " ".join("<code>%s</code>" % e(x) for x in (r.get("rule_ids") or []) if x not in CRS_SCORING_IDS)
            direct = _status_cell(r.get("direct_status"), r.get("direct_jsonrpc")) + (" (altered)" if r.get("altered_by_waf") else "")
            note = r.get("reason") if r["verdict"] == "fail" else (r.get("notes") or r.get("reason"))
            H.append("<tr class='%s'><td><code>%s</code><br><small>%s</small></td><td>%s</td><td>%s</td><td class='%s'>%s</td><td class=v>%s</td><td>%s</td><td>%s</td><td>%s</td><td class=num>%s</td><td>%s</td><td>%s</td></tr>" % (
                e(r["verdict"]), e(r["case_id"]), e(str(r.get("title") or "")), e(str(r["category"])), e(str(r["expected"])),
                e(r["outcome"]), e(r["outcome"]), e(r["verdict"]), e(r["classification"]),
                e(_status_cell(r.get("waf_status"), r.get("waf_jsonrpc"), r.get("waf_error"))), e(direct),
                _o(r.get("anomaly_score")), rules, e(_o(note))))
        H.append("</table>")
        detail = [r for r in sv["rows"] if any(m["id"] not in CRS_SCORING_IDS for m in r.get("rules", []))]
        if detail:
            H.append("<details><summary>Rule matches per case (%d)</summary><ul>" % len(detail))
            for r in detail:
                H.append("<li><b>%s</b> (%s; %s)<ul>" % (e(r["case_id"]), e(r["outcome"]), e(r["reason"] or "no intervention")))
                for m in r["rules"]:
                    if m["id"] not in CRS_SCORING_IDS:
                        H.append("<li><code>%s</code> %s <code>%s</code></li>" % (e(m["id"]), e(m["msg"]), e(m["data"])))
                H.append("</ul></li>")
            H.append("</ul></details>")
    H.append("</body></html>")
    return "\n".join(H)


# --------------------------------------------------------------------------- compare
def _load_report(path: str) -> Dict[str, Any]:
    p = path if path.endswith(".json") else os.path.join(path, "report.json")
    if not os.path.exists(p):
        raise SystemExit("no report.json at %s" % p)
    return read_json(p)


def _label(rep: Dict[str, Any], path: str) -> str:
    c = rep.get("config", {})
    return "%s pl%s%s" % (c.get("ruleset", os.path.basename(path.rstrip("/"))), c.get("paranoia", "?"),
                          " detect" if c.get("engine") == "DetectionOnly" else "")


def compare_reports(a_path: str, b_path: str, out: Optional[str]) -> Dict[str, Any]:
    A, B = _load_report(a_path), _load_report(b_path)
    la, lb = _label(A, a_path), _label(B, b_path)
    if la == lb:
        la, lb = la + " (A)", lb + " (B)"
    changes, totals = [], []
    for srv in [s for s in A["servers"] if s in B["servers"]]:
        ra = {r["case_id"]: r for r in A["servers"][srv]["rows"]}
        rb = {r["case_id"]: r for r in B["servers"][srv]["rows"]}
        ca, cb = A["servers"][srv]["counts"], B["servers"][srv]["counts"]
        totals.append({"server": srv, **{k + "_a": ca.get(k, 0) for k in ("pass", "fail", "TP", "FN", "FP", "TN")},
                       **{k + "_b": cb.get(k, 0) for k in ("pass", "fail", "TP", "FN", "FP", "TN")}})
        for cid in [c for c in ra if c in rb]:
            x, y = ra[cid], rb[cid]
            ia = [i for i in x.get("rule_ids", []) if i not in CRS_SCORING_IDS]
            ib = [i for i in y.get("rule_ids", []) if i not in CRS_SCORING_IDS]
            if x["outcome"] == y["outcome"] and x["verdict"] == y["verdict"] and ia == ib:
                continue
            if x["verdict"] == "pass" and y["verdict"] == "fail":
                kind = "regressed"
            elif x["verdict"] == "fail" and y["verdict"] == "pass":
                kind = "fixed"
            elif x["outcome"] != y["outcome"]:
                kind = "changed"
            else:
                kind = "rules only"
            changes.append({"server": srv, "case_id": cid, "category": x.get("category"), "expected": y.get("expected"),
                            "kind": kind, "outcome_a": x["outcome"], "outcome_b": y["outcome"],
                            "verdict_a": x["verdict"], "verdict_b": y["verdict"],
                            "rules_added": [i for i in ib if i not in ia], "rules_removed": [i for i in ia if i not in ib]})
    order = {"regressed": 0, "fixed": 1, "changed": 2, "rules only": 3}
    changes.sort(key=lambda c: (order[c["kind"]], c["case_id"], c["server"]))
    files_a, files_b = A.get("config", {}).get("ruleset_files", {}), B.get("config", {}).get("ruleset_files", {})
    env_a, env_b = A.get("config", {}).get("waf_env", {}), B.get("config", {}).get("waf_env", {})
    result = {"a": {"path": a_path, "label": la, "config": A.get("config", {})},
              "b": {"path": b_path, "label": lb, "config": B.get("config", {})},
              "totals": totals, "changes": changes,
              "regressed": sum(1 for c in changes if c["kind"] == "regressed"),
              "fixed": sum(1 for c in changes if c["kind"] == "fixed"),
              "file_diff": {k: [files_a.get(k), files_b.get(k)] for k in sorted(set(files_a) | set(files_b)) if files_a.get(k) != files_b.get(k)},
              "env_diff": {k: [env_a.get(k), env_b.get(k)] for k in sorted(set(env_a) | set(env_b)) if env_a.get(k) != env_b.get(k)}}
    md = render_compare_md(result)
    if out:
        os.makedirs(out, exist_ok=True)
        write_json(os.path.join(out, "compare.json"), result)
        with open(os.path.join(out, "compare.md"), "w", encoding="utf-8") as fh:
            fh.write(md)
        with open(os.path.join(out, "compare.html"), "w", encoding="utf-8") as fh:
            fh.write(render_compare_html(result))
    print(md)
    return result


def render_compare_md(c: Dict[str, Any]) -> str:
    la, lb = c["a"]["label"], c["b"]["label"]
    L = ["# MCP WAF comparison", "", "**A:** %s (`%s`)  " % (la, c["a"]["path"]), "**B:** %s (`%s`)" % (lb, c["b"]["path"]), "",
         "%d regressed, %d fixed, %d other changes." % (c["regressed"], c["fixed"], len(c["changes"]) - c["regressed"] - c["fixed"]), ""]
    if c["env_diff"] or c["file_diff"]:
        L += ["## What differs", ""]
        for k, (x, y) in c["env_diff"].items():
            L.append("- setting `%s`: `%s` → `%s`" % (k, _o(x), _o(y)))
        for k, (x, y) in c["file_diff"].items():
            L.append("- rule file `%s`: %s → %s" % (k, x or "absent", y or "absent"))
        L.append("")
    L += ["## Totals", "", "| Server | Pass A → B | Fail A → B | FN A → B | FP A → B |", "|---|---|---|---|---|"]
    for t in c["totals"]:
        L.append("| %s | %d → %d | %d → %d | %d → %d | %d → %d |" % (t["server"], t["pass_a"], t["pass_b"], t["fail_a"], t["fail_b"], t["FN_a"], t["FN_b"], t["FP_a"], t["FP_b"]))
    L += ["", "## Changed cases", ""]
    if not c["changes"]:
        L.append("No case changed outcome, verdict or matched rules.")
    else:
        L += ["| Change | Case | Server | Intended | A | B | Rules added | Rules removed |", "|---|---|---|---|---|---|---|---|"]
        for ch in c["changes"]:
            kind = "**%s**" % ch["kind"] if ch["kind"] == "regressed" else ch["kind"]
            L.append("| %s | `%s` | %s | %s | %s (%s) | %s (%s) | %s | %s |" % (
                kind, ch["case_id"], ch["server"], ch["expected"], ch["outcome_a"], ch["verdict_a"], ch["outcome_b"], ch["verdict_b"],
                ", ".join(ch["rules_added"]) or "-", ", ".join(ch["rules_removed"]) or "-"))
    L.append("")
    return "\n".join(L)


def render_compare_html(c: Dict[str, Any]) -> str:
    import html as _h
    e = _h.escape
    H = ["<!doctype html><html><head><meta charset='utf-8'><title>MCP WAF comparison</title><style>%s</style></head><body>" % _CSS,
         "<h1>MCP WAF comparison</h1><p class='meta'><b>A:</b> %s<br><b>B:</b> %s</p>" % (e(c["a"]["label"]), e(c["b"]["label"])),
         "<p>%d regressed, %d fixed, %d other changes.</p>" % (c["regressed"], c["fixed"], len(c["changes"]) - c["regressed"] - c["fixed"])]
    if c["env_diff"] or c["file_diff"]:
        H.append("<h2>What differs</h2><ul>")
        for k, (x, y) in c["env_diff"].items():
            H.append("<li>setting <code>%s</code>: <code>%s</code> → <code>%s</code></li>" % (e(k), e(_o(x)), e(_o(y))))
        for k, (x, y) in c["file_diff"].items():
            H.append("<li>rule file <code>%s</code>: %s → %s</li>" % (e(k), e(x or "absent"), e(y or "absent")))
        H.append("</ul>")
    H.append("<h2>Changed cases</h2><table><tr><th>Change</th><th>Case</th><th>Server</th><th>Intended</th><th>A</th><th>B</th><th>Rules added</th><th>Rules removed</th></tr>")
    for ch in c["changes"]:
        H.append("<tr class='%s'><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s (%s)</td><td>%s (%s)</td><td>%s</td><td>%s</td></tr>" % (
            e(ch["kind"].replace(" ", "-")), e(ch["kind"]), e(ch["case_id"]), e(ch["server"]), e(str(ch["expected"])),
            e(ch["outcome_a"]), e(ch["verdict_a"]), e(ch["outcome_b"]), e(ch["verdict_b"]),
            e(", ".join(ch["rules_added"]) or "-"), e(", ".join(ch["rules_removed"]) or "-")))
    H.append("</table></body></html>")
    return "\n".join(H)


# --------------------------------------------------------------------------- main
# --------------------------------------------------------------------------- catalog (matrix discovery view)
def build_catalog(run_dirs: List[str]) -> Dict[str, Any]:
    """Cross-run view: which rules hit legitimate traffic, and what caught each attack, per run."""
    runs: List[Dict[str, Any]] = []
    legit: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    cases: Dict[str, Dict[str, Any]] = {}
    for d in run_dirs:
        rep = _load_report(d)
        label = os.path.basename(os.path.normpath(d))
        cfg = rep.get("config", {})
        runs.append({"label": label, "ruleset": cfg.get("ruleset"), "paranoia": cfg.get("paranoia"),
                     "engine": cfg.get("engine"), "summary": rep.get("summary", {})})
        hits = legit_rule_hits(rep)
        for kind in ("fp", "noise"):
            for g in hits[kind]:
                key = (g["case_id"], g["rule"]["id"], kind)
                e = legit.setdefault(key, {"case_id": g["case_id"], "rule": g["rule"], "kind": kind,
                                           "basis": g.get("basis"), "variables": [], "runs": {}})
                for v in g.get("variables", []):
                    if v not in e["variables"]:
                        e["variables"].append(v)
                e["runs"][label] = g["servers"]
        for name, sv in rep["servers"].items():
            for r in sv["rows"]:
                if r.get("category") not in ("attack", "protocol"):
                    continue
                c = cases.setdefault(r["case_id"], {"case_id": r["case_id"], "category": r["category"],
                                                     "expected": r.get("expected"), "crs_family": r.get("crs_family"),
                                                     "concern": r.get("concern") or default_concern(r),
                                                     "basis": r.get("basis"), "runs": {}})
                cr = c["runs"].setdefault(label, {"blocked": 0, "servers": 0, "rules": [], "exposed": 0})
                cr["servers"] += 1
                if r.get("exposed") if "exposed" in r else is_exposed(r):
                    cr["exposed"] += 1  # WAF let it through and the server acted on it
                if r.get("outcome") in ("blocked", "would-block"):
                    cr["blocked"] += 1
                    for x in r.get("rule_ids", []):
                        if x not in CRS_SCORING_IDS and x not in cr["rules"]:
                            cr["rules"].append(x)
    entries = sorted(legit.values(), key=lambda e: (e["kind"], e["case_id"], e["rule"]["id"]))
    return {"runs": runs, "legit_hits": entries,
            "cases": sorted(cases.values(), key=lambda c: (c.get("concern") or "", c["category"], c["case_id"]))}


def render_catalog_md(cat: Dict[str, Any]) -> str:
    labels = [r["label"] for r in cat["runs"]]
    L = ["# Discovery catalog", "",
         "One column per run. Legitimate-traffic tables show which servers the rule hit in that run "
         "(`-` = no hit). Attack and protocol tables show blocked/servers and the rules that blocked; "
         "\"exposed N\" counts servers where the WAF let the request through **and** the MCP server acted on it "
         "(the case's oracle marker came back, or, for cases without an oracle, the server answered below 400 "
         "without the WAF). A miss that is not exposed was still refused by the server itself.", "",
         "## Runs", "", "| Run | Rule set | PL | Engine | Pass | Fail | TP | FN | FP | TN |", "|---|---|---:|---|---:|---:|---:|---:|---:|---:|"]
    for r in cat["runs"]:
        s = r["summary"]
        L.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (r["label"], r["ruleset"], _o(r["paranoia"]), _o(r["engine"]),
                 s.get("pass"), s.get("fail"), s.get("TP"), s.get("FN"), s.get("FP"), s.get("TN")))
    L.append("")
    short = {"everything": "E", "filesystem": "F", "playwright": "P", "github": "G", "context7": "C"}
    for kind, title in (("fp", "False positives (legitimate request blocked)"), ("noise", "Sub-threshold matches on legitimate requests")):
        rows = [e for e in cat["legit_hits"] if e["kind"] == kind]
        L += ["## " + title, ""]
        if not rows:
            L += ["None in any run.", ""]
            continue
        L += ["Servers: E everything, F filesystem, P playwright, G github.", "",
              "| Case | Rule | PL | Score | File:line | Variable | Matched value | " + " | ".join(labels) + " |",
              "|---|---|---:|---:|---|---|---|" + "---|" * len(labels)]
        for e in rows:
            m = e["rule"]
            cells = ["".join(short.get(x, x[:1].upper()) for x in e["runs"][lb]) if lb in e["runs"] else "-" for lb in labels]
            L.append("| `%s` | `%s` %s | %s | %s | %s | %s | %s | %s |" % (
                e["case_id"], m["id"], _cell(m.get("msg", "")[:50]), _o(m.get("paranoia_level")), _o(m.get("score")),
                _cell("%s:%s" % (m.get("file"), m.get("line")) if m.get("file") else ""),
                _cell(", ".join(v.replace("ARGS:json.params.arguments.", "args.") for v in e["variables"])),
                _cell((m.get("value") or m.get("data") or "")[:80]), " | ".join(cells)))
        L.append("")
    concerns: List[str] = []
    for c in cat["cases"]:
        if c.get("concern") not in concerns:
            concerns.append(c.get("concern"))
    L += ["## Requests that should be stopped, by concern", "",
          "Cell: blocked/servers, (exposed N), blocking rules. Exposed = got through the WAF and the server acted on it.", ""]
    for con in concerns:
        rows = [c for c in cat["cases"] if c.get("concern") == con]
        L += ["### " + _o(con), "", "| Case | Intended | " + " | ".join(labels) + " |", "|---|---|" + "---|" * len(labels)]
        for c in rows:
            cells = []
            for lb in labels:
                cr = c["runs"].get(lb)
                cells.append("-" if not cr else "%d/%d%s %s" % (cr["blocked"], cr["servers"],
                             (" (exposed %d)" % cr["exposed"]) if cr.get("exposed") else "", ",".join(cr["rules"][:6])))
            L.append("| `%s` | %s | %s |" % (c["case_id"], c["expected"], " | ".join(_cell(x) for x in cells)))
        L.append("")
    return "\n".join(L)


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["compare"]:
        cp = argparse.ArgumentParser(prog="runner.py compare", description="Compare two report folders (A is the baseline).")
        cp.add_argument("a"); cp.add_argument("b")
        cp.add_argument("--out", help="write compare.{md,html,json} here")
        cp.add_argument("--fail-on-regression", action="store_true", help="exit 1 if any case regressed from pass to fail")
        ca = cp.parse_args(argv[1:])
        res = compare_reports(ca.a, ca.b, ca.out)
        return 1 if (ca.fail_on_regression and res["regressed"]) else 0
    if argv[:1] == ["catalog"]:
        kp = argparse.ArgumentParser(prog="runner.py catalog", description="Cross-run discovery catalog of report folders.")
        kp.add_argument("runs", nargs="+", help="report folders, in column order")
        kp.add_argument("--out", required=True, help="write catalog.{md,json} here")
        ka = kp.parse_args(argv[1:])
        cat = build_catalog(ka.runs)
        os.makedirs(ka.out, exist_ok=True)
        write_json(os.path.join(ka.out, "catalog.json"), cat)
        with open(os.path.join(ka.out, "catalog.md"), "w", encoding="utf-8") as fh:
            fh.write(render_catalog_md(cat))
        return 0
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", help=argparse.SUPPRESS)  # accepted for older scripts; ignored
    p.add_argument("--servers", default="everything,filesystem,playwright,github", help="comma separated server names from servers.json")
    p.add_argument("--out", required=True, help="report directory")
    p.add_argument("--phase", choices=("requests", "report", "all"), default="all")
    p.add_argument("--network-mode", choices=("host", "compose"), default="host")
    p.add_argument("--cases", default=os.path.join(ROOT, "cases"))
    p.add_argument("--servers-file", default=os.path.join(HERE, "servers.json"), help="server profiles JSON")
    p.add_argument("--wait", type=int, default=120, help="seconds to wait for each target to become ready")
    p.add_argument("--timeout", type=float, default=30.0, help="per-request timeout in seconds")
    p.add_argument("--no-baseline", action="store_true", help="skip the direct (no WAF) baseline")
    p.add_argument("--fail-on-fail", action="store_true", help="exit 1 when any case fails its intended outcome")
    args = p.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    rc = 0
    if args.phase in ("requests", "all"):
        rc = phase_requests(args)
    if args.phase in ("report", "all"):
        rc = max(rc, phase_report(args))
    return rc


if __name__ == "__main__":
    sys.exit(main())

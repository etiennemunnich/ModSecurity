#!/usr/bin/env python3
"""Development stand-in for the ModSecurity container: a reverse proxy that applies
a handful of CRS-like decisions and writes libmodsecurity-style JSON audit lines to
stdout and nginx-style 'Access denied' lines to stderr. Lets the runner and report
pipeline be exercised without a container runtime. Not a WAF.

  mock_waf.py --listen 18081 --backend http://127.0.0.1:3001 [--mode crs|tuned|detect]
"""
import argparse
import http.client
import json
import re
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

PATTERNS = [
    ("942100", re.compile(r"'\s*OR\s+1=1|UNION\s+SELECT", re.I), "SQL Injection Attack Detected via libinjection"),
    ("941100", re.compile(r"<script|onerror\s*=", re.I), "XSS Attack Detected via libinjection"),
    ("930110", re.compile(r"\.\./"), "Path Traversal Attack (/../)"),
    ("930120", re.compile(r"/etc/passwd"), "OS File Access Attempt"),
    ("932230", re.compile(r";\s*cat\s|\$\(id\)"), "Remote Command Execution: Unix Command Injection"),
    ("944150", re.compile(r"\$\{jndi:", re.I), "Potential Remote Command Execution: Log4j / Log4shell"),
]
TUNED = [
    ("10040", re.compile(r"169\.254\.169\.254"), "MCP: cloud metadata endpoint in tool argument"),
    ("10030", re.compile(r'"name":\s*"(?:execute_command|browser_evaluate)"'), "MCP: deny-listed tool name"),
]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx"
    mode = "crs"
    backend = ("127.0.0.1", 3001)

    def log_message(self, *a):  # quiet
        pass

    def _audit(self, uid, status, messages, body):
        tx = {"transaction": {"client_ip": self.client_address[0], "unique_id": uid,
                              "request": {"method": self.command, "uri": self.path, "headers": dict(self.headers.items()),
                                          "body": body[:200].decode("utf-8", "replace")},
                              "response": {"http_code": status},
                              "producer": {"modsecurity": "mock", "secrules_engine": "DetectionOnly" if self.mode == "detect" else "Enabled"},
                              "messages": messages}}
        sys.stdout.write(json.dumps(tx) + "\n"); sys.stdout.flush()

    def _msg(self, rid, msg, data="", sev="2", tags=None):
        return {"message": msg, "details": {"ruleId": rid, "data": data, "severity": sev, "tags": tags or ["OWASP_CRS"], "match": "mock"}}

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        uid = uuid.uuid4().hex
        msgs = []
        deny = None  # (status, rule_id, msg)
        ctype = (self.headers.get("Content-Type") or "").lower()
        ua = self.headers.get("User-Agent") or ""
        allowed = {"GET", "HEAD", "POST", "OPTIONS"} | ({"DELETE"} if self.mode == "tuned" else set())
        text = body.decode("utf-8", "replace")
        if self.command not in allowed:
            msgs.append(self._msg("911100", "Method is not allowed by policy", self.command, "2")); deny = (403, "949110")
        if ".." in urlsplit(self.path).path:
            msgs.append(self._msg("930110", "Path Traversal Attack (/../)", self.path)); deny = deny or (403, "949110")
        if "nikto" in ua.lower():
            msgs.append(self._msg("913100", "Found User-Agent associated with security scanner", ua)); deny = deny or (403, "949110")
        if self.command == "POST":
            if not ctype.startswith("application/json"):
                msgs.append(self._msg("920420", "Request content type is not allowed by policy", ctype)); deny = deny or (403, "949110")
                if self.mode == "tuned":
                    msgs.insert(0, self._msg("10010", "MCP: POST without application/json Content-Type", tags=["mcp-harness"])); deny = (415, "10010")
            elif length > 131072:
                deny = deny or (413, "200004"); msgs.append(self._msg("200004", "Request body no files data length is larger than the configured limit", str(length)))
            else:
                try:
                    parsed = json.loads(text)
                    if text.count("{") > 64:
                        raise ValueError("depth")
                except ValueError:
                    msgs.append(self._msg("200002", "Failed to parse request body.", "JSON parsing error")); deny = deny or (400, "200002")
                    parsed = None
                if parsed is not None:
                    for rid, rx, m in PATTERNS:
                        if rx.search(text):
                            msgs.append(self._msg(rid, m, rx.search(text).group(0)))
                    if self.mode == "tuned":
                        if isinstance(parsed, list):
                            msgs.append(self._msg("10011", "MCP: JSON-RPC batch arrays are not allowed", tags=["mcp-harness"])); deny = deny or (400, "10011")
                        elif isinstance(parsed, dict) and parsed.get("jsonrpc") != "2.0":
                            rid = "10012" if "jsonrpc" not in parsed else "10013"
                            msgs.append(self._msg(rid, "MCP: not a JSON-RPC 2.0 message", tags=["mcp-harness"])); deny = deny or (400, rid)
                        for rid, rx, m in TUNED:
                            if rx.search(text):
                                msgs.append(self._msg(rid, m, tags=["mcp-harness"])); deny = deny or (403, rid)
                        sid = self.headers.get("Mcp-Session-Id")
                        if sid and not re.match(r"^[\x21-\x7e]{1,512}$", sid):
                            msgs.append(self._msg("10020", "MCP: malformed Mcp-Session-Id header", tags=["mcp-harness"])); deny = deny or (400, "10020")
                        pv = self.headers.get("MCP-Protocol-Version")
                        if pv and not re.match(r"^\d{4}-\d{2}-\d{2}$", pv):
                            msgs.append(self._msg("10021", "MCP: malformed MCP-Protocol-Version header", tags=["mcp-harness"])); deny = deny or (400, "10021")
        crs_hits = [m for m in msgs if m["details"]["ruleId"][0] == "9" and m["details"]["ruleId"] not in ("949110",)]
        score = 5 * len(crs_hits)
        if crs_hits and deny is None:
            deny = (403, "949110")
        if deny and deny[1] == "949110":
            msgs.append(self._msg("949110", "Inbound Anomaly Score Exceeded (Total Score: %d)" % score, "", "2"))
        msgs.append(self._msg("980130", "Inbound Anomaly Score Exceeded (Total Inbound Score: %d - SQLI=0,XSS=0)" % score, "", "0"))
        if deny and self.mode != "detect":
            status, rid = deny
            sys.stderr.write('2026/12/11 00:00:00 [error] 1#1: *1 [client 127.0.0.1] ModSecurity: Access denied with code %d (phase 2). Matched "Operator `Mock\'" [id "%s"] [msg "mock"] [unique_id "%s"]\n' % (status, rid, uid))
            sys.stderr.flush()
            page = ("<html>\r\n<head><title>%d</title></head>\r\n<body>\r\n<center><h1>%d</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n" % (status, status)).encode()
            self.send_response(status); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(page)))
            self.end_headers(); self.wfile.write(page)
            self._audit(uid, status, msgs, body)
            return
        conn = http.client.HTTPConnection(*self.backend, timeout=60)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "content-length")}
        hdrs["Host"] = "%s:%d" % self.backend
        if body:
            hdrs["Content-Length"] = str(len(body))
        conn.request(self.command, self.path, body=body if body else None, headers=hdrs)
        resp = conn.getresponse(); data = resp.read()
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() in ("transfer-encoding", "connection", "content-length", "keep-alive"):
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        self._audit(uid, resp.status, msgs, body)

    do_GET = do_POST = do_DELETE = do_PUT = do_OPTIONS = _handle


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--backend", required=True); ap.add_argument("--mode", default="crs")
    a = ap.parse_args()
    u = urlsplit(a.backend)
    Handler.backend = (u.hostname, u.port or 80); Handler.mode = a.mode
    ThreadingHTTPServer(("127.0.0.1", a.listen), Handler).serve_forever()


if __name__ == "__main__":
    main()

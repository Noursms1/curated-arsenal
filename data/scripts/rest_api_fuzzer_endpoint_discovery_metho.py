#!/usr/bin/env python3
"""
CATEGORY: API
TECHNIQUES: Endpoint Discovery, Method Override, Mass Assignment Detection, Rate Limiting
CHAIN_CONTRIBUTIONS: Integrated with standard libraries only, no external binaries, safe request handling.
"""

import argparse
import json
import threading
import time
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urljoin, urlparse
import socket
import requests
import os

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

# The loop that sends a list of prepared requests lives in engine/replay.py. The
# discovery walk and the method probe are such lists; the mass-assignment probe
# sends a JSON body, which the layer's send does not, so it keeps its own call.
import os as _replay_os

BASE_DIR = _replay_os.path.dirname(_replay_os.path.dirname(
    _replay_os.path.dirname(_replay_os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402


def _session_headers():
    """The test-account session this run was given, if any.

    A session arrives in the environment, never in the arguments: the runner
    passes it for a tool that declares it can use one. With none, this is empty
    and the tool makes the same anonymous request it always did.
    """
    out = {}
    cookie = os.environ.get("ARSENAL_SESSION_COOKIE", "").strip()
    if cookie:
        out["Cookie"] = cookie
    for line in os.environ.get("ARSENAL_SESSION_HEADERS", "").splitlines():
        name, _, value = line.partition(":")
        if name.strip() and value.strip():
            out[name.strip()] = value.strip()
    return out



# Global constants
DEFAULT_TIMEOUT = 10
RATE_DELAY = 0.5
USER_AGENT = "AutonomousForge-API-Fuzzer/1.0"
REQUEST_FAILURES = []

def safe_request(method, url, **kwargs):
    """Wrap requests to enforce timeout, headers, and error handling."""
    headers = {**_session_headers(), **kwargs.pop('headers', {})}
    headers.setdefault('User-Agent', USER_AGENT)
    try:
        resp = requests.request(method, url, timeout=DEFAULT_TIMEOUT, headers=headers, **kwargs)
        time.sleep(RATE_DELAY)
        return resp
    except requests.RequestException as e:
        # Recorded, so an unreachable host is not reported as "no endpoints".
        REQUEST_FAILURES.append({"check": method, "message": "%s: %s" % (url, e)})
        return None

def _fetch_following(req):
    """This tool's transport (redirects followed, session headers), in the
    layer's response shape."""
    began = time.monotonic()
    headers = dict(req.get("headers") or {})
    headers.setdefault('User-Agent', USER_AGENT)
    try:
        resp = requests.request(req.get("method") or "GET", req.get("url") or "",
                                timeout=DEFAULT_TIMEOUT, headers=headers,
                                allow_redirects=True)
    except requests.RequestException as e:
        return {"status": None, "length": 0, "body": "", "headers": {},
                "content_type": "", "location": "",
                "elapsed_ms": int((time.monotonic() - began) * 1000),
                "error": "%s" % e}
    headers_out = {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
    return {
        "status": resp.status_code,
        "length": len(resp.content or b""),
        "body": (resp.text or "")[:replay.BODY_LIMIT],
        "headers": headers_out,
        "content_type": (headers_out.get("content-type") or "").split(";")[0].strip().lower(),
        "location": headers_out.get("location") or "",
        "elapsed_ms": int((time.monotonic() - began) * 1000),
        "error": "",
    }


def _headers():
    headers = {**_session_headers()}
    headers.setdefault('User-Agent', USER_AGENT)
    return headers


DEFAULT_WORDLIST = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data", "wordlists", "raft-medium-directories.txt",
)
# The vendored list is the default; data/wordlists/SOURCES.md records its upstream and hash.


def discover_endpoints(base_url, wordlist):
    """Brute-force common endpoint names using a wordlist."""
    prepared = [
        replay.request('GET', urljoin(base_url.rstrip('/') + '/', word.strip()),
                       headers=_headers())
        for word in wordlist if word.strip()
    ]
    if not prepared:
        return []
    run = replay.run_requests(prepared, max_requests=len(prepared), delay=RATE_DELAY,
                              timeout=DEFAULT_TIMEOUT, fetcher=_fetch_following)
    discovered = []
    for attempt in run["attempts"]:
        answer = attempt["response"]
        endpoint = attempt["request"]["url"]
        if answer.get("error"):
            REQUEST_FAILURES.append({"check": "GET", "message": "%s: %s" % (endpoint, answer["error"])})
            continue
        # The `if resp` this replaced was false for every 4xx and 5xx answer
        # (requests.Response is falsy when it is not ok), so a 403 or a 405 was
        # never treated as an endpoint. Kept as it was: changing it is a
        # behaviour change, and this conversion is not the place for one.
        if answer.get("status") and 200 <= answer["status"] < 400:
            discovered.append(endpoint)
    return discovered

def method_override(endpoint):
    """Test which HTTP methods are accepted by an endpoint."""
    methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'TRACE']
    prepared = [replay.request(m, endpoint, headers=_headers()) for m in methods]
    run = replay.run_requests(prepared, max_requests=len(prepared), delay=RATE_DELAY,
                              timeout=DEFAULT_TIMEOUT, fetcher=_fetch_following)
    allowed = []
    for attempt in run["attempts"]:
        answer = attempt["response"]
        if answer.get("error"):
            REQUEST_FAILURES.append({"check": attempt["request"]["method"],
                                     "message": "%s: %s" % (endpoint, answer["error"])})
            continue
        # Same falsy-Response rule as above: only an ok answer counted as a
        # method the endpoint allows.
        if answer.get("status") and 200 <= answer["status"] < 400:
            allowed.append(attempt["request"]["method"])
    return allowed

def mass_assignment(endpoint, method):
    """Detect mass‑assignment vulnerabilities by sending extra JSON fields."""
    payload = {
        "username": "testuser",
        "email": "test@example.com",
        "admin": True,
        "isAdmin": True,
        "role": "superuser"
    }
    headers = {'Content-Type': 'application/json'}
    resp = safe_request(method, endpoint, json=payload, headers=headers)
    findings = []
    if resp and resp.headers.get('Content-Type', '').startswith('application/json'):
        try:
            data = resp.json()
            for key in ("admin", "isAdmin", "role"):
                if key in data and data[key] in (True, "superuser", "admin"):
                    findings.append(f"Mass assignment reflected for field '{key}'")
        except ValueError:
            pass
    return findings

def run_fuzzer(target, wordlist_path):
    result = {
        "tool": "ForgeAPI-Fuzzer",
        "version": "1.0",
        "target": target,
        "status": "completed",
        "technologies": [],
        "findings": [],
        "results": {}
    }

    del REQUEST_FAILURES[:]

    # Load wordlist. "-" reads it from stdin, so a harness can bound a run without
    # writing a file the tool is allowed to open; the vendored list stays the default.
    try:
        if wordlist_path == "-":
            words = [line.strip() for line in sys.stdin if line.strip()]
        else:
            with open(wordlist_path, 'r') as f:
                words = [line.strip() for line in f if line.strip()]
    except Exception as e:
        # Nothing was tested. That is not a clean report.
        return _contract.not_checked(
            tool="ForgeAPI-Fuzzer", target=target,
            reason="the wordlist %s could not be read (%s)" % (wordlist_path, e),
            check="input")

    # 1. Endpoint discovery
    endpoints = discover_endpoints(target, words)
    result["results"]["endpoints"] = endpoints

    # 2. Method override per endpoint
    methods_map = {}
    for ep in endpoints:
        methods_map[ep] = method_override(ep)
    result["results"]["methods"] = methods_map

    # 3. Mass assignment checks
    mass_findings = {}
    for ep, methods in methods_map.items():
        for m in methods:
            # Only test methods that accept a body
            if m in ('POST', 'PUT', 'PATCH'):
                findings = mass_assignment(ep, m)
                if findings:
                    mass_findings.setdefault(ep, []).extend(findings)
    # The verdict was a dict keyed by endpoint, which the adapter read as one
    # opaque entry. Each reflected field becomes a finding; the dict stays.
    findings = []
    for endpoint, messages in mass_findings.items():
        for message in messages:
            findings.append(_contract.finding(
                title="Mass assignment on %s" % endpoint,
                severity="high",
                kind="mass_assignment",
                detail=message,
                checked="posted extra fields (admin, isAdmin, role) to %s" % endpoint,
                evidence_items=[_contract.evidence("response", endpoint, message)],
                why_it_matters="A field the API echoes back is a field the client can set, "
                               "so a user can grant themselves the role they just sent.",
                remediation="Bind only the fields the caller is allowed to set.",
            ))

    result["findings"] = findings
    result["results"]["mass_assignment"] = mass_findings
    result["diagnostics"] = list(REQUEST_FAILURES)[:20]
    if REQUEST_FAILURES:
        result["results"]["request_failures"] = len(REQUEST_FAILURES)
    if not endpoints and REQUEST_FAILURES:
        result["status"] = "not_checked"
        result["error"] = "no endpoint answered: %s" % REQUEST_FAILURES[0]["message"]
    result["summary"] = (
        "Not checked: no endpoint on %s answered (%d request(s) failed)."
        % (target, len(REQUEST_FAILURES))
        if result["status"] == "not_checked" else
        "%s: %d endpoint(s) discovered, %d finding(s), %d request(s) failed."
        % (target, len(endpoints), len(findings), len(REQUEST_FAILURES)))

    return result

# ------------------- Self‑test infrastructure ------------------- #

class MockHandler(BaseHTTPRequestHandler):
    def _set_json(self, code=200):
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()

    def do_GET(self):
        if self.path == '/public':
            self._set_json()
            self.wfile.write(b'{"message":"public"}')
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path == '/admin':
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
            except:
                data = {}
            # Echo back received JSON (simulating mass assignment)
            self._set_json()
            self.wfile.write(json.dumps(data).encode())
        else:
            self.send_error(404)

    def do_PUT(self):
        self.send_error(405)

    def do_DELETE(self):
        self.send_error(405)

    def log_message(self, format, *args):
        pass  # suppress console noise

def start_mock_server(port):
    server = HTTPServer(('127.0.0.1', port), MockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server

def find_free_port():
    s = socket.socket()
    s.bind(('', 0))
    _, port = s.getsockname()
    s.close()
    return port

def self_test():
    port = find_free_port()
    server = start_mock_server(port)
    target = f'http://127.0.0.1:{port}'
    # Minimal wordlist covering our mock endpoints
    wordlist = ['public', 'admin', 'nonexistent']
    # Write temporary wordlist file
    import tempfile, os
    with tempfile.NamedTemporaryFile(delete=False, mode='w') as tf:
        tf.write('\n'.join(wordlist))
        wordlist_path = tf.name
    try:
        result = run_fuzzer(target, wordlist_path)
        _contract.add_requests_sent(result)
        print(json.dumps(result, indent=2))
    finally:
        os.unlink(wordlist_path)
        server.shutdown()

def main():
    parser = argparse.ArgumentParser(description="ForgeAPI-Fuzzer – Multi‑function REST API security scanner")
    parser.add_argument("target", nargs='?', help="Base URL of the target API (e.g., https://api.example.com/)")
    parser.add_argument("-w", "--wordlist", default=DEFAULT_WORDLIST,
                        help="Path to endpoint wordlist. Defaults to the vendored raft-medium list.")
    parser.add_argument("--self-test", action="store_true", help="Run internal self‑test")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if not args.target:
        _contract.emit(_contract.not_checked(
            tool="ForgeAPI-Fuzzer", target=args.target,
            reason="a target URL and a -w/--wordlist are both required",
            check="input"))

    result = run_fuzzer(args.target, args.wordlist)
    _contract.add_requests_sent(result)
    _contract.emit(result)

if __name__ == "__main__":
    main()
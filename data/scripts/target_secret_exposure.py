#!/usr/bin/env python3
"""
CATEGORY: Secrets
TECHNIQUES: Credential discovery in what a target serves and in what it publishes
CHAIN_CONTRIBUTIONS: secrets, target_secret_exposure, engine/secrets

What this tool adds to the secret scan the arsenal already had: a **provenance
test**. A credential-shaped string is not a finding until something shows it
belongs to the target being tested. A bundle a target serves is the target's own
bytes; a value in a third-party script it happens to load is not, and is reported
as an observation with the reason rather than as a finding.

It reuses `engine/secrets.py` for the part that was already built and proven -
the provider shapes, the assignment shape, the entropy score and the redaction -
and adds only what that module cannot do alone: where the value came from, and
whether the target is what served it.

A discovered credential is **never used**. `--validate` makes at most one harmless
identity request, a GET that asks the provider who the credential is, for the
shapes where such a request exists. Everything else records `not_validated` with
the reason, which is a state, not a negative.
"""
import argparse
import json
import os
import re
import sys
from urllib.parse import urljoin, urlsplit

import requests

import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

_contract.count_requests()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import secrets as secrets_engine  # noqa: E402

TOOL_NAME = "target_secret_exposure"
VERSION = "1.0.0"
TIMEOUT = 15
DEFAULT_SCRIPTS = 6

# The only shapes with a harmless identity request: one GET that asks the provider
# "whose credential is this". Nothing that could spend, modify or escalate is here,
# and a shape that is not here records `not_validated` rather than a guess. The
# request needs the raw value, and this tool never keeps one: the value is
# redacted at the engine boundary, so no check is made from a redacted span.
IDENTITY_CHECKS = {"github_token": "https://api.github.com/user"}

USER_AGENT = "arsenal-target-secret-exposure/1.0"


def _request_line(url):
    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return "GET %s HTTP/1.1\nHost: %s\nUser-Agent: %s\n\n" % (path, parts.netloc, USER_AGENT)


def _status_line(response):
    return "HTTP/1.1 %s\nContent-Type: %s\nContent-Length: %s\n\n" % (
        response.status_code,
        response.headers.get("content-type", ""),
        response.headers.get("content-length", len(response.content or b"")),
    )


def _script_urls(base_url, body, host):
    """Same-host scripts the page loads: the target's own bundles, not a CDN's."""
    found = []
    for match in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', body or "", re.I):
        candidate = urljoin(base_url, match.group(1))
        if urlsplit(candidate).netloc == host:
            found.append(candidate)
    return found


def _provenance(url, target_host):
    source_host = urlsplit(url).netloc
    belongs = source_host == target_host
    return {
        "source": url,
        "source_host": source_host,
        "belongs_to_target": belongs,
        "why": ("the target served these bytes itself" if belongs else
                "the bytes came from %s, which is not the target, so a value here is "
                "not the target's unless something else shows it is" % source_host),
    }


def build(target, surface, validate=False, scripts=DEFAULT_SCRIPTS, session=None):
    session = session or requests.Session()
    findings = []
    out_of_target = []
    requests_made = 0
    is_url = target.startswith("http://") or target.startswith("https://")

    if is_url:
        host = urlsplit(target).netloc
        try:
            response = session.get(target, timeout=TIMEOUT,
                                   headers={"User-Agent": USER_AGENT}, allow_redirects=True)
        except requests.RequestException as exc:
            return _contract.not_checked(
                tool=TOOL_NAME, target=target,
                reason="the target did not answer: %s: %s" % (type(exc).__name__, exc),
                check="fetch", results={"surface": surface})
        requests_made = 1
        pages = [(target, response)]
        for script in _script_urls(target, response.text, host)[:scripts]:
            try:
                pages.append((script, session.get(script, timeout=TIMEOUT,
                                                  headers={"User-Agent": USER_AGENT})))
                requests_made += 1
            except requests.RequestException:
                continue  # a bundle that did not load is not a secret result
        for url, answered in pages:
            prov = _provenance(url, host)
            for hit in secrets_engine.scan_text(answered.text or "", path=url):
                if prov["belongs_to_target"]:
                    findings.append(_finding(hit, prov, url, answered, surface, validate))
                else:
                    out_of_target.append({"shape": hit.get("shape"),
                                          "line": hit.get("line"),
                                          "value_redacted": hit.get("value_redacted"),
                                          "provenance": prov})
        if not requests_made:
            return _contract.not_checked(
                tool=TOOL_NAME, target=target,
                reason="no request completed, so the silence proves nothing",
                check="fetch", results={"surface": surface})
    else:
        if not os.path.exists(target):
            return _contract.not_checked(
                tool=TOOL_NAME, target=target,
                reason="the path does not exist, so nothing was scanned",
                check="read", results={"surface": surface})
        prov = {"source": target, "source_host": "", "belongs_to_target": True,
                "why": "the caller pointed the tool at this tree, so its bytes are the target's"}
        for hit in secrets_engine.scan_paths([target]):
            findings.append(_finding(hit, prov, target, None, surface, validate))

    summary = ("%d credential-shaped value(s) in the target's own bytes; %d in bytes another "
               "host served, reported apart." % (len(findings), len(out_of_target))
               if findings or out_of_target else
               "No credential-shaped value in what the target served or published.")
    payload = _contract.report(
        tool=TOOL_NAME, target=target, status="completed", summary=summary,
        findings=findings, diagnostics=[],
        results={"surface": surface, "requests": requests_made,
                 "out_of_target": out_of_target[:20],
                 "engine": "engine/secrets.py: shapes, assignment shape, entropy, redaction"})
    _contract.add_requests_sent(payload)
    return payload


def _finding(hit, provenance, url, response, surface, validate):
    pair = None
    if response is not None:
        pair = {"request": _request_line(url), "response": _status_line(response)}
    evidence = [_contract.evidence(
        "request" if response is not None else "file",
        "where the value was found",
        _request_line(url) if response is not None else url)]
    if response is not None:
        evidence.append(_contract.evidence("response", "the answer", _status_line(response)))
    evidence.append(_contract.evidence(
        "span", "the value, redacted",
        "%s at line %s: %s" % (hit.get("shape"), hit.get("line"), hit.get("value_redacted"))))
    validation = {"state": "not_validated",
                  "reason": ("validation was not asked for, so the credential was not used"
                             if not validate else
                             "this tool keeps no raw value, so no identity request can be "
                             "made from a redacted span")}
    item = _contract.finding(
        title="Credential-shaped value in %s served by %s"
              % (hit.get("what"), provenance["source_host"] or provenance["source"]),
        severity="high", confidence="firm", kind="secret_exposure",
        detail=("a %s-shaped value at line %s, entropy %s bits per character, in bytes the "
                "target served itself" % (hit.get("shape"), hit.get("line"), hit.get("entropy"))),
        checked="read the bytes %s served and classified them against the engine's shapes"
                % provenance["source"],
        evidence_items=evidence,
        why_it_matters=("A credential a site serves to anyone is usable by anyone; the shape "
                        "and the place together are what makes it the target's."),
        remediation="Rotate the value and keep it out of anything a client can fetch.",
    )
    item["pair"] = pair
    item["surface"] = surface
    item["provenance"] = provenance
    item["validation"] = validation
    return item


def self_test():
    """Two fixtures, offline: a page that serves a planted value, and one that does not."""
    import http.server
    import secrets as _secrets
    import tempfile
    import threading

    planted = "ghp_" + "".join(_secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                               for _ in range(36))

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/app.js":
                body = ("const cfg = {token: '%s'};" % planted).encode()
                kind = "application/javascript"
            else:
                body = b'<html><body><script src="/app.js"></script></body></html>'
                kind = "text/html"
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d/" % server.server_port
    try:
        dirty = build(base, surface="manufactured")
        assert dirty["findings"], dirty["summary"]
        hit = dirty["findings"][0]
        assert hit["pair"], "a served value must carry the wire pair"
        assert planted not in json.dumps(dirty), "the value must be redacted everywhere"
        assert hit["provenance"]["belongs_to_target"] is True
        other = _provenance("http://other.example/app.js", "127.0.0.1")
        assert other["belongs_to_target"] is False, "another host's bytes are not the target's"
    finally:
        server.shutdown()
        server.server_close()

    with tempfile.TemporaryDirectory() as directory:
        with open(os.path.join(directory, "clean.py"), "w") as handle:
            handle.write("import os\nTOKEN = os.environ['TOKEN']\n")
        clean = build(directory, surface="manufactured")
        assert clean["findings"] == [], clean["findings"]

    print(json.dumps({
        "tool": TOOL_NAME, "version": VERSION, "target": None, "status": "self-test",
        "summary": ("Self-test passed: a planted value in a served bundle is a finding with a "
                    "pair and a redacted value; a tree that reads its secrets from the "
                    "environment produces none; a value another host served is not the target's."),
        "findings": [], "diagnostics": [],
        "results": {"checks": ["planted served value", "clean tree", "third-party provenance"]},
    }, indent=2))
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Credential exposure on what a target serves or publishes.")
    parser.add_argument("target", nargs="?", help="A URL, a directory or a file.")
    parser.add_argument("--surface", choices=("application", "manufactured"), default=None,
                        help="Is this surface the application's own, or one we assembled?")
    parser.add_argument("--validate", action="store_true",
                        help="Make at most one harmless identity request per shape that has one.")
    parser.add_argument("--scripts", type=int, default=DEFAULT_SCRIPTS)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        sys.exit(self_test())
    if not args.target:
        parser.error("a target (URL, directory or file) is required")
    _contract.emit(build(args.target, surface=args.surface, validate=args.validate,
                         scripts=args.scripts))
    return 0


if __name__ == "__main__":
    sys.exit(main())

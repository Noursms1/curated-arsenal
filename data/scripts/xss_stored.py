# CATEGORY: Web
import argparse
import json
import sys
import time
from urllib.parse import urljoin, urlparse

import requests

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

import os as _replay_os

# The loop that puts a payload in a request and sends it lives in
# engine/replay.py. The crawl, the form extraction and the check that reads the
# payload back are this tool's own.
BASE_DIR = _replay_os.path.dirname(_replay_os.path.dirname(_replay_os.path.dirname(
    _replay_os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402
from bs4 import BeautifulSoup
import os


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



TOOL_NAME = "StoredXSSScanner"
VERSION = "1.0.0"
SLEEP_INTERVAL = 0.5
XSS_PAYLOAD = "<script>alert('XSS')</script>"
DEFAULT_TIMEOUT = 10


def safe_get(url, session, **kwargs):
    try:
        resp = session.get(url, timeout=10, **kwargs)
        time.sleep(SLEEP_INTERVAL)
        resp.raise_for_status()
        return resp
    except Exception as e:
        return None


def safe_post(url, data, session, **kwargs):
    try:
        resp = session.post(url, data=data, timeout=10, **kwargs)
        time.sleep(SLEEP_INTERVAL)
        resp.raise_for_status()
        return resp
    except Exception as e:
        return None


def is_same_domain(base, target):
    return urlparse(base).netloc == urlparse(target).netloc


def crawl_site(base_url, session):
    visited = set()
    to_visit = [base_url]
    pages = []

    while to_visit:
        url = to_visit.pop(0)
        if url in visited:
            continue
        visited.add(url)

        resp = safe_get(url, session)
        if not resp:
            continue
        pages.append(url)

        soup = BeautifulSoup(resp.text, "html.parser")
        for link in soup.find_all("a", href=True):
            href = link["href"]
            full_url = urljoin(url, href)
            if is_same_domain(base_url, full_url) and full_url not in visited:
                to_visit.append(full_url)
    return pages


def extract_forms(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for form in soup.find_all("form"):
        action = form.get("action")
        method = form.get("method", "get").lower()
        inputs = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            inputs.append(name)
        form_details = {
            "action": urljoin(base_url, action) if action else base_url,
            "method": method,
            "inputs": inputs,
        }
        forms.append(form_details)
    return forms


def submit_payload(form, session):
    """One submission, sent through the replay loop.

    The form's fields all carry the payload, as they always have; the insertion
    point is the first field, which is the one the layer varies. The request that
    goes out is the same request this tool sent before it adopted the layer.
    """
    inputs = [name for name in form["inputs"] if name]
    if not inputs:
        return None
    headers = dict(_session_headers())
    data = {name: XSS_PAYLOAD for name in inputs}
    if form["method"] == "post":
        req = replay.request("POST", form["action"], headers=headers, body=data,
                             place={"in": "body", "name": inputs[0]})
    else:
        from urllib.parse import urlencode

        action = form["action"]
        joiner = "&" if "?" in action else "?"
        url = action + joiner + urlencode(data)
        req = replay.request("GET", url, headers=headers,
                             place={"in": "query", "name": inputs[0]})
    run = replay.run(req, [XSS_PAYLOAD], baseline=False, max_requests=1, delay=0,
                     timeout=DEFAULT_TIMEOUT)
    attempts = run.get("attempts") or []
    return attempts[0] if attempts else None


def verify_payload(page_url, session):
    """Re-read a page and say whether the stored payload came back, with the answer.

    It returned True/False and threw the response away, so a finding could only
    describe the page in prose. The pair is the wire: the re-read is the request,
    and the status line plus the bytes that carry the marker are the answer.
    """
    resp = safe_get(page_url, session)
    if resp is not None and XSS_PAYLOAD in (resp.text or ""):
        return True, resp
    return False, None


def _request_line(url):
    """The re-read as it went out, in the shape a pair needs."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    return "GET %s HTTP/1.1\nHost: %s\n\n" % (path, parts.netloc)


def _status_block(resp, marker, width=160):
    """The status line, then the bytes that decided it."""
    head = "HTTP/1.1 %s %s" % (resp.status_code, resp.reason or "")
    for line in (resp.text or "").splitlines():
        if marker in line:
            return "%s\n\n%s" % (head, line.strip()[:width])
    return head + "\n"


def run_scan(target):
    session = requests.Session()
    request_errors = []
    session.headers.update(_session_headers())
    findings = []
    results = []

    pages = crawl_site(target, session)

    for page in pages:
        resp = safe_get(page, session)
        if not resp:
            # The page did not answer. That is not the same as a clean page.
            request_errors.append({"check": "page", "message": "%s did not answer" % page})
            continue
        forms = extract_forms(resp.text, page)
        for form in forms:
            submit_resp = submit_payload(form, session)
            if not submit_resp or (submit_resp.get("response") or {}).get("error"):
                continue
            # After submission, attempt to locate payload on the original page or target page
            stored_page, stored_resp = None, None
            found, answer = verify_payload(page, session)
            if found:
                stored_page, stored_resp = page, answer
            else:
                found, answer = verify_payload(form["action"], session)
                if found:
                    stored_page, stored_resp = form["action"], answer
            vulnerable = stored_page is not None
            result_entry = {
                "page": page,
                "form_action": form["action"],
                "method": form["method"],
                "inputs": form["inputs"],
                "vulnerable": vulnerable,
            }
            results.append(result_entry)
            if vulnerable:
                # The payload was stored and came back unescaped. That is the
                # finding; the dict used to carry url/method only and read as
                # info-level noise.
                findings.append(_contract.finding(
                    title="Stored XSS through %s form on %s"
                          % (form["method"].upper(), form["action"]),
                    severity="high",
                    kind="stored_xss",
                    detail="the submitted payload was returned unescaped on a later page load",
                    checked="submitted a marker payload through the form on %s and re-read %s"
                            % (page, form["action"]),
                    evidence_items=[
                        _contract.evidence("request",
                                           "re-read of the page that served the form",
                                           _request_line(stored_page)),
                        _contract.evidence("response", "the answer that carried the payload",
                                           _status_block(stored_resp, XSS_PAYLOAD)),
                    ],
                    why_it_matters="The script runs for every visitor who opens the page, "
                                   "including staff.",
                    remediation="Escape on output and validate on input; a filter on the "
                                "way in is not enough.",
                ))
    status = "completed" if not request_errors or results else "not_checked"
    return _contract.report(
        tool=TOOL_NAME,
        target=target,
        status=status,
        findings=findings,
        results=results,
        diagnostics=request_errors,
        error=None if status == "completed" else "no page answered",
    )


def self_test():
    # Offline: a local page with a form that echoes what it is given, so the
    # scan has to find the payload coming back unescaped.
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        stored = {"value": ""}

        def _page(self, extra=""):
            body = ('<html><body>%s<form action="/echo" method="post">'
                    '<input name="q"></form></body></html>' % extra).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # A stored-XSS page shows what was submitted earlier, which is what
            # verify_payload looks for.
            self._page(self.stored["value"])

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            from urllib.parse import parse_qs
            values = parse_qs(raw)
            self.stored["value"] = " ".join(v for vs in values.values() for v in vs)
            body = ("<html><body>%s</body></html>" % self.stored["value"]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        report = run_scan("http://127.0.0.1:%d/" % server.server_port)
    finally:
        server.shutdown()
        server.server_close()
    passed = bool(report["findings"])
    report["status"] = "self-test passed" if passed else "self-test failed"
    report["summary"] = "Self-test %s: %d finding(s) against a page that echoes input." % (
        "passed" if passed else "failed", len(report["findings"]))
    print(json.dumps(report, indent=2))
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description="Stored XSS detection tool")
    parser.add_argument("target", nargs="?", help="Base URL of the target site")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run a self‑test against a known safe endpoint",
    )
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    if not args.target:
        _contract.emit(_contract.not_checked(
            tool=TOOL_NAME, target=None, reason="no target URL was given",
            check="input", results=[]))

    report = run_scan(args.target)
    _contract.emit(report)


if __name__ == "__main__":
    main()
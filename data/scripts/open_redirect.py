# CATEGORY: Web
import argparse
import json
import sys
import time
import urllib.parse
from collections import deque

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

TOOL_NAME = "OpenRedirectScanner"
REQUEST_ERRORS = []
REQUESTS_OK = [0]
VERSION = "1.0.0"
PAYLOAD = "https://evil.com/redirect"


def safe_request(method, url, **kwargs):
    try:
        response = requests.request(method, url, timeout=10, **kwargs)
        return response
    except Exception as e:
        return e


def check_redirect(url):
    findings = []
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

    if not query:
        return findings

    for param in query:
        modified_query = query.copy()
        modified_query[param] = [PAYLOAD]
        new_query = urllib.parse.urlencode(modified_query, doseq=True)
        test_url = urllib.parse.urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )
        resp = safe_request("GET", test_url, allow_redirects=False)
        time.sleep(0.5)
        if isinstance(resp, Exception):
            # A request that never completed is not a clean parameter.
            REQUEST_ERRORS.append({"check": "request",
                                   "message": "%s: %s" % (test_url, resp)})
            continue
        REQUESTS_OK[0] += 1
        if 300 <= resp.status_code < 400:
            location = resp.headers.get("Location", "")
            if PAYLOAD in location:
                findings.append(_contract.finding(
                    title="Open redirect through the %s parameter" % param,
                    severity="medium",
                    kind="open_redirect",
                    detail="the parameter controls the Location header",
                    checked="sent %s to %s with the parameter set to an outside host"
                            % (PAYLOAD, test_url),
                    evidence_items=[
                        _contract.evidence("request", "GET %s" % test_url, PAYLOAD),
                        _contract.evidence("response", "HTTP %d" % resp.status_code,
                                           "Location: %s" % location),
                    ],
                    why_it_matters="The link looks like the target's own domain, which is "
                                   "what makes it work in phishing and in OAuth flows.",
                    remediation="Only redirect to paths on an allow-list, not to anything "
                                "the parameter names.",
                ))
    return findings


def scan_target(target):
    del REQUEST_ERRORS[:]
    REQUESTS_OK[0] = 0
    results = []
    findings = []
    if target.startswith("http://") or target.startswith("https://"):
        res = check_redirect(target)
        results.append({"target": target, "findings": res})
        findings.extend(res)
    else:
        try:
            with open(target, "r", encoding="utf-8") as f:
                lines = [line.strip() for line in f if line.strip()]
        except Exception as e:
            # The list could not be read. Nothing was tested.
            return {"status": "not_checked", "error": str(e), "results": [],
                    "findings": [],
                    "diagnostics": [{"check": "input", "message": str(e)}]}
        for line in lines:
            res = check_redirect(line)
            results.append({"target": line, "findings": res})
            findings.extend(res)
    return {"status": "completed", "results": results, "findings": findings,
            "diagnostics": list(REQUEST_ERRORS)}


def crawl_site(start_url, max_depth=2):
    del REQUEST_ERRORS[:]
    REQUESTS_OK[0] = 0
    visited = set()
    queue = deque([(start_url, 0)])
    all_results = []
    all_findings = []

    while queue:
        current_url, depth = queue.popleft()
        if current_url in visited or depth > max_depth:
            continue
        visited.add(current_url)

        resp = safe_request("GET", current_url)
        time.sleep(0.5)
        if isinstance(resp, Exception):
            continue
        if resp.status_code != 200:
            continue

        # Check current URL for open redirect
        redirect_findings = check_redirect(current_url)
        all_results.append({"target": current_url, "findings": redirect_findings})
        all_findings.extend(redirect_findings)

        # Extract links for further crawling
        try:
            from bs4 import BeautifulSoup

            soup = BeautifulSoup(resp.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = a["href"]
                parsed_href = urllib.parse.urljoin(current_url, href)
                if parsed_href.startswith("http"):
                    queue.append((parsed_href, depth + 1))
        except (ImportError, AttributeError, ValueError, TypeError):
            # BeautifulSoup not available or parsing error; skip further crawling
            pass

    return {"status": "completed", "results": all_results, "findings": all_findings,
            "diagnostics": list(REQUEST_ERRORS)}


def self_test():
    # Offline: a local server that reflects a query parameter into Location,
    # which is exactly what an open redirect is. The old test reached httpbin.org.
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            target = (query.get("next") or [""])[0]
            if target:
                self.send_response(302)
                self.send_header("Location", target)
                self.end_headers()
                return
            body = b"<html><body>nothing to redirect</body></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        test_url = "http://127.0.0.1:%d/?next=start" % server.server_port
        result = check_redirect(test_url)
    finally:
        server.shutdown()
        server.server_close()
    passed = bool(result)
    output = _contract.report(
        tool=TOOL_NAME,
        target="local open-redirect fixture",
        status="self-test passed" if passed else "self-test failed",
        summary="Self-test %s: %d finding(s) against a server that reflects the parameter."
                % ("passed" if passed else "failed", len(result)),
        findings=result,
        results=[{"target": "local fixture", "findings": len(result)}],
        diagnostics=[] if passed else [{"check": "self_test",
                                        "message": "the fixture redirect was not detected"}],
        error=None if passed else "the fixture redirect was not detected",
    )
    print(json.dumps(output, indent=2))
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description="Detect open redirect vulnerabilities.")
    # Not required: --self-test has to be runnable on its own.
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("-u", "--url", help="Target URL to scan")
    group.add_argument("-f", "--file", help="File containing list of URLs")
    group.add_argument("-c", "--crawl", help="Base URL to crawl for potential redirects")
    parser.add_argument("-d", "--depth", type=int, default=2, help="Crawl depth (default: 2)")
    parser.add_argument("--self-test", action="store_true", help="Run self‑test routine")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    if not (args.url or args.file or args.crawl):
        _contract.emit(_contract.not_checked(
            tool=TOOL_NAME, target=None,
            reason="no -u/--url, -f/--file or -c/--crawl target was given",
            check="input", results=[]))

    if args.url:
        target = args.url
    elif args.file:
        target = args.file
    else:
        target = args.crawl

    if args.url or args.file:
        scan_data = scan_target(target)
    else:
        scan_data = crawl_site(args.crawl, max_depth=args.depth)

    diagnostics = scan_data.get("diagnostics") or []
    status = scan_data.get("status", "completed")
    if status == "completed" and REQUESTS_OK[0] == 0 and diagnostics:
        # Nothing answered, so nothing was checked. Saying "no findings" here
        # would report a dead target as clean.
        status = "not_checked"
    tested = sum(len(item.get("findings") or []) for item in scan_data.get("results") or [])
    output = _contract.report(
        tool=TOOL_NAME,
        target=target,
        status=status,
        summary=None if status == "not_checked" else
                "%s: %d finding(s); %d request(s) answered, %d failed."
                % (target, len(scan_data.get("findings") or []),
                   REQUESTS_OK[0], len(diagnostics)),
        findings=scan_data.get("findings") or [],
        results=scan_data.get("results") or [],
        diagnostics=diagnostics,
        error=scan_data.get("error"),
        extra={"version": VERSION, "tested": tested},
    )
    _contract.emit(output)


if __name__ == "__main__":
    main()
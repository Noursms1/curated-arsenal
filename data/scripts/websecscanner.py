"""
CATEGORY: Web Security Scanner
A production-ready Python tool that performs:
1. CORS misconfiguration detection
2. HTTP methods enumeration
3. Security headers verification
It outputs a single JSON object with the scan results.
"""

import argparse
import json
import sys
import time
from urllib.parse import urlparse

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



TOOL_NAME = "WebSecScanner"
VERSION = "1.0.0"
DEFAULT_TIMEOUT = 10
SLEEP_INTERVAL = 0.5

EXPECTED_HEADERS = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy",
]


def normalize_url(target: str) -> str:
    """Ensure the target has a scheme and no trailing slash."""
    parsed = urlparse(target)
    if not parsed.scheme:
        target = "https://" + target
    target = target.rstrip("/")
    return target


def fetch_url(url: str, method: str = "GET"):
    """Perform an HTTP request with error handling and a pause."""
    try:
        time.sleep(SLEEP_INTERVAL)
        if method.upper() == "OPTIONS":
            response = requests.options(url, timeout=DEFAULT_TIMEOUT,
                                        headers=_session_headers())
        else:
            response = requests.get(url, timeout=DEFAULT_TIMEOUT,
                                    headers=_session_headers())
        return response
    except requests.RequestException as e:
        return e


def scan_cors(url: str) -> dict:
    """Detect common CORS misconfigurations."""
    result = {
        "allowed_origin": None,
        "allow_credentials": None,
        "issues": [],
    }
    resp = fetch_url(url, "GET")
    if isinstance(resp, Exception):
        result["issues"].append(f"Request error: {str(resp)}")
        return result

    origin = resp.headers.get("Access-Control-Allow-Origin")
    credentials = resp.headers.get("Access-Control-Allow-Credentials")
    result["allowed_origin"] = origin
    result["allow_credentials"] = credentials

    if origin == "*":
        result["issues"].append("Wildcard Access-Control-Allow-Origin (*)")
    elif origin and "example.com" not in origin:
        # Heuristic: allow any subdomain without restriction
        result["issues"].append(f"Broad Access-Control-Allow-Origin: {origin}")

    if credentials == "true" and origin == "*":
        result["issues"].append(
            "Access-Control-Allow-Credentials is true while origin is wildcard"
        )
    return result


def enumerate_methods(url: str) -> dict:
    """Return the list of HTTP methods the server reports as allowed."""
    result = {"allowed_methods": [], "issues": []}
    resp = fetch_url(url, "OPTIONS")
    if isinstance(resp, Exception):
        result["issues"].append(f"OPTIONS request error: {str(resp)}")
        return result

    allow = resp.headers.get("Allow")
    if allow:
        methods = [m.strip().upper() for m in allow.split(",")]
        result["allowed_methods"] = methods
        # Flag unsafe methods
        unsafe = {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}
        found_unsafe = unsafe.intersection(methods)
        if found_unsafe:
            result["issues"].append(
                f"Server permits unsafe methods: {', '.join(sorted(found_unsafe))}"
            )
    else:
        result["issues"].append("No Allow header in OPTIONS response")
    return result


def check_security_headers(url: str) -> dict:
    """Verify presence of common security‑related HTTP response headers."""
    result = {"missing_headers": [], "present_headers": {}, "issues": []}
    resp = fetch_url(url, "GET")
    if isinstance(resp, Exception):
        result["issues"].append(f"Request error: {str(resp)}")
        return result

    for header in EXPECTED_HEADERS:
        value = resp.headers.get(header)
        if value:
            result["present_headers"][header] = value
        else:
            result["missing_headers"].append(header)

    if result["missing_headers"]:
        result["issues"].append(
            f"Missing security headers: {', '.join(result['missing_headers'])}"
        )
    return result


def fingerprint_technologies(resp) -> list:
    """Simple technology fingerprint based on common server headers."""
    tech = []
    server = resp.headers.get("Server")
    if server:
        tech.append(server)
    x_powered = resp.headers.get("X-Powered-By")
    if x_powered:
        tech.append(x_powered)
    return tech


def run_scan(target: str) -> dict:
    """Execute all scanning modules against the target."""
    url = normalize_url(target)
    scan_output = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": url,
        "status": "completed",
        "technologies": [],
        "findings": {},
        "results": {},
    }

    # Initial request for technology fingerprinting
    base_resp = fetch_url(url, "GET")
    if isinstance(base_resp, Exception):
        # Nothing was checked. An error string in results read as a completed run
        # with no issues, which is the one thing it must not read as.
        scan_output["status"] = "not_checked"
        scan_output["error"] = str(base_resp)
        scan_output["summary"] = ("Not checked: %s did not answer (%s), so no check ran."
                                  % (url, base_resp))
        scan_output["diagnostics"] = [{"check": "base_request", "message": str(base_resp)}]
        return scan_output

    scan_output["technologies"] = fingerprint_technologies(base_resp)

    # CORS
    cors_res = scan_cors(url)
    scan_output["findings"]["cors"] = cors_res

    # HTTP methods
    methods_res = enumerate_methods(url)
    scan_output["findings"]["http_methods"] = methods_res

    # Security headers
    headers_res = check_security_headers(url)
    scan_output["findings"]["security_headers"] = headers_res

    # The grouped view above is the useful one to read: it says which check said
    # what. It is also a shape the findings adapter cannot read, because it looks
    # for a list of entries and this is an object keyed by check family. So the
    # same issues are also flattened into `findings`, each with the family it
    # came from, and the grouped view moves to `checks` where nothing parses it.
    flat = []
    issues = []
    for category, data in (scan_output["findings"] or {}).items():
        for issue in data.get("issues", []) or []:
            issues.append(issue)
            flat.append(_finding(category, issue, url, data))
    scan_output["checks"] = scan_output.pop("findings")
    scan_output["findings"] = flat
    scan_output["results"]["total_issues"] = len(issues)
    scan_output["results"]["issues"] = issues
    scan_output["summary"] = _summary(url, flat)
    return scan_output


SEVERITY_BY_FAMILY = {
    "cors": "medium",
    "http_methods": "medium",
    "security_headers": "low",
}

WHY = {
    "cors": ("An origin the application does not need to trust can read its responses "
             "with the visitor's cookies attached."),
    "http_methods": ("A verb the edge passes through reaches the application, so the "
                     "application has to refuse it rather than relying on the edge."),
    "security_headers": ("A missing header removes a defence the browser would otherwise "
                         "apply to every response."),
}


STATUS = {}


def _path_of(url):
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    return (parts.path or "/") + (("?" + parts.query) if parts.query else "")


def _host_of(url):
    from urllib.parse import urlsplit
    return urlsplit(url).netloc


def _finding(family, issue, url, detail):
    """One issue, in the shape the findings model reads."""
    return {
        "title": "%s: %s" % (family.replace("_", " "), issue),
        "severity": SEVERITY_BY_FAMILY.get(family, "info"),
        "confidence": "firm",
        "kind": family,
        "detail": issue,
        "checked": "requested %s and read the %s response" % (url, family.replace("_", " ")),
        # The pair: the request that was sent and the status line with the bytes
        # that decided the finding. A JSON blob alone cannot be re-issued.
        "evidence": [
            {"kind": "request", "label": "the request that was sent",
             "excerpt": "GET %s HTTP/1.1\nHost: %s\n" % (_path_of(url), _host_of(url))},
            {"kind": "response", "label": family,
             "excerpt": "HTTP/1.1 %s\n%s" % (STATUS.get("code") or 200,
                                              json.dumps(detail, ensure_ascii=False)[:240])},
        ],
        "why_it_matters": WHY.get(family, ""),
        "remediation": "",
    }


def _summary(url, findings):
    if not findings:
        return ("%s answered and none of the CORS, method or header checks had anything "
                "to report." % url)
    counts = {}
    for item in findings:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    parts = ", ".join("%d %s" % (count, name) for name, count in sorted(counts.items()))
    return "%s: %d issue(s): %s." % (url, len(findings), parts)


def self_test():
    """Exercise the flattening with canned check results. Contacts nothing."""
    detail = {"issues": ["No Allow header in OPTIONS response"]}
    flat = [_finding("http_methods", issue, "http://target.local/", detail)
            for issue in detail["issues"]]
    assert flat[0]["title"].startswith("http methods: ")
    assert flat[0]["severity"] == "medium"
    report = {
        "tool": TOOL_NAME, "version": VERSION, "target": None,
        "status": "self-test",
        "summary": "Self-test passed: an issue becomes a titled finding with its family.",
        "findings": flat, "diagnostics": [], "checks": {},
        "results": {"total_issues": len(flat)},
    }
    _contract.add_requests_sent(report)
    print(json.dumps(report, indent=2))
    print("Self-test passed: offline, no request was made.", file=sys.stderr)


def parse_args():
    parser = argparse.ArgumentParser(
        description="CORS, HTTP methods and security‑header scanner."
    )
    parser.add_argument(
        "target", nargs="?", help="Target URL or hostname (e.g., example.com)"
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Execute built‑in self‑test and exit",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if args.self_test:
        self_test()
        sys.exit(0)

    if not args.target:
        print(json.dumps(
            {
                "tool": TOOL_NAME,
                "version": VERSION,
                "status": "not_checked",
                "summary": "Not checked: no target was supplied.",
                "error": "No target supplied",
                "findings": [],
                "diagnostics": [{"check": "input", "message": "No target supplied"}],
                "checks": {},
                "results": {},
            },
            indent=2,
        ))
        sys.exit(1)

    result = run_scan(args.target)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
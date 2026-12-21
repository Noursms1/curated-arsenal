#!/usr/bin/env python3
"""
فحص رؤوس الأمان في استجابة HTTP.
"""

import sys
import json
import argparse
import requests
import os

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402
import _tls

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



def _path_of(url):
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    return (parts.path or "/") + (("?" + parts.query) if parts.query else "")


def _host_of(url):
    from urllib.parse import urlsplit
    return urlsplit(url).netloc


def _header_block(resp, names, width=240):
    """The headers this check reads, as the wire shows them."""
    lines = ["%s: %s" % (name, resp.headers.get(name)) for name in names
             if name in resp.headers]
    if not lines:
        lines = ["(none of the checked headers were present)"]
    return "\n".join(line[:width] for line in lines)


def main():
    parser = argparse.ArgumentParser(description="فحص رؤوس الأمان في استجابة HTTP.")
    parser.add_argument("url", nargs="?", help="عنوان URL المستهدف")
    parser.add_argument("--allow-insecure-tls", "-k", action="store_true",
                       help="do not verify the target's certificate (self-signed staging hosts)")
    args = parser.parse_args()

    if not args.url:
        # قراءة العنوان من stdin إذا لم يُعطى في سطر الأوامر
        url = sys.stdin.read().strip()
    else:
        url = args.url

    try:
        resp = requests.get(url, timeout=10, verify=_tls.verify(), headers=_session_headers())
    except Exception as e:
        # The check did not run. A bare {"error": ...} on a success exit read as
        # a completed scan with no missing headers.
        print(json.dumps({
            "tool": "HttpSecurityHeaders",
            "url": url,
            "status": "not_checked",
            "summary": "Not checked: %s did not answer (%s)." % (url, e),
            "error": str(e),
            "findings": [],
            "diagnostics": [{"check": "request", "message": str(e)}],
            "present_headers": {},
            "missing_headers": [],
        }, ensure_ascii=False))
        sys.exit(1)

    # A page that never loaded is not a page with missing headers. A 403 block
    # page, a 302 to sign-in and a 5xx all come back with headers that belong to
    # something other than the application, so seven "missing" findings would be
    # a confident claim about a page nobody saw. That is worse than no tool: a
    # report built on it has to be retracted.
    if resp.status_code >= 300:
        print(json.dumps({
            "tool": "HttpSecurityHeaders",
            "url": url,
            "status": "not_checked",
            "summary": ("Not checked: %s answered HTTP %d, so the headers belong to that "
                        "answer and not to the application." % (url, resp.status_code)),
            "findings": [],
            "diagnostics": [{"check": "request",
                             "message": "HTTP %d; a redirect or a refusal is not the page "
                                        "under test" % resp.status_code},
                            {"check": "tls", "message": "certificate verification is disabled "
                                                        "for this request"}],
            "present_headers": {},
            "missing_headers": [],
            "status_code": resp.status_code,
        }, ensure_ascii=False))
        sys.exit(1)

    security_headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Referrer-Policy",
        "Permissions-Policy",
    ]

    present = {h: resp.headers.get(h) for h in security_headers if h in resp.headers}
    missing = [h for h in security_headers if h not in resp.headers]

    # One finding per missing header, so a page with seven gaps does not report
    # zero findings because the gaps lived in a list nothing read.
    findings = [{
        "title": "%s is not set" % header,
        "severity": "low",
        "confidence": "firm",
        "kind": "missing_security_header",
        "detail": "the response carried no %s header" % header,
        "checked": "requested %s and read the response headers" % url,
        # The pair: the request that was sent, and the status line plus the
        # headers that decided the finding. A sentence about the headers cannot
        # be re-issued; a request line and a status line can.
        "evidence": [
            {"kind": "request", "label": "the request that was sent",
             "excerpt": "GET %s HTTP/1.1\nHost: %s\n" % (_path_of(url), _host_of(url))},
            {"kind": "response", "label": "the answer",
             "excerpt": "HTTP/1.1 %d\n%s" % (resp.status_code,
                                             _header_block(resp, security_headers))},
        ],
        "why_it_matters": ("A missing header removes a defence the browser would otherwise "
                           "apply to every response from this host."),
        "remediation": "Send %s on the responses that need it." % header,
    } for header in missing]

    output = {
        "tool": "HttpSecurityHeaders",
        "url": url,
        "status": "completed",
        "summary": ("%s: %d of %d security headers missing."
                    % (url, len(missing), len(security_headers))
                    if missing else
                    "%s: all %d security headers present." % (url, len(security_headers))),
        "findings": findings,
        "diagnostics": [],
        "present_headers": present,
        "missing_headers": missing,
        "status_code": resp.status_code,
    }
    _contract.add_requests_sent(output)
    print(json.dumps(output, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()

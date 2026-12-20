#!/usr/bin/env python3
"""
CATEGORY: Web Security
TECHNIQUES: CSRF Token Detection, Token Validation, SameSite Attribute Analysis, JSON Endpoint CSRF Assessment
CHAIN_CONTRIBUTIONS: Integrates HTML parsing, HTTP header inspection, and request crafting to provide multi‑vector CSRF evaluation.
"""

import argparse
import json
import sys
import time
import threading
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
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



# Global configuration
REQUEST_TIMEOUT = 10  # seconds
RATE_LIMIT_DELAY = 0.5  # seconds between requests
USER_AGENT = "AutonomousForge-CSRFTester/1.0"

def rate_limited_get(session, url, **kwargs):
    """Perform a GET request respecting rate limiting and timeout."""
    try:
        time.sleep(RATE_LIMIT_DELAY)
        resp = session.get(url, timeout=REQUEST_TIMEOUT,
                           headers={**_session_headers(), 'User-Agent': USER_AGENT}, **kwargs)
        resp.raise_for_status()
        return resp
    except Exception as e:
        return e

def rate_limited_post(session, url, data=None, json_data=None, **kwargs):
    """Perform a POST request respecting rate limiting and timeout."""
    try:
        time.sleep(RATE_LIMIT_DELAY)
        if json_data is not None:
            resp = session.post(url, json=json_data, timeout=REQUEST_TIMEOUT,
                                headers={**_session_headers(), 'User-Agent': USER_AGENT, 'Content-Type': 'application/json'},
                                **kwargs)
        else:
            resp = session.post(url, data=data, timeout=REQUEST_TIMEOUT,
                                headers={**_session_headers(), 'User-Agent': USER_AGENT},
                                **kwargs)
        # A 4xx is the answer this check is looking for: a server that refuses a
        # tokenless submission has protected the form. Raising here turned that
        # refusal into "could not be evaluated".
        return resp
    except Exception as e:
        return e

def detect_csrf_token(session, url):
    """Detect CSRF token presence in HTML forms or meta tags."""
    findings = []
    technologies = set()
    resp = rate_limited_get(session, url)
    if isinstance(resp, Exception):
        findings.append(f"Failed to fetch page: {resp}")
        return findings, list(technologies)

    soup = BeautifulSoup(resp.text, "html.parser")
    # Look for hidden inputs named like csrf
    token_fields = soup.find_all("input", {"type": "hidden"})
    for field in token_fields:
        name = field.get("name", "").lower()
        if "csrf" in name or "token" in name:
            token = field.get("value", "")
            if token:
                findings.append(f"Found CSRF token field '{name}' with value length {len(token)}")
                technologies.add("HTML Form")
    # Look for meta tags
    meta = soup.find("meta", {"name": "csrf-token"})
    if meta and meta.get("content"):
        findings.append("Found CSRF token in meta tag")
        technologies.add("Meta Tag")
    if not findings:
        findings.append("No CSRF token detected in HTML")
    return findings, list(technologies)

def _form_action(session, target):
    """Where the page's form submits, resolved against the page URL."""

    try:
        resp = rate_limited_get(session, target)
        soup = BeautifulSoup(resp.text, "html.parser")
        form = soup.find("form")
        if not form:
            return None
        action = (form.get("action") or "").strip()
        if not action:
            return target
        return urljoin(target, action)
    except Exception:
        return None


def _noise_floor(session, url, post, **kwargs):
    """Send the same request twice before comparing anything against it.

    A page that carries a per-response nonce answers two identical requests
    differently. Comparing a with-token request to a without-token one then finds
    a difference on every site, and "the server accepted the dummy token" becomes
    a verdict about page noise. If the baseline is not stable the comparison
    cannot be evaluated, and that is what the caller is told.
    """
    first = post(session, url, **kwargs)
    second = post(session, url, **kwargs)
    if isinstance(first, Exception) or isinstance(second, Exception):
        return None, "the request failed (%s)" % (first if isinstance(first, Exception) else second)
    if first.status_code != second.status_code or first.text != second.text:
        return None, ("two identical requests answered differently (HTTP %s vs HTTP %s), so a "
                      "difference cannot be attributed to the token" % (first.status_code, second.status_code))
    return first, None


def validate_token(session, url):
    """Validate whether the endpoint enforces CSRF token."""
    findings = []
    # The no-token request twice: the page's own noise decides whether the
    # comparison below can mean anything.
    resp_no_token, why = _noise_floor(session, url, rate_limited_post, data={"test": "value"})
    if resp_no_token is None:
        findings.append("Token validation could not be evaluated: %s" % why)
        return findings
    # Attempt POST with dummy token
    resp_dummy_token = rate_limited_post(session, url, data={"test": "value", "csrf_token": "dummy"})
    if isinstance(resp_dummy_token, Exception):
        findings.append("POST requests failed; cannot assess token validation")
        return findings

    # The comparison used to be "do the two answers differ?", which reads the
    # wrong way round: a server that refuses both a missing token and a wrong
    # token answers identically, and identical answers were reported as "no
    # protection". What matters is whether the request without a valid token was
    # accepted.
    no_token_ok = resp_no_token.status_code < 400
    dummy_ok = resp_dummy_token.status_code < 400
    if no_token_ok and dummy_ok:
        findings.append("Requests without a valid token were accepted – CSRF protection missing")
    elif no_token_ok and not dummy_ok:
        findings.append("A request with no token was accepted and one with a dummy token was "
                        "refused – the check is inconsistent")
    elif dummy_ok and not no_token_ok:
        findings.append("A dummy token was accepted – the token is present but not validated")
    return findings

def check_samesite(session, url):
    """Inspect Set-Cookie headers for SameSite attribute."""
    findings = []
    resp = rate_limited_get(session, url)
    if isinstance(resp, Exception):
        findings.append(f"Failed to fetch for SameSite analysis: {resp}")
        return findings

    cookies = resp.headers.get_all('Set-Cookie') if hasattr(resp.headers, 'get_all') else resp.headers.get('Set-Cookie')
    if not cookies:
        findings.append("No Set-Cookie header present")
        return findings

    if isinstance(cookies, str):
        cookies = [cookies]

    for cookie in cookies:
        if "samesite=" in cookie.lower():
            ss_value = cookie.lower().split("samesite=")[1].split(";")[0].strip()
            findings.append(f"Cookie includes SameSite={ss_value}")
        else:
            findings.append("Cookie missing SameSite attribute – potential CSRF risk")
    return findings

def json_endpoint_check(session, url):
    """Test JSON POST endpoint for CSRF protection."""
    findings = []
    # Same noise floor: identical requests twice, then the token comparison.
    resp_no_token, why = _noise_floor(session, url, rate_limited_post, json_data={"action": "test"})
    if resp_no_token is None:
        findings.append("CSRF on this JSON endpoint could not be evaluated: %s" % why)
        return findings
    # Try POSTing JSON with dummy token field
    resp_with_token = rate_limited_post(session, url, json_data={"action":"test", "csrf_token":"dummy"})
    if isinstance(resp_with_token, Exception):
        findings.append("JSON POST requests failed; cannot assess CSRF on JSON endpoint")
        return findings

    # Same correction as the form path: what matters is whether a request with
    # no valid token was accepted, not whether two answers look alike. A server
    # that refuses both answers identically, and identical answers used to be
    # reported as "does not differentiate".
    no_token_ok = resp_no_token.status_code < 400
    dummy_ok = resp_with_token.status_code < 400
    if no_token_ok and dummy_ok:
        findings.append("JSON requests without a valid token were accepted – CSRF protection missing")
    elif dummy_ok and not no_token_ok:
        findings.append("A dummy token was accepted on the JSON endpoint – the token is not validated")
    return findings

def run_assessment(target):
    session = requests.Session()
    session.headers.update({'User-Agent': USER_AGENT})
    overall_findings = []
    diagnostics = []
    technologies = set()

    # 1. Token detection
    token_findings, token_tech = detect_csrf_token(session, target)
    overall_findings.extend(token_findings)
    technologies.update(token_tech)

    # 2. Token validation, against the form's own action: posting to the page
    # URL compares two 404s on any site whose form submits elsewhere.
    post_target = _form_action(session, target) or target
    validation_findings = validate_token(session, post_target)
    overall_findings.extend(validation_findings)

    # 3. SameSite analysis
    samesite_findings = check_samesite(session, target)
    overall_findings.extend(samesite_findings)

    # 4. JSON endpoint assessment, against the same resolved action: posting JSON
    # at the page URL tests a page that was never a JSON endpoint, and every such
    # page accepts it, which reads as "does not differentiate".
    json_findings = json_endpoint_check(session, post_target)
    overall_findings.extend(json_findings)

    # The four checks return sentences. They used to go straight into findings as
    # bare strings, which the adapter drops, so a run that found four issues read
    # as no findings at all. Each one becomes a titled finding with the check it
    # came from, and the per-check lists stay in results.
    families = {
        "token_detection": (token_findings, "medium",
                            "A form that changes state carries no CSRF token, so another "
                            "site can submit it on the visitor's behalf."),
        "token_validation": (validation_findings, "medium",
                             "A token that is present but not checked gives the same "
                             "protection as no token at all."),
        "samesite_analysis": (samesite_findings, "low",
                              "Without SameSite the browser attaches the cookie to "
                              "cross-site requests."),
        "json_endpoint": (json_findings, "medium",
                          "A state-changing endpoint that does not differentiate token "
                          "presence is reachable cross-site."),
    }
    # A sentence is not a finding. "Found CSRF token field 'csrf_token'" is an
    # observation, and "could not be evaluated" is an absence of a result - both
    # used to be reported as issues, which is why a form with a token and a form
    # without one produced the same four findings.
    WEAKNESS = (
        "no csrf token detected", "missing samesite", "possible csrf",
        "does not differentiate", "no observable difference",
        "failed to fetch page", "post requests failed",
    )

    def _is_weakness(message):
        lowered = str(message).lower()
        return any(marker in lowered for marker in WEAKNESS)

    findings = []
    for family, (messages, severity, why) in families.items():
        for message in messages:
            if not _is_weakness(message):
                diagnostics.append({"check": family, "message": str(message)})
                continue
            findings.append({
                "title": "%s: %s" % (family.replace("_", " "), message),
                "severity": severity,
                "confidence": "tentative",
                "kind": family,
                "detail": message,
                "checked": "requested %s and read the %s response"
                           % (target, family.replace("_", " ")),
                "evidence": [{"kind": "response", "label": family, "excerpt": message}],
                "why_it_matters": why,
                "remediation": "",
            })
    result = {
        "tool": "ForgeCSRFTester",
        "version": "1.0.0",
        "target": target,
        "status": "completed",
        "summary": ("%s: %d issue(s) across %d check(s)." % (target, len(findings), len(families))
                    if findings else
                    "%s answered and none of the four CSRF checks had anything to report."
                    % target),
        "technologies": list(technologies),
        "findings": findings,
        "diagnostics": diagnostics,
        "results": {
            "token_detection": token_findings,
            "token_validation": validation_findings,
            "samesite_analysis": samesite_findings,
            "json_endpoint": json_findings
        }
    }
    return result

def self_test():
    """Simple self‑test using httpbin.org."""
    test_url = "https://httpbin.org/post"
    print("[*] Running self‑test against httpbin.org")
    result = run_assessment(test_url)
    print(json.dumps(result, indent=2))
    # Basic sanity checks
    assert isinstance(result, dict), "Result is not a dict"
    assert "tool" in result, "Missing tool key"
    assert result["target"] == test_url, "Target mismatch"
    print("[+] Self‑test completed successfully")

def main():
    parser = argparse.ArgumentParser(description="ForgeCSRFTester – Multi‑vector CSRF assessment tool")
    parser.add_argument("target", nargs="?", help="Target URL to assess")
    parser.add_argument("--self-test", action="store_true", help="Run built‑in self‑test suite")
    args = parser.parse_args()

    if args.self_test:
        try:
            self_test()
        except AssertionError as ae:
            print(f"[!] Self‑test assertion failed: {ae}", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"[!] Self‑test encountered an error: {e}", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)

    if not args.target:
        parser.error("the following arguments are required: target")
    # Validate URL
    parsed = urlparse(args.target)
    if not parsed.scheme:
        args.target = "http://" + args.target

    try:
        result = run_assessment(args.target)
        _contract.add_requests_sent(result)
        print(json.dumps(result, indent=2))
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        error_output = {
            "tool": "ForgeCSRFTester",
            "version": "1.0.0",
            "target": args.target,
            "status": "not_checked",
            "summary": "Not checked: %s could not be assessed (%s)." % (args.target, exc),
            "error": "Unexpected error: %s" % exc,
            "technologies": [],
            "findings": [],
            "diagnostics": [{"check": "assessment", "message": str(exc)}],
            "results": {}
        }
        print(json.dumps(error_output, indent=2), file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
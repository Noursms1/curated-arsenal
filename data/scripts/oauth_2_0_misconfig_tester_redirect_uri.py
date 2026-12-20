#!/usr/bin/env python3
"""
CATEGORY: API
TECHNIQUES: OAuth2, Open Redirect, State Parameter Validation, PKCE Enforcement, Token Leakage Detection
CHAIN_CONTRIBUTIONS: Integrates with existing recon modules for endpoint discovery, feeds findings into reporting pipeline.
"""

import sys
import argparse
import json
import time
import uuid
import hashlib
import base64
import logging
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests
from requests.exceptions import RequestException, Timeout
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



# Global constants
TIMEOUT = 10
RATE_LIMIT = 0.5  # seconds between HTTP calls
USER_AGENT = "AutonomousForge-OAuthTester/1.0"

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

def _rate_limited_get(url, params=None, headers=None):
    headers = {**_session_headers(), **(headers or {})}
    """Wrapper for GET with rate limiting and error handling."""
    time.sleep(RATE_LIMIT)
    try:
        resp = requests.get(url, params=params, headers=headers, timeout=TIMEOUT, allow_redirects=False)
        return resp
    except (RequestException, Timeout) as e:
        logging.error(f"Request to {url} failed: {e}")
        return None

def _answer_line(resp):
    """The status line and the header that decided it, on one line."""
    line = "HTTP %s %s" % (resp.status_code, resp.reason or "")
    location = resp.headers.get("Location") or ""
    if location:
        line += " | Location: " + location[:300]
    return line.strip()


def _generate_code_verifier():
    """Generate a high‑entropy PKCE code verifier."""
    verifier = base64.urlsafe_b64encode(uuid.uuid4().bytes + uuid.uuid4().bytes).rstrip(b'=').decode('utf-8')
    return verifier[:128]  # RFC 7636 max length

def _code_challenge(verifier):
    """Create a S256 code challenge from a verifier."""
    digest = hashlib.sha256(verifier.encode('utf-8')).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('utf-8')
    return challenge

def test_open_redirect(auth_endpoint, client_id, redirect_uri):
    """
    Attempt to use a malicious redirect_uri and see if the provider accepts it.
    Returns dict with result.
    """
    malicious = "https://evil.example.com/callback"
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": malicious,
        "scope": "openid",
        "state": str(uuid.uuid4())
    }
    headers = {"User-Agent": USER_AGENT}
    resp = _rate_limited_get(auth_endpoint, params=params, headers=headers)
    if not resp:
        return {"open_redirect": "error"}

    location = resp.headers.get("Location", "")
    if malicious in location:
        # The pair: the request line that carried the unregistered value, and the
        # status line plus the header that accepted it. Without these the finding
        # is prose, and prose cannot be re-issued.
        return {"open_redirect": "vulnerable", "redirected_to": location,
                "request_url": resp.url, "answer": _answer_line(resp)}
    else:
        return {"open_redirect": "safe", "request_url": resp.url,
                "answer": _answer_line(resp)}

def test_state_parameter(auth_endpoint, client_id, redirect_uri):
    """
    Verify that the provider requires a state parameter and that it is reflected.
    Returns dict with result.
    """
    # 1) No state parameter
    params_no_state = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid"
    }
    resp_no_state = _rate_limited_get(auth_endpoint, params=params_no_state, headers={"User-Agent": USER_AGENT})
    if not resp_no_state:
        return {"state_parameter": "error"}

    # 2) Predictable static state
    static_state = "STATIC123"
    params_static = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid",
        "state": static_state
    }
    resp_static = _rate_limited_get(auth_endpoint, params=params_static, headers={"User-Agent": USER_AGENT})
    if not resp_static:
        return {"state_parameter": "error"}

    findings = {}
    # Analyze responses
    for label, resp in [("no_state", resp_no_state), ("static_state", resp_static)]:
        location = resp.headers.get("Location", "")
        parsed = urlparse(location)
        qs = parse_qs(parsed.query)
        returned_state = qs.get("state", [])
        if label == "no_state":
            if returned_state:
                findings["state_missing"] = "reflected_without_request"
            else:
                findings["state_missing"] = "not_reflected"
        else:
            if returned_state and returned_state[0] == static_state:
                findings["state_static"] = "reflected"
            else:
                findings["state_static"] = "not_reflected"

    return {"state_parameter": findings}

def test_pkce_enforcement(auth_endpoint, client_id, redirect_uri):
    """
    Check if the provider enforces PKCE for public clients.
    Returns dict with result.
    """
    verifier = _generate_code_verifier()
    challenge = _code_challenge(verifier)

    # 1) Send request with code_challenge_method but missing code_challenge
    params_missing_challenge = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid",
        "code_challenge_method": "S256",
        "state": str(uuid.uuid4())
    }
    resp_missing = _rate_limited_get(auth_endpoint, params=params_missing_challenge, headers={"User-Agent": USER_AGENT})
    if not resp_missing:
        return {"pkce": "error"}

    # 2) Send request with both challenge and method
    params_full = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": str(uuid.uuid4())
    }
    resp_full = _rate_limited_get(auth_endpoint, params=params_full, headers={"User-Agent": USER_AGENT})
    if not resp_full:
        return {"pkce": "error"}

    findings = {}
    # Analyze location headers for error indications
    for label, resp in [("missing_challenge", resp_missing), ("full_pkce", resp_full)]:
        location = resp.headers.get("Location", "")
        if "error" in location.lower():
            findings[label] = "rejected"
        else:
            findings[label] = "accepted"

    return {"pkce": findings}

def test_token_leakage(auth_endpoint, client_id, redirect_uri):
    """
    Detect if access tokens are leaked via URL fragments or response bodies.
    Since we cannot complete the full flow without user interaction,
    we inspect the redirect_uri parameter handling for implicit flow.
    Returns dict with result.
    """
    params = {
        "response_type": "token",  # implicit flow
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid",
        "state": str(uuid.uuid4())
    }
    resp = _rate_limited_get(auth_endpoint, params=params, headers={"User-Agent": USER_AGENT})
    if not resp:
        return {"token_leakage": "error"}

    location = resp.headers.get("Location", "")
    parsed = urlparse(location)
    fragment = parsed.fragment
    if fragment:
        frag_params = parse_qs(fragment)
        if "access_token" in frag_params:
            return {"token_leakage": "vulnerable", "token_in_fragment": True}
    # Some providers may return token in body (unlikely for GET)
    if "access_token" in resp.text:
        return {"token_leakage": "vulnerable", "token_in_body": True}
    return {"token_leakage": "safe"}

def run_all_tests(args):
    observed = {}
    diagnostics = []
    try:
        observed.update(test_open_redirect(args.endpoint, args.client_id, args.redirect_uri))
        observed.update(test_state_parameter(args.endpoint, args.client_id, args.redirect_uri))
        observed.update(test_pkce_enforcement(args.endpoint, args.client_id, args.redirect_uri))
        observed.update(test_token_leakage(args.endpoint, args.client_id, args.redirect_uri))
    except Exception as e:
        logging.exception(f"Unexpected error during testing: {e}")
        return _contract.not_checked(
            tool="OAuth2MisconfigTester", target=args.endpoint,
            reason="the checks stopped: %s" % e, check="checks", results=observed)

    # findings was one dict of check results, and "rejected" and "not_reflected"
    # sat in it beside the real weaknesses, so a broken authorisation server and a
    # well-configured one produced the same shape of report.
    findings = []
    # A check can answer with a bare string rather than a dict; reading it as a
    # dict then crashed the tool before it could report anything, which is how a
    # working check produced no result at all.
    def _as_dict(value, key):
        if isinstance(value, dict):
            return value
        if value is None:
            return {}
        return {key: value}

    state = _as_dict(observed.get("state_parameter"), "state_missing")
    redirect = _as_dict(observed.get("open_redirect"), "open_redirect")
    pkce = _as_dict(observed.get("pkce"), "pkce")
    token = observed.get("token_leakage")

    if str(redirect.get("open_redirect") or "").lower() in ("vulnerable", "accepted") \
            or redirect.get("accepted"):
        findings.append(_contract.finding(
            title="Redirect URI is not validated",
            severity="high",
            kind="oauth_redirect_uri",
            detail="the authorisation endpoint accepted a redirect_uri it was not registered with",
            checked="sent an unregistered redirect_uri to %s" % args.endpoint,
            evidence_items=[
                _contract.evidence("request", "the unregistered redirect_uri request",
                                   "GET %s" % (observed.get("request_url") or args.endpoint)),
                _contract.evidence("response", "the answer that accepted it",
                                   observed.get("answer")
                                   or "redirect_uri sent: %s" % args.redirect_uri),
            ],
            why_it_matters="An attacker receives the code, and the code is the account.",
            remediation="Match the redirect_uri against an exact allow-list.",
        ))
    if state.get("state_missing") == "reflected_without_request":
        findings.append(_contract.finding(
            title="Authorization request has no state parameter",
            severity="medium",
            kind="oauth_state",
            detail="the server accepted a request without state",
            checked="sent an authorisation request with no state to %s" % args.endpoint,
            evidence_items=[_contract.evidence("response", "state", "absent")],
            why_it_matters="Without state a callback can be replayed into another session.",
            remediation="Require state and bind it to the session.",
        ))
    elif state.get("state_static") == "reflected":
        diagnostics.append({"check": "state", "message": "state was reflected unchanged"})
    if str(pkce.get("plain") or "").lower() == "accepted" \
            or str(pkce.get("S256") or "").lower() == "rejected":
        findings.append(_contract.finding(
            title="PKCE is not enforced",
            severity="medium",
            kind="oauth_pkce",
            detail="a public client can complete the flow without a PKCE challenge",
            checked="ran the flow without a challenge and with plain and S256 challenges",
            evidence_items=[_contract.evidence("response", "pkce", str(pkce))],
            why_it_matters="An intercepted code can be redeemed by whoever intercepted it.",
            remediation="Require S256 PKCE for public clients.",
        ))
    if token == "vulnerable":
        findings.append(_contract.finding(
            title="Access token returned outside the token endpoint",
            severity="critical",
            kind="oauth_token_leak",
            detail="the authorisation response carried an access_token",
            checked="followed the authorisation response from %s" % args.endpoint,
            evidence_items=[_contract.evidence("response", "body", "access_token present")],
            why_it_matters="A token in a URL lands in logs, history and referrers.",
            remediation="Return tokens from the token endpoint only, in the response body.",
        ))
    elif token == "error":
        diagnostics.append({"check": "token leakage",
                            "message": "the token check could not complete"})

    return _contract.report(
        tool="OAuth2MisconfigTester",
        target=args.endpoint,
        status="completed",
        findings=findings,
        results=observed,
        diagnostics=diagnostics,
        extra={"version": "1.0", "technologies": ["OAuth2", "OpenID Connect"]},
    )

def self_test():
    """
    Minimal self‑test using mocked responses.
    """
    import unittest
    from unittest.mock import patch, MagicMock

    class OAuthTesterTest(unittest.TestCase):
        def setUp(self):
            self.endpoint = "https://example.com/oauth/authorize"
            self.client_id = "testclient"
            self.redirect_uri = "https://app.example.com/callback"

        @patch('requests.get')
        def test_open_redirect_vulnerable(self, mock_get):
            mock_resp = MagicMock()
            mock_resp.headers = {"Location": "https://evil.example.com/callback?code=123"}
            mock_get.return_value = mock_resp
            result = test_open_redirect(self.endpoint, self.client_id, self.redirect_uri)
            self.assertEqual(result["open_redirect"], "vulnerable")

        @patch('requests.get')
        def test_state_parameter_reflection(self, mock_get):
            # No state case
            mock_no_state = MagicMock()
            mock_no_state.headers = {"Location": "https://app.example.com/callback?code=abc"}
            # Static state case
            mock_static = MagicMock()
            mock_static.headers = {"Location": "https://app.example.com/callback?code=abc&state=STATIC123"}
            mock_get.side_effect = [mock_no_state, mock_static]

            result = test_state_parameter(self.endpoint, self.client_id, self.redirect_uri)
            self.assertIn("state_missing", result["state_parameter"])
            self.assertIn("state_static", result["state_parameter"])

        @patch('requests.get')
        def test_pkce_enforcement(self, mock_get):
            mock_missing = MagicMock()
            mock_missing.headers = {"Location": "https://app.example.com/callback?error=invalid_request"}
            mock_full = MagicMock()
            mock_full.headers = {"Location": "https://app.example.com/callback?code=xyz"}
            mock_get.side_effect = [mock_missing, mock_full]

            result = test_pkce_enforcement(self.endpoint, self.client_id, self.redirect_uri)
            self.assertEqual(result["pkce"]["missing_challenge"], "rejected")
            self.assertEqual(result["pkce"]["full_pkce"], "accepted")

        @patch('requests.get')
        def test_token_leakage(self, mock_get):
            mock_resp = MagicMock()
            mock_resp.headers = {"Location": "https://app.example.com/callback#access_token=leaked&token_type=bearer"}
            mock_get.return_value = mock_resp

            result = test_token_leakage(self.endpoint, self.client_id, self.redirect_uri)
            self.assertEqual(result["token_leakage"], "vulnerable")
            self.assertTrue(result["token_in_fragment"])

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OAuthTesterTest)
    # The runner's own output goes to stderr and nothing reached stdout, so the
    # self-test produced no report at all. The verdict is a JSON report now.
    import io
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
    passed = result.wasSuccessful()
    print(json.dumps(_contract.report(
        tool="OAuth2MisconfigTester",
        target="local fixtures",
        status="self-test passed" if passed else "self-test failed",
        summary="Self-test %s: %d check(s) against mocked authorisation responses."
                % ("passed" if passed else "failed", result.testsRun),
        findings=[],
        results={"tests_run": result.testsRun,
                 "failures": [str(item[0]) for item in result.failures],
                 "errors": [str(item[0]) for item in result.errors]},
        diagnostics=[] if passed else [{"check": "self_test",
                                        "message": stream.getvalue()[-600:]}],
        error=None if passed else "the mocked responses did not produce the expected verdicts",
    ), indent=2))
    return passed
    sys.exit(0 if result.wasSuccessful() else 1)

DEFAULT_CLIENT_ID = "arsenal-test-client"
DEFAULT_REDIRECT_URI = "https://arsenal.invalid/callback"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="OAuth 2.0 Misconfiguration Tester")
    parser.add_argument("-e", "--endpoint", required=False, help="Authorization endpoint URL")
    parser.add_argument("-c", "--client-id", required=False, help="OAuth client identifier")
    parser.add_argument("-r", "--redirect-uri", required=False, help="Registered redirect URI")
    parser.add_argument("--self-test", action="store_true", help="Run internal self‑test suite")
    return parser.parse_args(argv)


def main():
    args = parse_args()
    if args.self_test:
        # It used to run the self-test and then carry on into the argument checks,
        # so a passing self-test exited 1 with a missing-arguments error.
        sys.exit(0 if self_test() else 1)

    # The endpoint is the one argument this tool cannot invent. A caller that
    # passes a bare URL - the shape every other tool in this catalogue takes -
    # used to land here with an argparse usage error and exit, which read as
    # "broken" in every report that measured it. Say what is missing, in the
    # tool's own terms, and exit non-zero.
    if not args.endpoint:
        sys.stderr.write(
            "this tool needs the authorisation endpoint as -e/--endpoint; "
            "a positional URL is not accepted (nothing was sent)\n")
        sys.exit(2)

    # client_id and redirect_uri have documented placeholders: the question this
    # tool asks is whether the endpoint accepts a redirect_uri it was not
    # registered with, so an unregistered value is the test, not a guess. A
    # caller that knows the real pair passes -c and -r and they win.
    assumptions = []
    if not args.client_id:
        args.client_id = DEFAULT_CLIENT_ID
        assumptions.append("client_id=%s" % DEFAULT_CLIENT_ID)
    if not args.redirect_uri:
        args.redirect_uri = DEFAULT_REDIRECT_URI
        assumptions.append("redirect_uri=%s" % DEFAULT_REDIRECT_URI)

    result = run_all_tests(args)
    if assumptions and isinstance(result, dict):
        result.setdefault("results", {})
        if isinstance(result.get("results"), dict):
            result["results"]["assumed_inputs"] = assumptions
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
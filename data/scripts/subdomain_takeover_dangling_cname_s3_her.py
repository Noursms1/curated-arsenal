#!/usr/bin/env python3
"""
CATEGORY: Recon / Subdomain Takeover Detection
TECHNIQUES: DNS enumeration, CNAME analysis, HTTP fingerprinting
CHAIN_CONTRIBUTIONS: Integrates DNS resolution (dnspython), HTTP probing (requests), and JSON reporting.
"""

import argparse
import json
import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.resolver

# A control needs the same code pointed at a nameserver we own. Without this the
# tool could only be tested against real DNS, which means it could not be tested
# at all: a dangling CNAME is not something a stranger's zone hands you.
_DNS_SERVER = os.environ.get("ARSENAL_DNS_SERVER", "").strip()
if _DNS_SERVER:
    _host, _, _port = _DNS_SERVER.partition(":")
    _resolver = dns.resolver.Resolver(configure=False)
    _resolver.nameservers = [_host]
    if _port:
        _resolver.port = int(_port)
    dns.resolver.default_resolver = _resolver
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

# Global constants
TIMEOUT = 10
RATE_LIMIT = 0.5  # seconds
MAX_WORKERS = 10

# Known service fingerprint signatures for unclaimed resources
UNCLAIMED_SIGNATURES = {
    "s3.amazonaws.com": "NoSuchBucket",
    "amazonaws.com": "NoSuchBucket",
    "herokuapp.com": "No such app",
    "github.io": "There isn’t a GitHub Pages site here.",
    "azurewebsites.net": "The resource you are looking for has been removed",
    "cloudfront.net": "The specified bucket does not exist",
}


def rate_limited():
    """Enforce a simple rate limit between external calls."""
    time.sleep(RATE_LIMIT)


def resolve_cname(domain):
    """Resolve CNAME for a given domain. Returns the target or None."""
    try:
        rate_limited()
        answers = dns.resolver.resolve(domain, "CNAME", lifetime=TIMEOUT)
        for rdata in answers:
            return str(rdata.target).rstrip(".")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
        return None
    except Exception:
        return None


def http_probe(url):
    """Fetch URL and return response text (truncated) and status code."""
    try:
        rate_limited()
        resp = requests.get(url, timeout=TIMEOUT, verify=True, headers={"User-Agent": "Mozilla/5.0"})
        text = resp.text[:500]  # limit size for fingerprinting
        return resp.status_code, text
    except requests.RequestException:
        return None, None


def is_unclaimed(service, status_code, body):
    """Determine if the response matches an unclaimed service signature.

    Only the service's own signature counts. The old version also matched any
    body containing "not found" or "error 404", which is what an ordinary 404 on
    a live site looks like - so it reported takeovers that were not there.
    """
    if status_code is None or body is None:
        return False
    signature = UNCLAIMED_SIGNATURES.get((service or "").lower())
    if not signature:
        return False
    return signature.lower() in body.lower()


def detect_takeover(domain):
    """
    Detect potential subdomain takeover for a single domain.
    Returns dict with detection details.
    """
    result = {
        "domain": domain,
        "cname": None,
        "service": None,
        "status_code": None,
        "unclaimed": False,
        "evidence": None,
    }

    cname = resolve_cname(domain)
    if not cname:
        return result
    result["cname"] = cname

    # Identify known service by suffix matching
    service = None
    for suffix in UNCLAIMED_SIGNATURES.keys():
        if cname.lower().endswith(suffix):
            service = suffix
            break
    if not service:
        return result
    result["service"] = service

    # Build probing URL
    probe_url = f"http://{domain}"
    status, body = http_probe(probe_url)
    result["status_code"] = status
    result["evidence"] = body[:200] if body else None

    if is_unclaimed(service, status, body):
        result["unclaimed"] = True

    return result


def enumerate_subdomains(base_domain, wordlist=None):
    """
    Simple subdomain enumeration using a provided wordlist.
    Returns a set of candidate subdomains.
    """
    if wordlist is None:
        # Minimal built‑in wordlist
        wordlist = ["www", "mail", "dev", "test", "api", "staging", "beta", "admin"]
    candidates = set()
    for prefix in wordlist:
        sub = f"{prefix}.{base_domain}"
        # A candidate is a name that exists. An A record proves that, and so
        # does a CNAME - which is the case this tool exists for: a name whose
        # only record points somewhere else. Filtering on A alone discarded
        # exactly the names worth looking at.
        for record_type in ("A", "CNAME"):
            try:
                rate_limited()
                dns.resolver.resolve(sub, record_type, lifetime=TIMEOUT)
                candidates.add(sub)
                break
            except Exception:
                continue
    return candidates


def run_scan(target, wordlist=None):
    """
    Orchestrates full scan:
    1. Enumerate subdomains.
    2. Resolve CNAMEs.
    3. Detect dangling CNAME takeovers.
    Returns standardized JSON dict.
    """
    findings = []
    checked = []
    diagnostics = []
    subdomains = enumerate_subdomains(target, wordlist)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_to_sub = {executor.submit(detect_takeover, sub): sub for sub in subdomains}
        for future in as_completed(future_to_sub):
            sub = future_to_sub[future]
            try:
                res = future.result()
            except Exception as exc:
                diagnostics.append({"check": "probe", "message": "%s: %s" % (sub, exc)})
                continue
            checked.append(res)
            if not res["unclaimed"]:
                continue
            # The verdict was a dict in a list plus an integer count in findings,
            # so a dangling CNAME read as "3" with nothing behind it.
            findings.append(_contract.finding(
                title="Dangling CNAME to %s on %s" % (res["service"], res["domain"]),
                severity="high",
                kind="subdomain_takeover",
                detail="the CNAME points at %s and the answer is the service's "
                       "unclaimed-resource page" % res["cname"],
                checked="resolved %s and fetched http://%s" % (res["domain"], res["domain"]),
                evidence_items=[
                    _contract.evidence("dns", "CNAME", res["cname"]),
                    _contract.evidence("response", "HTTP %s" % res["status_code"],
                                       res.get("evidence") or ""),
                ],
                why_it_matters="Anyone can register the name at the service and serve "
                               "content on your subdomain, under your certificate.",
                remediation="Remove the CNAME, or claim the name at the provider.",
            ))

    if not subdomains:
        diagnostics.append({"check": "enumeration",
                            "message": "none of the candidate names under %s resolved"
                                       % target})
    output = _contract.report(
        tool="TakeoverDetect",
        target=target,
        status="completed" if subdomains else "not_checked",
        summary=("%s: %d subdomain(s) resolved, %d with a dangling CNAME, %d check(s) "
                 "could not run." % (target, len(subdomains), len(findings), len(diagnostics))
                 if subdomains else
                 "Not checked: no candidate subdomain under %s resolved." % target),
        findings=findings,
        results=checked,
        diagnostics=diagnostics,
        error=None if subdomains else "no candidate subdomain resolved",
        extra={"version": "1.0.0",
               "technologies": sorted(set(r["service"] for r in checked if r["service"]))},
    )
    return output


def self_test():
    """Offline: two fixtures, one dangling CNAME and one live 404.

    The old test scanned example.com over the network and asserted nothing, so it
    could not fail. This one drives the same detection path with the DNS and HTTP
    answers fixed, and checks that a plain 404 is not called a takeover.
    """
    global resolve_cname, http_probe
    real_resolve, real_probe = resolve_cname, http_probe
    fixtures = {
        "dangling.example.test": (
            "bucket.s3.amazonaws.com",
            (404, "<Error><Code>NoSuchBucket</Code></Error>")),
        "live.example.test": ("app.herokuapp.com", (404, "<html>Page not found</html>")),
    }
    try:
        resolve_cname = lambda domain: fixtures.get(domain, (None, None))[0]
        http_probe = lambda url: fixtures.get(
            url.replace("http://", ""), (None, (None, None)))[1]
        dangling = detect_takeover("dangling.example.test")
        live = detect_takeover("live.example.test")
    finally:
        resolve_cname, http_probe = real_resolve, real_probe

    passed = dangling["unclaimed"] and not live["unclaimed"]
    report = _contract.report(
        tool="TakeoverDetect",
        target="local fixtures",
        status="self-test passed" if passed else "self-test failed",
        summary="Self-test %s: a dangling bucket CNAME is reported and a live 404 is not."
                % ("passed" if passed else "failed"),
        findings=[],
        results={"dangling": dangling, "live": live},
        diagnostics=[] if passed else [{"check": "self_test",
                                        "message": "detection did not match the fixtures"}],
        error=None if passed else "detection did not match the fixtures",
    )
    print(json.dumps(report, indent=2))
    return passed


def main():
    parser = argparse.ArgumentParser(description="Detect dangling CNAME subdomain takeover vulnerabilities.")
    parser.add_argument("target", nargs="?", help="Base domain to scan (e.g., example.com)")
    parser.add_argument("--wordlist", help="Path to custom subdomain wordlist")
    parser.add_argument("--self-test", action="store_true", help="Run internal self‑test and exit")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(0 if self_test() else 1)

    if not args.target:
        _contract.emit(_contract.not_checked(
            tool="TakeoverDetect", target=None, reason="no target domain was given",
            check="input"))

    wordlist = None
    if args.wordlist:
        try:
            with open(args.wordlist, "r", encoding="utf-8") as f:
                wordlist = [line.strip() for line in f if line.strip()]
        except Exception as e:
            _contract.emit(_contract.not_checked(
                tool="TakeoverDetect", target=args.target,
                reason="the wordlist %s could not be read (%s)" % (args.wordlist, e),
                check="input"))

    result = run_scan(args.target, wordlist)
    _contract.emit(result)


if __name__ == "__main__":
    main()
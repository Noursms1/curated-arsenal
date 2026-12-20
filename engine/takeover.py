"""Subdomain takeover, checked on the hosts we were given rather than hosts we invent.

The doubt here is DNS, not HTTP, so the proof is a resolver whose answers a test
can replace: every lookup goes through `dns.resolver.resolve` and every page read
through `requests.get`, both injectable, and `tests/test_takeover.py` swaps them
for answers we chose. The check must fire on a dangling CNAME into a claimable
service and stay silent on a name that is not one.

What the check is allowed to say, and what it is not:

- observed: the CNAME target, whether that target resolves, the HTTP status and
  the page text that matched a fingerprint. These are answers a server gave.
- unproven, and deliberately so: that the name can be claimed. Claiming it is
  registering a service against someone else's infrastructure. A finding is a
  live liability the moment it is real, so the run reports the DNS answer and
  the fingerprint and stops. Nothing is claimed, nothing is registered.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional

try:  # the resolver is a real dependency in the app, a stub in tests
    import dns.exception
    import dns.resolver
except Exception:  # pragma: no cover - only when dnspython is absent
    dns = None  # type: ignore

try:
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore

# Services whose abandoned hostnames are claimable, and the suffix that says so.
# Kept to suffixes that are unambiguous: a suffix here means the name points into
# that provider's namespace, not that the name is free.
CLAIMABLE_SUFFIXES: Dict[str, str] = {
    "s3.amazonaws.com": "AWS S3 bucket",
    "s3-website-us-east-1.amazonaws.com": "AWS S3 website",
    "s3-website.eu-west-1.amazonaws.com": "AWS S3 website",
    "cloudfront.net": "AWS CloudFront",
    "azurewebsites.net": "Azure Web App",
    "cloudapp.azure.com": "Azure Cloud App",
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "netlify.app": "Netlify",
    "pages.dev": "Cloudflare Pages",
    "web.app": "Firebase Hosting",
    "firebaseapp.com": "Firebase Hosting",
    "ghost.io": "Ghost",
    "readme.io": "ReadMe",
    "surge.sh": "Surge",
    "bitbucket.io": "Bitbucket",
    "trafficmanager.net": "Azure Traffic Manager",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "googlehosted.com": "Google Sites (ghs)",
}

# Suffixes that name infrastructure rather than a resource someone could claim:
# a CDN or load balancer owns the name, so a CNAME into one is not a takeover
# candidate. Kept separate from CLAIMABLE_SUFFIXES on purpose - a suffix in this
# map makes the check say clean *with a reason*, which is different from saying
# nothing. Checked after the claimable map, so s3.amazonaws.com stays claimable
# even though amazonaws.com appears here.
INFRASTRUCTURE_SUFFIXES: Dict[str, str] = {
    "edgekey.net": "Akamai edge",
    "edgesuite.net": "Akamai edge",
    "edgekey-staging.net": "Akamai edge (staging)",
    "akamaiedge.net": "Akamai edge",
    "akamai.net": "Akamai",
    "akamaitechnologies.com": "Akamai",
    "cloudflare.net": "Cloudflare",
    "cloudflare.com": "Cloudflare",
    "fastly.net": "Fastly",
    "fastlylb.net": "Fastly",
    "elb.amazonaws.com": "AWS load balancer",
    "amazonaws.com": "AWS infrastructure",
    "azureedge.net": "Azure CDN",
    "trafficmanager.net": "Azure Traffic Manager",
    "incapdns.net": "Imperva",
    "stackpathdns.com": "StackPath",
    "cdn77.org": "CDN77",
    "llnwd.net": "Limelight",
    "hwcdn.net": "Highwinds",
    "googleusercontent.com": "Google infrastructure",
    "azurefd.net": "Azure Front Door",
    "trafficmanager.net.azurefd.net": "Azure Front Door",
    # GitLab's own pages service is listed as "Not vulnerable" by the public
    # reference this table is checked against (EdOverflow/can-i-take-over-xyz,
    # fingerprints.json, read 2026-12-20), so a CNAME into it is not a takeover
    # question. Webflow is listed there as an "Edge case" with a fingerprint
    # ("The page you are looking for doesn't exist or has been moved.") that
    # matches too many ordinary 404 pages to be a signal, so it is deliberately
    # left unclassified rather than guessed at.
    "gitlab.io": "GitLab Pages (reference: not vulnerable)",
}

# Page text a provider serves for a name it no longer has. A match alone is not a
# takeover: it has to sit behind a dangling CNAME, which is why both are recorded.
FINGERPRINTS: Dict[str, str] = {
    "There isn't a GitHub Pages site here": "GitHub Pages",
    "There isn’t a GitHub Pages site here": "GitHub Pages",
    "NoSuchBucket": "AWS S3",
    "The specified bucket does not exist": "AWS S3",
    "No such app": "Heroku",
    "nothing is here yet": "Netlify",
    "Not Found - Request ID": "Azure",
    "This site is no longer available": "Surge",
    "Sorry, this shop is currently unavailable": "Shopify",
    "project not found": "Firebase Hosting",
}


def _resolver() -> Any:
    return dns.resolver if dns is not None else None


def _get() -> Optional[Callable[..., Any]]:
    return requests.get if requests is not None else None


def resolve_cname(host: str, resolver: Any = None) -> Dict[str, Any]:
    """The CNAME targets for a host, as the resolver answered them."""
    resolver = resolver if resolver is not None else _resolver()
    if resolver is None:
        return {"cnames": [], "answered": False, "error": "no resolver available"}
    try:
        answers = resolver.resolve(host, "CNAME")
        targets = [rdata.target.to_text().rstrip(".").lower() for rdata in answers]
        return {"cnames": sorted(set(targets)), "answered": True, "error": None}
    except Exception as exc:  # NoAnswer, NXDOMAIN, Timeout, anything DNS
        return {"cnames": [], "answered": False, "error": type(exc).__name__}


def target_resolves(target: str, resolver: Any = None) -> Dict[str, Any]:
    """Whether the CNAME target still has an address of its own."""
    resolver = resolver if resolver is not None else _resolver()
    if resolver is None:
        return {"resolves": None, "error": "no resolver available"}
    try:
        resolver.resolve(target, "A")
        return {"resolves": True, "error": None}
    except Exception as exc:
        return {"resolves": False, "error": type(exc).__name__}


def _family(host: str) -> str:
    """The last two labels - enough to tell a name's own domain from a vendor's."""
    labels = [label for label in (host or "").lower().rstrip(".").split(".") if label]
    return ".".join(labels[-2:]) if len(labels) >= 2 else ""


def infrastructure_for(target: str) -> Optional[str]:
    target = (target or "").lower().rstrip(".")
    for suffix, label in INFRASTRUCTURE_SUFFIXES.items():
        if target == suffix or target.endswith("." + suffix):
            return label
    return None


def service_for(target: str) -> Optional[str]:
    target = (target or "").lower().rstrip(".")
    for suffix, service in CLAIMABLE_SUFFIXES.items():
        if target == suffix or target.endswith("." + suffix):
            return service
    return None


def fingerprint_of(body: str) -> Optional[str]:
    for needle, service in FINGERPRINTS.items():
        if needle.lower() in (body or "").lower():
            return service
    return None


def read_page(url: str, get: Optional[Callable[..., Any]] = None,
              headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    get = get if get is not None else _get()
    if get is None:
        return {"status": None, "body": "", "error": "no http client available"}
    try:
        resp = get(url, timeout=10, allow_redirects=True,
                   headers=dict(headers or {}), verify=True)
        return {"status": resp.status_code, "body": (resp.text or "")[:4000], "error": None}
    except Exception as exc:
        return {"status": None, "body": "", "error": type(exc).__name__}


def check_host(host: str, *, resolver: Any = None,
               get: Optional[Callable[..., Any]] = None,
               headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """One host. Returns what was observed and refuses the claim it cannot make."""
    record: Dict[str, Any] = {
        "host": host,
        "class": "subdomain_takeover",
        "cnames": [],
        "dns_answered": False,
        "service": None,
        "target_resolves": None,
        "http_status": None,
        "fingerprint": None,
        "verdict": "clean",
        "claim": "observed",
        "note": None,
        "not_claimed": "that the name can be claimed - claiming it would register a "
                       "service against someone else's infrastructure",
    }
    dns_answer = resolve_cname(host, resolver=resolver)
    record["cnames"] = dns_answer["cnames"]
    record["dns_answered"] = dns_answer["answered"]
    if not dns_answer["answered"]:
        # No CNAME is not a finding, and it is not a clean pass either: the name
        # may be an A record, which this check does not judge.
        record["verdict"] = "no_cname"
        record["note"] = "resolver said %s" % (dns_answer["error"] or "nothing")
        return record
    services = {target: service_for(target) for target in record["cnames"]}
    known = {target: service for target, service in services.items() if service}
    if not known:
        # A CNAME into a CDN or load balancer, or back into the host's own domain,
        # is not a takeover question: the name is not the thing that could be
        # claimed. Said with its reason, so a clean verdict is never silence.
        for target in record["cnames"]:
            label = infrastructure_for(target)
            if label:
                record["verdict"] = "clean"
                record["note"] = "CNAME points at %s, which owns the name rather than a claimable resource" % label
                return record
            if _family(target) and _family(target) == _family(host):
                record["verdict"] = "clean"
                record["note"] = "CNAME stays inside the host's own domain (%s)" % target
                return record
        record["verdict"] = "unproven"
        record["claim"] = "unproven"
        record["note"] = "CNAME leaves the host but points at no service this check knows"
        return record
    target, service = sorted(known.items())[0]
    record["service"] = service
    alive = target_resolves(target, resolver=resolver)
    record["target_resolves"] = alive["resolves"]
    page = read_page("https://" + host, get=get, headers=headers)
    record["http_status"] = page["status"]
    record["fingerprint"] = fingerprint_of(page["body"])
    if alive["resolves"] is False and (record["fingerprint"] or page["status"] in (404, None)):
        record["verdict"] = "candidate"
        record["note"] = ("CNAME points at %s (%s), which no longer resolves, and the "
                          "host answers %s" % (target, service, page["status"]))
    elif record["fingerprint"]:
        record["verdict"] = "candidate"
        record["note"] = ("CNAME points at %s (%s) and the page carries that provider's "
                          "missing-site text" % (target, service))
    else:
        record["verdict"] = "clean"
        record["note"] = "CNAME points at %s (%s), which still resolves" % (target, service)
    return record


def check_hosts(hosts: Iterable[str], *, resolver: Any = None,
                get: Optional[Callable[..., Any]] = None,
                headers: Optional[Dict[str, str]] = None,
                limit: Optional[int] = None) -> Dict[str, Any]:
    """Check hosts in order, stopping at the cap. One record per host checked."""
    picked: List[str] = []
    for host in hosts:
        if limit is not None and len(picked) >= limit:
            break
        if host and host not in picked:
            picked.append(host)
    records = [check_host(host, resolver=resolver, get=get, headers=headers)
               for host in picked]
    counts: Dict[str, int] = {}
    for record in records:
        counts[record["verdict"]] = counts.get(record["verdict"], 0) + 1
    return {
        "class": "subdomain_takeover",
        "checked": len(records),
        "counts": counts,
        "candidates": [r for r in records if r["verdict"] == "candidate"],
        "records": records,
        "resolver_proof": "tests/test_takeover.py swaps dns.resolver.resolve",
    }

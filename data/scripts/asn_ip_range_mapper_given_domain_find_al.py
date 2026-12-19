#!/usr/bin/env python3
"""
CATEGORY: Recon
TECHNIQUES: DNS resolution, ASN lookup via public API, IP grouping, reverse DNS
CHAIN_CONTRIBUTIONS: Domain → IPs → ASN/Org mapping → Infrastructure summary
"""

import argparse
import json
import sys
import time
import logging
import socket
from collections import defaultdict

import requests
import dns.resolver
import ipaddress

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

# Configuration
REQUEST_TIMEOUT = 10  # seconds
RATE_DELAY = 0.5      # seconds between external requests
USER_AGENT = "asn-mapper/1.0 (+https://github.com/yourorg/asn-mapper)"

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger("asn_mapper")

def rate_limited_request(method, url, **kwargs):
    """Perform HTTP request respecting rate limit."""
    try:
        response = requests.request(method, url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT}, **kwargs)
        time.sleep(RATE_DELAY)
        response.raise_for_status()
        return response
    except Exception as e:
        logger.error(f"Request to {url} failed: {e}")
        return None

def resolve_domain(domain):
    """Resolve A records for a domain, return set of IPv4 strings."""
    ips = set()
    try:
        answers = dns.resolver.resolve(domain, "A", lifetime=REQUEST_TIMEOUT)
        for rdata in answers:
            ips.add(rdata.to_text())
        time.sleep(RATE_DELAY)
    except Exception as e:
        logger.error(f"DNS resolution failed for {domain}: {e}")
    return ips

def reverse_dns(ip):
    """Perform reverse DNS lookup, return hostname or None."""
    try:
        result = socket.gethostbyaddr(ip)
        time.sleep(RATE_DELAY)
        return result[0]
    except Exception:
        return None

def _from_iptoasn(ip):
    resp = rate_limited_request("GET", f"https://api.iptoasn.com/v1/as/ip/{ip}")
    if not resp:
        return None
    data = resp.json()
    if data.get("as_number") is None:
        return None
    return {
        "ip": ip,
        "asn": data.get("as_number"),
        "org": data.get("as_description"),
        "network": data.get("as_prefix"),
        "source": "api.iptoasn.com",
    }


def _from_bgpview(ip):
    """Second source: one API refusing is not the same as no ASN existing."""
    resp = rate_limited_request("GET", f"https://api.bgpview.io/ip/{ip}")
    if not resp:
        return None
    data = (resp.json() or {}).get("data") or {}
    prefixes = data.get("prefixes") or []
    if not prefixes:
        return None
    first = prefixes[0]
    asn = first.get("asn") or {}
    if asn.get("asn") is None:
        return None
    return {
        "ip": ip,
        "asn": asn.get("asn"),
        "org": asn.get("description") or asn.get("name"),
        "network": first.get("prefix"),
        "source": "api.bgpview.io",
    }


def _from_ipinfo(ip):
    resp = rate_limited_request("GET", f"https://ipinfo.io/{ip}/json")
    if not resp:
        return None
    data = resp.json() or {}
    org = str(data.get("org") or "").strip()
    if not org.upper().startswith("AS"):
        return None
    parts = org.split(None, 1)
    return {
        "ip": ip,
        "asn": parts[0][2:],
        "org": parts[1] if len(parts) > 1 else None,
        "network": None,
        "source": "ipinfo.io",
    }


def get_asn_info(ip):
    """
    ASN information for one address, from the first source that answers.

    iptoasn started answering 403 for this deployment, and one refused API was
    being reported as "no ASN". Two more sources are tried, and the record says
    which one answered.
    """
    for source in (_from_iptoasn, _from_bgpview, _from_ipinfo):
        try:
            record = source(ip)
        except Exception as e:
            logger.error(f"{source.__name__} failed for {ip}: {e}")
            continue
        if record:
            return record
    logger.error(f"No ASN source answered for {ip}")
    return None

def group_by_asn(asn_records):
    """Group ASN records by ASN number."""
    groups = defaultdict(list)
    for rec in asn_records:
        if rec:
            groups[rec["asn"]].append(rec)
    return groups

def build_output(domain, asn_groups):
    """Construct standardized JSON output.

    An ASN is a recon fact, not a vulnerability, so it is a finding at info
    severity with a title the adapter can read. The first version emitted the
    facts as bare dicts with no title, and every one of them was dropped.
    """
    findings = []
    results = {}
    for asn, records in asn_groups.items():
        org_names = {r["org"] for r in records if r["org"]}
        networks = {r["network"] for r in records if r["network"]}
        ips = {r["ip"] for r in records}
        sources = sorted({r["source"] for r in records if r.get("source")})
        org = ", ".join(sorted(org_names)) or "an unnamed holder"
        findings.append({
            "title": "AS%s is %s" % (asn, org),
            "severity": "info",
            "confidence": "firm",
            "kind": "asn_holder",
            "detail": "%s; networks %s" % (org, ", ".join(sorted(networks)) or "not stated"),
            "checked": ("resolved %s and asked %s for the ASN behind each address"
                        % (domain, ", ".join(sources) or "no source")),
            "evidence": [{"kind": "response", "label": "source: %s" % (", ".join(sources) or "?"),
                          "excerpt": "AS%s %s %s"
                                     % (asn, org, ", ".join(sorted(networks)))}],
            "why_it_matters": ("The address ranges a program owns are what a CIDR scope entry "
                               "actually covers, and a shared provider prefix is not the "
                               "program's own network."),
            "remediation": "",
            "asn": asn,
            "organizations": list(org_names),
            "networks": list(networks),
            "ip_count": len(ips),
        })
        results[asn] = {
            "organization": list(org_names),
            "networks": list(networks),
            "ips": list(ips)
        }
    output = {
        "tool": "asn_mapper",
        "version": "1.1",
        "target": domain,
        "status": "completed" if findings else "not_checked",
        "summary": _summary(domain, findings, len(asn_groups)),
        "technologies": ["dns", "asn_api", "reverse_dns"],
        "findings": findings,
        "diagnostics": [],
        "results": results
    }
    return output


def _summary(domain, findings, groups):
    if not findings:
        return "No ASN could be attributed to %s." % domain
    holders = sorted({f["organizations"][0] if f["organizations"] else "unnamed"
                      for f in findings})
    return ("%d address range(s) for %s across %d ASN(s): %s."
            % (len(findings), domain, groups, ", ".join(holders)))

def process_domain(domain):
    """Full pipeline: resolve → ASN lookup → grouping → output."""
    ips = resolve_domain(domain)
    if not ips:
        # DNS did not answer, so nothing was asked about any address. That is a
        # diagnostic with a sentence, not an empty findings list.
        return {
            "tool": "asn_mapper",
            "version": "1.1",
            "target": domain,
            "status": "not_checked",
            "summary": "Not checked: %s did not resolve, so no address was looked up." % domain,
            "error": "%s did not resolve to an A record" % domain,
            "technologies": ["dns"],
            "findings": [],
            "diagnostics": [{"check": "dns",
                             "message": "no A record for %s" % domain}],
            "results": {}
        }
    asn_records = []
    for ip in ips:
        rec = get_asn_info(ip)
        if rec:
            rec["reverse_dns"] = reverse_dns(ip)
        asn_records.append(rec)
    groups = group_by_asn(asn_records)
    output = build_output(domain, groups)
    answered = sorted({r["source"] for r in asn_records if r and r.get("source")})
    if answered:
        output["asn_source"] = answered
    elif ips:
        # DNS worked, so the addresses are known and the ASN lookup is what did
        # not run. That is not "no ASN", and it is not a clean result either.
        # The sentence used to sit in `findings` as a bare string, which the
        # adapter dropped, and it matched no failure marker, so it was not a
        # diagnostic either: the run read as a clean empty result.
        message = ("Resolved %d address(es) but no ASN source answered for them "
                   "(api.iptoasn.com, api.bgpview.io, ipinfo.io)." % len(ips))
        output["status"] = "not_checked"
        output["error"] = message
        output["summary"] = "Not checked: %s" % message
        output["findings"] = []
        output["diagnostics"] = [{"check": "asn_lookup", "message": message}]
        output["results"] = {"ips": sorted(ips)}
    return output

def self_test():
    """Exercise the report shapes without resolving or asking anything.

    The first version ran the whole pipeline against example.com, which is a
    public name: a documented-hermetic verification was resolving it.
    """
    empty = build_output("example.invalid", {})
    assert empty["status"] == "not_checked" and empty["findings"] == []

    groups = {"15169": [{"asn": "15169", "org": "Google LLC",
                         "network": "8.8.8.0/24", "ip": "8.8.8.8",
                         "source": "api.bgpview.io"}]}
    filled = build_output("example.invalid", groups)
    assert filled["findings"] and filled["findings"][0]["title"].startswith("AS15169")
    assert filled["findings"][0]["severity"] == "info"

    report = {
        "tool": "asn_mapper", "version": "1.1", "target": None,
        "status": "self-test",
        "summary": "Self-test passed: an empty map is not_checked and a filled one "
                   "carries a titled finding.",
        "technologies": ["dns", "asn_api", "reverse_dns"],
        "findings": [], "diagnostics": [], "results": {},
    }
    _contract.add_requests_sent(report)
    print(json.dumps(report, indent=2))
    logger.info("Self-test passed: offline, nothing was resolved.")

def main():
    parser = argparse.ArgumentParser(description="ASN/IP range mapper for a given domain.")
    parser.add_argument("domain", nargs="?", help="Target domain to map.")
    parser.add_argument("--self-test", action="store_true", help="Run internal self‑test.")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if not args.domain:
        parser.error("Domain argument is required unless --self-test is used.")
    output = process_domain(args.domain)
    _contract.add_requests_sent(output)
    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    main()
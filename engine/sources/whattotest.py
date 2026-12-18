# -*- coding: utf-8 -*-
"""Which registered tools can say anything useful about this target, and why.

The catalogue has 150 entries and a scanner that hands them all to any host.
Most of them cannot say anything about an edge-fronted target: a port scan of
a Cloudflare address reports on Cloudflare's edge, and a WAF that answers every
payload with a 403 has not shown that the application is safe.

This module reads the recon result and the program's asset types and names, for
each tool worth running, what it can actually establish; and for each tool that
cannot, why not. It never grants permission and it never runs anything: the
run gate still decides.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

STEP = "what_to_test"

# Capability -> the tool ids that provide it, most preferred first. The first
# one present in the registry and not deprecated wins, so a merge or a rename
# in the catalogue does not silently empty this map. Each list starts with the
# canonical id as the catalogue has it today and keeps the retired ids behind
# it, because the catalogue is being consolidated and a deleted id must not
# leave a capability with nothing to offer.
CAPABILITIES: Dict[str, Dict[str, Any]] = {
    "subdomains": {
        "ids": ("subenum1", "subdomain_enumeration", "subdomain_enumeration_v2", "subdomain_enumeration_v70"),
        "why": "the program's wildcard scope is only as big as the hosts you know about",
        "can_say": "hosts under the apex that a certificate or an archive named",
        "limit": "it lists names; it does not prove any of them is alive",
    },
    "dns": {
        "ids": ("dns_records_enumerator_a_aaaa_mx_txt_ns", "dns_records", "dns_records_v3", "dns_resolver"),
        "why": "which network each host sits in, and which provider runs its zone",
        "can_say": "A, AAAA, CNAME, MX, TXT and NS records, so an origin and a mail provider are visible",
        "limit": "a record is a pointer, not a service: it says where to look next",
    },
    "certificate_transparency": {
        "ids": ("crtsh", "certificate_transparency", "certificate_transparency_v11"),
        "why": "every certificate ever issued for the apex names a host, including retired ones",
        "can_say": "hostnames from public certificate logs",
        "limit": "crt.sh refuses a cloud egress intermittently; the recon chain reports that instead of an empty list",
    },
    "archive": {
        "ids": ("subdomain_archive_fetcher", "wayback_urls", "wayback_machine_url_extractor_js_files_f"),
        "why": "archived URLs keep paths and parameters that the live site no longer links to",
        "can_say": "historical paths and hosts under the apex",
        "limit": "an archived path may be gone; it is a lead, not a live route",
    },
    "asn": {
        "ids": ("asn_ip_range_mapper_given_domain_find_al",),
        "why": "the address ranges a program owns, which is what a CIDR scope entry actually covers",
        "can_say": "ASN, prefix and holder for each resolved address",
        "limit": "a shared CDN prefix is not the program's own network",
    },
    "headers": {
        "ids": ("http_security_header_scanner",),
        "why": "the response headers are the edge's and the application's, and they are readable through it",
        "can_say": "missing or misconfigured security headers on the responses that came back",
        "limit": "a header the edge rewrites is the edge's policy, not the origin's",
    },
    "cookies": {
        "ids": ("cookie_security_analyzer",),
        "why": "cookie flags are set by the application and survive the edge",
        "can_say": "Secure, HttpOnly and SameSite on the cookies the site actually sets",
        "limit": "it only sees the cookies an unauthenticated request receives",
    },
    "tls": {
        "ids": ("tls_ssl_analyzer_cert_chain_cipher_suite", "tls_analysis"),
        "why": "the certificate and cipher set on the endpoint the program lists",
        "can_say": "certificate chain, issuer and protocol versions the edge offers",
        "limit": "the certificate terminates at the edge; it is the edge's configuration, not the origin's",
    },
    "methods": {
        "ids": ("http_methods_tester",),
        "why": "which verbs the edge passes through to the application",
        "can_say": "the methods a response allows, and whether an unsafe verb reaches the app",
        "limit": "a method the edge rejects tells you about the edge, not the app",
    },
    "takeover": {
        "ids": ("subdomain_takeover_dangling_cname_s3_her", "subdomain_takeover", "subdomain_takeover_v0", "subdomain_takeover_v78"),
        "why": "a dangling CNAME is a DNS fact, so an edge in front of the site does not hide it",
        "can_say": "hosts whose CNAME points at a provider that no longer claims them",
        "limit": "it needs the host list from the subdomain step to have anything to check",
    },
    "xss": {
        "ids": ("xss_reflected", "xss_stored"),
        "why": "reflected input is handled by the application, behind the edge",
        "can_say": "whether a parameter is reflected unescaped in the response body",
        "limit": "a WAF may answer the payload itself, and then the result says nothing about the app",
    },
    "sqli": {
        "ids": ("sql_injection_error_based_time_based_boo", "sqli", "sqli_v343"),
        "why": "the application parses the parameter, not the edge",
        "can_say": "error-based or time-based evidence that a parameter reaches a query",
        "limit": "blocked payloads prove nothing; the recon says when a WAF is in front",
    },
    "ssrf": {
        "ids": ("ssrf_v7", "ssrf"),
        "why": "a URL parameter the app fetches is app logic",
        "can_say": "whether a parameter causes the server to make a request you can observe",
        "limit": "an edge that blocks the payload gives no signal either way",
    },
    "redirect": {
        "ids": ("open_redirect_advanced_30_bypass_payload", "open_redirect", "open_redirect_checker", "open_redirect_v1"),
        "why": "a redirect target is chosen by the application",
        "can_say": "parameters that put an attacker-chosen host in a Location header",
        "limit": "a redirect the edge issues is not the application's bug",
    },
    "bypass_403": {
        "ids": ("bypass_403",),
        "why": "a 403 from the edge and a 403 from the app are worth telling apart",
        "can_say": "whether a path is refused by the edge or by the application behind it",
        "limit": "it needs a path worth asking about, which the endpoint step may provide",
    },
    "graphql": {
        "ids": ("gql_assessor", "graphql_introspection_v92", "graphql_security_scanner_introspection_f"),
        "why": "an introspection query is answered by the application",
        "can_say": "whether the schema is exposed and what it contains",
        "limit": "the endpoint has to exist; a path in a bundle is a candidate, not a route",
    },
    "rest_api": {
        "ids": ("rest_api_fuzzer_endpoint_discovery_metho",),
        "why": "the endpoint step names candidate paths the API fuzzer can start from",
        "can_say": "which candidate paths answer, and with what methods",
        "limit": "it confirms paths, not vulnerabilities",
    },
    "cloud_assets": {
        "ids": ("cloud_assets_v66", "s3_buckets_v84", "azure_blob_v100", "cloud_assets", "s3_buckets", "azure_blob"),
        "why": "storage buckets are named after the domain and are reached directly, not through the edge",
        "can_say": "buckets derived from the domain name and whether they are public",
        "limit": "a guessed bucket name that does not exist is not a finding",
    },
}

# Why a tool cannot say anything useful about an edge-fronted host. Matched on
# the tool id, so a version suffix still lands in the right bucket.
CANNOT = (
    (
        ("port_scanner", "tcp_port_scanner", "tcp_connect_scanner", "ipv6_range_port_scanner"),
        "a port scan of this target reaches the CDN's edge address, so every open port it "
        "reports is the CDN's, and every closed one says nothing about the origin",
    ),
    (
        ("snmp_community_tester",),
        "SNMP is a UDP service on the origin; the edge does not forward it",
    ),
    (
        ("dns_axfr_tester",),
        "a zone transfer needs a nameserver that allows it, and this target's nameservers "
        "are the DNS provider's, not the program's",
    ),
    (
        ("cidr_subnet_calculator",),
        "it is a calculator, not a check: it produces no observation about the target",
    ),
    (
        ("cloud_metadata",),
        "metadata endpoints are only reachable from inside an instance, through an SSRF; "
        "pointing it at a public host checks nothing",
    ),
)

# Tools that need their own input, not a host.
NEEDS_INPUT = {
    "Build": "it reads an APK, IPA or source tree, so it needs the artefact supplied",
    "Malware": "it reads a file (PE, macro, YARA rule), so it needs the artefact supplied",
    "Blockchain": "it reads a contract address or a wallet, not a host",
}

# Capabilities that stay worth running whatever the edge looks like.
EDGE_PROOF = ("subdomains", "dns", "certificate_transparency", "archive", "asn", "takeover", "cloud_assets")


def _index(tools: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {str(tool.get("id")): tool for tool in tools or [] if tool.get("id")}


def _pick(by_id: Dict[str, Dict[str, Any]], ids: Iterable[str]) -> Optional[Dict[str, Any]]:
    for tool_id in ids:
        tool = by_id.get(tool_id)
        if tool is not None and not tool.get("deprecated"):
            return tool
    return None


def plan(
    report: Dict[str, Any],
    tools: Sequence[Dict[str, Any]],
    asset_types: Iterable[Any] = (),
) -> Dict[str, Any]:
    """The tools worth running, and the ones that cannot speak to this target."""
    by_id = _index(tools)
    edge = report.get("edge") or {}
    edge_only = bool(edge.get("edge_only"))
    providers = list(edge.get("cdns") or [])
    steps = report.get("steps") or {}
    notes: List[str] = []
    run: List[Dict[str, Any]] = []
    skip: List[Dict[str, Any]] = []
    used: set = set()

    waf = bool(edge.get("waf"))
    for name, spec in CAPABILITIES.items():
        tool = _pick(by_id, spec["ids"])
        if tool is None:
            continue
        used.add(tool["id"])
        entry = {
            "tool_id": tool["id"],
            "name": tool.get("name") or tool["id"],
            "capability": name,
            "why": spec["why"],
            "what_it_can_say": spec["can_say"],
            "limitation": spec["limit"],
        }
        if name in EDGE_PROOF:
            entry["unaffected_by_edge"] = True
        elif edge_only:
            entry["unaffected_by_edge"] = False
        run.append(entry)

    for tool in tools or []:
        tool_id = str(tool.get("id") or "")
        if not tool_id or tool_id in used or tool.get("deprecated"):
            continue
        matched = False
        for needles, why in CANNOT:
            if any(needle in tool_id for needle in needles):
                matched = True
                if edge_only:
                    skip.append({"tool_id": tool_id, "name": tool.get("name"), "why_not": why})
                break
        if matched:
            continue
        category = str(tool.get("category") or "")
        if category in NEEDS_INPUT:
            skip.append(
                {
                    "tool_id": tool_id,
                    "name": tool.get("name"),
                    "why_not": NEEDS_INPUT[category],
                }
            )

    if edge_only:
        named = ", ".join(providers) if providers else "a content delivery network"
        notes.append(
            "This target is edge-only: it resolves into %s, so a check that reaches the "
            "address reaches that provider's edge. A port scan, a TLS finding or a header "
            "finding describes the edge; it says nothing about the origin behind it."
            % named
        )
        notes.append(
            "The tools that still speak to the target are the ones reading DNS, "
            "certificates, archives and storage buckets, plus the application-level checks "
            "that go through the edge to the app."
        )
    if waf:
        notes.append(
            "A WAF answered during recon. Its refusals are not evidence: a blocked payload "
            "means the request never reached the application, and a check that reports "
            "'no issue' after being blocked has established nothing."
        )
    subdomains = steps.get("subdomains") or {}
    if subdomains.get("state") not in (None, "answered"):
        notes.append(
            "Subdomain discovery did not complete (%s), so anything that depends on the host "
            "list has a smaller input than it should." % (subdomains.get("sentence") or subdomains.get("state"))
        )
    endpoints = steps.get("endpoints") or {}
    api_candidates = [e for e in endpoints.get("endpoints") or [] if e.get("kind") == "api_endpoint"]
    if api_candidates:
        notes.append(
            "%d API-shaped path(s) came out of the site's own files; they are candidates to "
            "request, and the API tools above are the ones to point at them." % len(api_candidates)
        )
    versions = [
        item for item in (steps.get("fingerprint") or {}).get("technologies") or [] if item.get("version")
    ]
    if versions:
        notes.append(
            "%d disclosed version(s) are recorded with the header or file that stated them. A "
            "version is a lead for a known-issue check, not a finding by itself."
            % len(versions)
        )
    return {
        "run": run,
        "skip": skip,
        "notes": notes,
        "edge_only": edge_only,
        "providers": providers,
    }

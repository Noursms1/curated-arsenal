# -*- coding: utf-8 -*-
"""Which registered tools can say anything useful about this target, and why.

The catalogue has 73 canonical tools and a scanner that hands them all to any
host. Most of them cannot say anything about an edge-fronted target: a port scan
of a Cloudflare address reports on Cloudflare's edge, and a WAF that answers
every payload with a 403 has not shown that the application is safe.

Two rules this module keeps, because a map that quietly drops tools is worse
than no map:

    Every canonical tool is named, in one of two buckets. It is either offered
    with what it can establish, or it is refused with the reason it cannot take
    this target. Nothing is in neither bucket: plan() falls back to naming an
    unmapped tool rather than dropping it, and a test fails if that fallback is
    ever needed.

    A capability is not one tool. Where several tools serve the same job, the
    first is offered with the capability's reason and each further one carries
    what it adds, so a second tool for a job does not vanish because the first
    one won.

Nothing here grants permission and nothing here runs a tool: the run gate still
decides.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

STEP = "what_to_test"

# Why a tool is offered. The first tool of each capability carries why /
# can_say / limit; every further tool carries `adds`, which is what it does that
# the first one does not.
#
# `ids` is (tool_id, adds) pairs, canonical id first and retired ids behind it,
# so a consolidation in the catalogue does not empty a capability. A tool id
# that is not in the registry is simply not offered.
CAPABILITIES: Dict[str, Dict[str, Any]] = {
    "subdomains": {
        "ids": (("subenum1", None), ("subdomain_finder_via_certificate_transpa", "it is a second enumeration path through certificate transparency, which still answers when crt.sh will not"), ("subdomain_enumeration", None), ("subdomain_enumeration_v2", None)),
        "why": "the program's wildcard scope is only as big as the hosts you know about",
        "can_say": "hosts under the apex that a certificate or an archive named",
        "limit": "it lists names; it does not prove any of them is alive",
    },
    "dns": {
        "ids": (("dns_records_enumerator_a_aaaa_mx_txt_ns", None), ("dns_records", None), ("dns_records_v3", None)),
        "why": "which network each host sits in, and which provider runs its zone",
        "can_say": "A, AAAA, CNAME, MX, TXT and NS records, with wildcard detection",
        "limit": "a record is a pointer, not a service: it says where to look next",
    },
    "certificate_transparency": {
        "ids": (("crtsh", None), ("certificate_transparency", None), ("certificate_transparency_v11", None)),
        "why": "every certificate ever issued for the apex names a host, including retired ones",
        "can_say": "hostnames from public certificate logs",
        "limit": "crt.sh refuses a cloud egress intermittently; the recon chain reports that instead of an empty list",
    },
    "archive": {
        "ids": (("subdomain_archive_fetcher", None), ("wayback_machine_url_extractor_js_files_f", "it picks the JavaScript files out of the archived URLs and scans their parameters, which a host list alone cannot"), ("wayback_urls", None)),
        "why": "archived URLs keep paths and parameters that the live site no longer links to",
        "can_say": "historical paths and hosts under the apex",
        "limit": "an archived path may be gone; it is a lead, not a live route",
    },
    "asn": {
        "ids": (("asn_ip_range_mapper_given_domain_find_al", None),),
        "why": "the address ranges a program owns, which is what a CIDR scope entry actually covers",
        "can_say": "ASN, prefix and holder for each resolved address",
        "limit": "a shared CDN prefix is not the program's own network",
    },
    "headers": {
        "ids": (("http_security_header_scanner", None),),
        "why": "the response headers are the edge's and the application's, and they are readable through it",
        "can_say": "missing or misconfigured security headers on the responses that came back",
        "limit": "a header the edge rewrites is the edge's policy, not the origin's",
    },
    "cookies": {
        "ids": (("cookie_security_analyzer", None),),
        "why": "cookie flags are set by the application and survive the edge",
        "can_say": "Secure, HttpOnly and SameSite on the cookies the site actually sets",
        "limit": "it only sees the cookies an unauthenticated request receives",
    },
    "tls": {
        "ids": (("tls_ssl_analyzer_cert_chain_cipher_suite", None), ("tls_analysis", None)),
        "why": "the certificate and cipher set on the endpoint the program lists",
        "can_say": "certificate chain, issuer, protocol versions and HSTS",
        "limit": "the certificate terminates at the edge; it is the edge's configuration, not the origin's",
    },
    "methods": {
        "ids": (("http_methods_tester", None),),
        "why": "which verbs the edge passes through to the application",
        "can_say": "the methods a response allows, and whether an unsafe verb reaches the app",
        "limit": "a method the edge rejects tells you about the edge, not the app",
    },
    "cors": {
        "ids": (("websecscanner", None),),
        "why": "CORS is decided by the application's response headers, which come through the edge",
        "can_say": "which origins a response allows, plus the methods and headers it advertises",
        "limit": "a permissive origin on an edge-cached response is still the application's policy",
    },
    "wordpress": {
        "ids": (("wprecon", None),),
        "why": "a WordPress site exposes its paths and versions through the edge",
        "can_say": "WordPress paths, plugins, themes and version disclosure",
        "limit": "it is only meaningful if the site runs WordPress; an empty result is not a clean site",
    },
    "domain_sweep": {
        "ids": (("advanced_domain_scanner_v2", None), ("advanced_scanner", "it adds WordPress path probing and CORS checks to the same sweep")),
        "why": "one pass over headers, TLS and technology, which the edge still answers for",
        "can_say": "a combined view of headers, TLS and technology in one run",
        "limit": "its port findings describe the edge address, not the origin behind it",
    },
    "takeover": {
        "ids": (("subdomain_takeover_dangling_cname_s3_her", None), ("subdomain_takeover", None), ("subdomain_takeover_v0", None), ("subdomain_takeover_v78", None)),
        "why": "a dangling CNAME is a DNS fact, so an edge in front of the site does not hide it",
        "can_say": "hosts whose CNAME points at a provider that no longer claims them",
        "limit": "it needs the host list from the subdomain step to have anything to check",
    },
    "xss": {
        "ids": (("xss_reflected", None), ("xss_stored", "it submits to a form and checks the stored copy, which is the persistent case the reflected test cannot see")),
        "why": "reflected input is handled by the application, behind the edge",
        "can_say": "whether a parameter is reflected unescaped in the response body",
        "limit": "a WAF may answer the payload itself, and then the result says nothing about the app",
    },
    "sqli": {
        "ids": (("sql_injection_error_based_time_based_boo", None), ("sqli", None), ("sqli_v343", None)),
        "why": "the application parses the parameter, not the edge",
        "can_say": "error-based or time-based evidence that a parameter reaches a query",
        "limit": "blocked payloads prove nothing; the recon says when a WAF is in front",
    },
    "ssrf": {
        "ids": (("ssrf_v7", None), ("cloud_metadata_ssrf_tester_aws_gcp_azure", "it aims the payloads at the AWS, GCP and Azure metadata endpoints specifically, rather than at internal addresses in general"), ("ssrf", None)),
        "why": "a URL parameter the app fetches is app logic",
        "can_say": "whether a parameter causes the server to make a request you can observe",
        "limit": "an edge that blocks the payload gives no signal either way",
    },
    "redirect": {
        "ids": (("open_redirect_advanced_30_bypass_payload", None), ("open_redirect", None), ("open_redirect_checker", None), ("open_redirect_v1", None)),
        "why": "a redirect target is chosen by the application",
        "can_say": "parameters that put an attacker-chosen host in a Location header, across 30 bypass payloads",
        "limit": "a redirect the edge issues is not the application's bug",
    },
    "bypass_403": {
        "ids": (("bypass_403", None),),
        "why": "a 403 from the edge and a 403 from the app are worth telling apart",
        "can_say": "whether a path is refused by the edge or by the application behind it",
        "limit": "it needs a path worth asking about, which the endpoint step may provide",
    },
    "graphql": {
        "ids": (("gql_assessor", None), ("graphql_security_scanner_introspection_f", "it adds batch queries and mutation enumeration to the introspection check"), ("graphql_introspection_v92", None)),
        "why": "an introspection query is answered by the application",
        "can_say": "whether the schema is exposed and what it contains",
        "limit": "the endpoint has to exist; a path in a bundle is a candidate, not a route",
    },
    "rest_api": {
        "ids": (("rest_api_fuzzer_endpoint_discovery_metho", None),),
        "why": "the endpoint step names candidate paths the API fuzzer can start from",
        "can_say": "which candidate paths answer, and with what methods",
        "limit": "it confirms paths, not vulnerabilities",
    },
    "csrf": {
        "ids": (("csrf_tester_token_presence_token_validat", None), ("csrf", None)),
        "why": "a CSRF token is issued and checked by the application, which the edge passes through",
        "can_say": "whether a form carries a token and whether the server rejects a request without it",
        "limit": "it reports token presence and one validation attempt; it does not prove a full CSRF flow",
    },
    "idor": {
        "ids": (("idor_test", None), ("idor_test_v82", None)),
        "why": "object identifiers are the application's own, and walking them is an application check",
        "can_say": "object ids that return another user's data",
        "limit": "it needs an id it can walk, and an unauthenticated walk may simply be refused",
    },
    "oauth": {
        "ids": (("oauth_2_0_misconfig_tester_redirect_uri", None), ("oauth_misconfig", None), ("oauth_misconfig_v112", None)),
        "why": "redirect_uri matching is application logic in the authorisation flow",
        "can_say": "whether a flow accepts a redirect_uri it should refuse",
        "limit": "it needs a flow it can reach; a login the program does not list is out of scope",
    },
    "jwt": {
        "ids": (("jwt_tester", None),),
        "why": "a token the site issues can be analysed, and a JWKS endpoint names how it is signed",
        "can_say": "weak signing, algorithm confusion, and what the JWKS endpoint publishes",
        "limit": "it needs a token from the target or a JWKS endpoint to discover; with neither it has nothing to analyse",
    },
    "secrets": {
        "ids": (("hardcoded_keys", None),),
        "why": "a key committed into a served file is readable through the edge",
        "can_say": "hardcoded key patterns in a URL, a file or a directory",
        "limit": "a match is a candidate: a key-shaped string is not a working credential until it is used",
    },
    "bundle_hygiene": {
        "ids": (("weak_crypto_detector_md5_sha1_des_usage", None),),
        "why": "the JavaScript the site serves is readable through the edge, and it names its own primitives",
        "can_say": "MD5, SHA-1, DES and hardcoded keys inside a JavaScript bundle",
        "limit": "it needs a bundle URL, which the endpoint step already lists",
    },
    "cloud_assets": {
        "ids": (("cloud_assets_v66", None), ("s3_buckets_v84", "it audits the bucket's own settings through boto3, where the finder only says the name exists"), ("azure_blob_v100", "it reads an Azure container's access level, which the finder does not cover"), ("cloud_assets", None), ("s3_buckets", None), ("azure_blob", None)),
        "why": "storage buckets are named after the domain and are reached directly, not through the edge",
        "can_say": "buckets derived from the domain name and whether they are public",
        "limit": "a guessed bucket name that does not exist is not a finding",
    },
    "ipv6_http": {
        "ids": (("ipv6_http_scanner", None), ("ipv6_http_range_scanner", "it sweeps a whole IPv6 range for hosts that answer HTTP, where the scanner takes one address")),
        "why": "an IPv6 address reaches the host directly, and an edge in front of the A record does not cover the AAAA",
        "can_say": "which addresses in an IPv6 range answer HTTP",
        "limit": "it needs an IPv6 address or range the program lists",
    },
    "ip_context": {
        "ids": (("ip_geolocation_lookup", None),),
        "why": "an IP target is an address, and its owner and location are public",
        "can_say": "the geolocation and network a public address belongs to",
        "limit": "it says nothing about a service, only about the address",
    },
    "ports": {
        "ids": (("port_scanner_v41_final", None), ("tcp_connect_scanner", "it connects a port list to one host and reports the banner it gets back"), ("snmp_community_tester", "it tries SNMP community strings, which no HTTP check can reach"), ("ipv6_range_port_scanner", "it sweeps one port across an IPv6 range rather than one host")),
        "why": "an open port on the host itself is the host's, and a banner names what is listening",
        "can_say": "open TCP ports and the service banners behind them",
        "limit": "on an edge-fronted target every port it reports belongs to the provider",
        "edge_blind": True,
        "cannot_reason": "a port scan of this target reaches the CDN's edge address, so every open port it "
        "reports is the CDN's and every closed one says nothing about the origin",
        # SNMP is refused for a different reason, and saying "edge address" about
        # a UDP service on the origin would be the wrong fact.
        "refusals": {
            "snmp_community_tester": "SNMP is a UDP service on the origin; the edge does not forward it",
        },
    },
}

# Tools that cannot take this target, grouped so the capability still appears.
# Each group names every tool in it; none of these is dropped for being second.
NOT_FOR_A_TARGET: Sequence[Dict[str, Any]] = (
    {
        "capability": "jwt_token_handling",
        "why_not": "it needs a token captured from the target, not a host: run jwt_tester against the site first",
        "ids": ("jwt_forge", "jwt_decoder"),
    },
    {
        "capability": "secret_scanning_a_tree",
        "why_not": "it scans a directory or repository you supply, not a host",
        "ids": ("api_key_leak_v5",),
    },
    {
        "capability": "secret_scanning_a_repository_host",
        "why_not": "it searches an organisation's repositories through GitHub, so it needs the organisation named, not a host",
        "ids": ("github_secret_scanner_search_org_repos_f",),
    },
    {
        "capability": "zone_transfer",
        "why_not": "it needs a nameserver address as well as the domain, and on this target the nameservers "
        "belong to the DNS provider; the DNS enumerator already attempts a transfer through them",
        "ids": ("dns_axfr_tester",),
    },
    {
        "capability": "decoding_and_extraction",
        "why_not": "it operates on input you supply, not on a target",
        "ids": ("multi_decoder_v2", "url_extractor"),
    },
    {
        "capability": "secret_and_hash_strength",
        "why_not": "it scores a password or names a hash format from input you supply, not from a host",
        "ids": (
            "password_hash_identifier_hashcat_hash_mo",
            "password_strength_analyzer",
            "pwd_strength_analyzer1",
        ),
    },
    {
        "capability": "identity_osint",
        "why_not": "it looks up an email address, a username or a leaked password, not a host",
        "ids": ("email_breach", "leak_monitor_v2", "social_media_osint_username_enumeration"),
    },
    {
        "capability": "cidr_arithmetic",
        "why_not": "it is a calculator, not a check: it produces no observation about the target",
        "ids": ("cidr_subnet_calculator",),
    },
    {
        "capability": "build_audit",
        "why_not": "it reads an APK, an IPA or a source tree, so it needs the artefact supplied",
        "ids": ("android_manifest_audit", "ios_app_plist_audit", "source_tree_audit"),
    },
    {
        "capability": "file_analysis",
        "why_not": "it reads a file you supply (a PE, a macro document, a YARA rule), not a host",
        "ids": (
            "file_signature_verifier",
            "macro_extraction_v533",
            "malware_analyzer",
            "pe_file_analyzer_imports_exports_section",
            "yara_rule_tester_validate_rules_against",
        ),
    },
    {
        "capability": "smart_contracts",
        "why_not": "it reads a contract address, an ABI or Solidity source, not a host",
        "ids": (
            "access_control",
            "erc20_allowance_checker",
            "erc20_allowance_reader",
            "gas_price_analyzer",
            "integer_overflow_v62",
            "is_contract_checker",
            "smart_contract_scanner_reentrancy_intege",
            "wallet_activity_tracker_transactions_tok",
            "wallet_address_validator",
        ),
    },
)

# A tool the map has no entry for, in a category where nothing takes a host.
# This is the second line of defence: a tool added to one of these categories
# tomorrow still gets an honest reason instead of the unmapped one.
CATEGORY_FALLBACK: Dict[str, str] = {
    "Build": "it reads an APK, an IPA or a source tree, so it needs the artefact supplied",
    "Malware": "it reads a file you supply, not a host",
    "Blockchain": "it reads a contract address, an ABI or Solidity source, not a host",
}

# The reason a tool gets if the map has no entry for it at all. It exists so a
# tool added to the catalogue tomorrow is named rather than dropped, and a test
# fails if it is ever used: an entry here is a gap to close, not a decision.
UNMAPPED_REASON = (
    "no entry in this map covers it yet: it is named here so it is not silently "
    "dropped, and the map needs a decision about it"
)

# Capabilities that stay worth running whatever the edge looks like: they read
# DNS, certificates, archives, storage buckets or an address, none of which the
# edge answers for.
EDGE_PROOF = (
    "subdomains",
    "dns",
    "certificate_transparency",
    "archive",
    "asn",
    "takeover",
    "cloud_assets",
    "ipv6_http",
    "ip_context",
)


def _index(tools: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {str(tool.get("id")): tool for tool in tools or [] if tool.get("id")}


def _live(by_id: Dict[str, Dict[str, Any]], tool_id: str) -> Optional[Dict[str, Any]]:
    tool = by_id.get(tool_id)
    if tool is None or tool.get("deprecated"):
        return None
    return tool


def _pick(by_id: Dict[str, Dict[str, Any]], ids: Iterable[Any]) -> Optional[Dict[str, Any]]:
    """The first live tool among the ids, whether they are bare ids or pairs."""
    for entry in ids:
        tool_id = entry[0] if isinstance(entry, (tuple, list)) else entry
        tool = _live(by_id, tool_id)
        if tool is not None:
            return tool
    return None


def plan(
    report: Dict[str, Any],
    tools: Sequence[Dict[str, Any]],
    asset_types: Iterable[Any] = (),
) -> Dict[str, Any]:
    """Every tool named: offered with what it can establish, or refused with why."""
    by_id = _index(tools)
    edge = report.get("edge") or {}
    edge_only = bool(edge.get("edge_only"))
    providers = list(edge.get("cdns") or [])
    steps = report.get("steps") or {}
    notes: List[str] = []
    run: List[Dict[str, Any]] = []
    skip: List[Dict[str, Any]] = []
    named: set = set()

    waf = bool(edge.get("waf"))
    for name, spec in CAPABILITIES.items():
        if spec.get("edge_blind") and edge_only:
            for entry in spec["ids"]:
                tool_id = entry[0] if isinstance(entry, (tuple, list)) else entry
                tool = _live(by_id, tool_id)
                if tool is None or tool_id in named:
                    continue
                named.add(tool_id)
                skip.append(
                    {
                        "tool_id": tool_id,
                        "name": tool.get("name") or tool_id,
                        "capability": name,
                        "why_not": (spec.get("refusals") or {}).get(tool_id)
                        or spec.get("cannot_reason")
                        or spec["limit"],
                    }
                )
            continue

        primary: Optional[str] = None
        for entry in spec["ids"]:
            tool_id, adds = (entry if isinstance(entry, (tuple, list)) else (entry, None))
            tool = _live(by_id, tool_id)
            if tool is None or tool_id in named:
                continue
            named.add(tool_id)
            item = {
                "tool_id": tool_id,
                "name": tool.get("name") or tool_id,
                "capability": name,
                "why": spec["why"],
                "what_it_can_say": spec["can_say"],
                "limitation": spec["limit"],
                "unaffected_by_edge": name in EDGE_PROOF or not edge_only,
            }
            if adds:
                item["adds"] = adds
                item["why"] = "same job as %s, and %s" % (primary or "the tool before it", adds)
            else:
                primary = tool_id
            run.append(item)

    for group in NOT_FOR_A_TARGET:
        for tool_id in group["ids"]:
            tool = _live(by_id, tool_id)
            if tool is None or tool_id in named:
                continue
            named.add(tool_id)
            skip.append(
                {
                    "tool_id": tool_id,
                    "name": tool.get("name") or tool_id,
                    "capability": group["capability"],
                    "why_not": group["why_not"],
                }
            )

    for tool in tools or []:
        tool_id = str(tool.get("id") or "")
        if not tool_id or tool.get("deprecated") or tool_id in named:
            continue
        named.add(tool_id)
        category = str(tool.get("category") or "")
        reason = CATEGORY_FALLBACK.get(category)
        skip.append(
            {
                "tool_id": tool_id,
                "name": tool.get("name") or tool_id,
                "capability": "unmapped",
                "why_not": reason or UNMAPPED_REASON,
            }
        )

    if edge_only:
        named_edge = ", ".join(providers) if providers else "a content delivery network"
        notes.append(
            "This target is edge-only: it resolves into %s, so a check that reaches the "
            "address reaches that provider's edge. A port scan, a TLS finding or a header "
            "finding describes the edge; it says nothing about the origin behind it."
            % named_edge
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

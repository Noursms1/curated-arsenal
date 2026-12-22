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
        "ids": (("subenum1", None), ("subdomain_enumeration", None), ("subdomain_enumeration_v2", None)),
        "why": "the program's wildcard scope is only as big as the hosts you know about",
        "can_say": "hosts under the apex that a certificate or an archive named",
        "limit": "it lists names; it does not prove any of them is alive",
    },
    "api_surface": {
        "ids": (("surface_map", None),),
        "why": "a path that answers is not a path that says what it does, and the shape of the body is what a map is for",
        "can_say": "the methods a path advertises, what GET, HEAD and OPTIONS return unauthenticated, and the shape of the body without a single value",
        "limit": "it reads what a host answers now; a refusal at the root says nothing about what sits behind it",
    },
    "host_inventory": {
        "ids": (("passive_enum", None),),
        "why": "a wildcard is only as big as the names that resolve, and the ones that do not resolve are part of the answer",
        "can_say": "a classification per host from certificate transparency, DNS and one root request, with the non-answering hosts named as such",
        "limit": "one request per root and no path: a gate at the root says nothing about what sits behind it",
    },
    "dns": {
        "ids": (("dns_records_enumerator_a_aaaa_mx_txt_ns", None),
                ("dns_axfr_tester", "it asks the nameserver to transfer the whole zone, which a "
                 "record-by-record read cannot do"),
                ("dns_records", None), ("dns_records_v3", None)),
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
        "ids": (("asn_ip_range_mapper_given_domain_find_al", None),
                ("cidr_subnet_calculator", "it says what a returned range actually covers - mask, "
                 "broadcast, host count - which a prefix string does not")),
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
    "template_scan": {
        "ids": (("nuclei_scan", None),),
        "why": "a template is a request and a matcher written down, so one run asks the questions "
               "a person already thought to ask, across every path the templates cover",
        "can_say": "which loaded templates matched, each with the request and the response that made it fire",
        "limit": "it says only what its template set covers: a template that did not run, or a set "
                 "that loaded nothing, is not a host without the issue, and a match is the template "
                 "author's claim until a person reads the exchange",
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
        "ids": (("cors_misconfig_probe", None), ("websecscanner", None)),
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
        "ids": (("ssrf_fetch_probe", None), ("cloud_metadata_ssrf_tester_aws_gcp_azure", "it aims the payloads at the AWS, GCP and Azure metadata endpoints specifically, rather than at internal addresses in general"), ("ssrf", None)),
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
        "ids": (("jwt_tester", None),
                ("jwt_decoder", "it reads what a token claims without verifying it, which is how "
                 "a claim the application trusts without checking gets noticed"),
                ("jwt_forge", "it signs a token with a guessed secret, which turns a weak secret "
                 "into a token the site accepts")),
        "why": "a token the site issues can be analysed, and a JWKS endpoint names how it is signed",
        "can_say": "weak signing, algorithm confusion, and what the JWKS endpoint publishes",
        "limit": "it needs a token from the target or a JWKS endpoint to discover; with neither it has nothing to analyse",
    },
    "secrets": {
        "ids": (("hardcoded_keys", None),
                ("target_secret_exposure", "it tests provenance: a value counts only when the "
                 "target itself served the bytes, so a key in a third-party script is reported "
                 "apart instead of as the target's secret"),
                ("api_key_leak_v5", "it reads a GitHub repository's history rather than a live "
                 "response, which is where a key that was removed is still readable"),
                ("github_secret_scanner_search_org_repos_f", "it sweeps every repository an "
                 "organisation publishes, which one repository at a time does not"),
                ("leak_monitor_v2", "it asks a public leak index whether an address appears in a "
                 "breach, which no amount of reading the target's own bytes can answer")),
        "why": "a key committed into a served file is readable through the edge",
        "can_say": "hardcoded key patterns in a URL, a file or a directory, and whether the bytes "
                   "carrying them came from the target",
        "limit": "a match is a candidate: a key-shaped string is not a working credential until it "
                 "is used, and this family never uses one beyond an identity check",
    },
    "chain": {
        "ids": (("is_contract_checker", None),
                ("smart_contract_scanner_reentrancy_intege", "it reads the source for the "
                 "reentrancy pattern rather than asking the chain whether code exists"),
                ("integer_overflow_v62", "it compares the same arithmetic under 0.7 and 0.8, "
                 "which is a compiler-version question rather than a chain question"),
                ("erc20_allowance_reader", "it reads an allowance a token holder granted, which "
                 "the source alone cannot show"),
                ("erc20_allowance_checker", "it asks the same question and names an unlimited "
                 "approval, which the reader reports as a number"),
                ("wallet_address_validator", "it checks the address itself, offline, before any "
                 "of the above has something to ask"),
                ("gas_price_analyzer", "it reads the oracle, which is the only live figure here"),
                ("wallet_activity_tracker_transactions_tok", "it lists a wallet's transfers "
                 "through an indexer, which needs a key")),
        "why": "a contract's behaviour is public, so what it does with other people's money can be "
               "read without an account",
        "can_say": "whether an address holds code, what the source does with balances, and what a "
                   "wallet or an allowance actually did on chain",
        "limit": "a web target carries no chain endpoint: this capability needs an RPC URL or a "
                 "contract address the run supplies, and refuses with that reason when it has none",
    },
    "malware": {
        "ids": (("malware_analyzer", None),
                ("yara_rule_tester_validate_rules_against", "it proves a rule fires on the sample "
                 "it was written for, which a score alone does not"),
                ("pe_file_analyzer_imports_exports_section", "it reads the PE headers, imports and "
                 "sections, which a family name cannot show"),
                ("file_signature_verifier", "it checks the signature the sample carries, which is "
                 "an authenticity claim rather than a behaviour")),
        "why": "a program a target distributes is a surface, and the store entry is not the binary",
        "can_say": "what a sample is, what it imports, whether its signature holds, and whether a "
                   "rule fires on it. The APK and IPA audits are routed by asset type instead "
                   "(engine/scan_planner.py), because they can name the artefact they need",
        "limit": "a web target carries no binary: this capability needs a sample or an installer "
                 "the run supplies, and the triage is static - it never runs the sample",
    },
    "password_hash": {
        "ids": (("password_hash_identifier_hashcat_hash_mo", None),
                ("password_strength_analyzer", "it measures a password's strength rather than "
                 "identifying a hash, which is the other half of the same question")),
        "why": "a hash or a password policy that is visible is a fact about how the site stores "
               "what it is given",
        "can_say": "which algorithm a hash is, and how strong a password is",
        "limit": "offline and arithmetic only: it says nothing about the target unless the target "
                 "hands it a hash, and a hash on a page is not a break",
    },
    "osint": {
        "ids": (("social_media_osint_username_enumeration", None),),
        "why": "an organisation's people and accounts are public, and they are the addresses that "
               "phishing and credential reuse start from",
        "can_say": "which platforms hold an account under a given username, with the basis for "
                   "each answer",
        "limit": "existence is not ownership and not employment: a hit names a username on a "
                 "platform, nothing more, and three platforms refuse to answer without their API",
    },
    "access_control": {
        "ids": (("access_control", None),),
        "why": "the same object requested as two different identities is the whole question",
        "can_say": "whether an object is served to an identity that should not see it, with the "
                   "pair for each finding",
        "limit": "needs two identities the run holds; with one account it can only report that the "
                 "comparison was not made",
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
        "capability": "bundle_analysis",
        "why_not": "it reads a JavaScript bundle you supply, not a host: the file has to come out of recon "
                   "first, and the layer's own order decides which of the three reads it",
        "ids": ("bundle_extract", "sourcemap_recover", "string_table_decode"),
    },
    {
        "capability": "native_binary_analysis",
        "why_not": "it reads an ELF or a Mach-O you supply, not a host: the binary has to come out of an APK "
                   "or an IPA first, and nothing here provisions the environment that would run it",
        "ids": ("elf_surface", "macho_surface"),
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
        "capability": "intigriti_program_record",
        "why_not": ("it works off the saved Intigriti program record - the assets, tiers and "
                    "rules of engagement the researcher API returned - rather than off a live "
                    "asset, so it needs that record supplied and contacts nothing"),
        "ids": ("intigriti_scope_manifest", "intigriti_submission"),
    },
    {
        "capability": "bugcrowd_engagement_record",
        "why_not": ("it works off the saved Bugcrowd engagement - the scope, the brief and the "
                    "VRT exclusions the Hacker API returned - rather than off a live asset, so it "
                    "needs those records supplied and contacts nothing"),
        "ids": ("bugcrowd_scope_manifest", "bugcrowd_submission"),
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
        "capability": "scan_from_an_api_definition",
        "why_not": "it takes an OpenAPI, Swagger or Postman definition and returns the rows this map would "
        "plan from it, so it needs a document supplied rather than a host; the rows it produces are then "
        "planned and run like any other",
        "ids": ("_api_spec",),
    },
    {
        "capability": "scope_reading",
        "why_not": "it reads a saved scope page and a saved policy on this machine, not a host",
        "ids": ("scope_read",),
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
    "Code review": "it reads a bundle or a source tree you supply, not a host",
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


# A tool whose input is an artefact rather than a host. The refusal has to name the
# artefact, because "its only inputs are --source" tells a person what the tool
# reads and not what to give it.
ARTEFACT_NEEDS: Dict[str, str] = {
    "android_manifest_audit": "an APK",
    "ios_app_plist_audit": "an IPA",
    "intigriti_scope_manifest": "a saved Intigriti program record",
    "intigriti_submission": "a finding, a saved program record and a code-of-conduct attestation",
    "bugcrowd_scope_manifest": "a saved Bugcrowd engagement, its scope and its brief",
    "bugcrowd_submission": "a finding, a saved engagement record and a review attestation",
    "smart_contract_scanner_reentrancy_intege": "a contract source file",
    "integer_overflow_v62": "a contract source file",
    "is_contract_checker": "a contract address and a chain endpoint",
    "erc20_allowance_reader": "a token address and a chain endpoint",
    "erc20_allowance_checker": "a token address and a chain endpoint",
    "malware_analyzer": "a sample",
    "yara_rule_tester_validate_rules_against": "a rule file and a sample",
    "pe_file_analyzer_imports_exports_section": "a PE file",
    "file_signature_verifier": "a signed file",
    "macro_extraction_v533": "an Office document",
    "password_hash_identifier_hashcat_hash_mo": "a hash",
    "password_strength_analyzer": "a password",
    "cidr_subnet_calculator": "a CIDR range",
    "multi_decoder_v2": "an encoded value",
    "jwt_forge": "a token and a wordlist",
}


def _cannot_take_target(tool_id: str, url: str,
                        contracts: Optional[Dict[str, Any]]) -> Optional[str]:
    """The reason this run cannot hand the tool its target, or None when it can.

    Offering a tool the run then refuses is worse than not offering it: the plan
    reads as work that will happen, and the refusal arrives as a surprise. The
    contract is the authority on which input carries the target, so the answer
    comes from building the argv the run would build.
    """
    from engine import pipeline

    built = pipeline.build_argv(tool_id, url, contracts=contracts)
    missing = built.get("missing")
    if not missing:
        return None
    needs = ARTEFACT_NEEDS.get(tool_id)
    if needs:
        return ("this run cannot hand it the target: %s. It needs %s, and a scan of a host "
                "does not carry one" % (missing, needs))
    return "this run cannot hand it the target: %s" % missing


def plan(
    report: Dict[str, Any],
    tools: Sequence[Dict[str, Any]],
    asset_types: Iterable[Any] = (),
    contracts: Optional[Dict[str, Any]] = None,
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
    host = str(report.get("host") or report.get("target") or "")
    probe_url = "https://%s/" % host if host else "https://example.invalid/"
    unfillable: List[str] = []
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
            cannot = _cannot_take_target(tool_id, probe_url, contracts)
            if cannot:
                unfillable.append(tool_id)
                skip.append(
                    {
                        "tool_id": tool_id,
                        "name": tool.get("name") or tool_id,
                        "capability": name,
                        "why_not": cannot,
                    }
                )
                continue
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

    if unfillable:
        notes.append(
            "%d tool(s) the catalogue keeps for this job are not offered here because this "
            "run cannot hand them the target (%s). Each is named in the refusal list with "
            "the contract's own reason, so nothing is dropped silently and nothing is "
            "offered that the run would then refuse."
            % (len(unfillable), ", ".join(unfillable))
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


# --------------------------------------------------------------------------
# From an endpoint to a test
# --------------------------------------------------------------------------
# The shape a parameter has, judged from its name and where it sits. This is a
# guess about a name, and every entry built from it says so.
IDENTIFIER_NAMES = frozenset(
    {
        "id", "ids", "uuid", "guid", "uid", "key", "ref", "slug", "number", "no",
        "user", "userid", "user_id", "account", "account_id", "customer", "customer_id",
        "order", "order_id", "invoice", "invoice_id", "ticket", "ticket_id", "post",
        "post_id", "comment", "comment_id", "file", "file_id", "doc", "doc_id",
        "project", "project_id", "item", "item_id", "product", "product_id", "member",
        "member_id", "org", "org_id", "tenant", "tenant_id", "group", "group_id",
    }
)

REDIRECT_NAMES = frozenset(
    {
        "next", "redirect", "redirect_uri", "redirect_url", "return", "return_to",
        "returnurl", "returnto", "callback", "continue", "goto", "dest", "destination",
        "target", "r", "u", "to",
    }
)

URL_NAMES = frozenset(
    {
        "url", "uri", "link", "href", "src", "source", "host", "domain", "endpoint",
        "webhook", "feed", "image", "img", "avatar", "proxy", "path", "remote",
        "load", "fetch", "site", "origin", "service",
    }
)

TOKEN_NAMES = frozenset(
    {"token", "csrf", "csrf_token", "_token", "authenticity_token", "nonce", "state", "xsrf"}
)

# Shape -> the capabilities that can test it, most likely to pay first.
SHAPE_ROUTES: Dict[str, tuple] = {
    "identifier": ("idor", "bypass_403"),
    "redirect": ("redirect",),
    "url": ("ssrf",),
    "token": ("csrf",),
    "text": ("xss", "sqli"),
}

SHAPE_CHECKS = {
    "identifier": "object-level access control: whether another object's id answers for you",
    "redirect": "open redirect: whether the value can send the browser to a host you choose",
    "url": "server-side request forgery: whether the server fetches the URL you supply",
    "token": "CSRF: whether the token is present and whether the server rejects a request without it",
    "text": "injection: whether the value reaches the page unescaped or reaches a query",
}

# Why a parameter of a given shape is worth the request, in a sentence.
SHAPE_WHY = {
    "identifier": "an identifier in a request is the classic object-level access-control test: "
    "the value names someone else's object, and the question is whether the server checks whose it is",
    "redirect": "a parameter that decides where the browser goes next is the whole open-redirect "
    "question, and it is answered in one request",
    "url": "a parameter the server fetches is the whole SSRF question: the server makes the request, "
    "not the browser",
    "token": "a form that carries a token is one the server may or may not validate, and that is "
    "a single request to find out",
    "text": "a parameter that comes back in the response is the shortest path to a reflected "
    "injection, and it costs one request",
}

# Parameters that exist to identify a campaign or a click, not to be parsed by
# the application. Naming one as a test target wastes a request.
TRACKING_NAMES = frozenset(
    {
        "_gl", "_ga", "_gac", "gclid", "dclid", "fbclid", "msclkid", "yclid", "twclid",
        "mc_cid", "mc_eid", "igshid", "ref_src", "vero_id", "oly_enc_id", "oly_anon_id",
        "s_kwcid", "ef_id", "wickedid", "_hsenc", "_hsmi", "mkt_tok", "spm", "scm",
    }
)

PLAN_LIMIT = 25


def shape_of(name: str, where: str) -> str:
    """What kind of value this parameter carries, from its name and its place."""
    low = (name or "").strip().lower()
    if low in IDENTIFIER_NAMES or low.endswith("_id") or (low.endswith("id") and len(low) > 3):
        return "identifier"
    if low in REDIRECT_NAMES:
        return "redirect"
    if low in URL_NAMES or low.endswith("_url") or low.endswith("_uri"):
        return "url"
    if low in TOKEN_NAMES:
        return "token"
    if where == "path":
        return "identifier"
    return "text"


def _route(by_id: Dict[str, Dict[str, Any]], capability: str) -> Optional[Dict[str, Any]]:
    spec = CAPABILITIES.get(capability)
    if not spec:
        return None
    for entry in spec["ids"]:
        tool_id = entry[0] if isinstance(entry, (tuple, list)) else entry
        tool = _live(by_id, tool_id)
        if tool is not None:
            return tool
    return None


def in_scope(value: str, host: str, apex: str) -> bool:
    """Whether an endpoint's host is the target or under the target's apex.

    An endpoint on googletagmanager or github is a string the page happens to
    carry. It is not the program's asset, and offering it as a target would send
    a researcher at somebody else's site.
    """
    text = (value or "").strip()
    if not text.lower().startswith(("http://", "https://", "//")):
        return True  # a path on the target itself
    from urllib.parse import urlsplit

    other = (urlsplit(text if not text.startswith("//") else "https:" + text).hostname or "").lower()
    if not other:
        return False
    for known in (host, apex):
        known = (known or "").strip().lower()
        if known and (other == known or other.endswith("." + known)):
            return True
    return False


# How a route's own answer moves it up or down the queue. A path this run asked
# and got an answer from is a real target; one that came back 404 is evidence
# the path does not exist, so it sits below a path nobody has asked about yet.
# What "the route is there" means once a path has been asked. A redirect and a
# refusal both prove the path exists; a 404 proves it does not.
EXISTS_STATES = ("answered", "redirected", "refused", "rejected")

EXISTENCE_SCORE = {
    "answered": 60,
    "redirected": 45,
    "refused": 45,
    "rejected": 35,
    "unchecked": 0,
    "could_not_ask": 0,
    "not_found": -40,
}


def _score(entry: Dict[str, Any]) -> int:
    """How likely this one is to pay, in a number that only orders the list."""
    score = 0
    if entry.get("endpoint_state") == "confirmed":
        score += 50
    score += EXISTENCE_SCORE.get(entry.get("existence") or "unchecked", 0)
    if entry.get("parameter_confidence") == "observed":
        score += 25
    if entry.get("shape") in ("identifier", "redirect", "url"):
        score += 20
    if entry.get("kind") == "api_endpoint":
        score += 10
    if entry.get("method") == "GET":
        score += 5
    if entry.get("kind") == "form":
        score += 5
    return score


def test_plan(
    endpoints_step: Dict[str, Any],
    tools: Sequence[Dict[str, Any]],
    edge: Optional[Dict[str, Any]] = None,
    limit: int = PLAN_LIMIT,
    host: str = "",
    apex: str = "",
    routes: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """A plan, not a tool list: this endpoint, this method, this parameter, this
    tool, this check, and why.

    Every entry says whether the endpoint was confirmed to answer or only
    referenced in a file, and whether the parameter was observed in the site's
    own markup or inferred from a name. When the run asked the path and recorded
    an answer, that answer is in the entry too, and it moves the entry: what
    answered outranks what was never asked, and what came back 404 sits below
    both. An endpoint nothing can test is not dressed up as a target: it goes in
    `untestable` with the reason.
    """
    by_id = _index(tools)
    edge = edge or {}
    routes = routes or {}
    edge_only = bool(edge.get("edge_only"))
    endpoints = list(endpoints_step.get("endpoints") or [])
    entries: List[Dict[str, Any]] = []
    untestable: List[Dict[str, Any]] = []

    def add(endpoint, parameter, capability, shape, why):
        tool = _route(by_id, capability)
        if tool is None:
            untestable.append(
                {
                    "endpoint": endpoint.get("value"),
                    "method": endpoint.get("method") or "GET",
                    "parameter": parameter.get("name"),
                    "why_not": "no live tool in the catalogue serves the %s check" % capability,
                }
            )
            return
        entries.append(
            {
                "endpoint": endpoint.get("value"),
                "kind": endpoint.get("kind"),
                "endpoint_state": endpoint.get("state", "referenced"),
                "existence": endpoint.get("existence") or "unchecked",
                "route_status": (endpoint.get("route") or {}).get("status"),
                "route_location": (endpoint.get("route") or {}).get("location") or None,
                "route_lands_on": (endpoint.get("route") or {}).get("lands_on") or None,
                "route_followed": ((endpoint.get("route") or {}).get("followed") or {}).get("status"),
                "route_follow_state": ((endpoint.get("route") or {}).get("followed") or {}).get("existence"),
                "route_follow_detail": ((endpoint.get("route") or {}).get("followed") or {}).get("detail") or None,
                "method": endpoint.get("method") or "GET",
                "parameter": parameter.get("name"),
                "parameter_in": parameter.get("in"),
                "parameter_source": parameter.get("source"),
                "parameter_confidence": parameter.get("confidence", "inferred"),
                "shape": shape,
                "tool_id": tool["id"],
                "tool_name": tool.get("name") or tool["id"],
                "check": SHAPE_CHECKS.get(shape, "the check this tool performs"),
                "why": why,
                "source_url": endpoint.get("source_url"),
                "unaffected_by_edge": capability in EDGE_PROOF,
            }
        )

    third_party = 0
    for endpoint in endpoints:
        parameters = endpoint.get("parameters") or []
        kind = endpoint.get("kind")
        value = str(endpoint.get("value") or "")

        if not in_scope(value, host, apex):
            third_party += 1
            if parameters:
                untestable.append(
                    {
                        "endpoint": value,
                        "method": endpoint.get("method") or "GET",
                        "parameter": parameters[0].get("name"),
                        "why_not": "it is on another host, which the program's scope does not "
                        "cover: it is a string this page carries, not an asset to test",
                    }
                )
            continue

        path_only = value.split("?")[0].lower()
        if path_only.endswith(".js") or path_only.endswith(".css"):
            if parameters:
                untestable.append(
                    {
                        "endpoint": value,
                        "method": endpoint.get("method") or "GET",
                        "parameter": parameters[0].get("name"),
                        "why_not": "the query on a static asset is a cache-buster, not an input "
                        "the application parses",
                    }
                )
            continue

        if kind == "form":
            # A form is a CSRF question before it is anything else, whatever its
            # fields are called.
            carries_token = any(
                (item.get("name") or "").lower() in TOKEN_NAMES for item in parameters
            )
            add(
                endpoint,
                {
                    "name": parameters[0]["name"] if parameters else "form",
                    "in": "body",
                    "source": "a form on the page",
                    "confidence": "observed",
                },
                "csrf",
                "token" if carries_token else "text",
                "a form is where a CSRF token is either checked or ignored, and the fields it "
                "carries say which request to send",
            )

        if "/graphql" in value.lower() or "/gql" in value.lower():
            add(
                endpoint,
                {"name": "query", "in": "body", "source": "the path", "confidence": "observed"},
                "graphql",
                "text",
                "a GraphQL path answers an introspection query, which is the schema in one request",
            )
            continue

        if not parameters:
            if kind == "api_endpoint":
                add(
                    endpoint,
                    {"name": "", "in": "none", "source": "no parameter found",
                     "confidence": "inferred"},
                    "rest_api",
                    "none",
                    "an API path with no visible parameter still answers for a method, and which "
                    "methods it allows is the first thing to learn about it",
                )
            elif kind in ("path", "url"):
                existence = endpoint.get("existence") or "unchecked"
                route = endpoint.get("route") or {}
                if existence == "not_found":
                    reason = (
                        "it names no parameter and is not an API path, and this run asked it "
                        "once: HTTP %s, so there is nothing there to test"
                        % (route.get("status") if route.get("status") is not None else "404")
                    )
                elif existence in ("answered", "redirected", "refused", "rejected"):
                    reason = (
                        "it names no parameter and is not an API path, so nothing in the "
                        "catalogue tests it. It answered (HTTP %s), so it is a page rather than "
                        "a parameter anybody can vary"
                        % (route.get("status") if route.get("status") is not None else "?")
                    )
                else:
                    reason = (
                        "it names no parameter and is not an API path: nothing in the catalogue "
                        "tests a bare path, and this run did not ask it, so it is still only a "
                        "string in a file"
                    )
                untestable.append(
                    {
                        "endpoint": value,
                        "method": endpoint.get("method") or "GET",
                        "parameter": None,
                        "why_not": reason,
                    }
                )
            continue

        for parameter in parameters:
            name_low = (parameter.get("name") or "").strip().lower()
            if name_low in TRACKING_NAMES or name_low.startswith("utm_"):
                untestable.append(
                    {
                        "endpoint": value,
                        "method": endpoint.get("method") or "GET",
                        "parameter": parameter.get("name"),
                        "why_not": "a tracking parameter: it identifies a campaign or a click, "
                        "not an input the application acts on",
                    }
                )
                continue
            shape = shape_of(name_low, parameter.get("in", "query"))
            if parameter.get("in") == "body" and shape == "text":
                untestable.append(
                    {
                        "endpoint": value,
                        "method": endpoint.get("method") or "GET",
                        "parameter": parameter.get("name"),
                        "why_not": "a JSON body key: no tool in the catalogue sends a chosen value "
                        "in a JSON body, so this field has nothing to test it",
                    }
                )
                continue
            routed = False
            for capability in SHAPE_ROUTES.get(shape, ()):
                if capability == "csrf" and parameter.get("in") != "body":
                    # A token in a query string is not what a CSRF check tests.
                    continue
                add(endpoint, parameter, capability, shape, SHAPE_WHY.get(shape, ""))
                routed = True
                if capability in ("idor", "xss"):
                    break  # the first check on this shape is the one to run
            if not routed:
                untestable.append(
                    {
                        "endpoint": value,
                        "method": endpoint.get("method") or "GET",
                        "parameter": parameter.get("name"),
                        "why_not": "no tool in the catalogue serves the %s check" % shape,
                    }
                )

    for entry in entries:
        entry["rank_score"] = _score(entry)
    entries.sort(
        key=lambda item: (-item["rank_score"], item.get("endpoint") or "", item.get("parameter") or "")
    )
    total = len(entries)
    kept = entries[: max(1, int(limit))]
    for index, entry in enumerate(kept, start=1):
        entry["rank"] = index

    notes: List[str] = []
    checked = routes.get("state") == "checked"
    # Counted per endpoint, from the answer this run got when it asked. An
    # endpoint that was never asked is not in any of these buckets, and the page
    # and bundles the run fetched are not either: they were read, not probed.
    asked: Dict[str, int] = {}
    unchecked = 0
    for endpoint in endpoints:
        if not in_scope(str(endpoint.get("value") or ""), host, apex):
            continue
        route = endpoint.get("route")
        if isinstance(route, dict) and route.get("state"):
            asked[route["state"]] = asked.get(route["state"], 0) + 1
        elif (endpoint.get("existence") or "unchecked") == "unchecked":
            unchecked += 1
    confirmed = sum(asked.get(state, 0) for state in EXISTS_STATES)
    if checked:
        note = (
            "%d path(s) were asked for once each, with no payload: %d answered, %d redirected, "
            "%d refused the request, %d came back 404 and %d never answered."
            % (
                routes.get("attempted", 0),
                routes.get("answered", 0),
                routes.get("redirected", 0),
                routes.get("refused", 0),
                routes.get("not_found", 0),
                routes.get("could_not_ask", 0),
            )
        )
        if routes.get("not_found"):
            note += " A 404 is a fact as well: those paths rank below anything that answered."
        notes.append(note)
        if routes.get("over_cap"):
            notes.append(
                "%d more path(s) were left unasked because they were over this run's cap of "
                "%d, so they are still only strings in a file."
                % (routes["over_cap"], routes.get("cap", 0) or routes.get("attempted", 0))
            )
        if routes.get("refused") or routes.get("redirected"):
            notes.append(
                "A refusal or a redirect to a sign-in page means the route exists and kept the "
                "request out. That is a better target than a page that answered, and it is not "
                "evidence of a vulnerability."
            )
    posture = routes.get("posture") or {}
    if routes.get("reason") == "program_forbidden":
        notes.append(
            "No path was asked for: the program's rules prohibit automated testing%s. The "
            "routes below are strings the site served, not routes that were called."
            % (": \"%s\"" % posture["sentence"] if posture.get("sentence") else "")
        )
    elif posture.get("needs_validation"):
        notes.append(
            "The program allows this and closes automated findings that were not validated%s. "
            "Everything below is a lead to confirm by hand, not a result to report as it stands."
            % (": \"%s\"" % posture["sentence"] if posture.get("sentence") else "")
        )
    elif routes.get("reason") == "rules_unread":
        notes.append(
            "No path was asked for: the program's rules were not read, so whether automated "
            "requests are allowed is unknown. Every path below is a string the site served."
        )
    session = routes.get("session") or {}
    if session.get("used"):
        notes.append(
            "These requests were made with the session %s, so an answer may be a page a "
            "signed-in user sees rather than the public one. The session's material is not "
            "in this report." % (session.get("label") or "(no label)")
        )
    if routes.get("attested"):
        notes.append(
            "The routes below were asked as an attested run: the program's rules were not "
            "read, so the answers are evidence about the site, not permission to test it."
        )
    if routes.get("reason") == "disabled":
        notes.append(
            "The route check was turned off for this run, so every path below is still only a "
            "string in a file."
        )
    elif routes.get("reason") == "no_candidate_path" and checked is False and endpoints:
        notes.append(
            "No path was on the authorised host and unchecked, so none of them was asked for."
        )
    referenced = sum(1 for item in kept if (item.get("existence") or "unchecked") == "unchecked")
    if referenced and not checked:
        notes.append(
            "%d of the %d entries point at a path that was only referenced in a file, not "
            "fetched. The first request to it is the one that confirms it exists, and the tool "
            "records what it got." % (referenced, len(kept))
        )
    elif referenced:
        notes.append(
            "%d of the %d entries point at a path that is still only referenced in a file, "
            "because it was over the cap or on another host." % (referenced, len(kept))
        )
    inferred = sum(1 for item in kept if item["parameter_confidence"] != "observed")
    if inferred:
        notes.append(
            "%d of the %d entries rest on a parameter name that was inferred rather than read "
            "from the site's own markup." % (inferred, len(kept))
        )
    if edge_only:
        notes.append(
            "This target is edge-only, so these are application checks that go through the edge. "
            "A blocked payload means the request never reached the application, and a check that "
            "reports nothing after being blocked has established nothing."
        )
    if third_party:
        notes.append(
            "%d endpoint(s) were on another host and were left out: this page carries strings "
            "for analytics, fonts and CDNs that are not the program's assets." % third_party
        )
    if not kept and not untestable:
        notes.append("No endpoint was found, so there is nothing to plan.")
    return {
        "entries": kept,
        "total_entries": total,
        "untestable": untestable[:limit],
        "untestable_total": len(untestable),
        "notes": notes,
        "confirmed_endpoints": confirmed,
        "checked_endpoints": routes.get("attempted", 0),
        "answered_endpoints": asked.get("answered", 0),
        "redirected_endpoints": asked.get("redirected", 0),
        "refused_endpoints": asked.get("refused", 0) + asked.get("rejected", 0),
        "not_found_endpoints": asked.get("not_found", 0),
        "unchecked_endpoints": unchecked,
        "observed_parameters": sum(1 for item in kept if item["parameter_confidence"] == "observed"),
        "third_party_endpoints": third_party,
    }

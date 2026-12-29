#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One-time registry migration: versions, function groups, merge metadata.

Adds to every record in data/tools.json:

    version        - "1.0.0" unless the script declares __version__
    function_group - the functional group (see GROUP_MAP)
    deprecated     - true when a canonical tool replaces this one
    replaced_by    - the canonical tool id
    merge_status   - canonical | deprecated | merge_candidate

Registers the scripts that were on disk but missing from tools.json, so the
registry matches data/scripts exactly. Idempotent: running it twice changes
nothing the second time.

Usage:
    python scripts/apply_registry.py [--check]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_JSON = os.path.join(BASE_DIR, "data", "tools.json")
SCRIPTS_DIR = os.path.join(BASE_DIR, "data", "scripts")
REVIEWS_DIR = os.path.join(BASE_DIR, "data", "reviews")

DEFAULT_VERSION = "1.0.0"

# Functional groups. Every registered tool belongs to exactly one.
GROUP_MAP = {
    "web_surface": [
        "surface_map", "passive_enum", "scope_read",
        # The two Intigriti tools: the first turns a saved program record into the
        # inventory a run is planned against, the second writes a finding in the
        # platform's own submission fields. Both read files and send nothing, so
        # they sit beside the scope reader rather than in a group of their own.
        "intigriti_scope_manifest", "intigriti_submission",
        # The two Bugcrowd tools: the same pair for a third platform. The first
        # turns a saved engagement, scope and brief into the inventory a run is
        # planned against; the second writes a finding in Bugcrowd's own fields,
        # with the VRT entry it maps to. Both read files and send nothing.
        "bugcrowd_scope_manifest", "bugcrowd_submission",
    ],
    "code_analysis": [
        "binding_map", "taint_flow",
    ],
    "bundle_analysis": [
        "bundle_extract", "sourcemap_recover", "string_table_decode",
    ],
    "apk_analysis": [
        # The container itself: the manifest audit and the native ELF reader sit
        # in binary_analysis, and this is the zip, the DEX tables and the hashes
        # that decide which of their inputs a hunt is looking at. `apk_provenance`
        # sits beside the surface reader because it answers the question that
        # comes before it: is this file the vendor's build of the app at all.
        "apk_surface", "dex_code", "apk_provenance", "apk_deeplink_map",
        "apk_version_diff",
        # The container's own integrity: does the local header in front of a
        # member's data agree with the entry the directory keeps for it. It reads
        # no manifest and no DEX, so it sits beside the readers rather than under
        # one of them.
        "apk_zip_integrity",
    ],
    "binary_analysis": [
        # The native readers: two that parse in Python, and the execution
        # environment that runs the six allow-listed readers in a container.
        "elf_surface", "macho_surface", "security_lab",
        # The one gated path to REA: a wrapper, not a second environment.
        "rea_adapter",
    ],
    "subdomain_enumeration": [
        "crtsh", "crtsh_subdomain_enumerator", "subdomain_archive_fetcher",
        "subdomain_enum", "subenum1", "subenum",
        "subdomain_finder_via_certificate_transpa", "subdomain_enumeration",
        "certificate_transparency", "subdomain_enumeration_v70",
        "subdomain_enumeration_v2", "certificate_transparency_v11",
    ],
    "dns_reconnaissance": [
        "dns_records", "dns_records_enumerator_a_aaaa_mx_txt_ns", "dns_records_v3",
        "dns_resolver", "dns_axfr_tester", "asn_ip_range_mapper_given_domain_find_al",
        "cidr_subnet_calc", "cidr_subnet_calculator",
    ],
    "network_discovery": [
        "ipv6_port_scanner", "ipv6_range_scanner", "ipv6_range_port_scanner", "port_scanner", "port_scanner_v4",
        "port_scanner_v41_final", "snmp_community_tester", "tcp_connect_scanner",
        "tcp_port_scanner",
    ],
    "web_scanning": [
        # A template engine is a web scanner with the requests written down, so
        # it sits with the scanners rather than in a group of its own.
        "nuclei_scan",
        "ipv6_http_range_scanner",
        "advanced_domain_scanner_v2", "advanced_scanner", "domain_scanner",
        "domain_scanner_v2", "websecscanner", "wprecon", "http_methods_tester",
        "cors_misconfig_probe",
        "http_security_header_scanner", "cookie_security_analyzer", "bypass_403",
        "ipv6_http_scanner",
    ],
    "web_injection_testing": [
        "sqli", "sqli_v343", "sql_injection_error_based_time_based_boo",
        "xss_reflected", "xss_stored", "ssrf", "ssrf_v7", "ssrf_fetch_probe",
        "open_redirect",
        "open_redirect_v1", "open_redirect_checker",
        "open_redirect_advanced_30_bypass_payload", "csrf",
        "csrf_tester_token_presence_token_validat", "idor_test", "idor_test_v82",
        "rest_api_fuzzer_endpoint_discovery_metho",
    ],
    "api_security": [
        "api_key_leak", "api_key_leak_v5", "target_secret_exposure", "graphql_introspection",
        "graphql_introspection_v92", "graphql_security_scanner_introspection_f",
        "gql_assessor", "jwt_analysis", "jwt_analysis_v58", "jwt_decoder",
        "jwt_forge", "jwt_tester", "oauth_2_0_misconfig_tester_redirect_uri",
        "oauth_misconfig", "oauth_misconfig_v112",
    ],
    "cloud_security": [
        "azure_blob", "azure_blob_v100", "cloud_assets", "cloud_assets_v66",
        "cloud_metadata", "cloud_metadata_ssrf_tester_aws_gcp_azure",
        "cloud_metadata_v104", "cloud_metadata_v4", "s3_buckets", "s3_buckets_v12",
        "s3_buckets_v84", "subdomain_takeover",
        "subdomain_takeover_dangling_cname_s3_her", "subdomain_takeover_v0",
        "subdomain_takeover_v78",
    ],
    "osint": [
        "email_breach", "email_breach_aggregator_hibp_leakcheck_d",
        "email_breach_v421", "leak_monitor", "leak_monitor_v2",
        "github_secret_scanner_search_org_repos_f", "github_secrets",
        "social_media", "social_media_osint_username_enumeration",
        "social_media_v17", "social_media_v74", "ip_geolocation_lookup",
        "wayback_machine_url_extractor_js_files_f", "wayback_urls",
    ],
    "crypto_tls": [
        "tls_analysis", "tls_ssl_analyzer_cert_chain_cipher_suite",
        "weak_crypto_detector_md5_sha1_des_usage", "weak_hash",
        "password_hash_identifier_hashcat_hash_mo", "password_strength_analyzer",
        "pwd_strength_analyzer", "pwd_strength_analyzer1", "hash_identifier",
        "hardcoded_keys",
    ],
    "malware_analysis": [
        "file_signature_verifier", "macro_extraction", "macro_extraction_v533",
        "malware_analyzer", "pe_analysis", "pe_analysis_v17", "pe_analysis_v96",
        "pe_file_analyzer_imports_exports_section", "yara_matching",
        "yara_matching_v108", "yara_rule_tester_validate_rules_against",
    ],
    "smart_contract_security": [
        "erc20_allowance_reader",
        "access_control", "address_validator", "erc20_allowance_checker",
        "erc20_approval_checker", "eth_address_validator", "evm_address_validator",
        "evm_wallet_validator", "gas_price_analyzer", "integer_overflow",
        "integer_overflow_v62", "is_contract_checker", "reentrancy",
        "reentrancy_detector", "reentrancy_scanner", "reentrancy_v88",
        "smart_contract_scanner_reentrancy_intege", "token_allowance_checker",
        "token_approval_checker", "wallet_activity_tracker_transactions_tok",
        "wallet_address_validator", "wallet_validator", "wallte",
    ],
    "encoding_utilities": [
        "base64_payload_extractor", "multi_decoder_v2", "url_extractor",
    ],
    # Reviews of an artefact you maintain (a build, an app bundle, a source
    # tree) rather than of someone else's service. Static only: no network, no
    # device, no code in the input is run.
    "build_audit": [
        "android_manifest_audit", "ios_app_plist_audit", "source_tree_audit",
    ],
}

# Merges applied now. Key: the canonical tool that stays. Value: tools retired
# in its favour. Only merges whose duplicate is byte-identical, an earlier
# version of the same tool, or a strict subset of the canonical are applied
# automatically; every other duplicate is listed in
# docs/TOOL_CONSOLIDATION.md as a merge candidate for review.
DEPRECATIONS = {
    # ssrf_fetch_probe replaces ssrf_v7: v7's control is a host that never
    # resolves, so a candidate that answers against a control that does not is
    # read as a difference, and its silence on a real target proves nothing.
    # The probe keeps both exchanges and needs a difference the control did not
    # produce (data/reviews/ssrf_fetch_probe.md).
    "ssrf_fetch_probe": ["ssrf_v7"],
    "port_scanner_v41_final": ["port_scanner", "port_scanner_v4"],
    "leak_monitor_v2": ["leak_monitor"],
    "advanced_domain_scanner_v2": ["domain_scanner", "domain_scanner_v2"],
    "subenum1": [
        "subenum", "subdomain_enum", "crtsh_subdomain_enumerator",
        # The finder's live probe now runs inside subenum1 (see
        # docs/TOOL_AUDIT.md), so its id and the family under it point here.
        "subdomain_finder_via_certificate_transpa", "subdomain_enumeration",
        "subdomain_enumeration_v2", "subdomain_enumeration_v70",
        "certificate_transparency", "certificate_transparency_v11",
    ],
    "wallet_address_validator": [
        "address_validator", "evm_address_validator", "evm_wallet_validator",
        "wallet_validator", "eth_address_validator",
    ],
    "password_hash_identifier_hashcat_hash_mo": ["hash_identifier"],
    "password_strength_analyzer": ["pwd_strength_analyzer", "pwd_strength_analyzer1"],
    "cidr_subnet_calculator": ["cidr_subnet_calc"],
    "multi_decoder_v2": ["base64_payload_extractor"],
    # Added when the catalogue was verified: the older tool crashes on its own
    # deep-query template, the v92 does the same job and completes.
    "graphql_introspection_v92": ["graphql_introspection"],
    # Ids that named the wrong thing: the old id stays as an alias so an
    # existing bookmark still resolves to the tool that does the job.
    "erc20_allowance_reader": ["wallte"],
    "ipv6_http_range_scanner": ["ipv6_range_scanner", "ipv6_http_scanner"],
    "ipv6_range_port_scanner": ["ipv6_port_scanner"],
    # ---------------------------------------------------------------- the
    # duplicate families. Each keeper accepts the same job the retired ids did
    # and is the member that runs cleanly and covers the most ground; the
    # comparison behind every line is in docs/TOOL_CONSOLIDATION.md. An id here
    # still resolves: POST /api/run_tool/<old id> runs the keeper and reports
    # aliased_from, and /tool/<old id> says what it was replaced by.
    "dns_records_enumerator_a_aaaa_mx_txt_ns": [
        "dns_records", "dns_records_v3", "dns_resolver",
    ],
    "tcp_connect_scanner": ["tcp_port_scanner"],
    "sql_injection_error_based_time_based_boo": ["sqli", "sqli_v343"],
    "ssrf_v7": ["ssrf"],
    "open_redirect_advanced_30_bypass_payload": [
        "open_redirect", "open_redirect_v1", "open_redirect_checker",
    ],
    "csrf_tester_token_presence_token_validat": ["csrf"],
    "idor_test": ["idor_test_v82"],
    "cloud_metadata_ssrf_tester_aws_gcp_azure": [
        "cloud_metadata", "cloud_metadata_v4", "cloud_metadata_v104",
    ],
    "s3_buckets_v84": ["s3_buckets", "s3_buckets_v12"],
    "subdomain_takeover_dangling_cname_s3_her": [
        "subdomain_takeover", "subdomain_takeover_v0", "subdomain_takeover_v78",
    ],
    "cloud_assets_v66": ["cloud_assets"],
    "azure_blob_v100": ["azure_blob"],
    "api_key_leak_v5": ["api_key_leak"],
    "graphql_security_scanner_introspection_f": ["graphql_introspection_v92"],
    "oauth_2_0_misconfig_tester_redirect_uri": [
        "oauth_misconfig", "oauth_misconfig_v112",
    ],
    "jwt_tester": ["jwt_analysis", "jwt_analysis_v58"],
    "email_breach": [
        "email_breach_v421", "email_breach_aggregator_hibp_leakcheck_d",
    ],
    "github_secret_scanner_search_org_repos_f": ["github_secrets"],
    "social_media_osint_username_enumeration": [
        "social_media", "social_media_v17", "social_media_v74",
    ],
    "wayback_machine_url_extractor_js_files_f": ["wayback_urls"],
    "pe_file_analyzer_imports_exports_section": [
        "pe_analysis", "pe_analysis_v17", "pe_analysis_v96",
    ],
    "yara_rule_tester_validate_rules_against": [
        "yara_matching", "yara_matching_v108",
    ],
    "macro_extraction_v533": ["macro_extraction"],
    "tls_ssl_analyzer_cert_chain_cipher_suite": ["tls_analysis"],
    "weak_crypto_detector_md5_sha1_des_usage": ["weak_hash"],
    "smart_contract_scanner_reentrancy_intege": [
        "reentrancy", "reentrancy_v88", "reentrancy_detector", "reentrancy_scanner",
    ],
    "integer_overflow_v62": ["integer_overflow"],
    "erc20_allowance_checker": [
        "erc20_approval_checker", "token_allowance_checker", "token_approval_checker",
    ],
}

# Duplicate families left for review. Every family below was reviewed and
# consolidated into one keeper; what is left here is empty on purpose. The
# pairs that were deliberately not merged are recorded in
# docs/TOOL_CONSOLIDATION.md with the reason, and each of those tools stays
# canonical because it does a different job from its neighbour.
MERGE_CANDIDATES = []


def format_name(filename):
    name = os.path.splitext(filename)[0]
    return " ".join(word.capitalize() for word in name.replace("-", "_").split("_"))


def orphan_record(script_name):
    tool_id = os.path.splitext(script_name)[0]
    has_review = os.path.isfile(os.path.join(REVIEWS_DIR, tool_id + ".md"))
    return {
        "id": tool_id,
        "name": format_name(script_name),
        "category": "General",
        "description": "أداة مضافة تلقائياً من الترسانة. (راجع ملف المراجعة للتفاصيل).",
        "language": "Python",
        "file_path": "data/scripts/%s" % script_name,
        "review_path": "data/reviews/%s.md" % tool_id if has_review else "",
        "usage": "python %s [args]" % script_name,
        "tags": ["Auto-Added", "Python"],
        "author": "NSMSO",
        "confidence_score": 90 if has_review else 50,
        "created_at": "2026-10-24",
        "family": None,
        "version_order": 0,
        "is_manual": False,
    }


def build():
    with open(TOOLS_JSON, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    tools = payload["tools"] if isinstance(payload, dict) else payload
    known = {tool["id"] for tool in tools}

    added = []
    for script in sorted(os.listdir(SCRIPTS_DIR)):
        # A leading underscore marks a shared module the tools import
        # (_contract.py is the report shape), not a tool.
        if not script.endswith(".py") or script.startswith("_"):
            continue
        tool_id = os.path.splitext(script)[0]
        if tool_id not in known:
            tools.append(orphan_record(script))
            known.add(tool_id)
            added.append(tool_id)

    group_of = {}
    for group, ids in GROUP_MAP.items():
        for tool_id in ids:
            if tool_id in group_of:
                raise SystemExit("tool %s is in two groups" % tool_id)
            group_of[tool_id] = group

    ungrouped = sorted(known - set(group_of))
    if ungrouped:
        raise SystemExit("no function group for: %s" % ", ".join(ungrouped))

    deprecated_by = {}
    for canonical, duplicates in DEPRECATIONS.items():
        if canonical not in known:
            raise SystemExit("canonical tool %s is not registered" % canonical)
        for duplicate in duplicates:
            if duplicate not in known:
                raise SystemExit("duplicate tool %s is not registered" % duplicate)
            deprecated_by[duplicate] = canonical

    # Flatten every alias onto the tool that actually runs. A keeper can itself
    # be retired later (graphql_introspection_v92 gave way to a wider scanner),
    # and an alias that points at another alias makes a saved link take two hops
    # to reach the tool it names. Every id points at a live canonical tool.
    for duplicate in list(deprecated_by):
        seen = {duplicate}
        target = deprecated_by[duplicate]
        while target in deprecated_by:
            if target in seen:
                raise SystemExit("deprecation cycle at %s" % target)
            seen.add(target)
            target = deprecated_by[target]
        deprecated_by[duplicate] = target

    candidates = set()
    for family in MERGE_CANDIDATES:
        for tool_id in family:
            if tool_id in known and tool_id not in deprecated_by:
                candidates.add(tool_id)

    for tool in tools:
        tool_id = tool["id"]
        tool["version"] = tool.get("version") or DEFAULT_VERSION
        tool["function_group"] = group_of[tool_id]
        if tool_id in deprecated_by:
            tool["deprecated"] = True
            tool["replaced_by"] = deprecated_by[tool_id]
            tool["merge_status"] = "deprecated"
        else:
            tool["deprecated"] = False
            tool["replaced_by"] = None
            tool["merge_status"] = (
                "merge_candidate" if tool_id in candidates else "canonical"
            )

    tools.sort(key=lambda item: (item.get("function_group") or "", item["id"]))
    return tools, added, deprecated_by


def main():
    parser = argparse.ArgumentParser(description="Apply registry metadata.")
    parser.add_argument("--check", action="store_true",
                        help="report drift without writing tools.json")
    args = parser.parse_args()
    tools, added, deprecated_by = build()
    print("tools in registry: %d" % len(tools))
    print("registered from disk: %d %s" % (len(added), added or ""))
    print("deprecated: %d" % len(deprecated_by))
    print("groups: %d" % len({tool["function_group"] for tool in tools}))
    if args.check:
        print("check mode: nothing written")
        return 0
    with open(TOOLS_JSON, "w", encoding="utf-8") as handle:
        json.dump({"tools": tools}, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    print("wrote %s" % TOOLS_JSON)
    return 0


if __name__ == "__main__":
    sys.exit(main())

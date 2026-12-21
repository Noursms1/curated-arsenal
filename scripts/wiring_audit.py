"""Which canonical tools the hunt loop can actually reach, and why the rest cannot be reached.

The loop runs a fixed list of angles (`scripts/investigate.py`, `QUESTIONS`), and each angle
names one tool. A tool that is green and wired to a capability is not therefore reachable: the
wiring map says what a capability covers, the angle list says what the rotation calls. This
script prints both against every canonical tool in `data/tools.json`, so the difference is a
table rather than a claim.

Run: python3 scripts/wiring_audit.py [--write]
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

REPORT = os.path.join(ROOT, "docs", "WIRING-AUDIT.md")

# What a tool has to be handed before it can answer. A URL is what the loop has; anything else
# is a gap the loop cannot close by itself, however green the tool is.
INPUT_SHAPE = {
    # URL of a live page or endpoint
    "target_secret_exposure": "url", "xss_reflected": "url", "xss_stored": "url",
    "sql_injection_error_based_time_based_boo": "url",
    "open_redirect_advanced_30_bypass_payload": "url",
    "cookie_security_analyzer": "url", "csrf_tester_token_presence_token_validat": "url",
    "http_methods_tester": "url", "http_security_header_scanner": "url",
    "cors_misconfig_probe": "url", "websecscanner": "url", "wprecon": "url",
    "bypass_403": "url", "gql_assessor": "url", "ssrf_fetch_probe": "url",
    "advanced_scanner": "url", "tls_ssl_analyzer_cert_chain_cipher_suite": "url",
    "url_extractor": "url", "rest_api_fuzzer_endpoint_discovery_metho": "url",
    "graphql_security_scanner_introspection_f": "url",
    "oauth_2_0_misconfig_tester_redirect_uri": "url",
    "idor_test": "url", "cloud_metadata_ssrf_tester_aws_gcp_azure": "url",
    "subdomain_takeover_dangling_cname_s3_her": "domain",
    # a file or a directory on disk
    "api_key_leak_v5": "path", "hardcoded_keys": "path", "source_tree_audit": "path",
    "android_manifest_audit": "file", "ios_app_plist_audit": "file",
    "file_signature_verifier": "file", "macro_extraction_v533": "file",
    "malware_analyzer": "file", "pe_file_analyzer_imports_exports_section": "file",
    "yara_rule_tester_validate_rules_against": "file", "multi_decoder_v2": "text",
    # a repository named in the program's scope
    "github_secret_scanner_search_org_repos_f": "org",
    # a name to resolve or enumerate
    "crtsh": "domain", "dns_records_enumerator_a_aaaa_mx_txt_ns": "domain",
    "dns_axfr_tester": "domain", "subenum1": "domain",
    "advanced_domain_scanner_v2": "domain", "cloud_assets_v66": "domain",
    "asn_ip_range_mapper_given_domain_find_al": "domain",
    "wayback_machine_url_extractor_js_files_f": "domain",
    "subdomain_archive_fetcher": "domain",
    "ipv6_http_range_scanner": "cidr", "ipv6_range_port_scanner": "cidr",
    "port_scanner_v41_final": "host", "tcp_connect_scanner": "host",
    "snmp_community_tester": "host", "s3_buckets_v84": "bucket",
    "azure_blob_v100": "account",
    # an offline calculator or decoder: nothing to fetch
    "cidr_subnet_calculator": "offline", "jwt_decoder": "offline",
    "jwt_forge": "offline", "jwt_tester": "token",
    "password_hash_identifier_hashcat_hash_mo": "offline",
    "password_strength_analyzer": "offline",
    "weak_crypto_detector_md5_sha1_des_usage": "path",
    "ip_geolocation_lookup": "ip", "email_breach": "address",
    "leak_monitor_v2": "credential",
    "social_media_osint_username_enumeration": "handle",
    "wallet_address_validator": "address",
    "wallet_activity_tracker_transactions_tok": "address",
    "erc20_allowance_checker": "address", "erc20_allowance_reader": "address",
    "gas_price_analyzer": "offline", "is_contract_checker": "address",
    "access_control": "address", "integer_overflow_v62": "address",
    "smart_contract_scanner_reentrancy_intege": "address",
}

# A tool whose input the loop already has (a URL) can become an angle. A tool that needs a
# file, a repository, a credential or a bucket cannot: the loop would have to be handed one.
URL_SHAPED = {"url", "domain", "host", "cidr"}


def questions() -> dict:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "investigate", os.path.join(ROOT, "scripts", "investigate.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.QUESTIONS


def capability_map() -> dict:
    """tool -> capability, from the wiring document's own table."""
    mapping = {}
    path = os.path.join(ROOT, "docs", "TOOL-WIRING.md")
    for line in open(path, encoding="utf-8"):
        match = re.match(r"^\| `([a-z0-9_]+)` \| ([a-z_]+) \| ([a-z_]+) \|$", line.strip())
        if match:
            mapping[match.group(1)] = (match.group(2), match.group(3))
    return mapping


def _questions():
    """The questions the rotation asks, read from the loop itself rather than counted by hand."""
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "scripts", "investigate.py")
    spec = importlib.util.spec_from_file_location("_investigate_questions", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    names = list(module.QUESTIONS)
    return len(names), ", ".join("`%s`" % n for n in names)


def audit() -> list:
    data = json.load(open(os.path.join(ROOT, "data", "tools.json"), encoding="utf-8"))["tools"]
    canonical = [t for t in data if not t.get("deprecated")]
    caps = capability_map()
    angles = questions()
    reached = {}
    for name, items in angles.items():
        for item in items:
            reached.setdefault(item["tool"], []).append(name)
    rows = []
    for tool in sorted(canonical, key=lambda t: (t.get("category") or "", t["id"])):
        tool_id = tool["id"]
        shape = INPUT_SHAPE.get(tool_id, "url")
        capability, status = caps.get(tool_id, ("-", tool.get("category") or "-"))
        if tool_id in reached:
            gap = "reached by the angle `%s`" % "`, `".join(reached[tool_id])
            cause = "-"
        elif shape in URL_SHAPED:
            gap = "no angle names it"
            cause = "no angle exists for the capability"
        else:
            gap = "no angle, and the loop cannot hand it a %s" % shape
            cause = "the tool needs a %s, which the loop does not have" % shape
        rows.append({"tool": tool_id, "category": tool.get("category") or "-",
                     "capability": capability, "matrix": status, "shape": shape,
                     "gap": gap, "cause": cause, "reached": tool_id in reached})
    return rows


def summarise(rows: list) -> dict:
    counts = collections.Counter()
    for row in rows:
        counts["reached" if row["reached"] else row["cause"]] += 1
    return counts


def markdown(rows: list) -> str:
    counts = summarise(rows)
    lines = ["# Which tools the loop can reach", "",
             "Generated by `scripts/wiring_audit.py` from `data/tools.json`, the capability map in",
             "`docs/TOOL-WIRING.md` and the angle list in `scripts/investigate.py`. The wiring map says",
             "what a capability covers; the angle list says what the rotation calls. This is the difference.",
             "", "## The count", "",
             "| | canonical tools |", "| --- | --- |",
             "| reached by an angle | %d |" % counts["reached"],
             "| no angle exists for the capability | %d |" % counts["no angle exists for the capability"],
             "| needs an input the loop does not have | %d |" % sum(
                 n for c, n in counts.items() if c.startswith("the tool needs")),
             "| total | %d |" % len(rows), "",
             "## Every canonical tool", "",
             "| tool | category | capability | matrix | needs | reachable from the loop |",
             "| --- | --- | --- | --- | --- | --- |"]
    for row in rows:
        lines.append("| `%s` | %s | %s | %s | %s | %s |" % (
            row["tool"], row["category"], row["capability"], row["matrix"], row["shape"], row["gap"]))
    lines.append("")
    return "\n".join(lines)



ORDER = """
## The gaps, by cause

**No angle exists for the capability ({no_angle} tools).** The rotation asks {questions} questions -
{question_list} - and nothing else. Everything else - SSRF, IDOR, GraphQL, OAuth redirect, CORS, CSRF,
methods, headers, TLS, WordPress, 403 bypass, API discovery - is green, wired and never asked.

**The tool needs an input the loop does not have ({needs_input} tools).** A file, a repository, a bucket, an
address, a credential or a token. The loop hands a tool a URL; these need something a URL is not.
Some of that is closable (a source pass over the four programs whose scope names a repo), some is
not (a credential the user has not granted, a mobile binary we do not have).

**Reached by an angle ({reached}).** {reached_list}.

## The order the fixes should be done in

By what would change a hunt result, not by ease. A capability that can only answer "clean" on a
public page ranks below one that can produce a lead with an impact behind it.

1. **SSRF (`ssrf_fetch_probe`), IDOR (`idor_test`), GraphQL (`gql_assessor`,
   `graphql_security_scanner_introspection_f`), OAuth redirect
   (`oauth_2_0_misconfig_tester_redirect_uri`), CORS (`cors_misconfig_probe`).** Each takes a URL,
   each can produce a finding with real impact, and each is one angle. These are the highest-value
   missing angles in the arsenal.
2. **A source pass over the four programs whose scope names a repository** (gitlab, coinbase,
   discourse, automattic) using `api_key_leak_v5`, `hardcoded_keys`, `source_tree_audit` and
   `weak_crypto_detector_md5_sha1_des_usage`. Not an angle in the URL loop: a separate pass that
   takes a repo path, with Blackbox impact on any lead it produces.
3. **CSRF (`csrf_tester_token_presence_token_validat`), methods (`http_methods_tester`), 403 bypass
   (`bypass_403`), API discovery (`rest_api_fuzzer_endpoint_discovery_metho`).** Real but lower
   impact on their own; useful as evidence for a chain.
4. **Recon that feeds the loop rather than answering a question** (`crtsh`,
   `dns_records_enumerator`, `subenum1`, `wayback_machine_url_extractor_js_files_f`,
   `cloud_assets_v66`, `subdomain_archive_fetcher`). Worth wiring as a pre-step that produces the
   targets the angles then ask about - not as angles.
5. **Blocked on the user, not on us**: `s3_buckets_v84`, `azure_blob_v100` (account keys),
   `email_breach` (breach-index key), `wallet_activity_tracker_transactions_tok` (address or key),
   `leak_monitor_v2` (HIBP/LeakCheck key for email lookups).
6. **Headers and cookie hygiene** (`http_security_header_scanner`, `cookie_security_analyzer`,
   `websecscanner`, `tls_ssl_analyzer_cert_chain_cipher_suite`). They answer "clean" on most public
   pages and their findings are usually informational. Worth running, worth ranking last.

## Green, correct, and no business being in the loop

Naming these so the list does not become "wire everything":

- **Offline calculators**: `cidr_subnet_calculator`, `jwt_decoder`, `jwt_forge`,
  `password_hash_identifier_hashcat_hash_mo`, `password_strength_analyzer`, `gas_price_analyzer`,
  `multi_decoder_v2`. They answer a person's question about a value; there is nothing to hunt.
- **Binary and mobile analysis**: `android_manifest_audit`, `ios_app_plist_audit`,
  `file_signature_verifier`, `macro_extraction_v533`, `malware_analyzer`,
  `pe_file_analyzer_imports_exports_section`, `yara_rule_tester_validate_rules_against`. They need
  a file the loop will never have unless a program hands one over; that is a manual path.
- **Blockchain readers** (`erc20_allowance_checker`, `erc20_allowance_reader`,
  `wallet_address_validator`, `is_contract_checker`, `access_control`, `integer_overflow_v62`,
  `smart_contract_scanner_reentrancy_intege`): exactly one program in the 65 has a contract in
  scope, so they belong to that program's pass, not to a rotation.
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = audit()
    reached = sum(1 for r in rows if r["reached"])
    # Counted from the row's own verdict, not from the input shape: a row says either
    # "no angle names it" or "no angle, and the loop cannot hand it a <input>".
    no_angle = sum(1 for r in rows if not r["reached"] and r["gap"].startswith("no angle names it"))
    needs_input = sum(1 for r in rows if not r["reached"] and "cannot hand it" in r["gap"])
    reached_list = ", ".join("`%s`" % r["tool"] for r in rows if r["reached"])
    questions, question_list = _questions()
    baseline = os.path.join(ROOT, "docs", ".prose-counts-baseline.txt")
    n_baseline = 0
    if os.path.exists(baseline):
        n_baseline = len([l for l in open(baseline) if l.strip() and not l.startswith("#")])
    text = markdown(rows) + "\nprose-counts baseline: %d\n" % n_baseline + ORDER.format(reached=reached, no_angle=no_angle,
                                         needs_input=needs_input, reached_list=reached_list,
                                         questions=questions, question_list=question_list)
    print(text)
    if args.write:
        open(REPORT, "w", encoding="utf-8").write(text)
        print("\nwrote %s" % REPORT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

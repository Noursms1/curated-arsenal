# Tool consolidation

150 tool ids were generated across many iterations, from 147 scripts, so the
registry carries a lot of near-duplicates: the same check written five times, or
a v1 and a v41 of the same scanner. This is the grouping, the duplicates, and
what was merged.

## Counts

| measure | count |
| --- | --- |
| tools in the catalogue | 150 ids, from 147 scripts |
| deprecated, replaced by a canonical tool | 21 |
| canonical | 36 |
| still a merge candidate | 93 |
| duplicate families left open | 31 |

Nothing was deleted. A deprecated tool keeps its file and its id:
`POST /api/run_tool/<deprecated_id>` runs the canonical tool and reports
`aliased_from`, so a bookmark or a saved scan link keeps working, and every merge
is reversible by clearing the flag.

## Groups

| group | tools | canonical | deprecated | open candidates |
| --- | --- | --- | --- | --- |
| `api_security` | 14 | 1 | 1 | 12 |
| `build_audit` | 3 | 3 | 0 | 0 |
| `cloud_security` | 15 | 0 | 0 | 15 |
| `crypto_tls` | 10 | 2 | 2 | 6 |
| `dns_reconnaissance` | 8 | 3 | 1 | 4 |
| `encoding_utilities` | 3 | 2 | 1 | 0 |
| `malware_analysis` | 11 | 2 | 0 | 9 |
| `network_discovery` | 8 | 3 | 2 | 3 |
| `osint` | 14 | 2 | 1 | 11 |
| `smart_contract_security` | 22 | 6 | 5 | 11 |
| `subdomain_enumeration` | 12 | 1 | 3 | 8 |
| `web_injection_testing` | 16 | 3 | 0 | 13 |
| `web_scanning` | 11 | 7 | 2 | 2 |

## Merged (21, three of them renames)

Applied only where the evidence was unambiguous: a byte-identical file, an older
version of the same tool, a strict subset of the canonical's function, or a tool
that crashes while its sibling completes. The last column is what the verifier
saw for the deprecated tool, so a reader knows what state it is in.

| deprecated | canonical | what the verifier saw |
| --- | --- | --- |
| `address_validator` | `wallet_address_validator` | works |
| `base64_payload_extractor` | `multi_decoder_v2` | works |
| `cidr_subnet_calc` | `cidr_subnet_calculator` | works |
| `crtsh_subdomain_enumerator` | `subenum1` | works |
| `domain_scanner` | `advanced_domain_scanner_v2` | broken |
| `domain_scanner_v2` | `advanced_domain_scanner_v2` | works |
| `eth_address_validator` | `wallet_address_validator` | broken |
| `evm_address_validator` | `wallet_address_validator` | works |
| `evm_wallet_validator` | `wallet_address_validator` | works |
| `graphql_introspection` | `graphql_introspection_v92` | broken |
| `hash_identifier` | `password_hash_identifier_hashcat_hash_mo` | works |
| `leak_monitor` | `leak_monitor_v2` | needs_network |
| `port_scanner` | `port_scanner_v41_final` | needs_network |
| `port_scanner_v4` | `port_scanner_v41_final` | needs_network |
| `pwd_strength_analyzer` | `password_strength_analyzer` | works |
| `subdomain_enum` | `subenum1` | needs_network |
| `subenum` | `subenum1` | needs_network |
| `wallet_validator` | `wallet_address_validator` | works |

## Left open, by family

These are the duplicates worth merging next. Each family needs a behaviour
comparison before anything is retired, because the members differ in what they
check, not only in style. The suggested keeper is the member that ran cleanly
against the local target and covers the most ground; it is a starting point, not
a decision.

| family | members | states seen | suggested keeper | lines |
| --- | --- | --- | --- | --- |
| `subdomain_enumeration`, `subdomain_enumeration_v2`, `subdomain_enumeration_v70`, `certificate_transparency`, `certificate_transparency_v11`, `crtsh`, `subdomain_finder_via_certificate_transpa`, `subdomain_archive_fetcher` | 8 | needs_network, works | `subdomain_enumeration` (works) | 210 |
| `dns_records`, `dns_records_v3`, `dns_records_enumerator_a_aaaa_mx_txt_ns`, `dns_resolver` | 4 | needs_network, works | `dns_records_enumerator_a_aaaa_mx_txt_ns` (works) | 208 |
| `tcp_connect_scanner`, `tcp_port_scanner`, `ipv6_port_scanner` | 3 | works | `tcp_connect_scanner` (works) | 129 |
| `sqli`, `sqli_v343`, `sql_injection_error_based_time_based_boo` | 3 | works | `sqli_v343` (works) | 213 |
| `ssrf`, `ssrf_v7` | 2 | needs_network | `ssrf_v7` (needs_network) | 201 |
| `open_redirect`, `open_redirect_v1`, `open_redirect_checker`, `open_redirect_advanced_30_bypass_payload` | 4 | needs_network, works | `open_redirect_advanced_30_bypass_payload` (works) | 232 |
| `csrf`, `csrf_tester_token_presence_token_validat` | 2 | works | `csrf_tester_token_presence_token_validat` (works) | 232 |
| `idor_test`, `idor_test_v82` | 2 | works | `idor_test` (works) | 215 |
| `cloud_metadata`, `cloud_metadata_v4`, `cloud_metadata_v104`, `cloud_metadata_ssrf_tester_aws_gcp_azure` | 4 | needs_network, works | `cloud_metadata_ssrf_tester_aws_gcp_azure` (works) | 283 |
| `s3_buckets`, `s3_buckets_v12`, `s3_buckets_v84` | 3 | needs_credential, works | `s3_buckets_v84` (works) | 159 |
| `subdomain_takeover`, `subdomain_takeover_v0`, `subdomain_takeover_v78`, `subdomain_takeover_dangling_cname_s3_her` | 4 | works | `subdomain_takeover_v78` (works) | 218 |
| `cloud_assets`, `cloud_assets_v66` | 2 | needs_network | `cloud_assets_v66` (needs_network) | 143 |
| `azure_blob`, `azure_blob_v100` | 2 | works | `azure_blob` (works) | 177 |
| `api_key_leak`, `api_key_leak_v5` | 2 | works | `api_key_leak_v5` (works) | 229 |
| `graphql_introspection`, `graphql_introspection_v92`, `graphql_security_scanner_introspection_f`, `gql_assessor` | 4 | broken, works | `graphql_security_scanner_introspection_f` (works) | 270 |
| `oauth_misconfig`, `oauth_misconfig_v112`, `oauth_2_0_misconfig_tester_redirect_uri` | 3 | works | `oauth_2_0_misconfig_tester_redirect_uri` (works) | 303 |
| `jwt_analysis`, `jwt_analysis_v58`, `jwt_tester`, `jwt_forge` | 4 | works | `jwt_tester` (works) | 303 |
| `email_breach`, `email_breach_v421`, `email_breach_aggregator_hibp_leakcheck_d` | 3 | needs_network, untested, works | `email_breach` (works) | 116 |
| `github_secrets`, `github_secret_scanner_search_org_repos_f` | 2 | broken, needs_network | `github_secret_scanner_search_org_repos_f` (needs_network) | 269 |
| `social_media`, `social_media_v17`, `social_media_v74`, `social_media_osint_username_enumeration` | 4 | needs_network | `social_media_osint_username_enumeration` (needs_network) | 258 |
| `wayback_urls`, `wayback_machine_url_extractor_js_files_f` | 2 | needs_network, works | `wayback_machine_url_extractor_js_files_f` (works) | 203 |
| `pe_analysis`, `pe_analysis_v17`, `pe_analysis_v96`, `pe_file_analyzer_imports_exports_section` | 4 | untested | `pe_file_analyzer_imports_exports_section` (untested) | 290 |
| `yara_matching`, `yara_matching_v108`, `yara_rule_tester_validate_rules_against` | 3 | works | `yara_rule_tester_validate_rules_against` (works) | 271 |
| `macro_extraction`, `macro_extraction_v533` | 2 | untested | `macro_extraction_v533` (untested) | 209 |
| `tls_analysis`, `tls_ssl_analyzer_cert_chain_cipher_suite` | 2 | needs_network | `tls_ssl_analyzer_cert_chain_cipher_suite` (needs_network) | 217 |
| `weak_hash`, `weak_crypto_detector_md5_sha1_des_usage` | 2 | works | `weak_crypto_detector_md5_sha1_des_usage` (works) | 244 |
| `reentrancy`, `reentrancy_v88`, `reentrancy_detector`, `reentrancy_scanner`, `smart_contract_scanner_reentrancy_intege` | 5 | needs_credential, works | `smart_contract_scanner_reentrancy_intege` (works) | 223 |
| `integer_overflow`, `integer_overflow_v62` | 2 | needs_network, works | `integer_overflow_v62` (works) | 230 |
| `erc20_allowance_checker`, `erc20_approval_checker`, `token_allowance_checker`, `token_approval_checker` | 4 | broken, needs_network, works | `erc20_allowance_checker` (works) | 58 |
| `password_strength_analyzer`, `pwd_strength_analyzer1` | 2 | works | `pwd_strength_analyzer1` (works) | 460 |
| `domain_scanner`, `advanced_scanner`, `websecscanner` | 3 | broken, needs_network, works | `websecscanner` (works) | 231 |

## Naming problems worth a decision

- `wallte` is an ERC-20 allowance reader, not a wallet validator.
- `ipv6_range_scanner` is an IPv6 HTTP scanner and `ipv6_port_scanner` is the range
  port scanner: the two names are swapped.
- `pwd_strength_analyzer1` had no review file at all. It has one now.
- `subdomain_enumeration_v70`, `social_media_v74`, `port_scanner_v41_final` and
  `cloud_metadata_v104` carry build numbers that say nothing about what changed.

## How to retire another one

1. `python scripts/verify_tools.py --only <a> <b>` to see both run against the local
   target.
2. If one is a superset, add the pair to `DEPRECATIONS` in
   `scripts/apply_registry.py`.
3. Run `python scripts/apply_registry.py`, then `python -m pytest -q`.

# Tool consolidation

144 tools were generated across many iterations, so the registry carries a lot
of near-duplicates: the same check written five times, or a v1 and a v41 of the
same scanner. This is the grouping, the duplicates, and what was merged.

Registry fields now carry the state of each tool:

| field | meaning |
| --- | --- |
| `function_group` | one of the 12 groups below |
| `version` | reported as `tool_version` in every API response |
| `deprecated` | true when a canonical tool replaces it |
| `replaced_by` | the canonical tool id |
| `merge_status` | `canonical`, `deprecated` or `merge_candidate` |

Deprecated tools still resolve: `POST /api/run_tool/<deprecated_id>` runs the
canonical tool and returns `aliased_from` in the result. Nothing was deleted,
so every merge is reversible by clearing the flag.

## Groups

| group | tools | canonical | deprecated |
| --- | --- | --- | --- |
| `api_security` | 14 | 14 | 0 |
| `cloud_security` | 15 | 15 | 0 |
| `crypto_tls` | 10 | 8 | 2 |
| `dns_reconnaissance` | 8 | 7 | 1 |
| `encoding_utilities` | 3 | 2 | 1 |
| `malware_analysis` | 11 | 11 | 0 |
| `network_discovery` | 8 | 6 | 2 |
| `osint` | 14 | 13 | 1 |
| `smart_contract_security` | 22 | 17 | 5 |
| `subdomain_enumeration` | 12 | 9 | 3 |
| `web_injection_testing` | 16 | 16 | 0 |
| `web_scanning` | 11 | 9 | 2 |

## Merged now (17)

Applied automatically because the duplicate is byte-identical, an earlier
version of the same tool, or a strict subset of the canonical's function.

| deprecated | canonical | why |
| --- | --- | --- |
| `port_scanner` | `port_scanner_v41_final` | byte-identical file |
| `port_scanner_v4` | `port_scanner_v41_final` | 97% identical, older version |
| `leak_monitor` | `leak_monitor_v2` | byte-identical file |
| `domain_scanner` | `advanced_domain_scanner_v2` | identical to `domain_scanner_v2`, which the v99 scanner supersedes |
| `domain_scanner_v2` | `advanced_domain_scanner_v2` | 142-line basic scanner vs 538-line version with scoring |
| `subenum` | `subenum1` | v1 of the same tool: 3 sources vs 5 |
| `subdomain_enum` | `subenum1` | crt.sh-only subset of a 5-source enumerator |
| `crtsh_subdomain_enumerator` | `subenum1` | single-source crt.sh lookup, same function |
| `cidr_subnet_calc` | `cidr_subnet_calculator` | basic vs full calculator of the same tool |
| `address_validator` | `wallet_address_validator` | 29-line regex check, no checksum |
| `evm_address_validator` | `wallet_address_validator` | 28-line duplicate |
| `evm_wallet_validator` | `wallet_address_validator` | 27-line duplicate |
| `wallet_validator` | `wallet_address_validator` | 14-line duplicate |
| `eth_address_validator` | `wallet_address_validator` | duplicate EIP-55 validator |
| `hash_identifier` | `password_hash_identifier_hashcat_hash_mo` | length-only identifier; the canonical also maps hashcat modes |
| `pwd_strength_analyzer` | `password_strength_analyzer` | entropy-only subset |
| `base64_payload_extractor` | `multi_decoder_v2` | one decoder out of the multi-decoder |

`wallet_address_validator` was itself wrong before this work: it used
`hashlib.sha3_256`, which is not keccak256, so every EIP-55 checksum check
returned the wrong answer. It now uses `eth_utils.keccak` and reports
`checksum_verified: false` instead of a wrong result when the keccak backend
is missing.

## Left as a plan (95 merge candidates)

These need a behaviour comparison before anything is retired, because the two
tools of a pair may differ in what they actually check.

- `subdomain_enumeration`: `crtsh`, `certificate_transparency`,
  `certificate_transparency_v11`, `subdomain_enumeration`,
  `subdomain_enumeration_v2`, `subdomain_enumeration_v70`,
  `subdomain_finder_via_certificate_transpa`, `subdomain_archive_fetcher`
- `dns_reconnaissance`: `dns_records`, `dns_records_v3`,
  `dns_records_enumerator_a_aaaa_mx_txt_ns`, `dns_resolver`
- `network_discovery`: `tcp_connect_scanner`, `tcp_port_scanner`,
  `ipv6_port_scanner`
- `web_injection_testing`: `sqli`, `sqli_v343`,
  `sql_injection_error_based_time_based_boo`; `ssrf`, `ssrf_v7`;
  `open_redirect`, `open_redirect_v1`, `open_redirect_checker`,
  `open_redirect_advanced_30_bypass_payload`; `csrf`,
  `csrf_tester_token_presence_token_validat`; `idor_test`, `idor_test_v82`
- `web_scanning`: `advanced_scanner`, `websecscanner`
- `api_security`: `api_key_leak`, `api_key_leak_v5`; `graphql_introspection`,
  `graphql_introspection_v92`, `graphql_security_scanner_introspection_f`,
  `gql_assessor`; `oauth_misconfig`, `oauth_misconfig_v112`,
  `oauth_2_0_misconfig_tester_redirect_uri`; `jwt_analysis`,
  `jwt_analysis_v58`, `jwt_tester`, `jwt_forge`
- `cloud_security`: `cloud_metadata`, `cloud_metadata_v4`,
  `cloud_metadata_v104`, `cloud_metadata_ssrf_tester_aws_gcp_azure`;
  `s3_buckets`, `s3_buckets_v12`, `s3_buckets_v84`; `subdomain_takeover`,
  `subdomain_takeover_v0`, `subdomain_takeover_v78`,
  `subdomain_takeover_dangling_cname_s3_her`; `cloud_assets`,
  `cloud_assets_v66`; `azure_blob`, `azure_blob_v100`
- `osint`: `email_breach`, `email_breach_v421`,
  `email_breach_aggregator_hibp_leakcheck_d`; `github_secrets`,
  `github_secret_scanner_search_org_repos_f`; `social_media`,
  `social_media_v17`, `social_media_v74`,
  `social_media_osint_username_enumeration`; `wayback_urls`,
  `wayback_machine_url_extractor_js_files_f`
- `crypto_tls`: `tls_analysis`, `tls_ssl_analyzer_cert_chain_cipher_suite`;
  `weak_hash`, `weak_crypto_detector_md5_sha1_des_usage`;
  `password_strength_analyzer`, `pwd_strength_analyzer1`
- `malware_analysis`: `pe_analysis`, `pe_analysis_v17`, `pe_analysis_v96`,
  `pe_file_analyzer_imports_exports_section`; `yara_matching`,
  `yara_matching_v108`, `yara_rule_tester_validate_rules_against`;
  `macro_extraction`, `macro_extraction_v533`
- `smart_contract_security`: `reentrancy`, `reentrancy_v88`,
  `reentrancy_detector`, `reentrancy_scanner`,
  `smart_contract_scanner_reentrancy_intege`; `integer_overflow`,
  `integer_overflow_v62`; `erc20_allowance_checker`,
  `erc20_approval_checker`, `token_allowance_checker`, `token_approval_checker`

Suggested order: pick the canonical by which tool covers the most cases, diff
the two `--help` surfaces, run both against a loopback target, then set
`deprecated` and `replaced_by` in `data/tools.json` and re-run the suite.
`scripts/apply_registry.py` holds the mapping and is idempotent, so a merge is
one line in `DEPRECATIONS` and one commit.

## Two naming problems worth a decision

- `wallte` is an ERC-20 allowance reader, not a wallet validator. It sits in
  `smart_contract_security` and is not deprecated, but the name should change.
- `ipv6_range_scanner` is an IPv6 **HTTP** scanner, not a range port scanner.
  Its id and its docstring disagree.

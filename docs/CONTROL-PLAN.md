# Control plan for the 61

Measured 2026-12-20 at `6f8b918`, when the registry held 72 live tools. The class sizes
below are that audit's, not today's registry (`docs/NUMBERS.md`).

`docs/PAIR-AUDIT.md` found 61 of the 72 live tools have no control: nobody has seen
them fire. This is the plan to change that, and the honest split of which ones can be
given one.

## The split

| class | count | what a control needs |
| --- | --- | --- |
| **A - local fixture** | 20 | a file, a string or a directory the tool reads. No network, fully deterministic, cheapest to build. |
| **B - local server** | 21 | a local HTTP, TLS, DNS or TCP endpoint that answers in a known shape. `engine/controls.py` already serves several of these. |
| **C - third party** | 20 | a public API we do not control (Etherscan, JSON-RPC, HIBP, crt.sh, Wayback, S3/Azure, geolocation). **No local control is possible.** These are measured against a recorded response or not at all. |

A tool in class C is not broken and not proven: it is unmeasurable without the third
party answering. The honest treatment is to say so per tool rather than invent a control
that proves nothing.

## Class A - local fixture (20)

- `jwt_decoder` (api_security)
- `android_manifest_audit` (build_audit)
- `ios_app_plist_audit` (build_audit)
- `source_tree_audit` (build_audit)
- `hardcoded_keys` (crypto_tls)
- `password_hash_identifier_hashcat_hash_mo` (crypto_tls)
- `password_strength_analyzer` (crypto_tls)
- `pwd_strength_analyzer1` (crypto_tls)
- `weak_crypto_detector_md5_sha1_des_usage` (crypto_tls)
- `cidr_subnet_calculator` (dns_reconnaissance)
- `multi_decoder_v2` (encoding_utilities)
- `url_extractor` (encoding_utilities)
- `file_signature_verifier` (malware_analysis)
- `macro_extraction_v533` (malware_analysis)
- `malware_analyzer` (malware_analysis)
- `pe_file_analyzer_imports_exports_section` (malware_analysis)
- `yara_rule_tester_validate_rules_against` (malware_analysis)
- `ipv6_range_port_scanner` (network_discovery)
- `snmp_community_tester` (network_discovery)
- `wallet_address_validator` (smart_contract_security)

## Class B - local server (21)

- `graphql_security_scanner_introspection_f` (api_security)
- `jwt_forge` (api_security)
- `jwt_tester` (api_security)
- `tls_ssl_analyzer_cert_chain_cipher_suite` (crypto_tls)
- `asn_ip_range_mapper_given_domain_find_al` (dns_reconnaissance)
- `dns_axfr_tester` (dns_reconnaissance)
- `dns_records_enumerator_a_aaaa_mx_txt_ns` (dns_reconnaissance)
- `port_scanner_v41_final` (network_discovery)
- `tcp_connect_scanner` (network_discovery)
- `erc20_allowance_reader` (smart_contract_security)
- `integer_overflow_v62` (smart_contract_security)
- `smart_contract_scanner_reentrancy_intege` (smart_contract_security)
- `csrf_tester_token_presence_token_validat` (web_injection_testing)
- `rest_api_fuzzer_endpoint_discovery_metho` (web_injection_testing)
- `xss_stored` (web_injection_testing)
- `advanced_domain_scanner_v2` (web_scanning)
- `advanced_scanner` (web_scanning)
- `bypass_403` (web_scanning)
- `ipv6_http_range_scanner` (web_scanning)
- `websecscanner` (web_scanning)
- `wprecon` (web_scanning)

## Class C - third party (20)

- `api_key_leak_v5` (api_security)
- `azure_blob_v100` (cloud_security)
- `cloud_assets_v66` (cloud_security)
- `cloud_metadata_ssrf_tester_aws_gcp_azure` (cloud_security)
- `s3_buckets_v84` (cloud_security)
- `subdomain_takeover_dangling_cname_s3_her` (cloud_security)
- `email_breach` (osint)
- `github_secret_scanner_search_org_repos_f` (osint)
- `ip_geolocation_lookup` (osint)
- `leak_monitor_v2` (osint)
- `social_media_osint_username_enumeration` (osint)
- `wayback_machine_url_extractor_js_files_f` (osint)
- `access_control` (smart_contract_security)
- `erc20_allowance_checker` (smart_contract_security)
- `gas_price_analyzer` (smart_contract_security)
- `is_contract_checker` (smart_contract_security)
- `wallet_activity_tracker_transactions_tok` (smart_contract_security)
- `crtsh` (subdomain_enumeration)
- `subdomain_archive_fetcher` (subdomain_enumeration)
- `subenum1` (subdomain_enumeration)

## Order of work

1. **Class A first** (20 tools): a fixture per tool, then run it the way the sweep does and
   record whether it fires and whether its finding carries a wire pair. A tool that reads a
   file has no excuse for prose evidence - it knows the bytes it read.
2. **Class B next** (21 tools): extend `engine/controls.py` with the endpoint each needs. The
   TLS, DNS and TCP ones need a listener each, which is more work than an HTTP path but the
   same idea.
3. **Class C** (20 tools): no control. Record, per tool, that it is unmeasurable locally and
   what the third party would have to answer to change that.

A tool with a control and a measured result is worth more than twenty that have neither.

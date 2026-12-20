# Benchmark: precision and recall on the controls

| field | value |
| --- | --- |
| project | `curated-arsenal` |
| commit | `6f8b918` |
| measured | 2026-12-21 |
| dataset | `controls-v2` (the fixtures in `engine/controls.py`) |
| positives | 16 |
| negatives | 13 |
| two-sided tools | 16 |
| one-sided tools | 2 |
| tools with no fixture | 55 |

## Aggregate

| metric | value | samples |
| --- | --- | --- |
| true positives | 16 | 16 positives |
| false negatives | 0 | 16 positives |
| true negatives | 7 | 13 negatives |
| false positives | 6 | 13 negatives |
| test run failures | 1 | not a classification |
| cannot_determine | 4 | not a classification |
| precision | 0.727 | 22 |
| recall | 1.000 | 16 |
| false positive rate | 46.2% | 13 |

**Zero errors in 13 negatives is not a zero error rate.** The 95% upper bound on the error rate, by the rule of three, is **60.0%**. One negative per capability cannot estimate that capability's own rate, so no per-capability rate is claimed below.

## Per tool

| tool | version | matrix status | sides | positive | negative | notes |
| --- | --- | --- | --- | --- | --- | --- |
| `access_control` | 1.0.0 | green | 2 | cannot_determine | cannot_determine | positive: You are using a deprecated V1 endpoint, switch to Etherscan API V2 using https://docs.etherscan.io/v2-migration; negative: You are using a deprecated V1 endpoint, switch to Etherscan API V2 using https://docs.e |
| `advanced_domain_scanner_v2` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `advanced_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `android_manifest_audit` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `api_key_leak_v5` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `asn_ip_range_mapper_given_domain_find_al` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `azure_blob_v100` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `bypass_403` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cidr_subnet_calculator` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cloud_assets_v66` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | 1.0.0 | green | 2 | true positive | false positive |  |
| `cookie_security_analyzer` | 1.0.0 | green | 2 | true positive | true negative |  |
| `cors_misconfig_probe` | 1.0.0 | green | 2 | true positive | true negative |  |
| `crtsh` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `csrf_tester_token_presence_token_validat` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `dns_axfr_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `dns_records_enumerator_a_aaaa_mx_txt_ns` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `email_breach` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `erc20_allowance_checker` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `erc20_allowance_reader` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `file_signature_verifier` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `gas_price_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `github_secret_scanner_search_org_repos_f` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `gql_assessor` | 1.0.0 | green | 2 | true positive | false positive |  |
| `graphql_security_scanner_introspection_f` | 1.0.0 | green | 2 | true positive | cannot_determine | negative: the introspection query returned no schema, so none of the checks could run |
| `hardcoded_keys` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `http_methods_tester` | 1.0.0 | green | 2 | true positive | false positive |  |
| `http_security_header_scanner` | 1.0.0 | green | 2 | true positive | true negative |  |
| `idor_test` | 1.0.0 | green | 2 | true positive | cannot_determine | negative: no object ids could be enumerated |
| `integer_overflow_v62` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ios_app_plist_audit` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ip_geolocation_lookup` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ipv6_http_range_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ipv6_range_port_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `is_contract_checker` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_decoder` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_forge` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `leak_monitor_v2` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `macro_extraction_v533` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `malware_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `multi_decoder_v2` | 1.0.0 | green | 1 | true positive | - |  |
| `oauth_2_0_misconfig_tester_redirect_uri` | 1.0.0 | green | 2 | true positive | true negative |  |
| `open_redirect_advanced_30_bypass_payload` | 1.0.0 | green | 2 | true positive | true negative |  |
| `password_hash_identifier_hashcat_hash_mo` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `password_strength_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `pe_file_analyzer_imports_exports_section` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `port_scanner_v41_final` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `pwd_strength_analyzer1` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `rest_api_fuzzer_endpoint_discovery_metho` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `s3_buckets_v84` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `smart_contract_scanner_reentrancy_intege` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `snmp_community_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `social_media_osint_username_enumeration` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `source_tree_audit` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `sql_injection_error_based_time_based_boo` | 1.0.0 | green | 2 | true positive | true negative |  |
| `ssrf_fetch_probe` | 1.0.0 | green | 2 | true positive | false positive |  |
| `subdomain_archive_fetcher` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `subdomain_takeover_dangling_cname_s3_her` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `subenum1` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `target_secret_exposure` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `tcp_connect_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `tls_ssl_analyzer_cert_chain_cipher_suite` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `url_extractor` | 1.0.0 | green | 1 | test run failure | - | positive: the run raised ArgError: Path arguments must stay inside the tool sandbox directory. |
| `wallet_activity_tracker_transactions_tok` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `wallet_address_validator` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `wayback_machine_url_extractor_js_files_f` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `weak_crypto_detector_md5_sha1_des_usage` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `websecscanner` | 1.0.0 | green | 2 | true positive | false positive |  |
| `wprecon` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `xss_reflected` | 1.0.0 | green | 2 | true positive | false positive |  |
| `xss_stored` | 1.0.0 | green | 2 | true positive | true negative |  |
| `yara_rule_tester_validate_rules_against` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |

## What is not measured, and why

- **Precision and the false positive rate cover 16 tools**, the ones with a negative twin. The other 57 have a positive fixture only or none, so their silence on a clean target is still unproven and no rate is computed for them.
- **Per-capability rates are not claimed.** One negative per capability estimates nothing about that capability; the aggregate is the only number with enough samples to state a bound.
- **Detection is not proof.** A tool that fires on its positive fixture has detected the condition it was built for. Whether that condition is exploitable on a real target is a different measurement, and this report does not make it.
- **The fixtures are ours.** They are built to be found; a real target is not. Recall here is a floor on the tool's behaviour, not a prediction of its yield.

## Previous run

The report this one replaced recorded: | false positives | 6 | 13 negatives |. It was measured on a different commit and is not comparable row by row; the aggregate is what moves.

## Reproduce

```
python3 scripts/benchmark.py --write
```

Each fixture is served from this process (`engine/controls.py`); nothing leaves the machine. A tool that needs a credential or a live service reports `cannot_determine` here for the same reason it does in `docs/TOOL-MATRIX.md`.

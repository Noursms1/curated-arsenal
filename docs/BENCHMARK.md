# Benchmark: precision and recall on the controls

**This table is about tool controls, and a control number is not a claim number.** The rows below
measure whether a tool's output carries the evidence its own fixture asks for. They do not measure
whether a claim reached `supported`, `unsupported` or `cannot_determine`, and no number here is a
verdict rate: the verdict model lives in `engine/proof_pack.py` and no published number has been
computed from it. Read `90.5%` as the controls doing what the controls are built to do, and read the
claim numbers when a run has produced them, under `docs/PUBLICATION-FORMAT.md`.

| field | value |
| --- | --- |
| project | `curated-arsenal` |
| commit | `7a79049` |
| measured | 2026-12-22 |
| dataset | `controls-v2` (the fixtures in `engine/controls.py`) |
| positives | 21 |
| negatives | 17 |
| two-sided tools | 13 |
| one-sided tools | 8 |
| tools with no fixture | 73 |

## The measurement this replaces

The table below was published before this run and is **superseded**, not deleted. It was measured on `1b29c30` on 2026-12-21, before the denominator fix: its positives and negatives were computed as true positives plus false negatives and true negatives plus false positives, so the four `cannot_determine` samples and the one crash left every denominator, and four controls that had fixtures had never been run at all. It is kept verbatim so the movement between the two measurements can be read, which is the whole point of taking a baseline before a fix rather than after it.

```markdown
# Benchmark: precision and recall on the controls

| field | value |
| --- | --- |
| project | `curated-arsenal` |
| commit | `e825644` |
| measured | 2026-12-22 |
| dataset | `controls-v2` (the fixtures in `engine/controls.py`) |
| positives | 21 |
| negatives | 17 |
| two-sided tools | 13 |
| one-sided tools | 8 |
| tools with no fixture | 73 |

## The measurement this replaces

The table below was published before this run and is **superseded**, not deleted. It was measured on `1b29c30` on 2026-12-21, before the denominator fix: its positives and negatives were computed as true positives plus false negatives and true negatives plus false positives, so the four `cannot_determine` samples and the one crash left every denominator, and four controls that had fixtures had never been run at all. It is kept verbatim so the movement between the two measurements can be read, which is the whole point of taking a baseline before a fix rather than after it.

```markdown
# Benchmark: precision and recall on the controls

| field | value |
| --- | --- |
| project | `curated-arsenal` |
| commit | `1b29c30` |
| measured | 2026-12-21 |
| dataset | `controls-v2` (the fixtures in `engine/controls.py`) |
| positives | 16 |
| negatives | 14 |
| two-sided tools | 13 |
| one-sided tools | 5 |
| tools with no fixture | 55 |

## Aggregate

| metric | value | samples |
| --- | --- | --- |
| true positives | 16 | 16 positives |
| false negatives | 0 | 16 positives |
| true negatives | 14 | 14 negatives |
| false positives | 0 | 14 negatives |
| test run failures | 1 | not a classification |
| cannot_determine | 4 | not a classification |
| precision | 1.000 | 16 |
| recall | 1.000 | 16 |
| false positive rate | 0.0% | 14 |

**Zero errors in 14 negatives is not a zero error rate.** The 95% upper bound on the error rate, by the rule of three, is **21.4%**. One negative per capability cannot estimate that capability's own rate, so no per-capability rate is claimed below.

## Per tool

| tool | version | matrix status | sides | positive | negative | notes |
| --- | --- | --- | --- | --- | --- | --- |
| `access_control` | 1.0.0 | green | 1 | cannot_determine | 0 of 1 silent | positive: You are using a deprecated V1 endpoint, switch to Etherscan API V2 using https://docs.etherscan.io/v2-migration; negative: You are using a deprecated V1 endpoint, switch to Etherscan API V2 using https://docs.e |
| `advanced_domain_scanner_v2` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `advanced_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `android_manifest_audit` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `api_key_leak_v5` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `asn_ip_range_mapper_given_domain_find_al` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `azure_blob_v100` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `bypass_403` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cidr_subnet_calculator` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cloud_assets_v66` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | 1.0.0 | green | 0 | true positive | - |  |
| `cookie_security_analyzer` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `cors_misconfig_probe` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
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
| `gql_assessor` | 1.0.0 | green | 0 | true positive | - |  |
| `graphql_security_scanner_introspection_f` | 1.0.0 | green | 1 | true positive | 0 of 1 silent | negative: the introspection query returned no schema, so none of the checks could run |
| `hardcoded_keys` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `http_methods_tester` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `http_security_header_scanner` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `idor_test` | 1.0.0 | green | 1 | true positive | 0 of 1 silent | negative: no object ids could be enumerated |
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
| `multi_decoder_v2` | 1.0.0 | green | 0 | true positive | - |  |
| `oauth_2_0_misconfig_tester_redirect_uri` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `open_redirect_advanced_30_bypass_payload` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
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
| `sql_injection_error_based_time_based_boo` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `ssrf_fetch_probe` | 1.0.0 | green | 0 | true positive | - |  |
| `subdomain_archive_fetcher` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `subdomain_takeover_dangling_cname_s3_her` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `subenum1` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `target_secret_exposure` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `tcp_connect_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `tls_ssl_analyzer_cert_chain_cipher_suite` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `url_extractor` | 1.0.0 | green | 0 | test run failure | - | positive: the run raised ArgError: Path arguments must stay inside the tool sandbox directory. |
| `wallet_activity_tracker_transactions_tok` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `wallet_address_validator` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `wayback_machine_url_extractor_js_files_f` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `weak_crypto_detector_md5_sha1_des_usage` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `websecscanner` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `wprecon` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `xss_reflected` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `xss_stored` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `yara_rule_tester_validate_rules_against` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |

## What is not measured, and why

- **Precision and the false positive rate cover 13 tools**, the ones with a negative twin. The other 60 have a positive fixture only or none, so their silence on a clean target is still unproven and no rate is computed for them.
- **Per-capability rates are not claimed.** One negative per capability estimates nothing about that capability; the aggregate is the only number with enough samples to state a bound.
- **Detection is not proof.** A tool that fires on its positive fixture has detected the condition it was built for. Whether that condition is exploitable on a real target is a different measurement, and this report does not make it.
- **The fixtures are ours.** They are built to be found; a real target is not. Recall here is a floor on the tool's behaviour, not a prediction of its yield.

## Previous run

The report this one replaced recorded: | false positives | 0 | 14 negatives |. It was measured on a different commit and is not comparable row by row; the aggregate is what moves.

## Reproduce
```

## Aggregate

Every fixture that ran is in this table, including the ones the tool could not answer. The denominator of each row is stated with it, so the arithmetic closes on the face of the report.

| state | count | denominator |
| --- | --- | --- |
| true positives | 19 | 21 positives run |
| false negatives | 0 | 21 positives run |
| true negatives | 14 | 17 negatives run |
| false positives | 0 | 17 negatives run |
| cannot_determine | 4 | 38 samples run |
| test run failures | 1 | 38 samples run |
| **samples run** | **38** | **21 positives + 17 negatives** |

| rate | value | of which samples |
| --- | --- | --- |
| detection, every positive run | 90.5% | 21 |
| recall, of classified samples | 1.000 | 19 of 21, 2 excluded |
| precision, of classified samples | 1.000 | 19 of 38, 5 excluded |
| false positive rate, of classified negatives | 0.0% | 14 of 17, 3 excluded |

## Coverage, conditional recall, and the floor

One number cannot carry all three of these. A fixture that never ran is absence of coverage, not a miss, and a rate computed over the positives that ran is not a rate over the dataset.

| number | value | what it is |
| --- | --- | --- |
| coverage | 100.0% | 21 of the 21 positive fixtures ran |
| conditional recall | 90.5% | 19 true positives of the 21 positives that ran |
| floor over the dataset | 90.5% | 19 true positives of all 21 positives, including the ones that never ran. A floor, not a recall |

## The identity this report has to close

| term | count |
| --- | --- |
| completed: fired, stayed silent, or could not determine | 37 |
| run errors | 1 |
| never ran | 0 |
| **dataset** | **38** |

37 + 1 + 0 = 38, the 21 positives and 17 negatives the dataset holds. If that identity did not close, this report would not have been written.

**Zero errors in 14 classified negatives is not a zero error rate.** The 95% upper bound on the error rate, by the rule of three, is **17.6%**. One negative per capability cannot estimate that capability's own rate, so no per-capability rate is claimed below.

## Per tool

| tool | version | matrix status | sides | positive | negative | notes |
| --- | --- | --- | --- | --- | --- | --- |
| `access_control` | 1.0.0 | green | 1 | cannot_determine | 0 of 1 silent | positive: You are using a deprecated V1 endpoint, switch to Etherscan API V2 using https://docs.etherscan.io/v2-migration; negative: You are using a deprecated V1 endpoint, switch to Etherscan API V2 using https://docs.e |
| `advanced_domain_scanner_v2` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `advanced_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `android_manifest_audit` | 1.1.0 | green | 0 | - | - | no fixture is declared for this tool |
| `api_key_leak_v5` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `apk_deeplink_map` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `apk_provenance` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `apk_surface` | 1.0.0 | green | 0 | true positive | - |  |
| `apk_version_diff` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `asn_ip_range_mapper_given_domain_find_al` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `azure_blob_v100` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `binding_map` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `bugcrowd_scope_manifest` | 1.0.0 | works, no finding | 0 | - | - | no fixture is declared for this tool |
| `bugcrowd_submission` | 1.0.0 | works, no finding | 0 | - | - | no fixture is declared for this tool |
| `bundle_extract` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `bypass_403` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cidr_subnet_calculator` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cloud_assets_v66` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | 1.0.0 | green | 0 | true positive | - |  |
| `cookie_security_analyzer` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `cors_misconfig_probe` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `crtsh` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `csrf_tester_token_presence_token_validat` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `dex_code` | 1.0.0 | green | 0 | true positive | - |  |
| `dns_axfr_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `dns_records_enumerator_a_aaaa_mx_txt_ns` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `elf_surface` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `email_breach` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `erc20_allowance_checker` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `erc20_allowance_reader` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `file_signature_verifier` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `gas_price_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `github_secret_scanner_search_org_repos_f` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `gql_assessor` | 1.0.0 | green | 0 | true positive | - |  |
| `graphql_security_scanner_introspection_f` | 1.0.0 | green | 1 | true positive | 0 of 1 silent | negative: the introspection query returned no schema, so none of the checks could run |
| `hardcoded_keys` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `http_methods_tester` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `http_security_header_scanner` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `idor_test` | 1.0.0 | green | 1 | true positive | 0 of 1 silent | negative: no object ids could be enumerated |
| `integer_overflow_v62` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `intigriti_scope_manifest` | 1.0.0 | works, no finding | 0 | - | - | no fixture is declared for this tool |
| `intigriti_submission` | 1.0.0 | works, no finding | 0 | - | - | no fixture is declared for this tool |
| `ios_app_plist_audit` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ip_geolocation_lookup` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ipv6_http_range_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ipv6_range_port_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `is_contract_checker` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_decoder` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_forge` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `leak_monitor_v2` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `macho_surface` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `macro_extraction_v533` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `malware_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `multi_decoder_v2` | 1.0.0 | green | 0 | true positive | - |  |
| `nuclei_scan` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `oauth_2_0_misconfig_tester_redirect_uri` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `open_redirect_advanced_30_bypass_payload` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `passive_enum` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `password_hash_identifier_hashcat_hash_mo` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `password_strength_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `pe_file_analyzer_imports_exports_section` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `port_scanner_v41_final` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `rea_adapter` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `rest_api_fuzzer_endpoint_discovery_metho` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `s3_buckets_v84` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `scope_read` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `security_lab` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `smart_contract_scanner_reentrancy_intege` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `snmp_community_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `social_media_osint_username_enumeration` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `source_tree_audit` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `sourcemap_recover` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `sql_injection_error_based_time_based_boo` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `ssrf_fetch_probe` | 1.0.0 | green | 0 | true positive | - |  |
| `string_table_decode` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `subdomain_archive_fetcher` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `subdomain_takeover_dangling_cname_s3_her` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `subenum1` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `surface_map` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `taint_flow` | 1.0.0 | green | 0 | true positive | - |  |
| `target_secret_exposure` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `tcp_connect_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `tls_ssl_analyzer_cert_chain_cipher_suite` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `url_extractor` | 1.0.0 | green | 0 | test run failure | - | positive: the run raised ArgError: Path arguments must stay inside the tool sandbox directory. |
| `wallet_activity_tracker_transactions_tok` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `wallet_address_validator` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `wayback_machine_url_extractor_js_files_f` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `weak_crypto_detector_md5_sha1_des_usage` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `websecscanner` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `wprecon` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `xss_reflected` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `xss_stored` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `yara_rule_tester_validate_rules_against` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |

## What is not measured, and why

- **Precision and the false positive rate cover 13 tools**, the ones with a negative twin. The other 81 have a positive fixture only or none, so their silence on a clean target is still unproven and no rate is computed for them.
- **Per-capability rates are not claimed.** One negative per capability estimates nothing about that capability; the aggregate is the only number with enough samples to state a bound.
- **Detection is not proof.** A tool that fires on its positive fixture has detected the condition it was built for. Whether that condition is exploitable on a real target is a different measurement, and this report does not make it.
- **The fixtures are ours.** They are built to be found; a real target is not. Recall here is a floor on the tool's behaviour, not a prediction of its yield.

## Previous run

The report this one replaced recorded: | false positives | 0 | 14 negatives |. It was measured on a different commit and is not comparable row by row; the aggregate is what moves.

## What did not run, and why

Every control in the dataset ran.

## What this run was

| field | value |
| --- | --- |
| commit | `e825644` |
| commit full | `e825644b90955a7da46541e742f8f14c2d236106` |
| python | 3.10.12 |
| platform | Linux-7.3.4-x86_64-with-glibc2.35 |
| per-tool timeout | 45 s |
| dataset version | `controls-v2` |

Fixture hashes, so a later run can be shown to have used the same inputs:

| control | fixture | sha256 |
| --- | --- | --- |
| `access_control` | served: `http://127.0.0.1:41683/api` | not a file, no hash |
| `apk_surface` | `planted.apk` | `bab83db84b4c50f6eaeede73916c11ca83f1e8dff1e5930e3da87aceb20f39ee` |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | served: `http://127.0.0.1:41683/` | not a file, no hash |
| `cookie_security_analyzer` | served: `http://127.0.0.1:41683/cookie-bare` | not a file, no hash |
| `cors_misconfig_probe` | served: `http://127.0.0.1:41683/cors-echo` | not a file, no hash |
| `dex_code` | `planted.apk` | `61096dcc6f392f87a1bc361981d28ce22dc29e1a1ad3a53f364ed8612acacabe` |
| `gql_assessor` | served: `http://127.0.0.1:41683/` | not a file, no hash |
| `graphql_security_scanner_introspection_f` | served: `http://127.0.0.1:41683/graphql` | not a file, no hash |
| `http_methods_tester` | served: `http://127.0.0.1:41683/methods` | not a file, no hash |
| `http_security_header_scanner` | served: `http://127.0.0.1:41683/noheaders` | not a file, no hash |
| `idor_test` | served: `http://127.0.0.1:41683/api/` | not a file, no hash |
| `multi_decoder_v2` | served: `YXJzZW5hbCBjb250cm9s` | not a file, no hash |
| `oauth_2_0_misconfig_tester_redirect_uri` | served: `http://127.0.0.1:41683/authorize?client_id=control&redirect_uri=https://client.e` | not a file, no hash |
| `open_redirect_advanced_30_bypass_payload` | served: `http://127.0.0.1:41683/redirect?url=1` | not a file, no hash |
| `sql_injection_error_based_time_based_boo` | served: `http://127.0.0.1:41683/sqli?q=1` | not a file, no hash |
| `ssrf_fetch_probe` | served: `http://127.0.0.1:41683/fetch?url=http://127.0.0.1/` | not a file, no hash |
| `taint_flow` | `flow.py` | `3d21a5a9fd47a9f5a7bba8f3b9d443aa3f7a315c651dd0e221382e1e81be195a` |
| `url_extractor` | `tmp0sgre05i.txt` | `d5c5e7b729abed23c28fa6a20defb30f28d0792071ecd7963a5be6474c31b506` |
| `websecscanner` | served: `http://127.0.0.1:41683/noheaders` | not a file, no hash |
| `xss_reflected` | served: `http://127.0.0.1:41683/reflect?q=1` | not a file, no hash |
| `xss_stored` | served: `http://127.0.0.1:41683/stored` | not a file, no hash |

## Reproduce

```
python3 scripts/benchmark.py --write
```

Each fixture is served from this process (`engine/controls.py`); nothing leaves the machine. A tool that needs a credential or a live service reports `cannot_determine` here for the same reason it does in `docs/TOOL-MATRIX.md`.
```

## Aggregate

Every fixture that ran is in this table, including the ones the tool could not answer. The denominator of each row is stated with it, so the arithmetic closes on the face of the report.

| state | count | denominator |
| --- | --- | --- |
| true positives | 19 | 21 positives run |
| false negatives | 0 | 21 positives run |
| true negatives | 14 | 17 negatives run |
| false positives | 0 | 17 negatives run |
| cannot_determine | 4 | 38 samples run |
| test run failures | 1 | 38 samples run |
| **samples run** | **38** | **21 positives + 17 negatives** |

| rate | value | of which samples |
| --- | --- | --- |
| detection, every positive run | 90.5% | 21 |
| recall, of classified samples | 1.000 | 19 of 21, 2 excluded |
| precision, of classified samples | 1.000 | 19 of 38, 5 excluded |
| false positive rate, of classified negatives | 0.0% | 14 of 17, 3 excluded |

## Coverage, conditional recall, and the floor

One number cannot carry all three of these. A fixture that never ran is absence of coverage, not a miss, and a rate computed over the positives that ran is not a rate over the dataset.

| number | value | what it is |
| --- | --- | --- |
| coverage | 100.0% | 21 of the 21 positive fixtures ran |
| conditional recall | 90.5% | 19 true positives of the 21 positives that ran |
| floor over the dataset | 90.5% | 19 true positives of all 21 positives, including the ones that never ran. A floor, not a recall |

## The identity this report has to close

| term | count |
| --- | --- |
| completed: fired, stayed silent, or could not determine | 37 |
| run errors | 1 |
| never ran | 0 |
| **dataset** | **38** |

37 + 1 + 0 = 38, the 21 positives and 17 negatives the dataset holds. If that identity did not close, this report would not have been written.

**Zero errors in 14 classified negatives is not a zero error rate.** The 95% upper bound on the error rate, by the rule of three, is **17.6%**. One negative per capability cannot estimate that capability's own rate, so no per-capability rate is claimed below.

## Per tool

| tool | version | matrix status | sides | positive | negative | notes |
| --- | --- | --- | --- | --- | --- | --- |
| `access_control` | 1.0.0 | green | 1 | cannot_determine | 0 of 1 silent | positive: You are using a deprecated V1 endpoint, switch to Etherscan API V2 using https://docs.etherscan.io/v2-migration; negative: You are using a deprecated V1 endpoint, switch to Etherscan API V2 using https://docs.e |
| `advanced_domain_scanner_v2` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `advanced_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `android_manifest_audit` | 1.1.0 | green | 0 | - | - | no fixture is declared for this tool |
| `api_key_leak_v5` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `apk_deeplink_map` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `apk_provenance` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `apk_surface` | 1.0.0 | green | 0 | true positive | - |  |
| `apk_version_diff` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `asn_ip_range_mapper_given_domain_find_al` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `azure_blob_v100` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `binding_map` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `bugcrowd_scope_manifest` | 1.0.0 | works, no finding | 0 | - | - | no fixture is declared for this tool |
| `bugcrowd_submission` | 1.0.0 | works, no finding | 0 | - | - | no fixture is declared for this tool |
| `bundle_extract` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `bypass_403` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cidr_subnet_calculator` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cloud_assets_v66` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | 1.0.0 | green | 0 | true positive | - |  |
| `cookie_security_analyzer` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `cors_misconfig_probe` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `crtsh` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `csrf_tester_token_presence_token_validat` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `dex_code` | 1.0.0 | green | 0 | true positive | - |  |
| `dns_axfr_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `dns_records_enumerator_a_aaaa_mx_txt_ns` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `elf_surface` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `email_breach` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `erc20_allowance_checker` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `erc20_allowance_reader` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `file_signature_verifier` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `gas_price_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `github_secret_scanner_search_org_repos_f` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `gql_assessor` | 1.0.0 | green | 0 | true positive | - |  |
| `graphql_security_scanner_introspection_f` | 1.0.0 | green | 1 | true positive | 0 of 1 silent | negative: the introspection query returned no schema, so none of the checks could run |
| `hardcoded_keys` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `http_methods_tester` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `http_security_header_scanner` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `idor_test` | 1.0.0 | green | 1 | true positive | 0 of 1 silent | negative: no object ids could be enumerated |
| `integer_overflow_v62` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `intigriti_scope_manifest` | 1.0.0 | works, no finding | 0 | - | - | no fixture is declared for this tool |
| `intigriti_submission` | 1.0.0 | works, no finding | 0 | - | - | no fixture is declared for this tool |
| `ios_app_plist_audit` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ip_geolocation_lookup` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ipv6_http_range_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `ipv6_range_port_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `is_contract_checker` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_decoder` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_forge` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `jwt_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `leak_monitor_v2` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `macho_surface` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `macro_extraction_v533` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `malware_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `multi_decoder_v2` | 1.0.0 | green | 0 | true positive | - |  |
| `nuclei_scan` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `oauth_2_0_misconfig_tester_redirect_uri` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `open_redirect_advanced_30_bypass_payload` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `passive_enum` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `password_hash_identifier_hashcat_hash_mo` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `password_strength_analyzer` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `pe_file_analyzer_imports_exports_section` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `port_scanner_v41_final` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `rea_adapter` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `rest_api_fuzzer_endpoint_discovery_metho` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `s3_buckets_v84` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `scope_read` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `security_lab` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `smart_contract_scanner_reentrancy_intege` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `snmp_community_tester` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `social_media_osint_username_enumeration` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `source_tree_audit` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `sourcemap_recover` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `sql_injection_error_based_time_based_boo` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `ssrf_fetch_probe` | 1.0.0 | green | 0 | true positive | - |  |
| `string_table_decode` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `subdomain_archive_fetcher` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `subdomain_takeover_dangling_cname_s3_her` | 1.0.0 | cannot_determine | 0 | - | - | no fixture is declared for this tool |
| `subenum1` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `surface_map` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `taint_flow` | 1.0.0 | green | 0 | true positive | - |  |
| `target_secret_exposure` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `tcp_connect_scanner` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `tls_ssl_analyzer_cert_chain_cipher_suite` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `url_extractor` | 1.0.0 | green | 0 | test run failure | - | positive: the run raised ArgError: Path arguments must stay inside the tool sandbox directory. |
| `wallet_activity_tracker_transactions_tok` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `wallet_address_validator` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `wayback_machine_url_extractor_js_files_f` | 1.0.0 | unmeasured | 0 | - | - | no fixture is declared for this tool |
| `weak_crypto_detector_md5_sha1_des_usage` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `websecscanner` | 1.0.0 | green | 2 | true positive | 2 of 2 silent |  |
| `wprecon` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |
| `xss_reflected` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `xss_stored` | 1.0.0 | green | 1 | true positive | 1 of 1 silent |  |
| `yara_rule_tester_validate_rules_against` | 1.0.0 | green | 0 | - | - | no fixture is declared for this tool |

## What is not measured, and why

- **Precision and the false positive rate cover only the tools with a negative twin.** A tool with a positive fixture only, or none at all, has no silence to measure on a clean target, so no rate is computed for it. The per-tool table above says which side each tool has.
- **Per-capability rates are not claimed.** One negative per capability estimates nothing about that capability; the aggregate is the only number with enough samples to state a bound.
- **Detection is not proof.** A tool that fires on its positive fixture has detected the condition it was built for. Whether that condition is exploitable on a real target is a different measurement, and this report does not make it.
- **The fixtures are ours.** They are built to be found; a real target is not. Recall here is a floor on the tool's behaviour, not a prediction of its yield.

## Previous run

The report this one replaced recorded: | false positives | 0 | 14 negatives |. It was measured on a different commit and is not comparable row by row; the aggregate is what moves.

## What did not run, and why

Every control in the dataset ran.

## What this run was

| field | value |
| --- | --- |
| commit | `7a79049` |
| commit full | `7a790490bf3f238dae5142b58a47ad91296283f5` |
| python | 3.10.12 |
| platform | Linux-7.3.4-x86_64-with-glibc2.35 |
| per-tool timeout | 45 s |
| dataset version | `controls-v2` |

Fixture hashes, so a later run can be shown to have used the same inputs:

| control | fixture | sha256 |
| --- | --- | --- |
| `access_control` | served: `http://127.0.0.1:40235/api` | not a file, no hash |
| `apk_surface` | `planted.apk` | `bab83db84b4c50f6eaeede73916c11ca83f1e8dff1e5930e3da87aceb20f39ee` |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | served: `http://127.0.0.1:40235/` | not a file, no hash |
| `cookie_security_analyzer` | served: `http://127.0.0.1:40235/cookie-bare` | not a file, no hash |
| `cors_misconfig_probe` | served: `http://127.0.0.1:40235/cors-echo` | not a file, no hash |
| `dex_code` | `planted.apk` | `61096dcc6f392f87a1bc361981d28ce22dc29e1a1ad3a53f364ed8612acacabe` |
| `gql_assessor` | served: `http://127.0.0.1:40235/` | not a file, no hash |
| `graphql_security_scanner_introspection_f` | served: `http://127.0.0.1:40235/graphql` | not a file, no hash |
| `http_methods_tester` | served: `http://127.0.0.1:40235/methods` | not a file, no hash |
| `http_security_header_scanner` | served: `http://127.0.0.1:40235/noheaders` | not a file, no hash |
| `idor_test` | served: `http://127.0.0.1:40235/api/` | not a file, no hash |
| `multi_decoder_v2` | served: `YXJzZW5hbCBjb250cm9s` | not a file, no hash |
| `oauth_2_0_misconfig_tester_redirect_uri` | served: `http://127.0.0.1:40235/authorize?client_id=control&redirect_uri=https://client.e` | not a file, no hash |
| `open_redirect_advanced_30_bypass_payload` | served: `http://127.0.0.1:40235/redirect?url=1` | not a file, no hash |
| `sql_injection_error_based_time_based_boo` | served: `http://127.0.0.1:40235/sqli?q=1` | not a file, no hash |
| `ssrf_fetch_probe` | served: `http://127.0.0.1:40235/fetch?url=http://127.0.0.1/` | not a file, no hash |
| `taint_flow` | `flow.py` | `3d21a5a9fd47a9f5a7bba8f3b9d443aa3f7a315c651dd0e221382e1e81be195a` |
| `url_extractor` | `tmp43db3efn.txt` | `d5c5e7b729abed23c28fa6a20defb30f28d0792071ecd7963a5be6474c31b506` |
| `websecscanner` | served: `http://127.0.0.1:40235/noheaders` | not a file, no hash |
| `xss_reflected` | served: `http://127.0.0.1:40235/reflect?q=1` | not a file, no hash |
| `xss_stored` | served: `http://127.0.0.1:40235/stored` | not a file, no hash |

## Reproduce

```
python3 scripts/benchmark.py --write
```

Each fixture is served from this process (`engine/controls.py`); nothing leaves the machine. A tool that needs a credential or a live service reports `cannot_determine` here for the same reason it does in `docs/TOOL-MATRIX.md`.

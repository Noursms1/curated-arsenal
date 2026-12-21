# Tool consolidation

153 ids were generated across many iterations, from 152 scripts, so the registry carried a
lot of near-duplicates: the same check written five times, or a v1 and a v41 of the same
scanner. This is the grouping, what was merged, and what was left alone on purpose.

Every number in this document is the state at `6f8b918`, the commit the consolidation was
measured at; today's counts are in `docs/NUMBERS.md`. Tools registered after it are not in
these tables.

## Counts

| measure | before | after |
| --- | --- | --- |
| ids in the catalogue | 150 | 150 (an id is never deleted) |
| canonical tools | 36 | 72 |
| retired ids kept as aliases | 21 | 81 |
| open merge candidates | 93 | 0 |
| duplicate families | 31 | 0 |

Nothing was deleted. A retired id keeps its record and its file, and resolves to the tool
that runs: `POST /api/run_tool/<retired_id>` runs the canonical tool and reports
`aliased_from`, `/tool/<retired_id>` says what replaced it, and every alias points straight
at a live canonical tool rather than at another alias. Every merge is reversible by clearing
the flag in `scripts/apply_registry.py` and re-running it.

## Groups

| group | ids | canonical | retired |
| --- | --- | --- | --- |
| `api_security` | 14 | 7 | 7 |
| `build_audit` | 3 | 3 | 0 |
| `cloud_security` | 15 | 5 | 10 |
| `crypto_tls` | 10 | 6 | 4 |
| `dns_reconnaissance` | 8 | 4 | 4 |
| `encoding_utilities` | 3 | 2 | 1 |
| `malware_analysis` | 11 | 5 | 6 |
| `network_discovery` | 9 | 4 | 5 |
| `osint` | 14 | 6 | 8 |
| `smart_contract_security` | 23 | 9 | 14 |
| `subdomain_enumeration` | 12 | 4 | 8 |
| `web_injection_testing` | 16 | 8 | 8 |
| `web_scanning` | 12 | 10 | 2 |

The group whose automatically chosen tool moved is `osint`: the highest-confidence member
was `email_breach_aggregator_hibp_leakcheck_d`, which had never been run, and is now
`github_secret_scanner_search_org_repos_f`. The two groups the app runs by canonical
(`subdomain_enumeration` and `web_scanning`, in the recon workflow) did not change.

## Retired, by keeper

Each row is one canonical tool and the ids it absorbed. The keeper is the member that
runs cleanly and covers the most ground; where the members differ in what they check
rather than in style, they were left alone and are listed further down.

| canonical tool | absorbed | ids |
| --- | --- | --- |
| `advanced_domain_scanner_v2` | 2 | `domain_scanner`, `domain_scanner_v2` |
| `api_key_leak_v5` | 1 | `api_key_leak` |
| `azure_blob_v100` | 1 | `azure_blob` |
| `cidr_subnet_calculator` | 1 | `cidr_subnet_calc` |
| `cloud_assets_v66` | 1 | `cloud_assets` |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | 3 | `cloud_metadata`, `cloud_metadata_v104`, `cloud_metadata_v4` |
| `csrf_tester_token_presence_token_validat` | 1 | `csrf` |
| `dns_records_enumerator_a_aaaa_mx_txt_ns` | 3 | `dns_records`, `dns_records_v3`, `dns_resolver` |
| `email_breach` | 2 | `email_breach_aggregator_hibp_leakcheck_d`, `email_breach_v421` |
| `erc20_allowance_checker` | 3 | `erc20_approval_checker`, `token_allowance_checker`, `token_approval_checker` |
| `erc20_allowance_reader` | 1 | `wallte` |
| `github_secret_scanner_search_org_repos_f` | 1 | `github_secrets` |
| `graphql_security_scanner_introspection_f` | 2 | `graphql_introspection`, `graphql_introspection_v92` |
| `idor_test` | 1 | `idor_test_v82` |
| `integer_overflow_v62` | 1 | `integer_overflow` |
| `ipv6_http_range_scanner` | 1 | `ipv6_range_scanner` |
| `ipv6_range_port_scanner` | 1 | `ipv6_port_scanner` |
| `jwt_tester` | 2 | `jwt_analysis`, `jwt_analysis_v58` |
| `leak_monitor_v2` | 1 | `leak_monitor` |
| `macro_extraction_v533` | 1 | `macro_extraction` |
| `multi_decoder_v2` | 1 | `base64_payload_extractor` |
| `oauth_2_0_misconfig_tester_redirect_uri` | 2 | `oauth_misconfig`, `oauth_misconfig_v112` |
| `open_redirect_advanced_30_bypass_payload` | 3 | `open_redirect`, `open_redirect_checker`, `open_redirect_v1` |
| `password_hash_identifier_hashcat_hash_mo` | 1 | `hash_identifier` |
| `password_strength_analyzer` | 1 | `pwd_strength_analyzer` |
| `pe_file_analyzer_imports_exports_section` | 3 | `pe_analysis`, `pe_analysis_v17`, `pe_analysis_v96` |
| `port_scanner_v41_final` | 2 | `port_scanner`, `port_scanner_v4` |
| `s3_buckets_v84` | 2 | `s3_buckets`, `s3_buckets_v12` |
| `smart_contract_scanner_reentrancy_intege` | 4 | `reentrancy`, `reentrancy_detector`, `reentrancy_scanner`, `reentrancy_v88` |
| `social_media_osint_username_enumeration` | 3 | `social_media`, `social_media_v17`, `social_media_v74` |
| `sql_injection_error_based_time_based_boo` | 2 | `sqli`, `sqli_v343` |
| `ssrf_v7` | 1 | `ssrf` |
| `subdomain_finder_via_certificate_transpa` | 5 | `certificate_transparency`, `certificate_transparency_v11`, `subdomain_enumeration`, `subdomain_enumeration_v2`, `subdomain_enumeration_v70` |
| `subdomain_takeover_dangling_cname_s3_her` | 3 | `subdomain_takeover`, `subdomain_takeover_v0`, `subdomain_takeover_v78` |
| `subenum1` | 3 | `crtsh_subdomain_enumerator`, `subdomain_enum`, `subenum` |
| `tcp_connect_scanner` | 1 | `tcp_port_scanner` |
| `tls_ssl_analyzer_cert_chain_cipher_suite` | 1 | `tls_analysis` |
| `wallet_address_validator` | 5 | `address_validator`, `eth_address_validator`, `evm_address_validator`, `evm_wallet_validator`, `wallet_validator` |
| `wayback_machine_url_extractor_js_files_f` | 1 | `wayback_urls` |
| `weak_crypto_detector_md5_sha1_des_usage` | 1 | `weak_hash` |
| `yara_rule_tester_validate_rules_against` | 2 | `yara_matching`, `yara_matching_v108` |

## Deliberately not merged

These stay canonical. Each does something its neighbour does not, so a merge would
retire a capability rather than a duplicate.

| tool | why it stays |
| --- | --- |
| `crtsh` | The dedicated crt.sh CLI: its own output formats (`--format`, `--pretty`, `--include-wildcards`) and the tool `tests/test_registry.py` pins as canonical. This one is the single-source reader; the subdomain keeper aggregates five sources and does not probe. (An earlier version of this row said the keeper "validates live". It does not: `subenum1` reads crt.sh, Wayback, HackerTarget, OTX and URLScan and stops there. The live probe belongs to `subdomain_finder_via_certificate_transpa`, which is a merge candidate into `subenum1` precisely so the keeper can gain it.) |
| `subdomain_archive_fetcher` | The only Wayback CDX source in the catalogue. The subdomain keeper reads crt.sh, OTX and URLScan, not the archive. |
| `gql_assessor` | Finds GraphQL endpoints under a base URL before testing introspection. The keeper tests an endpoint you already have, and does not discover one. |
| `jwt_forge` | Re-signs and forges tokens against a wordlist, which is an attack the tester does not perform. `jwt_tester` checks a token's signing; this one makes them. |
| `password_strength_analyzer` | Scores with zxcvbn, a real model of guessability. |
| `pwd_strength_analyzer1` | Scores with entropy, character classes and a common-password list, and can generate candidates. Neither covered the other at this commit, so both stayed. **Retired since** in favour of `password_strength_analyzer` (`docs/TOOL-WIRING.md`), which is why this table now lists one tool fewer than it did. |
| `advanced_scanner` | Host recon: open ports, headers, TLS, WordPress paths, CORS. |
| `websecscanner` | URL-level checks: CORS, allowed methods, security headers. Different input, different findings, so it is not a subset of the scanner above. |

## Naming problems worth a decision

- `wallte` is an ERC-20 allowance reader, not a wallet validator. Its id is now an
  alias of `erc20_allowance_reader`.
- `ipv6_range_scanner` is an IPv6 HTTP scanner and `ipv6_port_scanner` is the range
  port scanner: the two names are swapped. Both ids are aliases now, of
  `ipv6_http_range_scanner` and `ipv6_range_port_scanner`.
- `subdomain_enumeration_v70`, `social_media_v74`, `port_scanner_v41_final` and
  `cloud_metadata_v104` carry build numbers that say nothing about what changed.
  Three of the four are aliases now.

## How to retire another one

1. `python scripts/verify_tools.py --only <a> <b>` to see both run against the local
   target.
2. If one covers the other, add the pair to `DEPRECATIONS` in
   `scripts/apply_registry.py`.
3. Run `python scripts/apply_registry.py`, then `python -m pytest -q`.
4. Add the row to the table above.


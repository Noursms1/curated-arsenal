# Which tools the pipeline can actually reach

One question per tool: **does anything in the scan path call it?** A tool that is green and
that nothing invokes is not an asset. It is maintenance debt that drifts while looking fine in a
count, and the count is what hides it.

Measured 2026-12-20 against the repository at `8b2f39e`, from the code rather than from memory:

- the pipeline's own what-to-test map (`engine/sources/whattotest.py::CAPABILITIES`) - the map the
  plan is built from, so a tool named there is reachable;
- the target-type planner (`engine/scan_planner.py`), which routes a source tree, an APK or an IPA to
  a tool by asset type rather than by capability;
- the surface planner (`engine/surface.py::entries_for`), which emits the CORS, reflected-input and
  redirect entries directly.

A tool is still runnable by hand through `/api/run_tool/<id>`, and that is not what this measures:
the question is whether a **scan** reaches it. A tool only a person can run is a button, and the
pipeline is supposed to be the thing that does not need a person.

The matrix (`docs/TOOL-MATRIX.md`) supplies each tool's status. Nothing here is a judgement about
whether a tool works: that is the matrix's question, and this is a different one.

## The number

| state | tools |
| --- | --- |
| wired, green | 40 |
| wired, not green | 5 |
| **green, unwired** | **24** |
| not green, unwired | 3 |
| total | 72 |

**24 of 72 tools are green and nothing in the pipeline calls them.** The middle state is the one that
matters: a green tool is a proven check, and 24 of them cannot run in a scan.

## Why: the map has no capability for four whole families

The map carries 30 capabilities - archive, asn, bundle_hygiene, bypass_403, certificate_transparency, cloud_assets, cookies, cors, csrf, dns, domain_sweep, graphql, headers, idor, ip_context, ipv6_http, jwt, methods, oauth, ports, redirect, rest_api, secrets, sqli, ssrf, subdomains, takeover, tls, wordpress, xss - and every one of them is a web, network or identity surface.
There is no capability that reaches the chain tools, the malware tools, the password and hash tools,
the OSINT tools, or the access-control tool. Those families were built, controlled and measured, and
the pipeline has no way to ask for them.

## Green and unwired

| tool | family | status |
| --- | --- | --- |
| `access_control` | access_control | green |
| `jwt_decoder` | auth_jwt | green |
| `jwt_forge` | auth_jwt | green |
| `erc20_allowance_checker` | chain | green |
| `erc20_allowance_reader` | chain | green |
| `gas_price_analyzer` | chain | green |
| `integer_overflow_v62` | chain | green |
| `is_contract_checker` | chain | green |
| `smart_contract_scanner_reentrancy_intege` | chain | green |
| `wallet_activity_tracker_transactions_tok` | chain | unmeasured |
| `wallet_address_validator` | chain | green |
| `cidr_subnet_calculator` | dns_recon | green |
| `dns_axfr_tester` | dns_recon | green |
| `multi_decoder_v2` | encoding | green |
| `file_signature_verifier` | malware | green |
| `macro_extraction_v533` | malware | cannot_determine |
| `malware_analyzer` | malware | green |
| `yara_rule_tester_validate_rules_against` | malware | green |
| `pe_file_analyzer_imports_exports_section` | network | green |
| `email_breach` | osint | unmeasured |
| `social_media_osint_username_enumeration` | osint | green |
| `api_key_leak_v5` | secrets | green |
| `github_secret_scanner_search_org_repos_f` | secrets | green |
| `leak_monitor_v2` | secrets | green |
| `password_hash_identifier_hashcat_hash_mo` | tls_crypto | green |
| `password_strength_analyzer` | tls_crypto | green |
| `pwd_strength_analyzer1` | tls_crypto | green |

## What happens next, in the order it will be done

1. `target_secret_exposure` becomes the first consumer of `engine/secrets.py`, which today has no
   caller at all, and it joins the `secrets` capability beside `hardcoded_keys` - the only tool that
   capability names, while three other secret tools (`api_key_leak_v5`,
   `github_secret_scanner_search_org_repos_f`, `leak_monitor_v2`) sit green and unreachable.
2. Each remaining family gets a capability in the map with what it can say and its limit, or the tool
   is retired. A capability is not a promise that the tool applies to every target: the map already
   refuses what a target cannot answer.
3. The duplicates go first: `password_strength_analyzer` and `pwd_strength_analyzer1` are two tools
   for one job and both are unwired, which makes the choice free rather than a trade.

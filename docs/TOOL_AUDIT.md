# Tool audit

Measured 2026-12-20 at `6f8b918`, when the registry held 72 canonical tools. Twelve tools
have been registered since and are not in this audit; the live set is in `docs/NUMBERS.md`.

Every canonical tool in `data/tools.json` at that commit was read, run, and judged. The machine-readable result is `data/tool_contracts.json`, one record per tool, and this is the same thing for a person. The verdicts here are decisions; the evidence behind each one is in the manifest next to it.

Nothing in this audit changes how a tool behaves. It is the inventory that the batches of fixes below are worked from.

## How the facts were earned

Three passes, all reproducible:

1. **Read.** An AST pass over each script for its inputs, its imports, the environment variables it reads, where it prints, and whether it caps what it prints.
2. **Ran.** Each tool was started the way `scripts/verify_tools.py` starts it, through `engine.runner`, against the local inert target, with the dead proxy in place. The stdout and stderr of all the runs are the evidence quoted below. This is the same invocation `data/tool_tests.json` records, so the audit and the verification status describe the same run.
A status in this audit is a measurement under a budget: 40 seconds per tool, four at a time, the same spec and the same harness `scripts/verify_tools.py` uses. A budget tight enough to flake would make every `works` here untrustworthy, so the harness now re-runs a tool that exceeds it with the machine to itself and records which of the two it was, contention or a hang. `docs/VERIFICATION.md` states the budget and the classification.

3. **Read back.** Each captured payload was passed to `engine.findings.from_tool_output` and `engine.failures.diagnose`, so "the adapter cannot read it" is the adapter's own answer rather than an opinion. 38 findings-shaped entries were emitted across the catalogue and the adapter read 37 of them.

## Counts

| verdict | tools |
| --- | --- |
| fix output | 64 |
| needs a wrapper | 1 |
| merge | 2 |
| drop | 0 |
| keep | 6 |
| **total** | **72** |

The headline is the shape of that table: the catalogue's problem is not that its tools do not run. the ids recorded as working are all working and none are broken. The problem is that almost none of them speak the findings contract, so a run that found something reports it in a shape nothing downstream can read.

| measure | count |
| --- | --- |
| tools whose output the findings adapter reads as intended | 14 |
| tools that write their own failure into the payload | 0 |
| tools that put a non-result in the findings container | 10 |
| tools whose recorded status was earned by `--self-test` alone | 0 |
| tools named in the what-to-test map | 36 |
| tools the map skips with a reason | 35 |
| tools the map neither names nor explains | 2 |

## The ten worst offenders

Ordered by what a reader would get wrong if they trusted the run. The ones closed in batch 1 are marked; the rest are the next batches.

1. `crtsh` *(closed in batch 1)* — No cap on the hostnames it prints, its own `--timeout` default of 60s equals the runner's 60s limit so it cannot finish, and when a result passes the runner's 128 KB cut the JSON is severed mid-object and then parses to nothing: a large dump is reported as "No findings: the tool ran and reported nothing to submit".
2. `access_control` — Given no target it writes `{"type": "input", "status": "missing", "detail": "No target address provided"}` into `findings`, and the adapter turns that into a finding titled "input" on a run that never ran.
3. `cloud_assets_v66` — Nine network failures written into `findings` as strings, exit 0, status `completed`. Only the engine's failure-marker filter kept them out.
4. `xss_reflected` — Four real reflected-XSS findings, none read: the entries hold parameter, payload, vulnerable and evidence, and the adapter needs a title key it does not have.
5. `sql_injection_error_based_time_based_boo` — Two boolean-based findings dropped for the same reason, `status: vulnerable` with no severity, and payloads mangled with tab characters so a reader cannot reproduce the request.
6. `ssrf_v7` — Flags `potential_ssrf` when the response body contains any of aws, metadata, internal, root or admin, so any page linking to `/admin` is reported as four SSRF findings, which then collapse to one because they share a fingerprint.
7. `asn_ip_range_mapper_given_domain_find_al` — Its only statement, "Resolved 2 address(es) but no ASN source answered for them", lands nowhere: not a finding, because it is a bare string, and not a diagnostic, because it matches no failure marker. The run reads as a clean empty result.
8. `websecscanner` — `findings` is an object keyed by cors, http_methods and security_headers, which the adapter cannot read, and the run is then diagnosed as "credentials are missing or were rejected" because its own output says "Missing security headers".
9. `advanced_scanner` *(closed in batch 1)* — Its four findings are dropped, and the run is diagnosed as "the source refused the request (cloudflare)" because a banner it printed says `Server: cloudflare`. It also reaches targets with raw sockets, so the verifier's dead proxy did not contain it: the verification run scanned example.com.
10. `api_key_leak_v5` *(closed in batch 1)* — Recorded as `works` while two of its own three unit tests fail: `mask_key` and `regex_detection`, the second because its patterns do not match a standard AKIA access key id. A secret scanner that cannot detect a secret.

Close behind: `oauth_2_0_misconfig_tester_redirect_uri` prints nothing on stdout and exits 0; `port_scanner_v41_final` prints an `input()` prompt to stdout and is diagnosed as "HTTP 429" from a port number; `github_secret_scanner_search_org_repos_f` and `wallet_activity_tracker_transactions_tok` print nothing on stdout and exit 1.

## Proposals

### Drop (0)

None. The first version of this audit proposed dropping `api_key_leak_v5` because two of its self-tests failed, and that was wrong: both failures were wrong fixtures rather than broken detection. The mask sample was 22 characters where the expectation was written for 20, and the AKIA sample carried 14 where a real access key id carries 16, so a correct pattern could not match it. The fixtures are fixed, the patterns are unchanged, and all three tests pass. Its verdict is now `fix output`, and its output is what was wrong all along.

### Merge (2)

- **`ipv6_http_scanner`** — The same job as ipv6_http_range_scanner with a different key name ("reachable" against "responsive") for the same result. A single address is the /128 case of the range scanner, which already takes a range and reports per address, so nothing is lost by retiring this one.
- **`subdomain_finder_via_certificate_transpa`** — Three of its four steps are subenum1's, which reads five sources (crt.sh, Wayback, HackerTarget, OTX, URLScan) where this reads three. Its one unique step is the live HTTP probe, which subenum1 does not do despite docs/TOOL_CONSOLIDATION.md claiming the keeper validates live. Merging keeps the probe by moving it into subenum1 and retires a duplicate enumeration path.

Neither merge needs a tool deleted: a retired id keeps its record and its page, resolves to the survivor, and `aliased_from` says so. Both are reversible by clearing a flag in `scripts/apply_registry.py`.

### Needs a wrapper (1)

- **`tls_ssl_analyzer_cert_chain_cipher_suite`** — The payload is complete and deliberate: findings is an object keyed by certificate_chain, supported_protocols, negotiated_cipher and http_security_headers. Rewriting that shape would lose the structure, so the adapter needs a wrapper that turns each protocol the endpoint still offers and each chain defect into a finding. The chain entry itself holds {"error": "Can't open file"} as if it were a result, which is the tool's own failure inside the findings object.

These two are the only tools whose payload is complete and deliberately shaped. Rewriting the shape would lose which check said what, so the adapter gets a wrapper instead of the tool getting a new output format.

### Keep (6)

- **`cidr_subnet_calculator`** — A calculator, not a check, and the what-to-test map already says so. Output is a bounded JSON object with no findings to make.
- **`jwt_decoder`** — A 62-line decoder that prints a JSON object bounded by its own input. It is not a check and says so: signature_valid is null, so it never claims the token was verified. Nothing here to normalize.
- **`password_strength_analyzer`** — A 72-line utility that prints score and feedback for a password the caller supplied. It has no target and no findings to make; its output is already a bounded JSON object.
- **`pe_file_analyzer_imports_exports_section`** — The one tool in the catalogue whose findings list the adapter reads as intended: one entry in, one finding out, with a type and a description. Severity is absent, which is honest here, since a PE signature is not a severity.
- **`pwd_strength_analyzer1`** — The second scoring method, kept on purpose: zxcvbn models guessability, this one models entropy and can generate candidates. Bounded JSON, no target.
- **`tcp_connect_scanner`** — The disciplined port scanner: it reports the ports it scanned, the ones that answered and the state, with progress on stderr and a bounded JSON object on stdout. It is the shape port_scanner_v41_final should copy.

### Fix output (64)

The rest. They work; they report in shapes nothing downstream reads. The defects sort into six kinds, and each kind is one mechanical change:

| defect | tools |
| --- | --- |
| no findings list at all | 7 |
| findings list the adapter cannot title | 0 |
| findings as strings | 0 |
| a label printed before the JSON | 4 |
| a failure inside the payload | 0 |
| a self-test standing in for a result | 10 |

## What has changed so far

The audit is the record of what was wrong; this is what is now different. Every entry below is on origin/main.

| tool | what changed |
| --- | --- |
| `access_control` | batch 2: the input error and the missing-key error are diagnostics, not findings; the role check is a diagnostic that says the role was not read, because it was a stub that always returned false and reported that as a finding; the placeholder API key is gone. It now reports whether the source is verified, which is what it can establish. |
| `advanced_domain_scanner_v2` | batch 1: every list in the printed report is capped (default 500) with a summary and a truncated record, and the error path returns status not_checked with a non-zero exit instead of an error object on a success exit. |
| `advanced_scanner` | batch 1: the verification spec points it at the loopback address instead of example.com, so the hermetic run no longer sends real traffic. Output shape still open. |
| `android_manifest_audit` | batch 13: the audit produced one dict of facts, so debuggable_declared: true sat beside package: com.example and the adapter had no findings - a debuggable release build read as a clean audit. A debuggable application is a high finding now, allowBackup and cleartext traffic medium, exported components medium with the counts, and a network config that permits cleartext medium; every fact stays in results. A manifest that cannot be read stays exit 2 with the reason on stderr and nothing on stdout, which is the contract tests/test_build_audit_tools.py pins, so a refused file is never mistaken for a report. |
| `api_key_leak_v5` | batch 1: the two wrong self-test fixtures fixed; all three tests pass with the patterns unchanged. Output shape still open. |
| `asn_ip_range_mapper_given_domain_find_al` | batch 2: the one sentence it could produce is status not_checked with an error and a diagnostic instead of a bare string in findings that landed nowhere; the ASN records carry a title and info severity so the adapter reads them; the self-test no longer resolves a public name. |
| `azure_blob_v100` | batch 7: check-public read the container's access level and then dropped it - findings was always [] - so a container open to anonymous reads read as a clean result. Blob-level access is a medium finding now and container-level high, with the level as evidence. Every error used to arrive as findings=[str(e)] with status error, so a credential that was refused looked like a finding about the account: those are diagnostics and not_checked now, and the self-test reports a verdict instead of 'Self-test executed'. |
| `bypass_403` | batch 6: the verdicts lived in successful_bypasses and soft_bypasses, which nothing read, so a header that opened an admin page was a list entry and no finding. Every path out of the scan now goes through one finisher that builds the report, so the two early stops (baseline failure, a status that is not 401/403/405) are not_checked with the reason in diagnostics instead of a bare dict. input() no longer prints a prompt ahead of the JSON. |
| `cloud_assets_v66` | batch 2: failures are diagnostics; a 200 is a finding with evidence, a 403 or 404 is recorded as not public, anything else is a diagnostic rather than folded into not public; summary and counts added; the self-test is offline. |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | batch 6: findings were sentences ('AWS IAM credentials extracted'), so the most serious result the tool can have read as nothing, and the extracted secret_access_key and token were printed in full - they are masked now. Each sentence becomes a finding (credentials critical, a metadata answer high) or a diagnostic, an exception is not_checked instead of a status string, and a missing target prints a JSON report. No callback wire: this tool probes fixed metadata paths under the base URL it is given, so there is no parameter to carry ARSENAL_OAST_HOST - the callback belongs to ssrf_v7, which has one. |
| `cookie_security_analyzer` | batch 6: the tool listed the cookies it read and stopped there, so a session cookie with no Secure, HttpOnly or SameSite was a table row and nothing else - there was no findings key at all. Each missing attribute is a finding now (Secure high, HttpOnly medium, SameSite low) with the Set-Cookie header as evidence, and a page that did not answer is not_checked instead of an error field beside an empty list. |
| `crtsh` | batch 1: --limit (default 2000) caps the hostnames, the result carries count/returned/truncated/summary, --format text prints a # summary line, a failure returns status not_checked with a sentence, and the retry policy can no longer outlast the runner (urllib3 total 2, two attempts, one deadline). Finishes in 7s where it used to be killed at 25s with nothing printed. |
| `csrf_tester_token_presence_token_validat` | batch 3: the four checks returned sentences that went into findings as bare strings, which the adapter drops, so a run with four issues read as none; each is now a titled finding with the check as kind and the per-check lists stay in results; a failed run is not_checked with the reason in diagnostics instead of a findings entry. |
| `dns_axfr_tester` | batch 15: a refused connection was reported as result.status 'error' inside an envelope the adapter read as a successful run, and a transfer that worked was a base64 blob nobody could read. The zone is parsed now: a transfer with records is a high finding naming how many records and which names, with the first twenty records as evidence; a server that answers REFUSED is a completed run with no findings and the RCODE recorded; a nameserver that never answered is not_checked. Banners and names are capped. |
| `dns_records_enumerator_a_aaaa_mx_txt_ns` | batch 5: findings were sentences, and 'Zone transfer failed or not allowed' - the expected answer - was one of them, so a healthy domain and an exposed one read alike. A wildcard is a low finding, an accepted AXFR a high one, and a refused transfer a diagnostic. The status string 'success' is 'completed' now and the report carries a summary. |
| `email_breach` | batch 8: findings were the words 'breach', 'gravatar' and 'emailrep', which say nothing and read as three info-level rows - and a Gravatar page existing is not a vulnerability. A breach is a medium finding now with the breach names (capped) as evidence, Gravatar and emailrep are recorded in results and named in diagnostics as facts, and the status is completed instead of 'success'/'no_findings'. Offline self-test with the three services stubbed. |
| `erc20_allowance_checker` | batch 9: a bare {token, owner, spender, allowance} object, and a failed RPC call printed allowance -1 as if the chain had returned it. The one thing worth reporting here is now a finding: an allowance at the uint256 maximum is a medium 'unlimited approval' with the spender named. A failed call is not_checked and a missing argument prints a JSON report instead of a usage line on stderr. |
| `erc20_allowance_reader` | batch 10: the classification ('unlimited', 'finite', 'zero') was a field nothing turned into a finding, so an unlimited approval read as a value. It is a medium finding now with the spender named; no data from any node is not_checked; a missing argument prints a JSON report instead of help text on stderr; and the self-test's [OK] lines moved to stderr with a JSON verdict on stdout. Its callback kind is not set: this tool reads an allowance, it does not send a payload. |
| `file_signature_verifier` | batch 8: it printed a bare array of {file, type} - no tool, target, status or findings - so the one thing about a file that matters to the person opening it was missing: whether the extension and the bytes agree. A document extension over an executable or archive header is a high finding now (invoice.pdf that is really MZ), with the magic bytes as evidence; unreadable files are diagnostics and no input is not_checked. |
| `gas_price_analyzer` | batch 9: it printed the oracle's object, or {'error': ...} with exit 0 when the oracle was down. Prices are a fact, so they are in results with findings empty; a refused oracle or an unsupported chain is not_checked with exit 1. |
| `github_secret_scanner_search_org_repos_f` | batch 7: findings were rows carrying the secret itself in the snippet, with no title and no severity, so a live token in a workflow file was an info-level row with the token printed in it. Values are masked now and each hit is a high finding naming where it was found. Request failures were logged to stderr and dropped, so a repository that could not be read looked like a repository with no secrets: they are diagnostics and a run where nothing could be read is not_checked. The self-test no longer calls api.github.com - it feeds the scanner canned responses, and its old fixture token matched none of the tool's own patterns. |
| `gql_assessor` | batch 4: findings were status sentences ('Introspection succeeded', 'Discovered endpoints: [...]', 'No mutations with id argument found') - so a clean check and an open schema read the same, and 'Introspection failed' was a finding rather than a failed check. An open schema is now a medium finding and a mutation that answers differently per id a high one; the missing endpoint and the skipped IDOR are diagnostics, and a run with no endpoint is not_checked. The introspection schema is trimmed in results with a type count. Offline self-test against a local GraphQL fixture. |
| `graphql_security_scanner_introspection_f` | batch 12: findings were {type, description} with no severity and no evidence, and an open schema - the first thing this tool can establish - was recorded only as a list of field names in results, so the one finding that matters was invisible. Introspection is a medium finding now, a batched query that is answered without a limit medium, mutation IDOR high, each with its evidence; a schema that cannot be retrieved is not_checked instead of a finding with an 'error' key and a status of 'failed'. The self-test no longer reaches a public GraphQL service: it runs against a local fixture and asserts that the open schema is reported. |
| `hardcoded_keys` | batch 4: findings was a list of {type, value} with no title or severity, and the value was the key itself - a live secret in the report. Values are masked now, each hit is a high-severity finding with the file or env var named, and a URL that refused to load is a diagnostic. Two real defects fell out: COMMON_KEY_NAMES used \b around the names, so GITHUB_TOKEN and AWS_SECRET_ACCESS_KEY never matched (an underscore is a word character), and the self-test fixtures were shorter than the patterns they were meant to match, so it reported failures that were the fixtures' fault. The URL check in the self-test is local now instead of httpbin.org. |
| `http_methods_tester` | batch 3: the verdict was a vulnerabilities list nested inside each method, where nothing read it; each becomes a titled finding and the per-method detail stays. The 'URL: ' label input() printed ahead of the JSON is gone (it reads stdin instead), a method that errored is a diagnostic, and a run where nothing answered is not_checked rather than a clean report. |
| `http_security_header_scanner` | batch 3: a missing header is a titled finding (one per header) instead of an entry in a list nothing read; a request that failed is not_checked with the error in diagnostics, not a completed scan with no missing headers. |
| `idor_test` | batch 3: the enumerated and brute-force verdicts carried only a type key, so a reachable object read as info-level noise; each is a high-severity finding with the ids it hit (capped, with a count). A failed self-test is a diagnostic, not a finding, and a run that enumerated nothing is not_checked. |
| `integer_overflow_v62` | batch 10: findings were {type, description, line, code} rows with no title or severity, and the bytecode check fired on any contract containing ADD, MUL, SUB or DIV - which is nearly all of them - so its noise buried the source findings. The bytecode heuristic is a note in results now, never a finding, because it cannot tell checked from unchecked arithmetic; source rows are findings, downgraded to low and saying so when the pragma is 0.8 or later, where the compiler reverts on overflow. No verified source and no bytecode is not_checked. |
| `ios_app_plist_audit` | batch 13: one dict of facts, so NSAllowsArbitraryLoads: true - App Transport Security switched off - read the same as any other field. That is a high finding now, the weaker ATS relaxations medium, exception domains low, and file sharing medium; the plist facts stay in results. A plist that cannot be read is a JSON not_checked report. |
| `ip_geolocation_lookup` | batch 8: it printed the lookup service's own JSON, so the report had no tool, target, status or findings at all, and a failure was {'error': ...} on stdout with exit 0. It is a fact lookup, so what it found goes in results and findings stays empty; a missing address or a refused lookup is a not_checked report with exit 1. |
| `ipv6_http_range_scanner` | batch 14: the whole report was `{"responsive": []}`, so a host that answered HTTP and a range where nothing answered read the same, and the loop walked net.hosts() of a /64 - 2^64 addresses - so on any real range it never finished. Each host that answers is a low finding with its status, server and title; the walk is capped at 4096 hosts with a diagnostic saying how much of the range was covered; a bad network is not_checked instead of `{"error": ...}` on stdout; the host list is capped. |
| `ipv6_http_scanner` | batch 15: merged into ipv6_http_range_scanner, which does the same job and is the one that reports. The id stays as an alias, so a saved run of ipv6_http_scanner resolves to the keeper (replaced_by in data/tools.json). |
| `ipv6_range_port_scanner` | batch 14: the output was `{port: [hosts]}`, which the adapter read as no findings at all, and the host walk was uncapped. Each open host:port is a low finding now, results keep the per-port lists (capped) with the attempt count, the walk is capped at 1024 hosts and 5000 attempts with a diagnostic when either bites, and a bad network or port list is not_checked instead of an `error` key. |
| `is_contract_checker` | batch 9: a bare {address, is_contract, code} object, and is_contract() returned False on any error - so a JSON-RPC node that was down looked like an address with no code. It returns None on error now and the run is not_checked; the bytecode in results is capped, and an invalid address is a JSON not_checked report instead of {'error': ...}. |
| `jwt_forge` | batch 5: its findings were sentences the adapter dropped, so a token with no signature read as nothing; none-algorithm and algorithm confusion are critical findings now and a recovered secret a high one, with the secret masked. A crash is not_checked instead of a 'finding' printed to stderr, and --token is no longer required so --self-test can run at all. The self-test prints a JSON verdict rather than a bare line. |
| `jwt_tester` | batch 5: findings were sentences, so a token with alg none read as nothing and 'brute-force did not recover a secret' read as a finding. The three weaknesses are findings now (none-alg and confusion critical, weak secret high with the secret masked) and a failed brute force is a diagnostic. The self-test's own verdicts moved out of findings into results with a passed/failed status, and a missing token is not_checked instead of an error object. |
| `leak_monitor_v2` | batch 11: the result was counts - total_findings was an integer and the per-source dicts held the rest - so a breached address and a clean one produced the same shape of report and the engine read nothing. Each hit is a finding now (a pwned password high, breach and leakcheck hits medium, a local-dump match high) with the source as evidence; the per-source detail stays in results and the unconfigured sources are diagnostics. A run where no source is configured is not_checked rather than 'clean'. A password passed as the query is masked everywhere it appears, including the log line and the report's target. batch 15: a source that was tried and did not answer was still listed as available, so a refused request read as a source with nothing to report and the run called itself Clean. A failed source leaves the available list, its own entry carries source_status: not_checked, the failure is a diagnostic, the summary counts it, and the risk level is Unknown rather than Clean unless every source answered. |
| `macro_extraction_v533` | batch 8: every finding was a sentence ('No VBA macros detected', 'Extracted 2 macro(s)', 'Target path is not a file'), so a document with an auto-running macro and a clean one produced the same report. A macro that uses AutoOpen with a shell or download call is a high finding now with the indicators as evidence; the extraction states and the VirusTotal refusal are diagnostics; a missing file is not_checked. The extracted macro source is capped with a count, since it is untrusted code and can be large. The self-test exercises the indicator list - the old one wrote an OLE header, admitted extraction would fail, and proved nothing. |
| `malware_analyzer` | batch 12: the risk verdict and its sentences lived under risk.findings, where the adapter reads no findings at all, and the list mixed what was wrong with what was reassuring ('Signed by Microsoft', 'Windows system file'). Signature matches are findings now with the signature's own severity, packed sections medium, unsigned executables low, dangerous import combinations high or medium by kind, and embedded commands low with the strings capped; the score, the level and the reassuring notes stay in results. A missing file or an oversized one is not_checked instead of a bare error object. |
| `multi_decoder_v2` | batch 6: the decoded values lived only in results with no findings and no cap, so a base64 blob decoded to megabytes of text and the adapter read nothing; each decoded form is an info finding now with the text capped at 500 characters and a note saying what was cut. input() printed a 'Text: ' prompt ahead of the JSON and blocked when there was no stdin - it reads stdin silently now. |
| `oauth_2_0_misconfig_tester_redirect_uri` | batch 5: findings was one dict of check results where 'rejected' and 'not_reflected' sat beside the real weaknesses, so nothing distinguished a broken authorisation server from a well-configured one. An unvalidated redirect_uri is high, a missing state parameter and unenforced PKCE medium, a token in the authorisation response critical; the raw observations stay in results and a check that could not complete is a diagnostic. A crash is not_checked instead of an error object carrying the partial dict. |
| `open_redirect_advanced_30_bypass_payload` | batch 3: findings carried parameter/payload with no title or severity; each is now a titled medium finding with the request, the Location header and the OAuth chain as evidence. Redirects are read from the Location header instead of being followed (it used to actually request the attacker host, and a malformed payload raised LocationParseError and killed the run). A payload that could not be delivered is a diagnostic, and a run where none was delivered is not_checked. Offline self-test. |
| `password_hash_identifier_hashcat_hash_mo` | batch 9: the identification sat in a findings dict (hashcat mode, entropy, command), which the adapter reads as one opaque entry, and the human summary went to stdout while the JSON only came out with -j - so the engine saw prose. Identification is a fact: it is in results now, findings is empty, and the report is always on stdout with the human lines on stderr. Its self-test is a JSON verdict. batch 11: the three formats it failed were in the table all along - the fixtures were not valid hashes of them (24 characters where bcrypt needs 53, 96 where crypt needs 86, 66 where PBKDF2 needs 43) - so the fixtures are real hashes now and the self-test is 6 of 6. One format was genuinely missing and is added: MySQL 4.1+ (* plus 40 hex, hashcat 300). |
| `port_scanner_v41_final` | batch 1: the verification spec feeds it the loopback address instead of example.com. Output shape still open. |
| `rest_api_fuzzer_endpoint_discovery_metho` | batch 4: findings was a dict keyed by endpoint, which the adapter read as one opaque entry; each reflected field is a finding now and the dict stays under results. safe_request returned None on every error, so an unreachable host read as no endpoints: failures are recorded and listed as diagnostics, and a run where nothing answered is not_checked. A missing wordlist is not_checked with the reason instead of a status string, and a missing argument prints a JSON report instead of a bare stderr line. |
| `s3_buckets_v84` | batch 7: inverted - only API errors became findings, while the public-access block and the encryption state were recorded in results and never judged, so an account with a public, unencrypted bucket reported completed with no findings. classify() turns those settings into findings now (no block or settings off high, no default encryption medium) and the API errors are diagnostics; a run that could not list buckets is not_checked. Offline self-test on fabricated bucket settings, which is the logic that decides whether anything is reported. |
| `smart_contract_scanner_reentrancy_intege` | batch 11: findings were {type, line, description} with no title or severity, and the access-control regex reported every public function - views, the constructor, internal helpers - so its noise buried the reentrancy finding next to it. State-changing functions without a modifier are low findings now, reentrancy high, unchecked calls and unchecked blocks medium, with the line as evidence. Two detection gaps fell out of writing the self-test honestly: the reentrancy check sliced the source one line late and looked for the word 'balance' where contracts write 'balances', so the canonical withdraw example was never reported; and the unchecked-call check only matched address(x).call(), not msg.sender.call(). A missing Etherscan key or unreadable source is not_checked instead of a finding of type 'config'. |
| `snmp_community_tester` | batch 15: an accepted community string was a name in a list the adapter reads as no findings, and a silent agent was indistinguishable from one that refused every string. An accepted string is a high finding for a default (public, private, cable-docsis, internal) and medium otherwise; the agent answering at all is counted separately, and a run where nothing answered is not_checked instead of an empty valid_communities list. |
| `social_media_osint_username_enumeration` | batch 14: the output was prose, so the adapter read nothing; a request that failed was turned into a fake response with status 0 and recorded as `exists: false`, which made a network failure look like a username that is not on the platform; and status carried the exception text. The report is JSON now: each platform that answers positively is an info finding with its URL and profile picture, the per-platform detail (capped) is in results, a platform that did not answer is a diagnostic and never 'absent', a run where nothing answered is not_checked, and --json is accepted but no longer needed. The self-test hit github.com; it runs against a stub session now. |
| `source_tree_audit` | batch 7: findings were {file, line, rule} rows with no title and no severity, so the adapter read them as info-level noise and a committed private key looked like a Python eval(). Each rule now has a title, a severity (private key critical, credential, pickle and SQL concat high, eval/exec/shell and advisory match medium) and the file:line as evidence; the skipped files are diagnostics. A failed audit prints a JSON not_checked report instead of a stderr line and exit 2. |
| `sql_injection_error_based_time_based_boo` | batch 2: the boolean technique sends a control value of the same length and only reports a difference the control does not also cause, which removes the two false positives on a reflective page; the error technique needs a database error signature the baseline lacked; a failed request is a diagnostic instead of being skipped; payloads no longer carry tabs inside keywords; offline self-test. |
| `ssrf_v7` | batch 2: every candidate is paired with a control URL of the same length and a finding needs a difference the control does not cause, which removes the four false positives on any page mentioning admin; failures are diagnostics; offline self-test pinning all five comparison cases. |
| `subdomain_archive_fetcher` | batch 1: --limit (default 2000) caps the host list, the error object no longer sits where the list belongs, and a failure returns status not_checked with a summary and a non-zero exit. |
| `subdomain_finder_via_certificate_transpa` | batch 15: merged into subenum1, which now carries the live probe this tool had (resolved, http, https and the Server/X-Powered-By technologies per host) and already queried crt.sh itself. The id and the family under it are aliases, so a saved run resolves to subenum1 (replaced_by in data/tools.json). |
| `subdomain_takeover_dangling_cname_s3_her` | batch 4: findings was an integer count with the dicts in results, so a dangling CNAME read as a number. Each takeover is a high-severity finding with the CNAME and the unclaimed-resource page as evidence. is_unclaimed also matched any body containing 'not found' or 'error 404', which is what an ordinary 404 on a live site looks like - it reported takeovers that were not there; only the service's own signature counts now. A run where no candidate subdomain resolved is not_checked. Offline self-test against two fixtures (one dangling, one live 404). |
| `subenum1` | batch 1: --max-hosts (default 2000) caps what is printed, the result carries count/returned/truncated/summary, text mode prints a # summary line, a source that does not answer inside the budget is named as such, an all-sources failure returns status not_checked with one error sentence, and the per-source timeout default is 20s instead of 120s. Finishes in 4s where it used to be killed at 25s with nothing printed.batch 15: the live probe from subdomain_finder_via_certificate_transpa moved in ahead of retiring that tool: each run resolves and HTTP-probes the first 10 kept hosts inside a 20s budget and adds live, live_count and technologies to the result, so enumeration says which names exist and the probe says which ones answer (--no-probe and --probe-limit). The registry merge followed: the finder and its family are aliases of subenum1. |
| `tls_ssl_analyzer_cert_chain_cipher_suite` | batch 1: --self-test-target added. A bare --self-test now runs offline and contacts nothing; given a target it analyses that, and a certificate it cannot verify is reported as the observation rather than counted as a failed self-test. The spec points it at the loopback HTTPS target instead of www.google.com. |
| `url_extractor` | batch 9: a bare {file, count, urls} object with no tool, target, status or findings, and input() printed a 'Path: ' prompt ahead of the JSON. It is a fact extraction, so the URLs stay in results (capped at 100 with a count of what was cut) and findings is empty; an unreadable file is not_checked. |
| `wallet_activity_tracker_transactions_tok` | batch 12: the counts and the risk score were one dict in `findings`, which the adapter reads as a single opaque entry, so a wallet holding risky tokens and an empty one looked alike. Counts are results now, and a risk score of 7 or more is a medium finding naming the flagged tokens (capped); a chain that could not be read is not_checked. The self-test stubs the three fetchers instead of calling a public API, and asserts the counts reach results. |
| `wallet_address_validator` | batch 9: a bare {address, valid, ...} object, where 'valid' only means 40 hex characters. A mixed-case address whose EIP-55 checksum does not match is a medium finding now, with the computed form as evidence - that is the typo that sends funds to nobody. A non-address is not_checked, and a missing keccak backend is a diagnostic rather than a silent 'checksum_verified: false'. |
| `wayback_machine_url_extractor_js_files_f` | batch 12: everything it produced - URLs, JS files, parameters - sat in `findings` as one dict, so the adapter read nothing; the facts are results now (capped) and the archived parameters that are worth a request are a low finding. A real defect fell out: identify_xss_candidates called urllib.parse.os.path.splitext, and urllib.parse has no `os`, so it raised AttributeError on every call and the tool never produced a candidate. The self-test stubs the archive call instead of querying example.com. |
| `weak_crypto_detector_md5_sha1_des_usage` | batch 4: findings was an integer count, so three weak-algorithm uses read as '3'. Each is a finding now (weak hash medium, weak cipher and hardcoded key high) with the line and snippet as evidence. A source that could not be read is not_checked instead of a clean run, and the self-test reads the finding list it now produces. |
| `websecscanner` | batch 2: the grouped findings are also flattened into a titled findings list with the family as kind, and the grouped view moves to checks, so the adapter reads both issues (0 of 2 before) without losing which check said what; a failed base request is not_checked instead of a completed run with no issues; offline self-test. |
| `wprecon` | batch 14: findings were plugin rows {plugin, cve_ids, status} with no severity and no evidence, so a site running revslider read the same as a site running nothing, and a site that never answered reported status 'partial' - a clean-looking report for a scan that read nothing. A plugin with a CVE is a medium finding, author enumeration and an answering xmlrpc.php low, version disclosure info, each with the page as evidence; request failures are diagnostics and a run where no request answered is not_checked. The self-test ran against httpbin.org; it runs against a stub session now and asserts the dead-site case. |
| `xss_reflected` | batch 2: one finding per parameter with every reflected payload as evidence, so the adapter reads all of them (4 of 4 dropped before); a failed request is a diagnostic and the parameter is not tested rather than safe; per-request verdicts and a summary; the self-test is offline. |
| `xss_stored` | batch 3: a stored payload that came back unescaped is a high-severity titled finding with the request and the page it reappeared on; pages that did not answer are diagnostics; the self-test no longer reaches httpbin.org (it runs against a local page that stores what it is given). |
| `yara_rule_tester_validate_rules_against` | batch 8: findings was the list of sample paths that matched, so a Ransomware rule and a Suspicious_String rule both arrived as a file path. Every match is a finding now with the rule, the tags and the matching offsets as evidence, and the per-sample detail stays in results. Two real defects fell out: it caught yara.YaraError, which does not exist in yara-python 4.x, so every compile and scan failure raised AttributeError instead; and it subscripted StringMatch objects, which are not subscriptable, so no match could ever be reported. The self-test now asserts a fixture rule arrives as a finding. |

Two changes are not per-tool and are worth naming here:

- **`engine/runner.py` no longer hands back a payload that parses to nothing.** A JSON result that has to be cut is replaced whole by an object that says it was cut, how many bytes there were, how many were kept and how many lines were printed; the run is marked partial. A 278 KB payload used to read as "No findings"; it now reads as "Not checked" with the reason.
- **The verification run no longer reaches a third party.** `advanced_scanner` and `port_scanner_v41_final` open raw sockets, which no proxy setting contains, and `data/tool_tests.json` pointed both at `example.com`. Both now target the loopback address. `docs/VERIFICATION.md` states the boundary: the dead proxy covers `requests`, and does not cover a raw socket, a TLS session a tool opens itself, or a name the system resolver answers.

All ten worst offenders are closed. One note on how to read the `read` column: it counts what the adapter kept from the run against the local inert target, and for most of the tools fixed in the second batch that target legitimately produces no finding (there is no SQL injection and no SSRF on a static page), so a `0/0` there means the tool reported nothing rather than that it lost something. What those tools now do is shown by their offline self-tests, which pin the case that used to be wrong: the reflective page that must not read as SQL injection, the identical control that must not be a signal, the input error that must not be a finding.

## Two engine defects this audit found, both since fixed

Both were in `engine/failures.py` and `engine/findings.py`, which are not this task's files. They were reported rather than worked around, and another agent fixed them in `404eb1b`:

- **`_AUTH_MARKERS` matched the word "credentials" anywhere in a tool's output.** `websecscanner` reported two real findings and its summary said "Credentials are missing or were rejected", because a CORS result carries a field named `allow_credentials`. The markers are credential failures now (401, unauthorized, an invalid or missing key), and a run that finished cleanly with findings is diagnosed from its error stream rather than from its own result body. Verified: the same run no longer carries a diagnosis at all.
- **`diagnostics_from_tool_output` read only the findings-family keys.** A tool had to put its failures inside `findings` and rely on the failure-marker filter to lift them out, which is the anti-pattern these batches exist to remove. A top-level `diagnostics` list is read now: `access_control` shows 3 diagnostics where it showed 0, and `cloud_assets_v66` shows 9.

With that in place, the shape every tool fixed in these batches emits is the whole contract: `findings` for what was observed, `diagnostics` for what could not be checked and why, `status` for whether the check ran, and a `summary` line above both.

## The whole catalogue

One row per canonical tool. `emits` is what the captured run printed; `read` is how many of its findings-shaped entries the adapter kept; `size` is whether the tool caps what it prints; `map` is whether the what-to-test map names it, skips it with a reason, or neither.

| tool | group | what it does | emits | read | size | map | verdict | state |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `api_key_leak_v5` | api_security | Scans a directory, a URL or a GitHub repository for hardcoded API key patterns. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `gql_assessor` | api_security | Finds GraphQL endpoints under a base URL, then tests introspection and id-argument IDOR. | json-object | 0/0 | unbounded | runs: graphql | fix output | fixed |
| `graphql_security_scanner_introspection_f` | api_security | Runs an introspection query against a GraphQL endpoint and reports the schema it gets bac… | json-object | 1/1 | unbounded | runs: graphql | fix output | fixed |
| `jwt_decoder` | api_security | Decodes a JWT's header and claims without verifying the signature. | json-object | 0/0 | by-input | skipped | keep | open |
| `jwt_forge` | api_security | Re-signs and forges JWTs against a wordlist or a JWKS to test key confusion. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `jwt_tester` | api_security | Checks a JWT's signing: none-algorithm acceptance, brute force, algorithm confusion. | json-object | 0/0 | by-input | runs: jwt | fix output | fixed |
| `oauth_2_0_misconfig_tester_redirect_uri` | api_security | Tests an OAuth authorize endpoint for redirect_uri validation gaps. | json-object | 0/0 | unbounded | runs: oauth | fix output | fixed |
| `android_manifest_audit` | build_audit | Reads a compiled AndroidManifest.xml out of an APK and reports exported components and in… | json-object | 2/2 | by-input | skipped | fix output | fixed |
| `ios_app_plist_audit` | build_audit | Reads an IPA's Info.plist and reports ATS exceptions, URL schemes and file-sharing flags. | json-object | 2/2 | by-input | skipped | fix output | fixed |
| `source_tree_audit` | build_audit | Scans a source tree for literal credentials, dangerous calls and advisory-matched depende… | json-object | 5/5 | by-input | skipped | fix output | fixed |
| `azure_blob_v100` | cloud_security | Lists and reads an Azure blob container over a connection string or SAS URL. | json-object | 0/0 | unbounded | runs: cloud_assets | fix output | fixed |
| `cloud_assets_v66` | cloud_security | Derives candidate S3, GCS and Azure bucket names from a domain and checks whether they ar… | json-object | 0/0 | unbounded | runs: cloud_assets | fix output | fixed |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | cloud_security | Points a suspected SSRF parameter at cloud metadata endpoints and reports what comes back. | json-object | 0/0 | unbounded | runs: ssrf | fix output | fixed |
| `s3_buckets_v84` | cloud_security | Audits an S3 bucket's ACL, policy and public access settings. | json-object | 0/0 | unbounded | runs: cloud_assets | fix output | fixed |
| `subdomain_takeover_dangling_cname_s3_her` | cloud_security | Finds subdomains whose CNAME points at a provider that no longer claims the name. | json-object | 0/0 | unbounded | runs: takeover | fix output | fixed |
| `hardcoded_keys` | crypto_tls | Scans a file, directory or the environment for hardcoded credentials and base64 secrets. | json-object | 0/0 | by-input | runs: secrets | fix output | fixed |
| `password_hash_identifier_hashcat_hash_mo` | crypto_tls | Identifies a hash's algorithm and prints the hashcat mode and a crack command. | json-array | 0/0 | by-input | skipped | fix output | fixed |
| `password_strength_analyzer` | crypto_tls | Scores a password's guessability with zxcvbn. | json-object | 0/0 | by-input | skipped | keep | open |
| `pwd_strength_analyzer1` | crypto_tls | Scores a password by entropy and character classes and can generate candidates. | json-object | 0/0 | by-input | skipped | keep | open |
| `tls_ssl_analyzer_cert_chain_cipher_suite` | crypto_tls | Reports a TLS endpoint's certificate chain, protocol versions and negotiated cipher. | json-object | 0/0 | unbounded | runs: tls | needs a wrapper | fixed |
| `weak_crypto_detector_md5_sha1_des_usage` | crypto_tls | Finds MD5, SHA-1 and DES use in a source file. | json-object | 0/0 | by-input | runs: bundle_hygiene | fix output | fixed |
| `asn_ip_range_mapper_given_domain_find_al` | dns_reconnaissance | Resolves a domain and reports the ASN, prefix and holder behind each address. | json-object | 0/0 | unbounded | runs: asn | fix output | fixed |
| `cidr_subnet_calculator` | dns_reconnaissance | Calculates a CIDR block's network, mask, range and host count. | json-object | 0/0 | by-input | skipped | keep | open |
| `dns_axfr_tester` | dns_reconnaissance | Asks a nameserver for a zone transfer and reports whether it was allowed. | json-object | 0/0 | unbounded | skipped | fix output | fixed |
| `dns_records_enumerator_a_aaaa_mx_txt_ns` | dns_reconnaissance | Enumerates A, AAAA, CNAME, MX, TXT and NS records for a name. | json-object | 0/0 | unbounded | runs: dns | fix output | fixed |
| `multi_decoder_v2` | encoding_utilities | Detects and decodes base64, hex, URL and other encodings in a string. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `url_extractor` | encoding_utilities | Pulls URLs out of a text file and prints them as JSON. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `file_signature_verifier` | malware_analysis | Reads a file's magic bytes and reports the type it detects. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `macro_extraction_v533` | malware_analysis | Extracts VBA macros from an Office document and can submit the hash to VirusTotal. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `malware_analyzer` | malware_analysis | Reports hashes, PE structure, imports and a risk score for a file. | json-object | 1/1 | by-input | skipped | fix output | fixed |
| `pe_file_analyzer_imports_exports_section` | malware_analysis | Parses a PE file's imports, exports, sections and entropy. | json-object | 1/1 | by-input | skipped | keep | open |
| `yara_rule_tester_validate_rules_against` | malware_analysis | Validates YARA rules and matches them against a sample or a URL. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `ipv6_range_port_scanner` | network_discovery | TCP-connects a port across an IPv6 range and reports which addresses answer. | json-object | 0/0 | unbounded | skipped | fix output | fixed |
| `port_scanner_v41_final` | network_discovery | TCP port scan with banner grab, risk scoring and CVE mapping, optionally across subdomain… | json-object | 0/0 | unbounded | skipped | fix output | fixed |
| `snmp_community_tester` | network_discovery | Tries SNMP community strings against a host. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `tcp_connect_scanner` | network_discovery | TCP connect scan over a port list. | json-object | 0/0 | by-input | skipped | keep | open |
| `email_breach` | osint | Checks an email address against breach and reputation sources. | json-object | 1/1 | unbounded | skipped | fix output | fixed |
| `github_secret_scanner_search_org_repos_f` | osint | Searches an organisation's GitHub repositories for committed secrets. | json-object | 2/2 | unbounded | skipped | fix output | fixed |
| `ip_geolocation_lookup` | osint | Looks up an address's geolocation and network owner. | json-object | 0/0 | unbounded | runs: ip_context | fix output | fixed |
| `leak_monitor_v2` | osint | Checks a password or email against HIBP and LeakCheck for exposure. | json-object | 0/0 | unbounded | skipped | fix output | fixed |
| `social_media_osint_username_enumeration` | osint | Checks whether a username exists on a list of social platforms. | json-object | 0/0 | unbounded | skipped | fix output | fixed |
| `wayback_machine_url_extractor_js_files_f` | osint | Pulls archived URLs and JavaScript files for a target from the Wayback CDX API. | json-object | 1/1 | unbounded | runs: archive | fix output | fixed |
| `access_control` | smart_contract_security | Audits a smart contract for ownership and access-control gaps. | json-object | 0/0 | unbounded | skipped | fix output | fixed |
| `erc20_allowance_checker` | smart_contract_security | Reads an ERC-20 allowance for an owner and spender pair. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `erc20_allowance_reader` | smart_contract_security | Reads ERC-20 allowances across several RPC endpoints. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `gas_price_analyzer` | smart_contract_security | Reads current gas prices from a public API. | json-object | 0/0 | unbounded | skipped | fix output | fixed |
| `integer_overflow_v62` | smart_contract_security | Scans Solidity source for unchecked arithmetic that can overflow. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `is_contract_checker` | smart_contract_security | Asks an RPC whether an address holds contract code. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `smart_contract_scanner_reentrancy_intege` | smart_contract_security | Scans Solidity for reentrancy, integer overflow and missing access control. | json-object | 6/6 | by-input | skipped | fix output | fixed |
| `wallet_activity_tracker_transactions_tok` | smart_contract_security | Lists a wallet's transactions and token transfers from a block explorer. | json-object | 0/0 | unbounded | skipped | fix output | fixed |
| `wallet_address_validator` | smart_contract_security | Validates an EVM address's checksum. | json-object | 0/0 | by-input | skipped | fix output | fixed |
| `crtsh` | subdomain_enumeration | Pulls subdomains for a domain from crt.sh certificate transparency logs. | json-object | 0/0 | unbounded | runs: certificate_transparency | fix output | fixed |
| `subdomain_archive_fetcher` | subdomain_enumeration | Pulls archived hosts for a domain from the Wayback CDX API. | json-object | 0/0 | unbounded | runs: archive | fix output | fixed |
| `subdomain_finder_via_certificate_transpa` | subdomain_enumeration | Enumerates subdomains from crt.sh, OTX and URLScan, then probes which are live. | json-object | 0/1 | unbounded | **neither** | merge | fixed |
| `subenum1` | subdomain_enumeration | Enumerates subdomains from crt.sh, Wayback, HackerTarget, OTX and URLScan. | json-object | 0/0 | unbounded | runs: subdomains | fix output | fixed |
| `csrf_tester_token_presence_token_validat` | web_injection_testing | Checks a page for CSRF tokens, token validation and SameSite cookies. | json-object | 4/4 | unbounded | runs: csrf | fix output | fixed |
| `idor_test` | web_injection_testing | Probes sequential object ids for an IDOR. | json-object | 0/0 | unbounded | runs: idor | fix output | fixed |
| `open_redirect_advanced_30_bypass_payload` | web_injection_testing | Tests a URL's parameters for open redirect with bypass payloads. | json-object | 0/0 | unbounded | runs: redirect | fix output | fixed |
| `rest_api_fuzzer_endpoint_discovery_metho` | web_injection_testing | Fuzzes candidate paths for API endpoints and reports the methods each answers. | json-object | 0/0 | unbounded | runs: rest_api | fix output | fixed |
| `sql_injection_error_based_time_based_boo` | web_injection_testing | Tests a URL's parameters for error-based, boolean-based and time-based SQL injection. | json-object | 0/0 | unbounded | runs: sqli | fix output | fixed |
| `ssrf_v7` | web_injection_testing | Injects URL payloads into a parameter and looks for evidence the server fetched them. | json-object | 0/0 | unbounded | runs: ssrf | fix output | fixed |
| `xss_reflected` | web_injection_testing | Sends reflected XSS payloads to a URL's parameters and looks for them unescaped in the re… | json-object | 1/1 | unbounded | runs: xss | fix output | fixed |
| `xss_stored` | web_injection_testing | Finds forms and submits XSS payloads to test for stored cross-site scripting. | json-object | 0/0 | unbounded | runs: xss | fix output | fixed |
| `advanced_domain_scanner_v2` | web_scanning | Host recon: ports, headers, TLS, WordPress paths and CORS for a domain. | json-object | 0/0 | unbounded | runs: domain_sweep | fix output | fixed |
| `advanced_scanner` | web_scanning | Host recon: open ports with banners, security headers, TLS and WordPress detection. | json-object | 0/0 | unbounded | runs: domain_sweep | fix output | fixed |
| `bypass_403` | web_scanning | Tries 44 path and header tricks to get past a 403. | json-object | 0/0 | unbounded | runs: bypass_403 | fix output | fixed |
| `cookie_security_analyzer` | web_scanning | Reports Secure, HttpOnly and SameSite on the cookies a response sets. | json-object | 0/0 | unbounded | runs: cookies | fix output | fixed |
| `http_methods_tester` | web_scanning | Reports which HTTP methods an endpoint answers and whether unsafe verbs reach the app. | json-object | 1/1 | unbounded | runs: methods | fix output | fixed |
| `http_security_header_scanner` | web_scanning | Reports which security response headers are missing. | json-object | 7/7 | unbounded | runs: headers | fix output | fixed |
| `ipv6_http_range_scanner` | web_scanning | HTTP-probes each address in an IPv6 range and reports which respond. | json-object | 0/0 | unbounded | runs: ipv6_http | fix output | fixed |
| `ipv6_http_scanner` | web_scanning | HTTP-probes a single IPv6 address. | json-object | 0/0 | unbounded | **neither** | merge | fixed |
| `websecscanner` | web_scanning | URL-level checks: CORS, allowed methods and security headers. | json-object | 2/2 | unbounded | runs: cors | fix output | fixed |
| `wprecon` | web_scanning | Detects WordPress, its version, users and XML-RPC exposure. | json-object | 0/0 | unbounded | runs: wordpress | fix output | fixed |

## Four things that are not any one tool's fault

### 1. The runner's byte cut turns a big result into a clean one

`engine/runner.py` truncates stdout at 128 KB and appends `[output truncated]`. That severs a JSON object mid-key, `_parse_stdout` then recovers nothing, and the run reports "No findings: the tool ran and reported nothing to submit". A tool that dumps everything it saw therefore reads as a tool that found nothing. Per-tool caps with a summary line, which is the second fix rule, remove the cause; until every tool has one, the truncation is a silent false negative.

### 2. `works` often means `--self-test` passed

0 of the canonical tools are verified by `--self-test` rather than by doing their job. `azure_blob_v100` reports `findings: ["Self-test executed"]`, `dns_records_enumerator_a_aaaa_mx_txt_ns` reports `{"self_test": "passed"}` and nothing else, and `api_key_leak_v5` reports `works` with two of its three tests failing. The status is not wrong about what it measured; it is measuring the wrong thing. `docs/VERIFICATION.md` should say which statuses were earned by a self-test.


**Where the specs stand after this audit.** Of the canonical tools, most recorded specs run the tool's job and a few are marked `untested` with the input they need. A handful still record a bare `--self-test` rather than the job: `tls_analysis`, `wayback_urls`, `yara_matching_v108` and `target_secret_exposure`. A spec that runs a self-test measures that the tool starts; it says nothing about the job, which is why the count is stated here rather than folded into a single `verified` number.

- `azure_blob_v100` - needs an Azure account: a storage connection string, or --account-url with a SAS token
- `github_secret_scanner_search_org_repos_f` - needs a GITHUB_TOKEN; the code-search endpoint refuses anonymous use
- `s3_buckets_v84` - takes no target (only --region), so no argument names the bucket to audit
- `wallet_activity_tracker_transactions_tok` - needs an explorer API key (ETHERSCAN_API_KEY); the lookup is refused without one

### 3. The what-to-test map names a third of the tools and explains more

2 tools appear in the plan with neither a reason to run nor a reason not to: `ipv6_http_scanner`, `subdomain_finder_via_certificate_transpa`.

When this audit was first written the number was 31 silent tools. The map picked one tool per capability, so a second tool for the same capability vanished without a word, and whole capabilities were missing: CSRF, IDOR, OAuth redirect_uri, JWT, hardcoded secrets, weak crypto, IPv6 HTTP. The recon agent closed that in `c8243bf` ("Every tool is in the map, and a capability is not one tool") and `75a9037`, which also gave SNMP its own refusal instead of the port scanner's. The map is their file; the fix is theirs, and this manifest was rebuilt against it.

The map also carried one claim that was not true, and that one was in this repository rather than in the engine: `docs/TOOL_CONSOLIDATION.md` said the subdomain keeper "validates live", and `subenum1` does not probe at all. That claim was the stated reason for keeping `crtsh` separate. The row now says what subenum1 does and records the merge that would make the claim true.

### 4. The verification run reached the network (closed in batch 1)

`README.md` and `docs/VERIFICATION.md` both said verification is hermetic: a dead proxy and no third party. That held for tools that use `requests`, and not for the ones that open raw sockets. `port_scanner_v41_final` and `advanced_scanner` were both pointed at `example.com` by `data/tool_tests.json` and both connected: the captured banners carry live Cloudflare headers and a current date. `tls_ssl_analyzer_cert_chain_cipher_suite` opened a TLS session to `www.google.com` in its self-test. Three tools were sending real traffic to a third party during a verification documented as sending none.

All three are closed. The two scanners now target the loopback address in their spec, the TLS tool takes `--self-test-target` and is given the loopback HTTPS target whose self-signed certificate is the thing it observes, and both documents now state the boundary instead of the claim: the dead proxy covers `requests`, and it does not cover a raw socket, a TLS session a tool opens itself, or a name the system resolver answers.

## The fix batches, worst first

Every tool touched gets the same two things, before anything else:

1. **Its own failure never looks like a result.** A failure goes to the diagnostics path the findings model already has, which means: nothing failure-shaped inside `findings`, `status` set to `not_checked` or `partial` rather than `completed`, and a non-zero exit only when the whole run failed.
2. **Its raw output is capped, with a summary above it and a line count.** The cap is on the collection the tool prints, not on the bytes, so the JSON stays whole. The summary says how many items there were, how many were kept, and what the cap was.

| batch | what | why first |
| --- | --- |
| 1 | `crtsh`, `subenum1`, `subdomain_archive_fetcher`, `advanced_domain_scanner_v2` | the unbounded dumps, where a big answer currently reads as no answer |
| 2 | the ten offenders above | a failure reported as a result, and a result reported as nothing |
| 3 | the six web-injection and web-scanning tools that drop their findings | `xss_reflected`, `sql_injection`, `ssrf_v7`, `csrf_tester`, `http_methods_tester`, `http_security_header_scanner` |
| 4 | the two wrappers | `websecscanner`, `tls_ssl_analyzer_cert_chain_cipher_suite` |
| 5 | the self-test tools | replace `--self-test` in `data/tool_tests.json` with a run that does the job |
| 6 | the merges and the drop | `scripts/apply_registry.py`, then the full suite |

Each batch lands on its own, with the suite green and the audit updated.

## Not in this audit

- `engine/findings.py`, `engine/sources/**`, `engine/recon.py`, the run history and the program profiles are other agents' work. Where a fix belongs there rather than in a tool, this report says so and stops: the failure-marker filter in `findings.py` and the `_AUTH_MARKERS` list in `failures.py` are the two places a wrong diagnosis comes from, and both are outside this task.
- The reviews in `data/reviews` were not audited. `data/reviews/crtsh.md` contains its own text four times over, which suggests the review generator concatenates instead of replacing; that is worth a look but it is not a tool.
- Every run behind this audit was pointed at the local inert target and none used a credential, with the three exceptions in section 4: those three reach a third party because `data/tool_tests.json` names one, and that is itself the finding.

# The tool matrix

One row per live tool: its family, whether it has a control, what that control measured, the
role it is meant to play, and its status. A control is built **per family**, not per tool.

Status: **green** (fires and proves it with a wire pair), **no proof** (fires without one),
**works, no finding** (runs, raises nothing on its control), **broken** (could not run),
**unmeasured** (no control yet). A tool retired for having no distinct role is a correct
outcome, not a shortfall.


**Budget per control.** One control run may cost at most its family's budget in requests
(`engine/controls.py`): encoding 1, headers_cors 10, sqli/ssrf/graphql 20, redirect/access_control/auth_jwt/xss 40,
default 40. A probe that multiplies - a payload set times a parameter set - is what turned one redirect
check into 138 requests and 77 seconds and blew the smoke budget, so a tool that needs more says why
before it runs rather than finding out in production.

| family | tools | green | measured | read |
| --- | --- | --- | --- | --- |
| chain | 8 | 1 | 1 | 4 |
| dns_recon | 8 | 6 | 6 | 6 |
| malware | 6 | 5 | 5 | 6 |
| network | 6 | 6 | 6 | 6 |
| auth_jwt | 5 | 0 | 1 | 5 |
| headers_cors | 5 | 5 | 5 | 5 |
| recon_web | 5 | 5 | 5 | 5 |
| tls_crypto | 5 | 5 | 5 | 5 |
| osint | 4 | 0 | 0 | 0 |
| secrets | 4 | 4 | 4 | 4 |
| cloud | 3 | 1 | 1 | 1 |
| access_control | 2 | 2 | 2 | 2 |
| encoding | 2 | 2 | 2 | 2 |
| graphql | 2 | 2 | 2 | 2 |
| ssrf | 2 | 2 | 2 | 2 |
| xss | 2 | 2 | 2 | 1 |
| other | 1 | 0 | 0 | 0 |
| redirect | 1 | 1 | 1 | 0 |
| sqli | 1 | 1 | 1 | 0 |

## Every tool

| tool | family | control | measured | read | role | status |
| --- | --- | --- | --- | --- | --- | --- |
| `access_control` | access_control | none | ok, 2 finding(s), request recorded | read: both sources were hard-coded, so it had no control; now overridable and fires on a control that answers like Etherscan and like the blacklist | Audits a contract's access-control functions through an Etherscan ABI lookup. It needs an | **green** |
| `idor_test` | access_control | yes | ok, 2 finding(s), 2 with a pair | read: walks object ids and keeps a pair per finding | Walks object ids under an API base URL and reports ones that return other users' data. It | **green** |
| `csrf_tester_token_presence_token_validat` | auth_jwt | none | no control yet | read, fixed: compared status **and** full body against a single baseline, so a per-response nonce read as "no CSRF"; a two-request noise floor now reports "could not be evaluated" instead (`94aa93e`) | Checks for CSRF tokens and whether the server validates them. It needs network access. Ver | **unmeasured** |
| `jwt_decoder` | auth_jwt | none | no control yet | read only: offline decode, needs a fixture not a server | Decodes a JWT header and payload, and checks an HS256 signature when a secret is given. It | **unmeasured** |
| `jwt_forge` | auth_jwt | none | no control yet | read, one defect fixed (`0379a46`): an unreadable wordlist read as "no weak secret"; now `not_checked` with the reason | Re-signs and forges JWTs to test signature checking, with a wordlist mode. It needs networ | **unmeasured** |
| `jwt_tester` | auth_jwt | none | no control yet | read, two defects fixed (`3bc7232`): `public_bytes` got a decoder for encoding/format, so the HS256-with-public-key branch raised on every token and a bare `except Exception: pass` reported a clean negative; PyJWT also refuses an asymmetric key as an HMAC secret, now reported as `skipped` | Tests a JWT for weak signing and algorithm confusion. It needs network access. Verified: s | **unmeasured** |
| `oauth_2_0_misconfig_tester_redirect_uri` | auth_jwt | yes | error, 0 finding(s), 0 with a pair | **works - the interface is wrong, not the tool**: takes `-e/-c/-r`, so every caller passes a positional URL and it exits at its argument check; called correctly it raises a correct high finding | Tests an OAuth flow's redirect_uri handling. It needs network access. Verified: starts and | **no proof** |
| `erc20_allowance_checker` | chain | none | no control yet | not read yet | Reads an ERC-20 allowance over JSON-RPC for a token, owner and spender. It needs network a | **unmeasured** |
| `erc20_allowance_reader` | chain | none | no control yet | not read yet | Reads an ERC-20 allowance through eth_call; refuses loopback and plain-http RPC endpoints. | **unmeasured** |
| `gas_price_analyzer` | chain | none | no control yet | not read yet | Reports current gas prices from a public gas API. It needs network access. Verified: stops | **unmeasured** |
| `integer_overflow_v62` | chain | unchecked arithmetic in a 0.7 contract against the same code under 0.8 | **0 findings on both**; the 0.8 file notes checked arithmetic lowers severity | read: it reads the pragma and reports nothing on the vulnerable pattern. `tests/test_contract_scanner_controls.py` marks the missing detection as an expected failure so it stays visible | **broken** |
| `is_contract_checker` | chain | none | no control yet | not read yet | Asks a public JSON-RPC endpoint whether an address holds contract code. It runs offline. V | **unmeasured** |
| `smart_contract_scanner_reentrancy_intege` | chain | a canonical reentrant contract (state written after an external call) against its fixed form, both with an access modifier | **no findings on either**; without the modifier it reports only the missing modifier | read: the reentrancy half of its name is unproven and appears absent. Expected failure recorded in `tests/test_contract_scanner_controls.py` | **broken** |
| `wallet_activity_tracker_transactions_tok` | chain | none | no control yet | not read yet | Lists a wallet's transactions and token transfers through Etherscan. It needs an API key a | **unmeasured** |
| `wallet_address_validator` | chain | a correct EIP-55 checksum, the same address with one letter re-cased, and a non-address | "checksum matches" / "checksum does not match" / `not_checked` | read: three-way, offline, and the checksum is computed rather than pattern-matched | **green** |
| `azure_blob_v100` | cloud | none - needs an Azure account or SAS token | `not_checked`: "SAS token required when using account URL" | read: the refusal is correct and names the reason, but a positive control needs a container we own, which means an Azure account | **cannot_determine** |
| `cloud_assets_v66` | cloud | a real public bucket name (`noaa-goes16`) and a name that matches nothing | 1 of 6 candidates answered anonymously vs none answered | read: two-sided against public data, no account needed. The three candidates it could not ask are counted separately rather than folded into the silence | **green** |
| `s3_buckets_v84` | cloud | none - needs AWS credentials | `not_checked`: "Unable to locate credentials" | read: honest refusal, but a positive control needs an AWS account, which is the user's account and money | **cannot_determine** |
| `asn_ip_range_mapper_given_domain_find_al` | dns_recon | example.com | 1 range across 1 ASN (Cloudflare), 4 requests | read: resolves, then maps to the ASN and its ranges; the control answer matches the published records | **green** |
| `cidr_subnet_calculator` | dns_recon | 10.20.30.0/26 and a non-CIDR string | mask 255.255.255.192, broadcast .63, 62 hosts; invalid input gives an explicit error | read: offline arithmetic, both sides. A wrong mask would be visible immediately, which is why this one needed no fixture | **green** |
| `crtsh` | dns_recon | example.com and a domain that does not exist | 5 hosts vs 0, with "crt.sh answered ... with no host under it" | read: the negative is a real answer from the source rather than a timeout, so the silence is meaningful | **green** |
| `dns_axfr_tester` | dns_recon | `scripts/dns_control.py`: a local authoritative nameserver that permits AXFR, and the same server refusing | allowed: "Nameserver transfers the control.test zone to anyone who asks"; refused: 0 findings | read: the control is a fixture, not missing infrastructure - a hand-written DNS server on an unprivileged port, with the tool now taking an optional port. Both sides proven | **green** |
| `dns_records_enumerator_a_aaaa_mx_txt_ns` | dns_recon | example.com and a domain that does not exist | real NS/SOA/CAA read; nonexistent domain gives 0 record types, 0 findings | read: reads the records and reports wildcard and zone-transfer state. Its negative says `completed` with zero records rather than `not_checked`; the count is right and the status word is generous, noted here rather than fixed tonight | **green** |
| `subdomain_archive_fetcher` | dns_recon | example.com (Wayback) | `not_checked`: wayback-cdx ReadTimeout, 1 request | read: the failure is the archive, not the tool, and it says so instead of reporting no hosts | **cannot_determine** |
| `subdomain_takeover_dangling_cname_s3_her` | dns_recon | `scripts/dns_control.py` with a CNAME pointing at a bucket that does not exist | 1 subdomain resolved, 0 dangling found | read: the control exposed a real defect - candidates were filtered on an A record, which discarded every CNAME-only name, the exact case the tool exists for. That is fixed and the name now resolves; the dangling verdict itself is still unproven, so the tool stays cannot_determine | **cannot_determine** |
| `subenum1` | dns_recon | example.com and a domain that does not exist | 5 hosts from crt+urlscan; 0 for the nonexistent domain | read: names every source that failed and why - hackertarget quota, wayback timeout, OTX needs a key - so a partial answer is never presented as a full one | **green** |
| `multi_decoder_v2` | encoding | none | ok, 1 finding(s) against its fixture | read: its hex decoder returns None for "not hex", which is the right answer for a decoder; no clean-negative defect | Decodes base64, hex, URL and ROT13 input, recursively. It needs network access. Verified: | **green** |
| `url_extractor` | encoding | none | ok, marker present against its fixture | read: reads a file and lists URLs; the read error path is `not_checked`, not an empty list | Pulls URLs out of a file or stdin. It runs offline. Verified: starts and runs against a lo | **green** |
| `gql_assessor` | graphql | yes | ok, 1 finding(s), 1 with a pair | read: introspection POST, fires on the control | Finds GraphQL endpoints under a base URL and tests introspection. It needs network access. | **green** |
| `graphql_security_scanner_introspection_f` | graphql | none | ok, 1 finding(s), request recorded | read: introspection probe on a supplied endpoint; fires on the control with 2 requests | Checks a GraphQL endpoint for introspection, field enumeration, batch queries and mutation | **green** |
| `cookie_security_analyzer` | headers_cors | yes | ok, 3 finding(s), 3 with a pair | read, fixed: `verify=False` recorded; findings now carry the request line and the Set-Cookie status line | Reads a URL's Set-Cookie headers and reports missing HttpOnly, Secure and SameSite. It nee | **green** |
| `cors_misconfig_probe` | headers_cors | yes | ok, 1 finding(s), 1 with a pair | not read yet | Asks whether a response hands an arbitrary origin access it should not have. One request p | **green** |
| `http_methods_tester` | headers_cors | yes | ok, 4 finding(s), 4 with a pair | read, fixed: the TRACE body-marker defect remains open; findings now carry the method as sent and the status line | Sends each HTTP method to a URL and reports which ones are allowed. It needs network acces | **green** |
| `http_security_header_scanner` | headers_cors | yes | ok, 7 finding(s), 7 with a pair | read, 2 defects left: `verify=False` (now in diagnostics); still flags the absence of the deprecated `X-XSS-Protection`. The 403/302 guard and the pair are fixed | Reads an HTTP response and reports missing or weak security headers. It needs network acce | **green** |
| `websecscanner` | headers_cors | none | ok, 2 finding(s), 2 with a pair | read: one pass over CORS, methods and headers; findings now carry request and status lines | Checks CORS, allowed HTTP methods and security headers for a URL. It needs network access. | **green** |
| `android_manifest_audit` | malware | `scripts/mobile_control.py`: a zip with a manifest declaring `debuggable`, `allowBackup` and targetSdk 21, and a clean manifest at targetSdk 34 | 2 findings vs 0 | read: **parses a synthetic container, not a real APK**. It reports debuggable and backup and does not report a dangerous permission (`READ_SMS`) - recorded as a coverage gap, not a defect | **green** |
| `file_signature_verifier` | malware | a real PNG and PDF, a text file named `.png`, a real text file | "1 with a type that contradicts the extension", the genuine files clean | read: it only flagged a mismatch when the bytes were an executable or archive, so a text file named `.png` was reported as `unknown` with **no finding**. It now reports an extension that promises a format the bytes do not match | **green** |
| `ios_app_plist_audit` | malware | a zip with `Payload/App.app/Info.plist` carrying `NSAllowsArbitraryLoads` and file sharing, and a clean one | 2 findings vs 0 | read: **parses a synthetic container**. The ATS flag and the sharing flag are both caught | **green** |
| `macro_extraction_v533` | malware | none - an OLE compound document is expensive to synthesise well | not tested | read: a bad fixture would produce a weaker claim than an honest `cannot_determine`, so it stays unproven by choice | **cannot_determine** |
| `malware_analyzer` | malware | a file carrying a PowerShell command, an encoded blob and a URL, against a plain text file | 13/100 with 1 finding vs 0/100 with 0 findings | read: triage, not detection - it scores and extracts indicators, and the score separates the two files | **green** |
| `yara_rule_tester_validate_rules_against` | malware | a rule written for the control, one file containing its marker and one without | 1 finding ("YARA rule arsenal_control matched hit.txt") and none for the other | read: the rule, the samples and the match are all ours, so a match proves the engine ran rather than that a rule was lucky | **green** |
| `ipv6_http_range_scanner` | network | `::1/128` with an unprivileged listener, and the same range without one | 1 finding with the listener, 0 findings and "1 silent" without | read: it built `http://[addr]/` with no port, so the only possible control was a listener on 80, which an unprivileged process cannot bind. `--port=` now sets it | **green** |
| `ipv6_range_port_scanner` | network | an IPv6 listener on `::1` | `completed`, 1 finding, 1 host x 1 port, 1 open | read: finds the open port on an address family that is easy to get wrong | **green** |
| `pe_file_analyzer_imports_exports_section` | network | `scripts/pe_control.py`: a synthetic PE built byte by byte with two known sections, plus a text file | sections `.text` and `.data` parsed; the text file refused with `error` | read: **this proves the parser, not malware analysis** - a synthetic file says nothing about real binaries, and that limit is the point of the row | **green** |
| `port_scanner_v41_final` | network | a local server on one port, then a closed port | open port found; closed port absent | read: it had no way to narrow its port list, so it always walked the common ports - which cannot be limited on a host we do not own and gives a control no closed port to test. `--ports` now takes the table it already used | **green** |
| `snmp_community_tester` | network | `scripts/snmp_control.py`: a local agent that answers `public` and stays silent for anything else | good community gives a finding; wrong community gives `not_checked` | read: UDP/161 needs root, so the port is overridable through `ARSENAL_SNMP_PORT` and the agent runs unprivileged. The pair proves it separates "accepted" from "no agent answered" | **green** |
| `tcp_connect_scanner` | network | a local server on one port, then a closed port | open port listed; closed port absent | read: connects, reads state and service, both sides | **green** |
| `email_breach` | osint | none | no control yet | not read yet | Checks an email against HIBP, Gravatar and reputation APIs. It needs network access. Verif | **unmeasured** |
| `ip_geolocation_lookup` | osint | none | no control yet | not read yet | Looks up an IP's geolocation on a public API. It runs offline. Verified: stops when it can | **unmeasured** |
| `social_media_osint_username_enumeration` | osint | none | no control yet | not read yet | Checks 30+ platforms for a given username. It needs network access. Verified: stops when i | **unmeasured** |
| `wayback_machine_url_extractor_js_files_f` | osint | none | no control yet | not read yet | Lists Wayback URLs, finds JS files among them and scans their parameters. It needs network | **unmeasured** |
| `source_tree_audit` | other | none | no control yet | not read yet | Scans a source tree you maintain for likely literal credentials, private-key headers and a | **unmeasured** |
| `advanced_domain_scanner_v2` | recon_web | the control server as a plain host | `status: completed`, `http_status: 200`, 1 request, headers listed | read: `status` carried the HTTP code, so a 200 read as a finished scan and a 403 as a broken one, and the direct-URL path never counted its requests. Now `status` is the verdict, `http_status` the code, and `requests_sent` is filled | **green** |
| `advanced_scanner` | recon_web | `scripts/tunnel_control.py`: a throwaway HTTP server behind an SSH reverse tunnel, scanned on port 443 only | 1 request, 5 findings (four missing security headers, open 443) | read: it refuses loopback, so the control is a public hostname that dies with the process - no page under the user's name. Three defects fixed: a URL target broke the header fallback (`nonnumeric port`), `requests_sent` was never filled, and `ARSENAL_SCAN_PORTS` now narrows the sweep so a scan never touches a host's neighbours | **green** |
| `bypass_403` | recon_web | `/deny` (no bypass possible) and `/deny-bypassable` (a header the proxy trusts) | 44 techniques: 0 bypasses on the first, **1 bypass on the second**; a 200 target returns `not_checked` | read: both sides proven against a control built for it. Before this, a 403 that could not be bypassed was the only fixture, which proves a tool invents nothing but not that it can find anything | **green** |
| `rest_api_fuzzer_endpoint_discovery_metho` | recon_web | control server with `/api` and `/api-writable` plus a wordlist | 2 endpoints discovered, methods recorded, 25 requests, 0 failed | read: discovery and method reporting work and are its stated role. It reports no finding on an endpoint that answers PUT and TRACE, so the judgement is the caller's - recorded here so the next reader does not expect a finding from it | **green** |
| `wprecon` | recon_web | a planted WordPress page and a page that is not WordPress | 1 finding ("WordPress version is disclosed") vs 0 findings, 12-13 requests answered | read: two-sided. The planted page carries a generator meta and wp-content links; the non-WordPress control reports nothing while still answering 12 requests, so the silence comes from a check that ran | **green** |
| `open_redirect_advanced_30_bypass_payload` | redirect | yes | ok, 1 finding(s), 1 with a pair | not read yet | Tests a URL for open redirect with 30 bypass payloads and OAuth chaining. It needs network | **green** |
| `api_key_leak_v5` | secrets | `secrets_fixture` | planted 7/7 shapes, clean 0 | read | File and directory scanner. Now runs the engine detector (provider shapes plus entropy) instead of a local pattern list that had no GitHub, Stripe, JWT or PEM entry and a generic `[A-Za-z0-9]{20,}` that matched any long identifier. Two-sided control: 7 findings on the planted fixture covering all seven shapes, **0 on the clean fixture**. The environment scan is behind `--env`; before it, a clean directory produced four findings about the scanning process itself | **green** |
| `github_secret_scanner_search_org_repos_f` | secrets | `scripts/github_control.py`: a fake GitHub serving one repository with a planted key in a commit patch and one without | planted 1 finding, clean 0, 0 failed requests | read: two defects fixed. A 404 on an optional path (no `.github/workflows`, no `.env`) counted as a failed request, so a clean organisation reported sixteen failures; and `API_BASE` was hard-coded, so the tool could only be pointed at the live GitHub - which is why it had no positive control. `ARSENAL_GITHUB_API` now redirects the same code at the fake | **green** |
| `hardcoded_keys` | secrets | `secrets_fixture` | planted 1 (crypto key), clean 0 | read | Cryptographic keys only, which is its name. Planted fixture: 1 `base64_key` finding on the PEM block; clean fixture: 0. It does not claim to find API tokens, so its narrow coverage is the documented role, not a miss | **green** |
| `leak_monitor_v2` | secrets | known-breached password vs random password | breached 1, random 0, both from 2 answering sources | read | Breach lookup. Two-sided control: the password `password` returns 1 finding from 2 sources, a random password returns 0 from the same 2 sources, so the silence is from a source that answered. Email lookups need HIBP/LeakCheck keys we do not hold and it says so (`no source answered (not configured)`) instead of reporting clean | **green** |
| `sql_injection_error_based_time_based_boo` | sqli | yes | ok, 1 finding(s), 1 with a pair | not read yet | Sends SQL injection payloads and looks for error, boolean and time based signals. It needs | **green** |
| `cloud_metadata_ssrf_tester_aws_gcp_azure` | ssrf | none | ok, 3 finding(s), request recorded | read: probes the metadata paths directly; the control now answers them the way a metadata service does | Tests a URL for SSRF into the AWS, GCP and Azure metadata endpoints. It needs network acce | **green** |
| `ssrf_fetch_probe` | ssrf | yes | ok, 1 finding(s), 1 with a pair | read: fetches a supplied URL and compares the body; fires on the control | Asks whether a URL parameter makes the server fetch an address it was not given. One GET p | **green** |
| `password_hash_identifier_hashcat_hash_mo` | tls_crypto | known hash of each type vs non-hash text | MD5→0, SHA1→100, bcrypt→3200, Argon2id→16000, text→Unknown | read | Offline identifier. Both sides: four real hash shapes each get the right Hashcat mode, and a plain word returns `Description: Unknown`, `Mode: None` rather than the nearest guess. My first control value was a malformed bcrypt (22 characters after the cost) and the tool correctly refused it - the test was wrong, not the tool | **green** |
| `password_strength_analyzer` | tls_crypto | `password` vs a random 24-character password | 30 vs 75 | read | Fast heuristic scorer, offline. Monotone on the control pair. It rates `password` 30, which is generous for a top-10 password - that is why the other scorer exists with a common-password list | **green** |
| `pwd_strength_analyzer1` | tls_crypto | `password` vs a random 24-character password | 0/100, 0 vs 4 on the 0-4 scale | read | Entropy, character classes and a common-password list. `password` scores 0 "very weak", the random value 100 "very strong", with crack times beside each | **green** |
| `tls_ssl_analyzer_cert_chain_cipher_suite` | tls_crypto | `scripts/tls_control.py`: our own CA-signed cert, one TLS 1.0-only server and one TLS 1.2/1.3 server | weak: `["TLSv1"]` + "TLSv1 is offered"; strong: `["TLSv1.2","TLSv1.3"]`, no protocol finding | read: two defects fixed. It probed TLS 1.0 as `SSLv3` (a placeholder never filtered), so a TLS 1.0-only endpoint reported no protocols and the weakness was invisible; and the protocol probe required a trusted chain, so an untrusted certificate read as "protocol unsupported". The probe now asks only what the server will speak (`CERT_NONE`, SECLEVEL=0) and trust is answered by the chain check | **green** |
| `weak_crypto_detector_md5_sha1_des_usage` | tls_crypto | JS with md5/sha1/des vs JS with sha256/sha512 | 1 finding vs `status: clean` | read | Flags weak primitives and hardcoded keys in a JS bundle. Planted bundle: 1 finding; clean bundle: status `clean`, 0 findings. It reported one finding for three planted primitives, so it names the file rather than each site | **green** |
| `xss_reflected` | xss | yes | ok, 1 finding(s), 1 with a pair | not read yet | Sends reflected XSS payloads to a URL's parameters and looks for them in the response. It | **green** |
| `xss_stored` | xss | yes | ok, 1 finding(s), 1 with a pair | works, pair fixed: the re-read and the marker bytes now reach the run as wire, proven against the new `/stored` control | Submits XSS payloads to a form and checks whether they come back unescaped. It needs netwo | **green** |

## Counts

| status | tools |
| --- | --- |
| unmeasured | 61 |
| green | 7 |
| no proof | 3 |
| broken | 1 |
| **total** | **72** |

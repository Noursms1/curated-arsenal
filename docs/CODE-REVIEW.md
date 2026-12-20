# The code review

Reading a tool's source finds things a control cannot. A control says "no finding";
it cannot say whether that is because the target is clean or because the tool knocked
on the wrong door, compared the wrong status, or searched for a marker the
application never emits. Every defect fixed on 2026-12-20 was found by reading, not
by running.

**This column is not a measurement.** A clean read says "this should work". Only a
control says "this works". The two are kept apart in `docs/TOOL-MATRIX.md` on purpose.

What to look for, in order:

1. **Wrong door** - a URL, path or parameter shape that does not match how the
   target is actually addressed.
2. **Wrong comparison** - a status code the application does not return, or a marker
   string it never emits.
3. **Dead code** - an impossible condition, a branch that returns empty forever, an
   exception swallowed before the result is built.
4. **Excluded class** - the tool hunts something the program's policy excludes. It has
   no value here however well it runs.

## headers_cors

| tool | read verdict | what the read found |
| --- | --- | --- |
| `http_security_header_scanner` | **works, four defects** | (1) `verify=False` - TLS verification is off, so any certificate is accepted and the headers could come from an impostor. (2) No status guard: it reads the headers of a 302 to sign-in or a 403 block page and reports "CSP is not set" about a page that was never the app. (3) `X-XSS-Protection` is in its checklist as a header that *should* be present; modern guidance is the opposite, so it raises a finding on every correctly configured site. (4) The finding's evidence is a sentence, so no pair. |
| `cookie_security_analyzer` | **works, two defects** | (1) `verify=False` again. (2) Its own `Set-Cookie` splitter splits on `,`, which breaks on `Expires=Wed, 21 Oct 2026 ...` - a comma inside a date. The main path uses the cookie jar, so the splitter only bites on the fallback, but when it bites it invents cookie names. |
| `http_methods_tester` | **works, one defect** | TRACE detection looks for the literal `TRACE /` or `TRACE http` in the body. An application that answers TRACE with an empty 200, or with a body that does not echo the request line, reads as "TRACE not allowed" - the exact case worth finding. |

All three hunt the class the program excludes ("missing security headers without a
working exploit"), so they stay at the back of the queue: measured, not fixed.

## auth_jwt

| tool | read verdict | what the read found |
| --- | --- | --- |
| `oauth_2_0_misconfig_tester_redirect_uri` | **works - the interface is wrong, not the tool** | The sweep reported it as `error`, which read as "never worked". It is not broken: it takes `-e/--endpoint`, `-c/--client-id` and `-r/--redirect-uri` instead of a positional URL, so every caller in this repository invokes it wrongly and it exits at its argument check. Run with its three flags against the repository's control it raises a correct high finding: "the authorisation endpoint accepted a redirect_uri it was not registered with". **A working tool that the pipeline can never call is worth the same as a broken one** - and the fix belongs in the invocation contract, not in the tool. |
| `jwt_tester` | **read, two defects, both fixed** | `public_bytes` was given a base64 decoder where an `Encoding`/`PublicFormat` belongs, so the HS256-with-public-key branch raised on every token and the bare `except ... Exception: pass` reported "No algorithm confusion detected" - a defect producing the clean negative. Fixed to PEM/SubjectPublicKeyInfo. On the installed PyJWT the vector cannot run at all (the library refuses an asymmetric key as an HMAC secret), and the tool now reports that as `skipped` with the reason instead of a negative. |
| `jwt_forge` | **read, one defect, fixed** | `brute_force_secret` swallowed an unreadable wordlist with `except Exception: pass` and returned `None`, so a missing file read as "no weak secret". Now raises, and the run reports `not_checked` with the reason. |
| `jwt_decoder` | read, no verdict yet | offline decode plus an HS256 check when a secret is given; needs a fixture, not a server. |
| `csrf_tester_token_presence_token_validat` | read, no verdict yet | compares status **and** full body between a request without a token and one with a dummy token. On any page with a per-response nonce the bodies always differ, so "the server did not reject the dummy token" can be a page-noise verdict rather than a CSRF one - the same class as the SQLi boolean defect. |

## chain (partial read - defects recorded, none fixed yet)

| tool | read verdict | what the read found |
| --- | --- | --- |
| `wallet_activity_tracker_transactions_tok` | **defect found, not fixed** | `return []` is used for an unsupported chain **and** for an API answer whose `status` is not `"1"` (a rate limit, a bad key, an error). A failed call therefore reads as "this wallet has no transactions", which is the clean-negative class again. |
| `erc20_allowance_checker`, `gas_price_analyzer`, `is_contract_checker` | `verify=False` on their HTTPS calls | For a checker whose whole answer is a number read from that response, an unverified connection means a MITM can supply the number. Recorded, not fixed. |
| `erc20_allowance_reader` | no verdict yet | 404 lines, no obvious swallow in the first pass; needs the read in full. |
| `integer_overflow_v62`, `smart_contract_scanner_reentrancy_intege`, `wallet_address_validator` | no verdict yet | Source-scanning and validation tools; the first pass found no status comparison or marker search to judge. |

## The sweep for the shape itself

`scripts/sweep_clean_negatives.py` walks every tool script and reports the shape that produced
every silent defect tonight: a function that answers the same way when it found nothing and when
the call failed. Run it with `--json` for the machine-readable list.

Current count: **144 hits in 56 of the tool scripts** - 70 `empty-on-error`, 46 `swallow`
(bare `except: pass`), 28 `same-value`. The full list is `docs/clean-negative-sweep.json`.

A hit is a shape to read, not a defect. An empty value is the right answer for some of them
(`verify_hs256` returns False for a signature that did not verify, and should). The sweep exists
so the shape gets read once, in one list, instead of being found again by accident in a different
tool each night.

## What the read has already caught that no control would have

- The OAuth tool's interface, above: a control run with the wrong arguments says
  "broken", and the real cause is the caller.
- `X-XSS-Protection` in the header checklist: the control returns 200 with headers
  and the tool "works", while every finding it raises about that header is noise.
- The header scanner reporting on a block page: on a host that answers 403 to
  everything, it reports seven missing headers for a page that never loaded.

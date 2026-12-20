# Trips: when a tool does not work on a target

Every time a tool trips on a target, the trip is classified before anything is changed. The
classification decides who gets fixed: the tool, the profile, or nothing.

| cause | what it looks like | what gets changed |
| --- | --- | --- |
| **1. wrong assumption in the code** | assumes JSON, assumes a 200, assumes a fixed token header, a fixed path shape, a fixed field name that the tool invented | **the code.** The fix serves every target, not this one. |
| **2. target-specific shape** | the parameter name, the path form, a required header, a different auth flow - things the target really does differently | **a per-target profile** the tool reads and the pipeline passes. Never a fork of the tool. |
| **3. the target blocked it** | 403, 429, WAF page, challenge, connection reset | **nothing in the tool.** Log it, slow the pace, or drop the target. |

## The rule that does not bend

**Cause 3 is never fixed by adapting the tool.** A tool changed to get past a protection is a tool
that will misreport on the next target that has the same protection, and the change hides the one
fact worth knowing: this target refuses us. Log it and either slow down or leave.

## Why not a fork per target

Sixty-five forks of one tool is not sixty-five adaptations, it is one tool nobody can reason about:
the sweep measures whichever copy it finds, the matrix counts one row, and nobody can say which
copy ran against which program. A profile keeps the tool single and makes the target-specific part
data - visible, reviewable, and attached to the program it belongs to.

## When the same trip repeats

A cause-3 trip that repeats on the same target is a reason to leave the target, not a reason to
rework the tool again. The log says so plainly, once, and the target is marked.

## The log

One row per trip. `docs/TRIPS.md` is the log; a run appends to it and never rewrites history.

| date | tool | target | cause | what happened | what changed | commit |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-20 | `oauth_2_0_misconfig_tester_redirect_uri` | our control (not a program) | 1 | the tool takes `-e/-c/-r`; every caller passed a positional URL, so it exited at its own argument check and every measurement read it as broken | the code: endpoint is required and named, `client_id`/`redirect_uri` default with the assumption reported | `d483aff` |
| 2026-12-20 | `jwt_tester` | our control | 1 | the HS256-with-public-key branch raised `TypeError` on every token (a base64 decoder passed as the serialisation format) and a bare `except` reported "no confusion detected" | the code: PEM/SubjectPublicKeyInfo, and a library refusal now reports `skipped` | `3bc7232` |
| 2026-12-20 | `jwt_forge` | local fixture | 1 | an unreadable wordlist returned `None`, which the run reported as "no weak secret" | the code: raises, the run records `not_checked` with the reason | `0379a46` |
| 2026-12-20 | `csrf_tester_token_presence_token_validat` | our control | 1 | compared a with-token request against a single baseline, so a per-response nonce read as "no CSRF" | the code: a two-request noise floor; unstable pages report "could not be evaluated" | `94aa93e` |
| 2026-12-20 | `http_security_header_scanner` | our control | 1 | read a 403/302 page as if it were the application and reported seven missing headers about a page nobody saw | the code: status >= 300 is `not_checked` | `94aa93e` |

| 2026-12-20 | `xss_reflected` | `wolt.com` (program `wolt`, automation allowed) | 1 | `Target URL has no query parameters to test.` - the tool needs a parameterised URL and the loop handed it the bare host, so the question closed as `cannot_determine` with that reason | nothing yet: the tool should probe a parameter it is given or name the one it needs instead of refusing the target | - |
| 2026-12-20 | `xss_reflected` | `wolt.com/?q=arsenalprobe` | 1 | the run recorded **no request count**, so a finding-free answer could not be proven clean and the loop said `cannot_determine` | the code (`40d61a8`): `_tool_payload` now carries `requests_sent` and `diagnostics`, so the same question on the same target closed **clean** - 4 requests, pair kept, nothing unknown | `40d61a8` |

| 2026-12-20 | `open_redirect_advanced_30_bypass_payload` | `docs.superhuman.com` (program `superhuman`) | 1 | the scan ended `completed` with **0 requests sent** - "the URL carries no redirect-style parameter" - which reads as "no open redirect here" when nothing was tested. `requests_sent` now reaches the output | the code: `_contract.add_requests_sent(output)`. The parameter probe was tried and **reverted**: three assumed names cost 138 requests and 77s, which blew the 30s smoke budget - so the tool still refuses a bare host, and that stays open | `0f0e08f` |

Cause 2 and cause 3 have no rows yet: no hunt run has been made since this log was opened, so
nothing has tripped on a real program. The first entries of each kind will be the first real ones,
and they will say which program, which tool and which of the three it was.

# The pair audit

Measured 2026-12-20 at `6f8b918`, against every tool in the registry that has a control in
`engine/controls.py`. The numbers below are the rows at that commit; today's are in
`docs/NUMBERS.md`. The question is not whether a tool detects something; it is
whether a finding it raises can be **judged**, which requires both halves of the
wire: a request line with its `Host`, and the status line that answered it.

Method: for each tool, `controls.url_for(tool)` gives a URL that should make it
fire. The tool is run against that URL, its output goes through
`app._tool_payload` (the same path a scan takes), and every finding is checked for
a `pair` whose two halves decode to a request line and a status line.

## The number

| | count |
| --- | --- |
| tools in the registry | 72 |
| tools with a control | 11 |
| **raise a finding against their control** | **10** |
| **of those, carry a wire pair** | **5** |
| **of those, raise without a pair** | **5** |
| could not run against their control | 1 |
| **never exercised (no control exists)** | **61** |

The catalogue file `data/tools.json` held 153 entries at `6f8b918`: 72 tools live in the
registry, 81 ids kept as aliases because a canonical tool had replaced them. Every number
here is about the 72 tools that were live. The registry has grown since - twelve tools were
registered after this measurement - so `docs/NUMBERS.md` is where today's numbers are.

## The 11 with controls

| tool | status | findings | wire pair | what it means |
| --- | --- | --- | --- | --- |
| `ssrf_fetch_probe` | ok | 4 | **yes** | judgeable |
| `cors_misconfig_probe` | ok | 1 | **yes** | judgeable |
| `open_redirect_advanced_30_bypass_payload` | ok | 1 | **yes** | judgeable since `699ca0c` |
| `xss_reflected` | ok | 1 | **yes** | judgeable since `1339986` |
| `idor_test` | ok | 2 | **yes** | judgeable since `01dbaab` |
| `http_security_header_scanner` | ok | 7 | no | excluded class on this program; fix last |
| `http_methods_tester` | ok | 4 | no | excluded class on this program; fix last |
| `cookie_security_analyzer` | ok | 3 | no | excluded class on this program; fix last |
| `sql_injection_error_based_time_based_boo` | ok | 1 | no | needs the noise baseline before a pair means anything |
| `gql_assessor` | ok | 1 | no | records prose, not the wire |
| `oauth_2_0_misconfig_tester_redirect_uri` | **error** | 0 | - | does not accept the control's URL shape; never fired |

## The 61 with no control

They are not proven clean and they are not proven broken: nobody has seen them
fire. By family: smart contract 9, crypto/TLS 6, OSINT 6, web scanning 6, API
security 5, cloud 5, malware 5, DNS 4, network discovery 4, build audit 3, and the
rest single tools.

A tool nobody has seen fire is a different problem from a tool that fires without
proof. The second can put a wrong row in front of a program; the first can only
waste a run. That is why the fix order follows the table rather than intuition.

## Fix order, from this table

1. **Raise without a pair** (5): `sql_injection`, `gql_assessor`, then the
   header/methods/cookie trio last, because a finding from them cannot be
   submitted on this program.
2. **Raise with a pair** (5): verified, no work needed. Keep them as the reference
   shape for every fix.
3. **Could not run** (1): `oauth_2_0_misconfig_tester_redirect_uri` needs its
   argument shape matched to the control before anything else can be said.
4. **Never exercised** (61): give each a control, then measure it the same way.

## How to re-run this

The sweep is a script, not a memory: for each tool, ask `controls.url_for`, run it,
push the output through `_tool_payload`, and check every finding's `pair` halves.
The numbers above are what it printed on 2026-12-20.

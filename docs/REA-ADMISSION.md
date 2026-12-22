# REA: the admission conditions, and the wrapper that would carry them

The owner's decision: REA stays for disassembly and reassembly as suits the files.
That is narrower than adopting it and wider than refusing it. This document is the
contract a wrapper has to meet before anything of REA runs from this repository,
and the test skeleton in `tests/test_rea_admission.py` holds the parts of it that
can be checked today, while nothing is installed.

Nothing here installs, provisions or downloads anything. The wrapper exists:
`data/scripts/rea_adapter.py`, registered as `rea_adapter`, with the skill at
`skills/re/native-decompile/`. It enforces each condition below in code, and
`tests/test_rea_adapter.py` proves each one against a stand-in MCP server laid out
the way an installed distribution is, because REA itself is not installed here.
What remains unproved is REA's own analysis, which needs the real server and a
Ghidra licence; until then an answer is recorded as a claim.

## What the wrapper is

One registered tool, `rea_adapter`, and the only path from this repository to REA.
Every call goes through `engine/runner.py` like every other tool: argv validated,
paths confined to the sandbox, a scrubbed environment, a timeout, a run record, and
the program's policy gate before the call. A call that does not pass through the
runner is not a permitted call, and the wrapper exists so that there is no second
way in.

REA itself is an MCP server. The wrapper speaks to it over **stdio**, never the HTTP
listener: REA's own contract describes that listener as plain HTTP with no TLS and
no client authentication, and a non-loopback bind makes the tools and the active
analysis state reachable at that address.

## The conditions

| # | condition | why | how it is checked |
| --- | --- | --- | --- |
| 1 | The version is pinned to `rea-agents-7.2.0` (or a later pin recorded here with the reason it moved) | its MCP contract is a session protocol, not a command line: tool shapes move between minors | the wrapper reads its version from one constant, and the test asserts the constant and this document agree |
| 2 | The provider is Ghidra only | Apache-2.0, so it can be carried; Hopper, IDA and JEB are commercial and REA grants no licence for them | the wrapper passes the provider explicitly and refuses a configuration that names another |
| 3 | The process, device, browser and native-UI tools are disabled | the same server runs foreign code and mutates attached Android devices; that is the execution step that stays deferred | the wrapper's allow-list names only the disassembly and reassembly tools, and anything else is refused by name |
| 4 | No HTTP transport | see above | the wrapper starts the server with stdio and refuses an `--http` configuration |
| 5 | No installation at run time | `npx rea-agents setup` writes agent configuration and can install Hopper; a run must not provision anything | the wrapper refuses when the pinned package is absent rather than fetching it |
| 6 | Every call carries the run's identity | a wrapper that hides which program a call belongs to is a call nobody can audit | the wrapper takes the program and target from the same arguments every other tool takes, and the record keeps them |
| 7 | The output is a claim until compared | a decompiler's function body is a reading, not a proof | the wrapper's proving step: the same function recovered by REA and by `elf_surface`'s symbol and string map, with the disagreement recorded rather than resolved in REA's favour |

## What the wrapper is not

- It is not a second execution environment. If the sandbox does not exist, the
  wrapper refuses; it does not build one.
- It is not a general MCP client. It speaks to one server, at one pinned version,
  with one allow-list of tools.
- It is not a finding generator. Its output is evidence for the layer's existing
  skills, and the skill that consumes it still has to state its own proving step.

## Where each condition is held now

| # | condition | the code that holds it | the test that proves it |
| --- | --- | --- | --- |
| 1 | version pinned | `_installed()` refuses a distribution at any other version, and the handshake refuses a server that reports one | `test_a_distribution_at_another_version_is_refused`, `test_a_server_that_reports_another_version_than_the_distribution_is_refused` |
| 2 | Ghidra only | `ALLOWED_PROVIDERS`, checked before a server starts, and passed on every call | `test_a_provider_that_is_not_ghidra_is_refused_before_a_server_starts` |
| 3 | two capabilities only | `ALLOWED_TOOLS`, plus the server's own `tools/list` read at the handshake | `test_a_capability_outside_the_two_that_were_scoped_is_refused`, `test_a_capability_the_server_does_not_advertise_is_refused_by_name`, `test_a_server_advertising_more_than_the_allow_list_still_answers_only_the_allow_list` |
| 4 | stdio only | `--transport` refuses anything else; the session is `subprocess` pipes | `test_an_http_transport_is_refused` |
| 5 | no installation at run time | the wrapper resolves the console script from the installed distribution and refuses when it is absent | `test_an_absent_distribution_is_refused_and_nothing_is_installed`, `test_the_wrapper_installs_nothing_and_reaches_nothing` |
| 6 | the run's identity | `--program` is required and travels in the payload; the binary is confined to the run's sandbox | `test_an_answer_travels_the_pinned_protocol_and_is_attributed`, `test_a_link_inside_the_sandbox_that_points_outside_it_is_refused_twice` |
| 7 | the output is a claim | the finding is `tentative` and `results.claims` names the comparison | `test_the_answer_is_recorded_as_a_claim_not_as_evidence` |

Condition 7's comparison - the same function recovered by REA and by `elf_surface`'s
symbol and string map - still needs the real server. It is the one step that cannot
be taken from here, and the skill says so in the same words.

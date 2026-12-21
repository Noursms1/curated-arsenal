# REA: the admission conditions, and the wrapper that would carry them

The owner's decision: REA stays for disassembly and reassembly as suits the files.
That is narrower than adopting it and wider than refusing it. This document is the
contract a wrapper has to meet before anything of REA runs from this repository,
and the test skeleton in `tests/test_rea_admission.py` holds the parts of it that
can be checked today, while nothing is installed.

Nothing here installs, provisions or downloads anything. The wrapper does not exist
yet, and this file is what would have to be true when it does.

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

## The day the environment exists

1. Register `rea_adapter` with its description, review and smoke spec, the way the
   other tools are registered.
2. Fill in the wrapper against the conditions above.
3. Turn the skeleton tests in `tests/test_rea_admission.py` from "nothing invokes
   REA" into "the wrapper refuses these four configurations", and add the
   comparison against `elf_surface` on a constructed binary.
4. Add the skill: `skills/re/native-decompile/`, naming the wrapper, its command,
   its preconditions and the comparison as its proving step.

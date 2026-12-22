# Rea Adapter

One gated path from this repository to REA: the pinned version 7.2.0, Ghidra only, an allow-list of two capabilities (disassemble, reassemble), stdio only, nothing installed or provisioned at run time, and every call carrying the program and the target it belongs to.

- **Group:** `binary_analysis`
- **Verified:** no network - one local binary inside the run's sandbox, one installed distribution, nothing provisioned
- **Checked:** 2026-12-22 against a stand-in MCP server laid out as an installed distribution, with the protocol, the refusals and the clock each proved
- **Example:** `python rea_adapter.py --binary sample.so --program acme-h1 --json`
- **Merge state:** canonical

## What it was checked against

REA is not installed in this repository's environments and this repository does not install it, so what is proved here is the gate and the transport, not REA's analysis. The stand-in is a Python package laid out the way pip lays one out - `rea_agents/cli.py` with the same `rea-agents = rea_agents.cli:main` console-script entry point, and a `rea_agents-7.2.0.dist-info` beside it - placed on `PYTHONPATH` instead of installed. It speaks the same newline-delimited JSON-RPC frames over the same pipes.

What the tests assert:

1. **The session.** `initialize` at the pinned protocol, the server's own `tools/list`, then one `tools/call` carrying the path, the provider and the function. The answer comes back attributed: package and version, protocol, provider, capability, program, the binary's sha256, and the tools the server advertised.
2. **Every admission condition, one test each.** An absent distribution refuses with `rea_absent` and the refusal says the wrapper does not install it; a distribution at another version, and a server that reports a different version than its distribution, both refuse with `version_mismatch`; another protocol refuses with `protocol_mismatch`; a provider that is not Ghidra and an HTTP transport refuse before a server starts; a capability outside the two that were scoped refuses by name; a capability the server does not advertise refuses and names what it does advertise.
3. **The answer is a claim.** The finding carries `confidence: tentative`, and `results.claims` says the wrapper does not validate the analysis and names the comparison - REA's recovered functions against `elf_surface`'s symbol map - that would make it evidence.
4. **The clock.** A server that never answers is stopped at the wrapper's own timeout, and the refusal says so.

## Declared limits

Zero network requests; one local binary inside the run's sandbox; one pinned distribution; nothing installed, provisioned or fetched; the wrapper refuses rather than fetching when the package is absent. It parses the protocol's envelope and does not validate the analysis, so an answer from a wrong provider and a right one look alike in this payload. The comparison against `elf_surface` needs the real server and a Ghidra licence and is not made here. The tool list is the two capability names the owner scoped; a REA release that renames them is refused by name rather than called.

## Where it can mislead

A completed run means REA answered, not that the answer is right. A binary inside the sandbox is not a binary the program permits: the run route's program rule is the gate for that, and this tool is registered `offline` because it reaches none of the program's hosts - which says nothing about whether the program allows the work at all.

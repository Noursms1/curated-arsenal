---
name: native-decompile
capability: Recover functions from a native binary through REA, over one gated stdio path that pins the version, fixes the provider to Ghidra and allows two capabilities
tool: rea_adapter
order: 8
proves: every admission condition refuses by name against a stand-in MCP server laid out as an installed distribution, the session is framed and attributed end to end, and a server that never answers is stopped at the wrapper's clock - while REA's own analysis stays a claim, recorded as tentative with the comparison that would make it evidence named in the payload
why: Last, because it is the only capability here that needs something this repository does not carry - an installed REA at a pinned version and a Ghidra licence - and because the layer's rule holds: a decompiler's output is a reading until something agrees with it. It exists so that the day a program needs disassembly, the way in is a gate rather than an MCP client bolted on beside it.
---

# Native decompile

## What it answers

What a function in a native binary looks like when a disassembler reads it, through
REA and nothing else:

- the recovered functions and their module relationships, as REA reports them,
  attributed to the package version, the protocol, the provider and the capability
  that produced them;
- the binary they came from, by path inside the run's sandbox and by sha256;
- the program the call belongs to, because a call nobody can attribute is a call
  nobody can audit;
- and, beside all of it, what the answer is worth: `confidence: tentative` on the
  finding and a `claims` field that names the comparison - REA's recovered functions
  against `elf_surface`'s symbol and string map - that would make it evidence.

That last part is the point of the skill. A decompiler's answer is the most
convincing-looking output in this layer and the least checkable, which is why it
arrives as a claim with its provenance attached and not as a finding.

## Preconditions

- `rea-agents` installed at exactly `7.2.0`, with a `rea-agents` console script in
  its metadata. The wrapper refuses at another version and refuses when the package
  is absent: it does not install, provision or fetch anything, so a run that needs
  it has to be run where it is already installed.
- Ghidra as the provider. Hopper, IDA and JEB are refused by name: REA grants no
  licence for them and this repository can carry only Ghidra's.
- The binary inside the run's sandbox, as one file. A path outside it is refused,
  and so is a link inside it that resolves outside.
- The program the work is for. The program's own rule is the run route's gate, not
  this tool's: being `offline` says the call reaches none of the program's hosts, not
  that the program allows the work.

## Commands

```sh
python data/scripts/rea_adapter.py --binary SAMPLE --program PROGRAM --json
python data/scripts/rea_adapter.py --binary lib/arm64-v8a/libnative.so --program acme-h1 --function JNI_OnLoad --json
```

Read `results.claims` before reading `results.answer`. If the run refuses, the
refusal class names which condition failed - `rea_absent`, `version_mismatch`,
`protocol_mismatch`, `provider_not_permitted`, `tool_not_permitted`,
`transport_not_permitted` - and that is the whole answer.

## The proving step

Four checks, and the first is the one this repository can make today:

1. **Every admission condition, one test each, against a stand-in server.** REA is
   not installed here, so the server is a Python package laid out the way pip lays
   one out - the same `rea-agents = rea_agents.cli:main` entry point, a
   `rea_agents-7.2.0.dist-info` beside it, the same newline-delimited JSON-RPC
   frames over the same pipes - placed on `PYTHONPATH` instead of installed. An
   absent distribution, another version in the metadata, another version from the
   server itself, another protocol, a provider that is not Ghidra, an HTTP
   transport, and a capability outside the two that were scoped each refuse with
   their own class.
2. **The session, end to end.** The handshake is at the pinned protocol, the
   server's own `tools/list` is read, one `tools/call` carries the path, the
   provider and the function, and the answer comes back with the package version,
   protocol, provider, capability, program and the binary's sha256 attached.
3. **The gate holds when the server offers more.** A server advertising
   `run_process` and `push_to_device` beside the two capabilities still answers
   only an allow-listed one, and the payload names what it offered that was left
   alone.
4. **The clock.** A server that never answers is stopped at the wrapper's own
   timeout, and the refusal says so rather than hanging the run.

What is **not** proved, and cannot be here: that REA's analysis is right. That needs
the real server, a Ghidra licence, and the comparison against `elf_surface` on a
binary whose symbols are known - the same shape as the ELF reader's own review
check. Until then the answer is a claim, and the payload says so in the field a
reader is told to read first.

## The worked example

fixture: a stand-in distribution written by `tests/test_rea_adapter.py`, on `PYTHONPATH`, and `re_fixtures.build_elf()` as the binary
command: `python data/scripts/rea_adapter.py --binary SAMPLE --program PROGRAM --json`
check: `tests/test_rea_adapter.py::test_an_answer_travels_the_pinned_protocol_and_is_attributed`

## What comes back

A report with one finding that carries the answer, `confidence: tentative`, and the
reason a decompiler's reading is not a finding. `results` holds the package, the
protocol, the provider, the capability, the program, the binary and its sha256, the
tools the server advertised, what it advertised outside the allow-list, and the
answer itself, bounded and with `answer_truncated` when it was cut.

## Refusal classes

- `not_a_local_file` - a URL, a missing file, or a path that resolves outside the run's sandbox.
- `unreadable` - the file exists and could not be read, or is over the 512 MiB limit.
- `rea_absent` - `rea-agents` is not installed, or carries no console script; the wrapper never installs it.
- `version_mismatch` - the installed distribution, or the server that answered, is not at the pinned version.
- `protocol_mismatch` - the server answered a protocol version other than the one this wrapper pins.
- `provider_not_permitted` - a provider other than Ghidra.
- `tool_not_permitted` - a capability outside the two that were scoped, or one the server does not advertise.
- `transport_not_permitted` - anything but stdio.
- `server_error` - the server refused a request, closed its streams, answered with something that is not a frame, or did not answer inside the wrapper's clock.

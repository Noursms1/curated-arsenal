# Reverse engineering: the loaded layer

Read this before opening a bundle, a binary or an IPA. It is the index of a layer
that runs, not a description of one: each capability below is a skill under
`skills/re/`, bound to a registered tool and to a test that fails when the tool's
claim stops being true. `engine/skills.py` loads them, `/api/skills` serves them,
and `tests/test_re_skills.py` refuses a skill whose tool, command or proving test
has drifted.

One distinction the endpoint keeps: the app is deployed without `tests/`, so a
proving test cannot be read there. A check this deployment cannot make is not a
fault in the layer, and a proving test missing from a tree that does carry the suite
is a problem and stays one, which is what CI and the suite see.

What the deployment can say instead of "cannot be read" is what it shipped: the
evidence index in `data/evidence_index.json`, written by
`scripts/build_evidence_index.py` from the tree that has the suite. Per test file it
carries the path, the sha256 of the bytes it was built from and the name of every
test in it; per test it carries a result only when a JUnit report was handed to the
script. `/api/skills` serves that beside the layer, and it cannot answer with
`problems` alone: every payload carries `total`, `verified`, `unverifiable`,
`problems`, a `reason` saying what the counts mean, and the per-skill `checks`.
`"problems": []` on its own reads as "nothing is wrong anywhere", when it can only
mean "nothing is wrong in what was checked".

**What `verified` does not mean.** It means the index names the proving test and the
sha256 of the file it was built from. It does not mean the test passed: a result is
present only when a run produced one, and with no JUnit report every check reads
`not_recorded`, which is not a pass and is named in `reason`. The index also
describes the tests tree at the moment it was generated - `build_evidence_index.py
--check` fails when a test has been edited without regenerating it, and that check
runs in the suite, so the index cannot drift quietly.

The rule the whole layer is built on is the one the signing work cost us: a copied
artifact proves nothing. A fingerprint pulled out of a decompiled bundle is a
hypothesis, not a finding. Every skill therefore ends in a step that proves
reachability by something other than a person reading the output - a reference
chain in the file, a differential between two builds, a round-trip that has to
reproduce the map, or a refusal that names why the answer cannot be given.

## The order, and why it is that order

| # | capability | tool | why it is here, in this position |
| --- | --- | --- | --- |
| 1 | [Bundle endpoints](../skills/re/bundle-endpoints/SKILL.md) | `bundle_extract` | The grab estate is 916 hostnames and its web assets are JavaScript bundles. This is the only capability in the layer with a live target in front of it. |
| 2 | [Source map recovery](../skills/re/sourcemap-recovery/SKILL.md) | `sourcemap_recover` | Runs second because it runs first in practice: when a bundle names a map, the map is the build's own record of the source and beats anything recovered from minified output. One file read, strongest evidence. |
| 3 | [String table](../skills/re/string-table/SKILL.md) | `string_table_decode` | The case where there is no map. A table-obfuscated bundle is where grep finds hex escapes and reading the file finds nothing. |
| 4 | [Native ELF](../skills/re/native-elf/SKILL.md) | `elf_surface` | APK intake already exists as four proven prerequisites, so the native half of an APK is the next thing the hunt can use - and it needs no execution environment. |
| 5 | [APK surface](../skills/re/apk-surface/SKILL.md) | `apk_surface` | The container the manifest audit and the ELF reader both sit inside: which DEX files, what strings, which hashes, and whether the file is the build its manifest describes. Fifth because those two readers already exist and this is the thing that decides which inputs they get; it needs no execution environment. |
| 6 | [Dex code](../skills/re/dex-code/SKILL.md) | `dex_code` | The step the container reader names in its own limits: it attributes a string to the DEX and not to the method that loads it. This walks the instruction stream, so a credential, a call and a type each land on a class and a method. Sixth because it needs the container before it and needs no execution environment. |
| 7 | [Mach-O](../skills/re/macho-surface/SKILL.md) | `macho_surface` | Seventh because it has no live target: nothing in the estate today is an iOS asset. It is built so an iOS program does not start from nothing. |
| 8 | [Native decompile](../skills/re/native-decompile/SKILL.md) | `rea_adapter` | Last because it is the only capability that needs something this repository does not carry: an installed REA at a pinned version and a Ghidra licence. The wrapper is the one path in, every admission condition is enforced in code, and the answer arrives as a claim rather than a finding. |

## What each skill proves

| capability | the proving step, in one line | where it is checked |
| --- | --- | --- |
| Bundle endpoints | every endpoint carries a reference chain from module entry, and a literal behind a dead function moves into the reachable set only when a reachable function starts referencing it | `tests/test_bundle_extract.py` |
| Source map recovery | the mappings decode and re-encode byte for byte, every mapping lands inside the source it names, and each written file hashes to the map's own content | `tests/test_sourcemap_recover.py` |
| String table | the whole table matches the encoded ground truth, and the same file decoded at two rotations gives two different answers | `tests/test_string_table_decode.py` |
| Native ELF | the symbol, import, JNI and string sets are exactly the ones the builder wrote, and an unhardened build of the same layout reports every hardening flag absent | `tests/test_elf_surface.py` |
| APK surface | every credential is re-derived from the member bytes by a path that never touches the DEX parser, the same container built without it reports none, and one flipped header byte moves that DEX's checksum and signature to mismatch | `tests/test_apk_surface.py` |
| Dex code | every literal is re-derived by scanning the loading method's own bytes for the `const-string` that carries it and required to be absent from the methods that do not load it, one unit off one method moves exactly that method's digest, and a stream that cannot be walked is refused | `tests/test_dex_code.py` |
| Mach-O | the class, selector, dylib, symbol and string sets are exactly the ones the builder wrote, and a fat or truncated file is refused with its own class | `tests/test_macho_surface.py` |
| Native decompile | every admission condition refuses by name against a stand-in MCP server laid out as an installed distribution, the session is framed and attributed end to end, and a server that never answers is stopped at the wrapper's clock | `tests/test_rea_adapter.py` |

## The samples are constructed, and that is the point

Every sample lives in `tests/re_fixtures.py` and is written there: a bundle with a
known set of endpoints, an obfuscated bundle encoded from a known table, a source
map with a known split, an ELF and a Mach-O laid out field by field, an APK
whose members and DEX tables are written byte by byte with eight credentials
planted in known files, and a second APK whose DEX carries method tables, class
data and instruction streams written instruction by instruction, with five
credentials loaded by five named methods. A sample
downloaded from a third party cannot distinguish a tool that reads the file from a
tool that prints a plausible answer, because nobody knows what the right answer
was. Here the ground truth is the builder's own input, and the tests assert the
exact sets.

The ELF layout was additionally checked against `readelf` during review, because a
test that asks the tool whether the tool is right is a check comparing a thing to
itself. The code-carrying DEX was checked the same way against androguard, a
parser this repository does not own and does not depend on: it reports the same
classes, the same methods and the same per-method `const-string` sets. That check
lives in `tests/test_dex_code.py` and skips where androguard is not installed,
because a review-time cross-check is not a dependency.

## Refusal classes, counted and visible

Every tool declares its refusal classes in a `REFUSAL_CLASSES` tuple, and every
skill must document exactly those classes - `engine/skills.py` compares the two and
reports the difference. A refusal is a result, not an error: it says the answer
cannot be given and why.

| tool | classes | the classes |
| --- | --- | --- |
| `bundle_extract` | 4 | `not_a_local_file`, `not_javascript`, `too_large`, `unreadable` |
| `sourcemap_recover` | 5 | `not_a_local_file`, `no_source_map`, `map_unreadable`, `map_inconsistent`, `sources_absent` |
| `string_table_decode` | 6 | `not_a_local_file`, `no_string_table`, `decoder_not_recovered`, `rotation_undetermined`, `too_large`, `unreadable` |
| `elf_surface` | 5 | `not_a_local_file`, `not_an_elf`, `truncated`, `unsupported_class`, `unreadable` |
| `macho_surface` | 5 | `not_a_local_file`, `not_a_macho`, `fat_binary`, `truncated`, `unreadable` |
| `apk_surface` | 5 | `not_a_local_file`, `not_an_apk`, `too_large`, `dex_malformed`, `unreadable` |
| `dex_code` | 5 | `not_a_local_file`, `not_an_apk`, `too_large`, `dex_malformed`, `unreadable` |
| `rea_adapter` | 9 | `not_a_local_file`, `unreadable`, `rea_absent`, `version_mismatch`, `protocol_mismatch`, `provider_not_permitted`, `tool_not_permitted`, `transport_not_permitted`, `server_error` |

Each one has a test that provokes it and asserts the class, not merely a non-zero
exit: a refusal for the wrong reason is not the check.

## What the layer refuses to do, and why

These were considered and left out. A skill that cannot state a proving step does
not go in, and that applies to a capability as much as to a tool.

| capability | why it is not here | what would make it includable |
| --- | --- | --- |
| Dynamic instrumentation (Frida, ptrace, an emulator) | The proving step would be "the hook fired and a person read the console". Without a provisioned runtime there is no proof that is not a human reading output, and standing one up is the decision that was deliberately deferred today. | Real demand for APK examination, then a runtime with a recorded proof per hook: the argument values, the call site and the return, captured by the tool rather than read by a person. |
| Native decompilation (Ghidra or IDA class) | A decompiler's output is a claim nobody can check without a second decompiler or a runtime, and shipping one would mean installing a toolchain this layer is not allowed to provision. | Two independent decompilers agreeing on a function, or one decompiler plus a runtime trace that matches it. |
| Hermes or V8 bytecode decompilation (React Native) | The same problem as the string table, one layer down: the proving step needs an implementation of the bytecode's semantics to compare against, which is a runtime. | A reference interpreter whose output can be diffed against the recovered code. |
| Deobfuscating control-flow flattening | Recovering a readable function from a flattened state machine cannot be proved equivalent to the original without executing both. | An equivalence check that runs both versions against the same inputs and compares behaviour. |

## Candidates for the binary side, named and not adopted

Three things exist in his other repositories that touch this layer. None is
vendored here, none is claimed as ours, and each is recorded with what would have
to be true before a skill reaches it.

| candidate | what it is | what it would add | what has to be true first |
| --- | --- | --- | --- |
| `morluto/rea` | see the judgement below | | |
| `ptc-webapp/engine/js_analyzer.py` | 150 lines: fetch a page, pull script sources, regex the raw JavaScript for sixteen secret families, extract endpoints with four patterns | less than the survey implied - see the comparison below | nothing: it is not the capability. It has no beautifier, no source map, no chunk graph, no AST and no deobfuscation, so everything above the pattern list is this layer's own work |
| `ptc-webapp` `apk_analyzer.py` | androguard parsing, a twenty-two entry suspicious-permission map, secret patterns over extracted strings, and native library detection for frida, xposed, substrate, dobby and inlinehook; static only | a better starting point for the APK static skills than a manifest audit: the permission map and the instrumentation-library list are exactly the surface `elf_surface` reports around | the patterns and the permission map have to be carried over with their sources, and androguard has to be judged the way any dependency is - what it can say, and what it cannot. Both are done: the permission map and the instrumentation list were carried into `android_manifest_audit` and `elf_surface` with their reasons, and the dependency was judged and not taken - see the androguard judgement above |

### Judged: androguard, and why the APK reader is written here

`apk_surface` parses DEX itself instead of depending on androguard, and the reason
is the same one that keeps a decompiler out: what a tool says has to be checkable
against something other than the tool. androguard's parse is a claim about a file,
and a fixture can only prove that claim if the fixture is built by someone who knows
the format - which is the same work as reading the header, string pool, type table
and class table directly, after which the dependency buys nothing. Those four tables
are fixed-width arrays at offsets the header names; the reader is a few hundred lines
of `struct`, and every field it reads is asserted against a DEX this repository wrote.

What androguard would add, and what is therefore not here: a full instruction
decoder, class hierarchy resolution across DEX files, and the decompiler. Those are
the parts a second party cannot check from the file alone, so they stay out until the
layer has a way to prove them - the same bar the decompiler entry above meets and
fails. The candidate row keeps the note for when that changes.

## Judged: REA, and what adopting an MCP server would cost

`morluto/rea` ("Reverse Engineer Anything") is a local analysis server, MIT for its
own code, latest release `rea-agents-7.2.0` published 2026-12-17. What it offers is
real: functions and module relationships recovered from native binaries with a
provider (Hopper, Ghidra, IDA or Kuna), JavaScript and Electron applications,
websites, .NET assemblies, Android apps, firmware, and recorded runtime and network
activity; Frida, GDB or Rizin for a program that is running. Every answer comes as
Evidence with the limits of what was examined attached, which is the right shape.

**The judgement is not to adopt it now**, and the reason is the one that is not in
its documentation: an MCP server is an interface and a protocol, not a binary. What
that costs this repository:

| cost | what it means here |
| --- | --- |
| **The gate would be bypassed** | Every run in this repo passes `engine/runner.py`: argv validated, paths confined to the sandbox, a scrubbed environment, a timeout, and the program's own policy checked before the call. An MCP call does not pass through any of that, and REA's contract says plainly that it "does not require permission grants or per-call approval flags" and that tool annotations are "hints, not authorization controls". Adopting it as it stands means runs this registry cannot govern. |
| **A second contract to keep** | 211 KB of MCP contracts: session identity, retained Evidence and its ids, bundles, result budgets, first-query deadlines, cancellation, schema advertisement, a tool catalog generated per revision. Pinning `rea-agents-7.2.0` pins a protocol surface, and a minor bump can change tool shapes. This layer's own contract is a JSON document from one tool; that one is a session. |
| **A transport with its own exposure** | stdio by default, with an opt-in HTTP listener at `/mcp` that is plain HTTP with no TLS and no client authentication, and whose own documentation says a non-loopback bind makes the same tools and active analysis state reachable at that address. |
| **A runtime and a licence chain** | Node, `npx rea-agents setup` writing agent configuration and able to install Hopper, and commercial decompilers (IDA, Hopper, JEB) that REA does not license. That is the execution environment whose provisioning was deliberately deferred, arriving through the front door. |
| **An effect surface wider than decompilation** | The same server runs and drives code it does not own (processes, LLDB, Electron, a browser, native UI) and mutates an attached Android device (push, install, uninstall, start, stop). Static analysis would come with those reachable beside it. |

**What would make it includable.** One wrapper tool registered here, and the only
path to REA, so every call still passes the runner and the policy gate; the version
pinned; the provider restricted to Ghidra, whose licence is Apache-2.0 and which
this repository can carry; the process, device and browser tools disabled; the HTTP
transport off. Then the proving step the layer requires: a constructed binary whose
function is recovered by REA and compared against `elf_surface`'s own symbol and
string map, with any disagreement recorded rather than resolved in REA's favour.

The owner's decision is that REA stays for disassembly and reassembly as suits the
files, which is narrower than adopting it and wider than refusing it. That decision
is now built: `rea_adapter` is the one path in, `skills/re/native-decompile/` is the
skill, and `docs/REA-ADMISSION.md` records the conditions with the line of code and
the test that holds each. Nothing of REA is vendored and nothing installs it: the
wrapper refuses with `rea_absent` when the pinned distribution is not present, which
is what a run in this repository gets today.

That is a decision with a cost, not a refusal of the tool. Nothing here is adopted
and nothing is vendored; its integration point in `ptc-webapp/data/re_environment/`
is an empty directory today.

### The js_analyzer comparison, measured rather than assumed

The survey read that file as sixteen secret families this repository does not have.
Measured against the code, the gap is smaller than that:

| what the file does | what Arsenal already has |
| --- | --- |
| sixteen secret families matched by regex over raw JavaScript | `engine/secrets.py` carries eight provider shapes - AWS access key id, GitHub token, Slack token, Stripe live and test, Google API key, JWT, private key - plus an assignment pattern with Shannon entropy, and `target_secret_exposure` already runs that detector over a page and a bundle served locally, with redaction and provenance |
| four patterns that extract endpoints from raw JavaScript | `bundle_extract` recovers URLs, paths, templates and folded concatenations, and attaches the call site and a reference chain from module entry, which a regex cannot: a regex cannot tell an endpoint from a string in dead code |

So the carry is a comparison of the sixteen families against the eight, not a new
detector. Without the file itself the comparison cannot be finished - this sandbox
cannot read `ptc-webapp` - and inventing the missing eight from a description would
be a claim rather than a carry. What is settled is that "Arsenal has none" is
wrong, and that the endpoint half of that file is superseded rather than additive.

## The failure this layer's gate exists to prevent

A file in the same account, `ptc-webapp/engine/proving_ground.py`, is called a
proving ground and proves nothing: it compiles the file, runs a static scan for
critical patterns, and returns ok with "All tests passed". It never runs the tool.
There is no fixture, no expected output and no target, so a tool that parses is
declared proven. That is the exact defect this layer's gate is built against, and
it is worth naming because it looks like verification from the outside.

Every proving test here does the opposite: it invokes the registered tool through
`engine/runner.py` against a sample whose contents were written in
`tests/re_fixtures.py`, and compares the tool's answer with the builder's input.
`engine/skills.py` refuses a skill whose proving test no longer exists, and
`tests/test_re_skills.py` refuses a proving test that does not actually call the
tool. A skill whose "check" is that the tool imports, parses or exits zero is a
claim, and the gate treats it as one.

## Containment, if an execution step is ever admitted

`ptc-webapp/engine/security_lab.py` holds a containment design worth reading before
anyone builds an execution environment from scratch: an allow-list of six read-only
tools (identify, strings, headers, sections, symbols, disassemble) run in Docker
with the target bind-mounted read-only, network disabled, a read-only root, `cap_drop
ALL`, `no-new-privileges`, 256 MB of memory, 64 pids, a 60-second timeout and a
512 MB input cap. It is described here from that description and not from the file,
which this sandbox cannot read.

What that design answers: whether a hostile input can reach the host, the network or
the container's own filesystem while a static tool parses it. That is the containment
question, and those settings are the right shape for it.

What it does not answer, and what any admitted execution step would still need:

- **whether the tool's answer is right** - containment says nothing about correctness,
  and a sandboxed wrong answer is still a wrong answer;
- **the program's rule** - a container has no opinion about whether the program permits
  the run; that gate is ours and stays outside;
- **the image** - it needs Docker and an image that is not in the repository, so the
  supply chain, the pinning and the scan of that image are open questions. Pinning
  and the manifest are now answered: the base is pinned by digest and the package
  versions the build resolved are compared against `docker/security-lab/packages.txt`
  in a test. A scan of the image for known vulnerabilities is still open, and the
  build itself has no provenance beyond the commit that carries the Dockerfile;
- **the tools a decompiler needs** - a read-only allow-list of six binary readers
  cannot host a decompiler that writes project files or a debugger that needs
  `ptrace`, which is where REA's providers and its Frida/GDB paths would land.

What changed since this section was written: the environment for those six readers
is built. `docker/security-lab/Dockerfile` is the image, `engine/security_lab.py`
is the only code that starts a container, and `docs/SECURITY-LAB.md` records what is
proven and by which test. It is the static half of what this section describes: a
decompiler, a debugger and a runtime are still not admitted, and the reasoning that
kept them out has not changed.

## Where the layer stops

A recovered endpoint is not a finding. The last step of skills 1 and 3 is a request
on the host, run by `surface_map` under the program's scope and the estate-wide
rate, with a control path beside the real one. A path that answers where its
control does not is the proof; a path that answers exactly like its control is a
catch-all and proves nothing. That is the same rule the hunt record already holds,
and it is why none of these tools sends a request of its own.

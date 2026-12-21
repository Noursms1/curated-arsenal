# Reverse engineering: the loaded layer

Read this before opening a bundle, a binary or an IPA. It is the index of a layer
that runs, not a description of one: each capability below is a skill under
`skills/re/`, bound to a registered tool and to a test that fails when the tool's
claim stops being true. `engine/skills.py` loads them, `/api/skills` serves them,
and `tests/test_re_skills.py` refuses a skill whose tool, command or proving test
has drifted.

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
| 5 | [Mach-O](../skills/re/macho-surface/SKILL.md) | `macho_surface` | Last because it has no live target: nothing in the estate today is an iOS asset. It is built so an iOS program does not start from nothing. |

## What each skill proves

| capability | the proving step, in one line | where it is checked |
| --- | --- | --- |
| Bundle endpoints | every endpoint carries a reference chain from module entry, and a literal behind a dead function moves into the reachable set only when a reachable function starts referencing it | `tests/test_bundle_extract.py` |
| Source map recovery | the mappings decode and re-encode byte for byte, every mapping lands inside the source it names, and each written file hashes to the map's own content | `tests/test_sourcemap_recover.py` |
| String table | the whole table matches the encoded ground truth, and the same file decoded at two rotations gives two different answers | `tests/test_string_table_decode.py` |
| Native ELF | the symbol, import, JNI and string sets are exactly the ones the builder wrote, and an unhardened build of the same layout reports every hardening flag absent | `tests/test_elf_surface.py` |
| Mach-O | the class, selector, dylib, symbol and string sets are exactly the ones the builder wrote, and a fat or truncated file is refused with its own class | `tests/test_macho_surface.py` |

## The samples are constructed, and that is the point

Every sample lives in `tests/re_fixtures.py` and is written there: a bundle with a
known set of endpoints, an obfuscated bundle encoded from a known table, a source
map with a known split, an ELF and a Mach-O laid out field by field. A sample
downloaded from a third party cannot distinguish a tool that reads the file from a
tool that prints a plausible answer, because nobody knows what the right answer
was. Here the ground truth is the builder's own input, and the tests assert the
exact sets.

The ELF layout was additionally checked against `readelf` during review, because a
test that asks the tool whether the tool is right is a check comparing a thing to
itself.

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
| `morluto/rea` ("Reverse Engineer Anything") | an MCP server for binary and runtime reverse engineering, MIT licensed, latest release `rea-agents-7.2.0` published 2026-12-17, with Ghidra backends documented for DOS, PPC, PSP, MIPS, raw binary, Go binaries and EVM bytecode | the decompilation this layer deliberately refuses to build: a skill would name an MCP tool and a sample, and the server would return a function body | its documentation has to show a proving step we can state - a second decompiler agreeing, or a runtime trace matching - and its licence and dependency weight have to be acceptable. Its integration point in `ptc-webapp/data/re_environment/` is an empty directory today |
| `ptc-webapp/engine/js_analyzer.py` | 150 lines: fetch a page, pull script sources, regex the raw JavaScript for sixteen secret families, extract endpoints with four patterns | the secret-pattern library and the endpoint regexes, as inputs to `bundle_extract`'s classifier | nothing: it is not the capability. It has no beautifier, no source map, no chunk graph, no AST and no deobfuscation, so everything above the pattern list is this layer's own work |
| `ptc-webapp` `apk_analyzer.py` | androguard parsing, a twenty-two entry suspicious-permission map, secret patterns over extracted strings, and native library detection for frida, xposed, substrate, dobby and inlinehook; static only | a better starting point for the APK static skills than a manifest audit: the permission map and the instrumentation-library list are exactly the surface `elf_surface` reports around | the patterns and the permission map have to be carried over with their sources, and androguard has to be judged the way any dependency is - what it can say, and what it cannot |

## Where the layer stops

A recovered endpoint is not a finding. The last step of skills 1 and 3 is a request
on the host, run by `surface_map` under the program's scope and the estate-wide
rate, with a control path beside the real one. A path that answers where its
control does not is the proof; a path that answers exactly like its control is a
catch-all and proves nothing. That is the same rule the hunt record already holds,
and it is why none of these tools sends a request of its own.

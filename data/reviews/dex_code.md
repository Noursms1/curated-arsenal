# Dex Code

Reads an APK's code, not just its strings: the method tables, every method's instruction stream decoded far enough to resolve the literals it loads, the methods it calls, the fields it touches and the types it builds, a sha256 per method over its own instruction bytes, and the credential pass over the literals the code actually loads with each hit attributed to the method that loads it.

- **Group:** `apk_analysis`
- **Verified:** no network - reads one local file; nothing is installed or executed
- **Checked:** 2026-12-22 against the DEX in `tests/re_fixtures.py`, with code, without credentials, and with two corruptions
- **Example:** `python dex_code.py --apk sample.apk --json`
- **Merge state:** canonical

## What it was checked against

An APK built in `tests/re_fixtures.py` whose single DEX carries the tables `apk_surface` does not read - proto_ids, field_ids, method_ids, class_data and code_item - written field by field, with a map list so a real DEX parser accepts it. Three classes, six methods with code, one declaration with no code, a packed-switch with its payload, a `const-string/jumbo`, and five credential-shaped literals each loaded by a named method.

Four checks, and the second is the one that makes the first worth anything:

1. **Ground truth.** The class, method, literal, call, field, type and instruction sets are known because the builder wrote the instructions, and the test asserts each one exactly, including the sha256 of each method's instruction bytes recomputed from the fixture's own copy of them.
2. **Re-derivation from the instruction bytes.** Every literal the tool attributes to a method is also found by scanning that method's own bytes for the `const-string` that carries the literal's pool index - a path with no decoder in it, that asks about one index at a time - and is required to be absent from every method the tool did not attribute it to. A walker that loses the thread and attributes a literal to the wrong method fails this.
3. **Differential.** The same builder without the credentials must report none of them while the API inventory and the instruction counts stay identical; and a build whose first method is one unit shorter must report the same methods with that one method's digest changed. A detector that fires on shape cannot pass the first; a reader that hashes the container instead of the method cannot pass the second.
4. **The walk is the check.** An undefined opcode, and an instruction too wide for the units the method declares, both refuse the package with `dex_malformed` rather than reporting a method nobody wrote. The corruption is written after the checksum and signature are computed for the clean bytes and both are recomputed, so the reader has to notice the defect itself and not a hash that no longer matches.

## What a reader receives

Every finding is in the payload; the per-class method table is a sample with its
counts beside it, and `results.report.full_document` names the file holding every
method with its literals, calls, fields, types and digest, with its size and
sha256. Credential values are redacted in the payload and kept only in that local
document: a report that carries the secret is a second leak.

## Declared limits

Zero network requests, one local file, nothing executed. The decoder resolves
references and does not decompile: there is no expression, no control flow and no
type inference, so "this method calls `Runtime.exec`" is a fact and "this method
runs a command an attacker controls" is not. A DEX whose header, tables, class
data or instruction stream cannot be walked refuses the package with
`dex_malformed`. A method with no code is counted and not invented. Debug
information, annotations and tries are not read. `resources.arsc` is not read.
A credential-shaped literal is reported redacted, and whether it still works is a
request this tool must not make.

## Where it can mislead

The API inventory names the family a call belongs to, not the risk: a
`MessageDigest.getInstance("SHA-256")` and a `Cipher.getInstance("DES")` are both
`crypto` and only one of them is a problem, which is why the transform is in the
literal list beside the call. `process_exec` on a `Runtime` says a command is run,
not where the command came from - the literals of that method are the next read,
and reflection or a server-supplied string is where it usually comes from. A
class loaded at run time is named from its loader, so a packed app reports the
loader and not what it unpacks.

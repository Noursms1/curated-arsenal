---
name: dex-code
capability: Walk an APK's instruction stream and say which method loads which literal, which method it calls and which type it builds - with the credential-shaped literals attributed to the method that loads them
tool: dex_code
order: 6
proves: every literal is re-derived by scanning the loading method's own bytes for the const-string that carries it and required to be absent from the methods that do not load it, plus a one-unit differential that changes one method's digest and a refusal on a stream that cannot be walked
why: The container reader before it answers what a package carries and says in its own limits that it cannot attribute a string to a method. This is that step, it needs no execution environment, and it is what turns "a Slack token is in this app" into a call site a hunter can act on.
---

# Dex code

## What it answers

Which method of which class does what, from the instruction stream alone:

- the literals each method loads, with the credential-shaped ones named through
  the same detector the rest of this catalogue uses and attributed to the method
  that loads them, redacted;
- the methods it calls, resolved to owner and name, so `Runtime.exec` is a call
  site and not a string in a pool;
- the fields it touches and the types it builds, which is where a class loaded at
  run time or a cast to a privileged type shows itself;
- a sha256 per method over its own instruction bytes, so two builds are compared
  method by method instead of by file hash;
- the API families a hunt starts from, each hit carrying the call that reaches it:
  process execution, reflection, dynamic code loading, WebView bridges, crypto, SMS.

That is the difference between a container inventory and a review: the first says
what is in the package, this says where in the code it is used.

## Preconditions

- The `.apk` on disk, as recon received it. Nothing is installed, unpacked or run;
  the tool opens the zip in memory and reads.
- No runtime, no device, no emulator, no network. The DEX is walked in Python.
- The DEX carries class data with code items. A package whose classes are all
  declarations reports `unrecovered` and says the stream was not walked; it does
  not report a clean code base.

## Commands

```sh
python data/scripts/dex_code.py --apk SAMPLE --json
python data/scripts/dex_code.py --apk incoming/app-release.apk --json
```

Read the `api_inventory` in the report first when the question is "where do I
start": it names the families this package reaches and the call behind each. Read
`counts.methods_with_code` first when the question is whether the report is about
the whole app at all.

## The proving step

Four checks, and the second is the one that makes the first trustworthy:

1. **Ground truth.** The sample is an APK built in `tests/re_fixtures.py` whose
   single DEX is written field by field: the string, type, proto, field and method
   tables, every class_data, and every instruction stream, including a
   packed-switch with its payload and a `const-string/jumbo`. The test asserts the
   exact literals, calls, fields, types, instruction counts and digests, with the
   digest recomputed from the fixture's own copy of the instruction bytes.
2. **Re-derivation from the instruction bytes.** For every literal the tool
   attributes to a method, the test scans that method's own bytes for the
   `const-string` carrying the literal's pool index - a path with no decoder in it
   - and requires it to be absent from every method the tool did not attribute it
   to. A walker that loses the thread and attributes a literal to the wrong method
   fails here.
3. **Differential.** The same builder without the credentials must report none of
   them while the API inventory and the instruction counts stay identical; and a
   build whose first method is one unit shorter must report the same methods with
   exactly that one method's digest changed. A detector that fires on shape cannot
   pass the first; a reader that hashes the container instead of the method cannot
   pass the second.
4. **The walk is the check.** An opcode the format does not define, and a
   five-unit instruction in a method's last unit, both refuse the package with
   `dex_malformed`. The corruption is written after the checksum and signature are
   computed for the clean bytes and both are recomputed, so the reader has to
   notice the defect itself rather than a hash that no longer matches.

A second parser, androguard, was also run over the same file during review: it
reports the same classes, the same methods and the same per-method `const-string`
sets. It is not a dependency of this repository, so that check skips in CI rather
than requiring it; the fixture carries a map list so a real DEX parser accepts it.

## The worked example

fixture: `re_fixtures.build_code_apk()`, `build_code_apk(planted=False)`, `build_code_apk(corrupt="short")`, `build_code_apk(corrupt="opcode")` and `build_code_apk(corrupt="runover")`
command: `python data/scripts/dex_code.py --apk SAMPLE --json`
check: `tests/test_dex_code.py::test_every_literal_is_confirmed_by_scanning_the_method_that_loads_it`

## What comes back

Every finding in the payload, with the credential value redacted: a report that
carries the secret is a second leak, and the local full document - named with its
size and sha256 in `results.report.full_document` - is where the literal itself
stays. The per-class method table is a sample beside its counts, and
`results.report.complete` tells a whole report from a cut one.

## Refusal classes

- `not_a_local_file` - a URL, or a path that is not a readable file.
- `not_an_apk` - not a zip, no `AndroidManifest.xml` at the root, or no `classes.dex`.
- `too_large` - the archive is over the 512 MiB limit and is refused before it is read.
- `dex_malformed` - a header, table, class_data or instruction stream that cannot be walked: a wrong magic, a table past the end of the file, an undefined opcode, an instruction wider than the units the method declares, or a walk that does not end on the last unit the method declares.
- `unreadable` - the file exists and could not be read.

A stream that does not end where the method says it ends refuses the whole package.
A decoder that loses the thread and keeps going reports a method nobody wrote, and
a report of a method that does not exist is worse than no report.

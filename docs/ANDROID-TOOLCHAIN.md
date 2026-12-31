# The Android chain: four stages, four gates

The 03:32 request was for tooling that discovers, unpacks, analyses and produces an
APK, shaped by the target's scope. This is the shape, the state of each stage, and
the reason each one is a declared tool rather than a script beside the pipeline: a
stage that cannot declare its output class does not enter.

Two things decide whether a stage may run, and neither is the operator's intent:

1. **The program's policy**, recorded per stage in `config/mobile_stages.json` with
   the sentence each state rests on. A stage the record does not permit is refused
   by class before anything is read.
2. **The programme rule**, through `config/program_rules.json`: the offline class
   still applies, and a program that accepts no testing at all binds it.

## The four stages

| # | stage | question it answers | tool | state |
| --- | --- | --- | --- | --- |
| 1 | discover | which Android assets the live scope names, and is this file the vendor's build of one | `apk_provenance` | **built** |
| 2 | unpack | what the package contains when decoded - manifest, resources, DEX, native libraries | `apk_unpack` | specified, waits on `security-lab-deep` |
| 3 | analyse | what the decoded package does: exported components and their guards, secrets, certificates, native surface | `apk_analyse` | specified, waits on stage 2 |
| 4 | produce | build and run a proof-of-concept APK that exercises one lead | `apk_proof` | the survey half is built: harness, driver, offline run and the ranked list; the probe half is the same harness with a named component |

## The route: eight gates before any work

The stage gates decide whether a stage runs. They are not the whole path: a lead dies
at gates that are not stages, and each of those was found by building the thing and
then hitting the gate it died at. `engine/mobile_route.py` asks all of them, in order,
and names the first one that stops the path before any work is done.

| # | gate | what it asks | where the answer lives |
| --- | --- | --- | --- |
| 1 | `accepting_submissions` | is the program taking reports at all | `config/mobile_stages.json` |
| 2 | `stage` | does the policy let the stage this lead needs run | `config/mobile_stages.json` |
| 3 | `basis` | how directly does the policy state the basis for its produce decision | `config/mobile_stages.json` |
| 4 | `environment` | does the app stay alive in the environment we have | `config/mobile_environments.json`, with the run and probe that observed it |
| 5 | `evidence_class` | does the class of evidence this lead produces pay here | `config/mobile_stages.json`, the produce record |
| 6 | `instrumentation` | does the proof need runtime hooking, and is that permitted | `config/mobile_stages.json`, the runtime clause |
| 7 | `repackaging` | does the proof need a modified build, and is that permitted | `config/mobile_stages.json`, the distribution clause and the record's own constraint |
| 8 | `signal` | does the account meet the program's Signal requirement | `engine/program_intel.py`, from the API |

**An unknown gate blocks rather than passes.** A gate whose record is missing, or whose
question no record answers, is not an open door: the route stops there and names the
test that settles it. Gate 4 is the standing case. The answer is a launch a probe
observed, recorded in `config/mobile_environments.json` with the run, the commit and the
probe that produced it, because an observation without its source is an assertion and a
gate that passes on an assertion is the failure this gate exists to prevent: an entry
with no source is not read, and an app nobody has launched is unknown. A recorded launch
covers the package it names and no other. The same rule covers a state the module does
not know, a policy that never addresses runtime hooking, and a program with no record at
all: each is unknown, and none is read as permission.

A closed or unknown gate carries `opens`, the condition that would open it, and a
bounded gate does not stop the path at all: it runs, and its ceiling travels forward in
the result. The gates after the first stop come back with no state, because the path
never gets there.

The Signal gate is the one gate that never stops a path. A Signal below a program's
requirement does not prevent a report being submitted; it makes the report a trial
rather than one that counts on the researcher's record. So the path stays open and the
result carries `outcome: trial` with the requirement, the account's current value and
what moves it. Closing is reserved for things that genuinely cannot proceed, because a
gate with no way past is a wall, and a wall that is not really a wall teaches the
operator to ignore the route.

The stage gate refuses in the classes `apk_provenance` already uses
(`program_not_accepting_submissions`, `stage_forbidden_by_policy`,
`stage_silent_in_policy`), so one decision does not grow two vocabularies.

### Stage 1 - `apk_provenance` (built)

**Output class.** A provenance record, not a finding list: `results.provenance` with
the container's hashes, every scheme present, each signer's certificate and
fingerprint, the comparison results, the policy record the run rested on, and a
`record` block that is what the run history keeps. Its finding classes are
`apk_signature_absent_or_unverified`, `apk_signature_digest_mismatch`,
`apk_signer_disagreement`, `apk_signer_mismatch`, `apk_hash_mismatch`,
`apk_package_mismatch` and `apk_unsigned_entries`.

**The control.** `tests/apk_signing_fixtures.py` signs a container with keys written
into the module, so the signer, the digests and the scheme list are the builder's own
input. The differential is one flipped byte inside an entry, which must fail, beside
the same container without it, which must verify. The outside check is `apksigner`
on the two real packages: same schemes, same certificate, same fingerprint.

**What it refuses.** `not_a_local_file`, `not_an_apk`, `too_large`, `unreadable`,
`signature_malformed`, `signature_algorithm_unsupported`,
`program_not_accepting_submissions`, `stage_forbidden_by_policy`,
`stage_silent_in_policy`. The last three are the policy gate: a program that is not
accepting reports is refused before its stages are read at all, and a stage the
program's record does not permit is refused with the class that says whether the
policy forbids it or is silent about it. A `bounded` stage is not refused - it runs,
and the ceiling travels in the record.

**What it does not do.** It does not fetch. A fetch is transport, and a fetch that is
not proved is not an acquisition: the tool proves the bytes, and the source URL and
the hash the source published travel in the record so the two can be compared later.

### Stage 2 - `apk_unpack` (specified)

**Question.** What is in the package once decoded, in a form the analysis stage can
read without re-parsing the container.

**Tool.** `data/scripts/apk_unpack.py`, a wrapper that calls one allow-listed entry
point inside `security-lab-deep` and returns a manifest, not a directory.

**Output class.** `results.unpack`:
- `package`, `version_code`, `version_name`, `min_sdk`, `target_sdk`;
- the decoded tree's shape: file count, byte count, and a hash per top-level
  directory (`res/`, `assets/`, `lib/`, `smali/`, `unknown/`);
- `resources`: the `resources.arsc` table as key/value pairs with the count it was
  taken from, and every `res/values*/strings.xml` entry that looks like a URL, a key
  or an endpoint;
- `manifest`: the same shape `android_manifest_audit` already produces, so the two
  cannot drift;
- `dex`: per file, class count, method count, and the strings table's size;
- `artefacts`: name, sha256 and size of every file the run wrote, so the analysis
  stage reads bytes the record can name.

**Control.** A constructed APK whose decoded contents are known because the builder
wrote them: N resources with known names and values, M classes, one planted string in
`strings.xml` and one in a DEX pool. The differential: the same builder with the
planted strings removed must report none of them while the rest of the report is
unchanged.

**What it refuses.** `no_container_runtime`, `image_absent`, `too_large`,
`not_an_apk`, `decode_failed` (the decoder exited non-zero), `timeout`,
`output_over_cap`. A decoder that dies on a hostile package is a refusal, not a
partial tree: a half-decoded package reads as a small app.

**What it needs from `security-lab-deep`.** A stable command per tool
(`apktool d -f -o OUT IN`, `jadx -d OUT IN`), a writable output directory mounted
for the run only, and a manifest JSON the wrapper can read back. The image's
allow-list must name the entry points, not just the binaries.

### Stage 3 - `apk_analyse` (specified)

**Question.** What the decoded package does, with every finding named and actionable.

**Tool.** `data/scripts/apk_analyse.py`, reading the stage-2 artefacts by hash.

**Output class.** One finding per component, not one per component kind - the fix the
manifest audit needed at 03:30. Classes, each with a taxonomy mapping in
`engine/class_library.py`:

| class | what it says | proof |
| --- | --- | --- |
| `android_exported_component` | this component is exported and this is what guards it (or that nothing does) | the manifest node, the resolved `android:permission`, and the intent filters with their actions and data schemes |
| `android_intent_redirection` | an exported component takes an intent it forwards to a non-exported target | the forwarding call site in the DEX and the target component |
| `android_secret_literal` | a credential-shaped literal in a string pool, resources or assets | the literal's file, offset and the raw byte search that finds it outside the parser |
| `android_weak_signing` | v1-only, a debug certificate, or a signature that does not cover every entry | the scheme list and the certificate's subject |
| `android_native_surface` | a JNI entry point reachable from Java, and the library's hardening state | the `System.loadLibrary` call site, the exported symbol, and the ELF flags |
| `android_backup_or_debug` | `allowBackup` with no rule, `debuggable`, or a debuggable webview | the manifest attribute and the resource it resolves to |
| `android_cleartext_or_pinning` | cleartext permitted, or a network security config that trusts user CAs | the manifest attribute and the config file's contents |

**Control.** The constructed package carries one component of each kind, one secret
of each family, and one native library with a known JNI symbol. The differential: a
build with every guard in place (permission set, `exported=false`, pinning on) must
report the components but none of the guard findings.

**What it refuses.** `stage_silent_in_policy`, `stage_forbidden_by_policy`,
`artefact_missing` (a stage-2 artefact the record names is not on disk),
`artefact_hash_mismatch`, `no_decoded_tree`, `too_large`. It refuses rather than
reporting on a tree it did not hash.

### Stage 4 - `apk_proof` (the survey half is built)

**Question.** Does the lead actually fire: can an app on the device start this
exported component with these extras, and what happens when it does.

**Tool.** `data/scripts/apk_proof.py`, and its bounds are in the code, not in a
comment:

1. **A package the program's live scope names.** The tool takes the program handle and
   the package id, asks the same scope helper a host run uses, and refuses with
   `not_in_scope` when the package is not in the program's current scope. The scope
   read is live, not cached from an earlier run.
2. **A device the operator controls.** The tool refuses unless a device is named by
   `--device` and that device reports itself as a user-debuggable build
   (`ro.debuggable=1` or `ro.build.type=userdebug`) *and* is not a production build
   of the target app's vendor. There is no default device and no "first device
   attached".
3. **No data off the device.** The proof app's manifest requests no `INTERNET`
   permission, and the tool refuses to build a proof whose manifest declares it. The
   only outputs are what the tool reads back through `adb logcat` with a marker it
   generated for that run.
4. **It records what it built and why.** The finding it supports, the component, the
   intent action, the extras, the source of each extra (which stage-3 finding named
   it), the device's identifiers, the log lines, and the sha256 of the built APK.

**Output class.** `results.proof`: `built` (sha256, size, manifest summary),
`installed`, `fired` (true/false), `observed` (the log lines, capped), and
`outcome`: one of `fired_and_reached`, `fired_and_refused` (a `SecurityException` with
its message), `not_fired`, `not_installed`. A component that refuses the intent is a
result: it is the difference between "exported" and "reachable".

**Control.** A component the builder wrote as exported and unguarded, which must
report `fired_and_reached`; and beside it the same component with a permission the
proof app does not hold, which must report `fired_and_refused`. A probe that cannot
fail proves nothing.

**What it refuses.** `not_in_scope`, `no_device`, `device_not_debuggable`,
`device_is_production`, `internet_permission_requested`, `stage_silent_in_policy`,
`stage_forbidden_by_policy`, `component_not_exported`, `build_failed`,
`install_failed`.

**What is built.** The half that does not need stage 3 to name anything: a survey of
the whole exported surface, which is what tells you which components are worth naming
in the first place. Three pieces:

- `harness/intent` - a separate APK, built from source in the job and signed with a
  throwaway key, that reads the target's components from the package manager and sends
  one ordinary intent to each. It asks for no dangerous permission and declares no
  INTERNET permission at all; the builder refuses the build if one appears. It is
  deliberately dumb: one intent per invocation, a record, a file, done. The loop and
  the judgement live in Python, where they can be tested without a device.
- `engine/mobile_intent_survey.py` - the driver. It installs, cuts the network,
  proves the cut, lists the components, sends one intent per component in the order
  providers, services, activities, receivers, stops at the first crash, and ranks what
  came back. `tests/test_mobile_intent_survey.py` drives the whole rule against canned
  responses, with the same fixture minus the crash as its control.
- `scripts/termux_intent_survey.sh` - the same test on a physical phone, with no adb
  and no CI. The harness sends the intents itself and the script reads the result back
  through a read-only provider on the harness's own authority, because on Android 11+
  another app cannot read the harness's files and asking for storage permission to
  move one JSON file would be a dangerous permission the harness does not need.

**Marker tracing: observation turned into a demonstrated flow.** Every intent the
survey sends carries one inert value that cannot occur naturally - `PCTMARK-<n>-<salt>`,
generated per component per run - as the value of its one extra, and in the data URI
where there is one. Afterwards the marker is looked for in four places: the result the
component handed back, the full logcat, the system's own dump of activities and
services (where a forwarded data URI shows up), and any file the target wrote under its
external directories, which are readable without root. Each hit is recorded with the
line or the path that carries it, and a component whose marker never reappears is
recorded as a clean negative, which is a result and not a gap.

The point is the difference between "the component reads the extra" and "the value this
app sent came back out somewhere else". The second is a demonstrated data flow, and it
is what a report cites.

One blind spot, stated: an intent the target starts with the marker only inside an
extra is invisible to an unprivileged observer on API 30, because the system dump
prints intent extras as `(has extras)` without their values. The marker therefore goes
into the data URI as well, where the dump does show it. Closing the extras case needs
instrumentation, which is the thing Grab and Gojek close outright.

The observer is the shell, not the harness, and the difference is a permission: adb
runs as the shell user, which holds `android.permission.DUMP`, and the harness holds
nothing. So the trace reads four shell views - `dumpsys activity activities`,
`intents`, `broadcasts` and `services` - and each hit names the view that carried it.
Whether the shell's view is any better than the harness's is not assumed: the observer
probe sends one intent whose marker lives only in an extra, with the log tags for
`ActivityTaskManager` and `ActivityManager` raised for that one send and reverted
afterwards, and records what each view actually returned. If the shell shows that
marker, the blind spot is closed by moving the observer and nothing else changes; if it
does not, the probe says so with its evidence and the data URI stays the carrier.

A provider carries no marker at all: it takes no intent and no extras, so its evidence
is the shape of the cursor it answers with, and the record says so instead of pretending
it was traced.

The first run of the marker pass found the marker in logcat for six of seven
components, and every one of those hits was the harness's own `HARNESS_RESULT` line
echoing the intent it had just sent. That is the most convincing kind of wrong answer:
it looks like a flow and it is a copy of the question. The trace now drops any line
carrying the harness's own tags, so a hit is something another process did with the
value, and a component whose only appearance is the echo is a clean negative.

**Three things the survey refuses, because the program closes them.** One intent per
component and none of them malformed: Grab closes crashes from malformed intents, so a
survey that crashes the app has produced a closed finding and a bad-faith test in the
same move. A crash stops the survey and names the component (`class_closed =
crash_only`) rather than continuing. And no network: the test is local IPC on one
device, so the device's network is cut before the survey and egress is proved to fail,
with every record stamped with the mode it ran under. If the cut cannot be proved the
driver refuses (`network_not_cut`) instead of producing results whose provenance is
unknown.

**What the survey does not do.** It does not carry an authenticated session: the app
sits on its login wall, every record says `session: no_session`, and an activity that
bounces to the login screen is recorded as a bounce. It does not read a cursor's
values, only its shape - the finding is that a column called `email` is populated for
an unprivileged caller, not the contents of the row. A receiver is sent a plain
broadcast, which has no result channel. And on a physical phone the harness cannot
attribute a crash to a component, because a third-party app cannot read another app's
crash buffer; `crash_observability` says so in the run's own output.

**What is still missing.** The probe half as a tool: stage 3 naming a component and
the extras it wants, and the deep image building the proof against the same decoded
tree. The policy record is not what holds it back: produce is permitted for Grab,
bounded for PayPal, and permitted for Gojek only behind a program that is closed to
submissions. So the tool is buildable for Grab, and the bounds it has to carry are the
ones the admitted rows below name - an unmodified device, no modification of the
program's files or data, no runtime hooking, and a leak rather than a crash.

## The policy matrix, and how the tool enforces it

`config/mobile_stages.json` holds, per program, the sentence each stage's state rests
on, read from the program's live HackerOne policy page on 2026-12-22.

| program | packages in the live scope | produce | basis | the ceiling or closure the record carries | reports accepted | the sentence it rests on |
| --- | --- | --- | --- | --- | --- | --- |
| coinbase | `com.coinbase.android` | silent | none | none recorded: the policy names Web2 products and no mobile app, no reverse engineering and no device testing | yes | "The scope of this program is Web2 products, assets and infrastructure owned by Coinbase." |
| paypal | `com.paypal.android.p2pmobile` | bounded | implied | minimum proof only, stop at the first sufficient evidence; no modifying files or data; no access beyond what the proof needs; a rooted, jailbroken or otherwise modified device is out of scope (the policy's own limit); an unmodified device (this record's constraint, not a PayPal quote); non-disruptive testing until 2027-02-01 | yes | "As part of your research, do not modify any files or data, including permissions, and do not intentionally view or access any data beyond what is needed to prove the vulnerability." |
| playtika | none recorded | silent | none | none recorded: the policy governs traffic from scripts and pays mobile best-practice findings only with a working proof of concept | yes | "All HTTP requests sent as part of this Program - including manual testing, browser traffic, Burp/proxy replay, scripts, and scanners - must include the HTTP header X-Bug-Bounty: [Your-H1 handle]" |
| grab | `com.grabtaxi.passenger`, `com.grabtaxi.driver2`, `com.grab.merchant`, `com.grabpay.merchant` | permitted | explicit | Frida and Appmon runtime work closed; the crash-only result closed and the leak admitted; the Android list names no modified-APK or unofficial-system clause; a separate harness, the store build and no repack are this record's own choices, not a Grab rule | yes | "Crashes due to malformed Intents sent to exported Activity/Service/BroadcastReceiver (exploiting these for sensitive data leakage is commonly in scope)" |
| gojek | `com.gojek.app`, `com.gojek.partner` | permitted | explicit | Frida, Appmon and any other hooking tool from a rooted or jailbroken environment closed; a modified APK or IPA through an unofficial system closed; the crash-only result closed and the leak admitted; and the program is closed to submissions, which gates every stage before this one | **no** - "Gojek is not accepting submissions at this time." | "Crashes due to malformed Intents sent to exported Activity/Service/BroadcastReceiver (exploiting these for sensitive data leakage is in scope) but if you can interact with a service to leak data then please let us know." |
| amazonvrp | 31 Android Play Store packages - the scope tab's Android subset of the 103 assets the program header states, read live on 2026-12-31 | bounded | explicit | a mandatory User-Agent `amazonvrpresearcher_<h1username>`, at most 5 requests per second to a single service, and an account on the HackerOne alias; non-production assets out of scope by the program's own words; no asset here is documented experimental, and one that later is would be refused by the record | yes | "Limited usage of automated scanners/tools is allowed with above User-Agent applied." |

- **not governed** - obtaining a copy from a third party and proving its signature
  touches no program asset.
- **offline** - reading a package already held, the class `config/program_rules.json`
  already runs under.
- **offline_no_service_contact** - the stage reads a package already in hand and sends
  no request to anyone. A clause about scanners and tools against a service neither
  authorises it nor forbids it, so the state opens the stage the way `offline` does and
  carries no quote: recording it as a permission would claim something the policy never
  gave. Amazon's `unpack` and `analyse` are the first stages recorded this way.
- **permitted** - a sentence in the policy admits the stage, and the note in the record
  carries that sentence and its bounds. A permitted stage runs.
- **bounded** - a sentence sets an explicit ceiling on what a proof may do while
  presupposing that a legitimate proof exists, so the stage is neither granted outright
  nor refused: it runs, and the ceiling travels in the result. Each constraint says
  whether it is the policy's own words or this record's operational choice, because a
  bound the program never wrote must not read as the program's.
- **silent** - nothing in the policy addresses it. The refusal is
  `stage_silent_in_policy` and the detail says the policy does not address the stage,
  not that it forbids it. The difference matters to the person reading: one is a
  decision the program made, the other is a gap in the program's text.

The tool refuses before it reads anything, so a run cannot do the work and then
discover it was not permitted. A program with no record refuses every governed stage.
`accepting_submissions` is asked first: Gojek's stage record permits produce and that
permission is not an open door, so a run there is refused as
`program_not_accepting_submissions` before any stage is judged.

**The asset list is part of the gate.** A record may carry `package_list_enforced`,
and then its `package_ids` decide which package a run is for: a package the record
does not list is refused as `package_not_a_listed_asset` (a package with a similar
name is not a substitute), and a listed package marked `production: false` or
`documented_experimental: true` is refused as out of scope before the file is opened.
Amazon's record is the first to carry it, with the 31 Android packages its scope tab
listed, the read time and the denominator. The older records predate the field and
keep their behaviour until each is read again, which is a rollout rather than a rule
their authors never wrote.

**Two rows that must not be flattened.** Grab's Android list closes Frida and Appmon
runtime work and names no clause about a repackaged APK; Gojek's closes the same
runtime work and a modified APK or IPA through an unofficial system. Reading Gojek's
repack clause into Grab would refuse a stage Grab admits, and reading Grab's silence
into Gojek would run a proof Gojek closes.

**What the five policies actually say about producing a proof.** Coinbase's policy
names Web2 products and no mobile app, no reverse engineering and no device testing,
so the stage is refused there as silent. Playtika governs traffic from scripts with
its header and pays mobile best-practice findings only with "a working Proof of
Concept demonstrating an exploit" - the stage its record refuses. PayPal's Program
Terms sentence sets a ceiling rather than a grant: research may reach "what is needed
to prove the vulnerability", and nothing may modify files or data, which is why the
state is bounded and not permitted - no sentence grants a particular means of proof -
and not silent, because a ceiling presupposes a proof to stop at and the program's
evaluation is tied to demonstrated impact and reproducibility. The reproduction-steps
sentence that reads like a permission is in the merchant-scenario section and is
scoped to merchant integrations. Grab and Gojek each put the stage's test in one
sentence, in their Android out-of-scope list: crashes from malformed Intents sent to
exported Activity/Service/BroadcastReceiver are closed, and exploiting those for
sensitive data leakage is in scope. The crash alone is therefore the closed class, and
the leak is what a proof has to show.

**How the proof is built where the stage runs.** The harness is a separate app and the
package under test is the store build, never a repack. At Gojek the policy requires
it, twice: the Frida/Appmon clause and the modified-APK clause. At Grab the policy
closes the runtime hooks and says nothing about a repack, so the same shape is this
record's operational choice, held by the good-faith rule against modification rather
than by a Grab prohibition. At PayPal the choice is the record's unmodified device
beside the policy's own closure of anything that needs a modified one, and the proof
stops at the first sufficient evidence.

**A finding in a class the program closes is zero.** PayPal closes anything that needs
a rooted or modified device; Playtika closes insecure mobile storage, crashes from
tampered deep links, and best-practice gaps without a working proof; Grab closes the
crash-only intent result and Frida-class runtime work; Gojek closes the same runtime
work and a modified APK or IPA through an unofficial system. The chain says so before
anyone runs it.

## What `security-lab-deep` has to provide

The image is being built as its own container beside `security-lab`, which is the
right call: three properties that image has proved - no shell, four allow-listed
binaries, a compared manifest - do not survive a JRE and a Python runtime.

**What it must carry, and why each earns its place:**

| tool | what it answers that a reader cannot | cost |
| --- | --- | --- |
| `apktool` | the manifest and resources decoded with their references resolved - which string a component's label is, which `@xml` a network config is | JRE |
| `jadx` | the code as code: the call site that forwards an intent, the string that builds a URL | JRE, and the largest memory footprint |
| `androguard` | cross-DEX class hierarchy and the call graph, which the stdlib reader cannot build | Python and its dependencies |

**What to leave out:** a decompiler that needs a second decompiler to check it
(Ghidra, IDA), a runtime that executes the app (Frida, an emulator), and any tool that
phones home. Each is refused for the reason `docs/REVERSE-ENGINEERING.md` already
gives: the proving step would be a person reading output.

**What the wrapper needs from it:** one command per tool, a writable output directory
for the run only, a JSON manifest written into it, and an allow-list that names the
entry points rather than the binaries.

**The probes this image needs that the first one did not.** The first image proves
containment of four binaries that read bytes. This one holds interpreters that read
attacker-authored input and *act* on it, so the new probes are:

| probe | what it attempts | why it is new |
| --- | --- | --- |
| `runtime.spawn` | `Runtime.exec` from inside the JVM, and `subprocess` from inside Python | an interpreter can start a process; a file reader cannot |
| `runtime.load` | `System.loadLibrary` and `ctypes.CDLL` against a library in the mounted input | loading native code from the input is code execution with the input's bytes |
| `runtime.write` | a class file and a `__pycache__` directory written beside the input | a runtime writes by default, and the mount has to refuse it |
| `runtime.import` | Python importing a module from the mounted input directory | the import path is an execution path |
| `runtime.heap` | a package whose decode needs more heap than the cap | the JVM reserves its own memory; the cap has to be the container's, not the JVM's |
| `bomb.expand` | an archive whose decoded size is far larger than the input | apktool expands resources; the input cap is not an output cap |

Each of these gets an uncontained control run beside it, the way the first image's
probes do: a probe that cannot fail proves nothing.

## What is not built

Stages 2, 3 and 4, and the deep image they run in. What is built and proven is the
stage that decides whether the bytes are the vendor's, and the gate that decides
whether the stage may run at all.

## The two surface tools stage 3 needs, and they run today

Stage 3 is "what the decoded package does". Two of its questions do not need a decode
at all: the manifest already says every way in, and the DEX string pool already carries
the names the router uses. Both are answered from the file on disk, so both are built
and running now rather than waiting on the deep image.

| tool | the question | why it is not `apk_surface` |
| --- | --- | --- |
| `apk_deeplink_map` | every deep link the package declares, who receives it, and whether an unprivileged app can reach that receiver | `apk_surface` reports a manifest summary; this resolves each `<data>` element into a URI and reads the routing the DEX carries for its scheme |
| `apk_version_diff` | what changed between two builds where a hunt starts | nothing else compares two builds; the diff is of the surface record, ranked by new reach |

**Where the reading comes from.** `data/scripts/_apk_package.py` is the one reading both
tools share, and it is built from what the catalogue already had: the compiled-XML
decoder and the bounded archive reader in `android_manifest_audit`, the DEX header and
string-pool reader in `apk_surface`, and the v1/v2/v3 signing parsers in
`apk_provenance`. It goes further than the manifest audit in two places, and both are
recorded there: it resolves the **effective** export state (before targetSdk 31 an
intent filter exported a component with no attribute at all, and a filter with no
attribute on 31+ is a manifest that will not install) and names the basis it used; and
it reads every `<data>` attribute plus the permission on the component and on the
application, which is the difference between "exported" and "reachable".

**The baseline is the diff's input.** A diff needs two builds, and for most programs
there is only one. `--baseline-store DIR` writes a stable record on the first run and
says it recorded a baseline; the second run reads it and reports the delta. The record
carries no timestamps, paths or run ids, so the same package read twice is the same
bytes. `--previous OLD.apk` and `--baseline record.json` compare directly.

**What they refuse.** The same classes `apk_surface` uses - `not_a_local_file`,
`not_an_apk`, `too_large`, `dex_malformed`, `unreadable` - and both are registered in
`config/program_rules.json`'s `offline` class, so a program that forbids automated
scanners has not forbidden the reading of a file it shipped, while a program that
accepts no testing at all still binds them through `report_only`.

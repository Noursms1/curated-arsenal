# ADR-0001: Arsenal-provisioned execution environments for Android and file tasks

- Status: Proposed
- Date: 2026-12-21
- Scope: the integration and evidence contract in this repository only
- Related: [SECURITY.md](SECURITY.md), [API.md](API.md), [VERIFICATION.md](VERIFICATION.md)

This record decides how `curated-arsenal` creates a work environment when a
task is an Android application or a file to inspect, runs it for real, and
captures evidence fit for an authorised program report. It does not document
the internals of the private BLACKBOX analysis companion or of any execution
backend. Those decisions belong in their own repositories. This repository
records the public contract: what may be provisioned, which gates run first,
what the evidence bundle guarantees, and what it does not.

## Goal

When a hunter brings an Android application task or a file inspection task,
Arsenal creates the work environment for that task, performs a real run
inside it, and captures screenshots during the run, together with the
supporting record that makes those screenshots usable as evidence for an
authorised scope program.

A screenshot on its own is not sufficient evidence. It proves pixels, not
source. Sufficiency comes from the bundle around it: which program and scope
path authorised the run, which exact artefact ran and where it came from, in
which environment, through which steps, captured from where, and anchored
outside the environment that produced it.

## Context

`curated-arsenal` is the hunter surface. It lists security tools, shows the
review behind each one, and runs a tool against a target that an authorised
bug-bounty program scope allows. The current tools are scripts under
`data/scripts`, described by the registry, reviewed under `data/reviews`, and
started as subprocesses through `engine/runner.py`.

An Android application or an untrusted file needs a disposable environment
with a screen, input, storage, and a network posture, destroyed or reset
afterwards. The web deployment that serves Arsenal has none of those things
and must never execute the artefact itself.

The principles this project already holds itself to apply unchanged:

- Execution is not correctness.
- Detection is not proof.
- Confidence is not evidence.
- Absence of evidence is not evidence of absence.
- A silent tool is not a clean target.

Two further principles are added by this record:

- Internal consistency is not authenticity. A bundle whose hashes, timestamps,
  and captions were all produced inside the environment can be perfectly
  consistent and perfectly false.
- A check that compares a thing to itself has not run. It must not report
  success.

### Current state that this decision must not assume away

At the time of writing, the following are gaps, not foundations. Each is a
prerequisite below, in the order given there.

- There was no artefact intake when this record was written. No upload route
  and no file input existed, so receiving an APK or a file was not possible.
  This is the one gap in this list that has since closed: intake, quarantined
  storage, identity extraction and binding are on `main`. The prerequisite
  below stays, because it covers what those steps do not: the verified signing
  identity that this record now places in analysis.
- The durable run record does not prove what ran. It carries no `argv`, and
  duration is recorded as zero. The `argv` is what shows whether a run stayed
  inside scope.
- The program profile schema has no fields for virtualised or emulated
  environments, test accounts, traffic interception, or automated interaction,
  although program policies do state positions on them.
- There is no egress control. Network observation from inside a guest is
  supplementary only, because raw sockets, QUIC, and DNS over HTTPS route
  around an in-guest proxy while its log still looks complete.
- The `raw_preserved` verification compared the raw file hash to itself, so it
  was always true. It has been removed rather than repaired: `redact_file` is
  given two paths and nothing else, so the only hash available is taken inside
  the function at verification time, and a comparison written there is the file
  against itself. The record carries that hash as `sha256_at_verification`,
  named for when it was taken. The claim can only be re-established by a hash
  recorded at capture or at intake, outside the redaction's reach. Removal is
  the honest outcome when no such hash exists, not the ideal one.

## Decision

### Arsenal is the control plane, environments are the execution plane

From the hunter's point of view, Arsenal creates the environment.
Architecturally, Arsenal is the control plane and the environment is a
separate execution plane that Arsenal provisions, drives, observes, and tears
down through a provider contract. No Android runtime, emulator, or file
execution engine is embedded in this Flask application, and no artefact
executes on the web server.

| Component | Lives where | This repository contains |
| --- | --- | --- |
| `curated-arsenal` | This repository | Artefact intake contract, scope and compliance gates, artefact binding, environment selection policy, provider contract, evidence bundle and anchor format, verdicts, and contract tests against a mock provider |
| Private BLACKBOX analysis companion | A private repository | Nothing. No analysis logic, credentials, or private internals are committed here |
| Execution backends | Their own repositories and hosts | Nothing. No emulator images, device agents, virtualisation engine code, or hook code is committed here |

`engine/runner.py` remains the only place a tool subprocess starts.
Provisioning an environment is a provider client contract, not a subprocess.
An execution environment is not registered as a script-backed tool.

### Authenticity is anchored outside the environment

Every evidence bundle carries an explicit `authenticity_level`. The level is
part of the format from the start, because adding an anchor after bundles
exist means rebuilding the format.

| Level | What backs it | What may be claimed |
| --- | --- | --- |
| `external_anchored` | Control plane signed manifest anchored with an external timestamp or transparency service before the run, host-side capture, host-side egress record, and the finished bundle hash anchored externally after the run | A third party can verify that this bundle, artefact identity, environment image, and step plan were committed by the Arsenal control plane at the anchored time, and that captures form the signed host chain |
| `control_plane_signed` | The same signed manifest and host chain, without an external anchor | Arsenal can verify its own bundle. A program that does not trust Arsenal has only Arsenal's word for timing |
| `internal_only` | Guest-reported screenshots, timestamps, and logs | Internal consistency only. Not evidence-grade for an external submission, and labelled as such wherever it is shown |

The anchor does not prove that hunter-controlled state inside a test account
was not staged. It proves commitment, artefact and environment identity,
capture provenance, and timing. Reproducibility through recorded steps remains
part of the evidence, not a substitute for it.

The control plane creates and signs a job manifest before provisioning. The
signing key never enters the guest or the execution host. The manifest binds:

- job identity and expiry
- program, scope path, and a hash of the scope snapshot used
- artefact identity and provenance, as defined below
- environment backend and environment image digest
- hash of the step plan and of the run policy
- compliance fields relied on, with their quoted policy text

The execution host, outside the guest, captures screenshots from the frame
buffer or host display path, never through an in-guest API the target
application could replace. Each capture is hash-chained to the previous
capture with its step identity and host sequence, and the host signs the chain
head at teardown with a host key whose public key is registered with the
control plane. In-guest captures may be kept as supplementary material and are
labelled with the lower level.

### Artefact binding and provenance before execution

Nothing executes until the artefact is bound to the run and to the program.

- Intake records provenance: program-provided source, official store source,
  or hunter upload, with the source reference kept in the manifest. Hunter
  upload is the weakest provenance and is labelled as such.
- For an Android target, intake records package name, version name, version
  code and APK hash, and returns no identity. Signing certificate fingerprint
  is established during analysis, not at intake. Binding requires a verified
  fingerprint from the analysis plane. That verifier is `apksigner verify
  --verbose --print-certs`, and its proof names the hash of the file it verified,
  so a v2 or v3 artefact whose proof is missing, or names a different file, is
  package-matched only with a `cannot_determine` binding verdict, never bound.
- The run is refused before provisioning when package or signing certificate
  does not match the program asset or its known-good reference.
- When no known-good signing certificate reference exists, artefact identity
  is `cannot_determine`. The run may proceed only on an explicitly weaker
  basis, and the bundle states that the pixels are bound to an uploaded
  artefact, not proven to be the program's application.
- For a file target, intake records supplied name, detected type, size, file
  hash, and provenance.
- The artefact installed or opened in the environment is verified against the
  intake hash. A mismatch aborts the run and is recorded as a failure, not
  retried silently with a different artefact.
- The artefact hash recorded at intake is the identifier the analysis must
  name, so an analysis of a different build cannot be attached to a run and
  appear bound to it.

Intake itself is a prerequisite workstream: quarantined storage, size and
type limits, hashing on receipt by the control plane, encrypted restricted
storage, short-lived signed fetch by the execution host, and named retention
and deletion. The web server stores and forwards the artefact. It never opens
or executes it.

### Environment provider contract

Every backend implements the same lifecycle, so Arsenal policy does not depend
on backend internals:

- provision: create a clean environment from a known snapshot or image, with
  a recorded image digest and a host-enforced network posture
- prepare: install the application or open the file, after artefact identity
  is verified against the intake hash
- interact: drive the environment through scripted steps, hunter control of a
  streamed screen, or both, with each executed step recorded
- capture: host-side screenshots per step, on hunter request, and at the
  moment a finding is claimed, with before and after states where the claim
  is about a change
- observe: host-side egress decision and counting at the virtual network
  interface or host firewall, with host resolver records. In-guest proxy logs
  are supplementary and never the authoritative count
- collect: return the evidence bundle described below
- teardown: destroy or reset the environment and confirm that test account
  material and artefact data do not survive into the next task, with that
  confirmation signed by the host, not asserted by the guest

Egress posture is decided outside the guest. Default is deny, with an
allowlist derived from scope and task need. Blocked attempts are recorded at
the host. How raw sockets, QUIC, and DNS over HTTPS are handled is stated in
the bundle. Observed destinations outside scope are reported as observation,
not treated as authorisation to test those services, because mobile
applications contact third-party services by design.

### Backends, chosen by task and by evidence need

| Task | Preferred backend | Why | Evidence limit to state |
| --- | --- | --- | --- |
| Android application behaviour or vulnerability proof | Clean Android emulator snapshot, or a physical device where the program or the check requires it | A real operating system run is the strongest basis for a report | Emulator or integrity detection may change application behaviour, and that is recorded through the verdict below |
| Multiple test accounts and cross-account checks | Separate emulator users, separate devices, or a virtual runtime with virtual users, where program policy allows that environment | Account separation is the point of the task | Virtual user separation is hook-enforced policy, not an operating system boundary |
| Document, archive, or media file inspection | Disposable file sandbox with a renderer or viewer | Pages and content can be rendered and screenshotted without opening the file on the hunter machine or the web server | Rendering is not execution, and content the renderer cannot show is `not_checked` |
| Executable or otherwise active file | Static analysis first, then an isolated execution sandbox only where policy and safety allow | The file is untrusted code | Behaviour that needs a network or a human trigger may not occur, and absence of behaviour is not proof of safety |

A virtual runtime built hybrid on an existing core such as Bcore remains an
option for the multi-account backend, behind an adapter in its own repository
and gated on a licence and provenance audit there. It is not the centre of
this decision.

Out of scope for this integration: consumer app cloning, plugin systems,
Xposed modules, device or SIM spoofing, hiding the environment from the target
application, and any claim of bypassing banking protection, DRM, or platform
integrity checks. Environment detection is recorded, never evaded as a
feature of this integration.

### Scope, compliance, and profile schema

An environment task passes the same gates as a tool run: a per-caller key, a
rate limit, and the program scope. The scope paths keep their existing names
and their existing honesty. `verified_hackerone` means the scope was read live
from the program, `verified` means it was checked against a committed scope
file, and `attested` records a caller claim, not permission. The response, the
manifest, and the run record always name which path was used. Nothing is
provisioned on a failed gate.

Mobile and file scope matching are their own matchers. A package name is never
coerced into domain matching.

The program profile and compliance brief schemas gain environment fields, each
with the program's quoted words, the policy section they came from, and the
existing stale detection when a quote no longer appears in the live policy:

- test accounts provided or hunter-created
- multiple test accounts
- virtualised environments
- emulated environments
- traffic interception
- automated interaction
- handling of data obtained during the run

A field the policy does not address reads "not stated". The card reports. It
never grants permission.

### Verdicts, including environment detection

The verdict set gains `environment_detected`. Signals include emulator
properties, root indicators, debugger attachment, TLS interception, integrity
verdict failure, and an explicit environment warning shown by the application,
captured like any other state.

The rule is explicit: a `clean` result obtained while the environment was
detected is downgraded to `cannot_determine`, because the application may have
withheld the behaviour under test. A finding observed despite detection may
be reported, labelled `environment_detected`, with physical-device
reproduction required where the program policy demands it. `cannot_determine`
remains a verdict, not a gap, and is never folded into a clean count.

`run_died` is a state of its own: the run started and the provider died before
a verdict was reached. It is not `cannot_determine`, which is a verdict about
the target; `run_died` is a statement about the infrastructure, not about the
target, and no bundle is produced from it.

### Evidence bundle, raw vault, and redacted export

A run returns the same JSON envelope shape as every other run, with
`bundle_version`, `scan_id`, timestamps, provider and backend identity and
version, and the canonical severity enum. `bundle_version` is required, not
optional: a signed bundle that does not say which format it is cannot be
verified a year later. The report keeps the established shape: a title, a
severity, what was checked, the evidence, capped excerpts, `diagnostics` for
checks that did not run, and `not_checked` for a run that could not happen.

The repository rule wins the conflict with unedited originals in the bundle:
raw material does not leave its restricted store, and only the redacted
derivative is exported.

- Original captures and raw logs stay in a restricted evidence vault, with
  named storage, named access, access logging, encryption, and named
  retention. Naming those is required before this record can be Accepted.
- The exported bundle contains redacted derivatives, the hash of each vault
  original, the redaction transform applied, and the signed manifest that
  binds them.
- A host-composed identity frame may accompany each exported screenshot: the
  redacted capture with a host-generated banner showing job identity, package
  name, signing certificate fingerprint, version, and capture time, so source
  identity is visible in the same frame as the pixels. The banner is part of
  the derivative, never painted into the vault original.
- The limit is stated in the bundle: a third party can verify the manifest,
  the anchor, and the derivative hashes, and can verify the original only if
  Arsenal discloses it through a channel the program accepts.

Each exported screenshot carries its derivative hash, vault original hash,
capture timestamp, step identity, caption, and authenticity level. The bundle
around the screenshots states the program and scope path, artefact identity
and provenance, backend and environment image digest, Android version or
renderer identity, recorded steps in order, checks run and not run with
reasons, host-side observation counts or an explicit `not_checked` or
`cannot_determine` where counting was impossible, capped redacted log and
network excerpts with the request and response pair where the claim is about
network behaviour, verdicts including `environment_detected`, and the signed
teardown confirmation.

Every count in the bundle names its population, its window, and whether it is
complete or sampled. A count of egress decisions is a count of decisions over
one window, not of destinations; a count of checks run is a count over a named
set of checks; a count of files covered is a count out of a named population
of files. A count without a named population is invalid, not approximate.

#### Analysis results

The bundle has a place for static analysis, and Arsenal does not fill it.
Arsenal holds no analysis logic; the analysis companion produces this section,
and the bundle records it as that companion's result.

Each analysis result carries the hash of the artefact that was analysed, the
engine name and version, the method used, the claim each finding carries, and
the coverage counters: files parsed, files not parsed, files truncated, and
files not attempted. The last three are counted apart, because a parse that
stopped at a size limit, a file that could not be parsed, and a file that was
never opened are three different absences.

The section states, in the bundle itself, that the analysis companion produced
it and not Arsenal. An analysis whose artefact hash differs from the run's
makes the bundle invalid rather than merely suspicious: it is an analysis of
another build, and nothing in it can be traced to what executed.

Session tokens, passwords, cookies, and private keys never appear in a run
record, a finding, a report, the history, or an export. A test account is
referred to by label only. Evidence that cannot be redacted is not exported.

### Durable run record

The durable record must prove what ran, for tool runs and environment runs
alike:

- job identity and manifest hash
- `argv` for tool runs, and executed step identities for environment runs,
  with secret values redacted and scope-relevant arguments preserved
- start and finish timestamps and measured duration. Unknown duration is
  recorded as null with a reason, never as zero
- exit code, or termination reason where there is no exit code
- environment image digest and backend and provider versions, where applicable
- artefact hash and authenticity level, where applicable

### Security boundary and non-goals

The artefact is untrusted code or untrusted content. It runs only inside a
provisioned environment, never on the web server and never by default on the
hunter's personal device or accounts. Environments hold test account material
only, are reset or destroyed after the task, and are treated as compromised by
the artefact they ran.

Virtualisation is not security isolation. Where a virtual runtime backend is
used, virtual applications run under the host application's identity and
permissions, and separation between virtual users is hook-enforced policy, not
an operating system boundary in the way a work profile or a separate system
user is. Encryption at rest and in-environment audit logs are mitigations, not
proof. The environment is described as a controlled test environment, never as
a secure container.

## Alternatives considered

| Alternative | Why it was not chosen |
| --- | --- |
| Embed an Android runtime or emulator in this application | Wrong runtime surface. A web deployment has no device, and untrusted artefacts would execute beside the hunter surface |
| Register an environment as a normal tool | It would break the tool contract. There is no script and no subprocess, so the registry would claim a verification that never happened |
| Screenshot-only evidence | A screenshot shows pixels without source, scope, steps, or cause |
| Internally consistent bundle without an external anchor | Consistency is forgeable by anyone with write access inside the environment. Acceptable only when labelled `internal_only` |
| Unedited originals in the exported bundle | Conflicts with the repository rule that raw material stays in its restricted store. Resolved in favour of the vault and redacted export above |
| Virtual runtime as the only backend | Account cloning is useful, but cloned execution is weaker evidence than a real operating system run and some programs prohibit virtualised testing |
| Manual testing on the hunter's own device only | Retained as a fallback. It cannot offer a clean snapshot, host-side capture, enforced egress, or teardown |
| Arsenal-provisioned environments behind a provider contract, with anchored evidence | Chosen, as Proposed, pending the prerequisites and gates below |

## Consequences

Positive:

- An Android or file task becomes a first-class Arsenal task: environment
  creation, real execution, and screenshot evidence in one recorded run.
- Evidence is bound to scope, artefact provenance, environment image, and
  steps before the run starts, and anchored outside the environment, instead
  of assembled afterwards from loose screenshots.
- Failure states are named in the format from the start, so a detected
  environment or a guest-only capture cannot quietly read as clean or as
  proof.

Negative:

- New contract surface to version: intake, task and manifest format, provider
  lifecycle, evidence bundle, and verdicts.
- Key management for control plane signing and registered host keys, plus an
  external anchor dependency for the strongest claim.
- An execution host to operate, with snapshot hygiene, host capture, and host
  egress enforcement.
- Evidence vault obligations: storage, access control, retention, deletion.

Follow-up decisions required before this record can move to Accepted:

- External anchor service and control plane key custody.
- Evidence vault storage, access, and retention, named concretely.
- Artefact intake storage, limits, retention, and deletion.
- How the hunter drives a live environment, and what interaction is recorded.
- Whether program platforms expose mobile asset scope and known-good signing
  references reliably enough for a verified path.

## Prerequisites and acceptance gates

Order matters. The anchor and the failure verdicts are decided before the
environment is built, because they determine the bundle format.

Prerequisites, in order:

- `raw_preserved` is removed, with the hash it used to compute carried as
  `sha256_at_verification` and named for when it was taken, and with regression
  tests proving that a raw file changed during redaction and a raw file deleted
  afterwards are never reported as preserved. The field returns only with a
  hash recorded at capture or at intake, outside the redaction's reach, and a
  test proving that mutating the raw file makes it false.
- Artefact intake and artefact-to-run binding, with a test proving that a
  package or signing certificate mismatch is refused before provisioning.
- Durable run record carrying `argv` or executed steps, measured duration or
  null with reason, exit code or termination reason, and environment image
  digest, with tests.
- Anchor format, authenticity levels, `environment_detected` verdict and
  downgrade rule, and profile schema environment fields, with tamper tests:
  modifying a screenshot derivative, a step, or the manifest fails
  verification, and a guest-only bundle is labelled `internal_only`.

Environment spike, outside this repository:

- A clean Android environment provisions from snapshot, installs a reference
  application the tester owns, runs an authenticated flow with a test account,
  captures host-side step screenshots, and tears down with no account material
  surviving into the next environment, demonstrated in a written test.
- The same flow is evidenced on Android 14, Android 15, and Android 16, on
  physical devices or emulator images whose limits are written down.
- Host egress enforcement is demonstrated against an in-guest bypass attempt
  using a raw socket, QUIC, or DNS over HTTPS: blocked at the host, or
  recorded at the host as observed, according to the stated posture.
- A detected-environment run downgrades `clean` to `cannot_determine` in a
  test.
- A file task renders a reference document in a disposable sandbox and
  captures page screenshots without the file executing or opening outside the
  sandbox.

Scope, compliance, and evidence, in this repository:

- An out-of-scope package is refused before provisioning in a test.
- An `attested` environment run is labelled `attested` in the response, the
  manifest, and the run record in a test.
- The compliance brief shows "not stated" for environment fields a policy does
  not address, and a stale profile quote is marked stale, in tests.
- Contract tests run against a mock provider, hermetically, with no network
  and no real target, in keeping with the existing smoke test boundary.
- A redaction test proves session material cannot reach a run record or an
  export, including inside a screenshot derivative, caption, or excerpt, and
  that the vault original hash in the bundle matches the vault original.

Pivot criteria: if environments cannot be reset reliably, if host-side capture
and egress cannot be provided, if artefact provenance cannot be bound to the
program asset, or if program policies generally prohibit provisioned
environments, this record is superseded by a manual-device evidence capture
decision with an explicitly weaker authenticity claim, instead of being forced
through.

## Implementation notes for this repository

Expected touch points when implementation starts, recorded here so the shape
is reviewable before code exists:

- Artefact intake route and quarantine storage contract, separate from tool
  execution routes.
- Mobile and file scope matchers beside `engine/scope.py`, not inside domain
  matching.
- Environment provider contract, manifest signing, and bundle verification
  modules, separate from `engine/runner.py`.
- Environment fields in the program profile schema and patterns in
  `config/program_brief.json`, following the existing quote and stale
  mechanism.
- Verdict additions in the canonical contract, with the downgrade rule tested
  beside the contract principles.
- Durable run record extension and the `raw_preserved` fix, each with
  regression tests.
- Updates to the API, security, and verification documents, and to the limits
  section of the README, in the same change that lands the contract.
- Counts stated in prose continue to live in generated tables only, as the
  documentation number tests already require.

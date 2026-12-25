# Curated Arsenal

## One build, three claims, three answers

**[Read the sample pack](https://pct-nsm.vercel.app/sample)** - one synthetic Android build,
three claims about it, and the pack Arsenal produced from the files a customer sent.

| claim, in the customer's words | verdict | what decides it |
| --- | --- | --- |
| Any app on the device can start the exported share activity, and it answers with a token. | `supported` | the export state is Arsenal's own reading of the delivered build, and the answer was observed in Arsenal's own run of it |
| The token is the signed-in user's session token, so any app can take over an account with one intent. | `unsupported` | the run that received the token carried no account and was answered anyway, and the value is a string literal compiled into the build |
| The app leaks account session tokens. Screenshot of the returned token attached. | `cannot_determine` | the screenshot is the customer's and unverified, and nothing ties it to this build: no raw intent, no hash, no version |

Three verdicts, and what each one rests on:

| verdict | what it rests on |
| --- | --- |
| `supported` | every critical link is Arsenal's own reading, run or quote |
| `unsupported` | the evidence contradicts the claim |
| `cannot_determine` | a critical link is the customer's unverified evidence, is missing, or was checked and is inconclusive, and the pack names which |

One claim is carried by Arsenal's own reading of the build it was sent and its own run of that
build. One cannot be determined from what was sent, and the pack names the link that is
missing. One is contradicted by the evidence - and that is the one this product exists for.

## The claim the evidence does not support

> The token the share activity returns is the signed-in user's session token, so any app on
> the device can take over an account with one intent.

It is a strong claim, and a report written on it would go to a program. The run that received
the token carried no account and was answered anyway, and the value is a string literal
compiled into the build. Access exists; the impact the claim needs does not. The verdict is
`unsupported`, and the pack shows the link that decides it.

That is the answer a mobile-testing company pays for: not another list of warnings, but
whether the claim it is about to send is carried by the evidence it has. A pack that agreed
with every claim would be worth nothing. One that answers `cannot_determine` when a critical
link is the customer's own unverified screenshot is worth the price, because it stops a
report that would come back rejected - or worse, accepted and then disputed.

## What a pack is made from, and what the attestation does not establish

Three things, once the case is accepted:

- **the APK** you are authorised to test;
- **the scope or policy document** that authorises it;
- **the evidence you collected**: logs, a report, screenshots, a capture.

The pack carries the hash of the build, its manifest and intent surface, the policy quoted
with the section it came from or its silence recorded, reproduction steps, the gaps, the
redaction log, an AI-use disclosure, and the measured time of each phase.

**What it does not establish: your right to test the build.** The authorisation basis is your
statement, recorded as `client_attested`, and nothing in the pack says it was checked. The
pack quotes the document you send; it cannot make you authorised, and it never says it has.

**What the verdict does not say.** It is about the sufficiency of the evidence, never about
the app. It is not a statement that the app is secure, that a vulnerability is confirmed, or
that a report will be accepted or paid. A hash proves a file did not change after Arsenal
received it; it does not prove the file is the vendor's published build, and evidence you
supplied is tagged as yours rather than upgraded by being hashed. Authorisation, testing,
submission and disclosure stay yours.

## Request a proof review

**[Request a proof review](https://pct-nsm.vercel.app/pilot)** - the pilot's front door, and
it takes no file.

It asks for your name, your company or practice, a professional email, the app's package
name, the kind of claim, which evidence you already have, what your right to test the build
rests on, and the date you need an answer. **Do not send an APK, an API key or token, customer
data, or anybody's personal data at this stage** - not on that page, and not by email. The
page has nothing to attach a file to.

The files change hands only after the case is accepted, the terms are agreed, and your right
to hand them over is confirmed in writing. Then the transfer is agreed person to person, and
you get a receipt naming every file as you sent it, its size and its SHA-256, the time it
arrived, and a manifest hash over the whole package.

A receipt has two states, and a later judgement that is not a receipt's word at all:

| state | what it means |
| --- | --- |
| `received` | these bytes arrived, at this time, and these are their hashes |
| `accepted_for_review` | a person decided the files are complete and processable and that the terms are met, with their name and the time on it |
| not a state | whether a specific item in the pack is true. That is a later judgement about items, and a receipt does not pre-judge it |

If a hash you quoted differs from the hash that arrived, the case is `cannot_determine`
before any pack work starts.

**499 EUR for one build, up to three claims.** A fourth claim or a second build is a quote.
Requesting a review costs nothing and commits you to nothing; the answer says what a pack would
cover for your build and what it would need.

## What this repository contains

The scanning tools in this repository are an internal capability, not an interface. They are
what a pack draws on, they run against assets you are authorised to test, and a pack is about
one build and the evidence for a claim rather than about a scan. [What this repository
contains](docs/INVENTORY.md) is the inventory: the registry, the reviews, the gates, the
deploy and the tests.

- [The pilot request, and what it refuses to take](docs/PILOT.md).
- [The receipt, and its three states](docs/RECEIPT.md).
- [What a claim rests on](docs/PROOF.md) - detection is not proof, and what a finding has to
  carry before it is one.
- [docs/API.md](docs/API.md), [docs/SECURITY.md](docs/SECURITY.md),
  [docs/VERDICTS.md](docs/VERDICTS.md), [docs/NUMBERS.md](docs/NUMBERS.md).
- **175 ids in the registry** (`data/tools.json`), each with a review in
  `data/reviews` that states what it does, what it needs, and how it was
  verified. **94 ids are live tools** and **81 ids are retired aliases**: a
  retired id is not deleted, it keeps its file and its review, and it resolves
  to the tool that replaced it. That is why the registry carries more ids than
  the page shows, and `docs/NUMBERS.md` defines both numbers and computes each
  from the file

### Shared modules in `data/scripts`

A file in `data/scripts` whose name starts with an underscore is a module the
tools import, not a tool: it has no entry point, the registry does not expect an
entry for it, and the catalogue, registry and smoke tests skip it. Each of the
five is named here, so a reader never has to count them:

- `_contract.py` holds the report shape every tool builds - a title, a severity,
  what was checked, the evidence, capped excerpts, `diagnostics` for the checks
  that did not run, and `not_checked` for a run that could not happen - so a tool
  inherits one shape instead of inventing its own
- `_jsref.py` reads a JavaScript bundle without running it: literals, functions,
  references, which the reverse-engineering tools share
- `_apk_package.py` is the one reading of an APK the Android surface tools share
- `_api_spec.py` turns an API definition into coverage
- `_tls.py` verifies certificates for the tools that speak TLS

Add a helper to the module it belongs to rather than a new module, and keep the
underscore convention if you ever need another.

## What this repository holds itself to

Execution is not correctness.
Detection is not proof.
Confidence is not evidence.
Absence of evidence is not evidence of absence.
A silent tool is not a clean target.

Each line was earned from a defect found in this repository, not adopted from a
style guide, and each is enforced by a test named after it
(`tests/test_contract_principles.py`). **Breaking the contract breaks the build**:
CI runs the suite on every push and pull request. The fifth costs the most to hold: a tool's silence is only worth
reading when it recorded that it ran, which is why every attempt carries its
request count and its wire pair, and why a check that never fired says so instead
of reporting a clean target.

The same discipline is what a pack is made of: a verdict that cannot name the link it rests
on is not printed, and `cannot_determine` is a verdict rather than a gap.

  Two tools now have that surface. `security_lab` runs six read-only readers in a
  container per run - one read-only bind mount, no network, a read-only root,
  every capability dropped, no new privileges, a memory limit, a pids limit and a
  wall clock - and `security_lab_deep` reads an Android package with androguard,
  jadx and apktool in a second image built for them: one read-only mount, a bounded
  `noexec` tmpfs for the decompiled tree, no network, 4 GB, 512 pids and a per-reader
  wall clock. Both need a host with a Docker daemon and their image on it, which the
  public app does not have: execution runs on a separate worker that pulls work over
  a signed channel, and until a worker is deployed both tools answer
  `tool_unavailable` in the product, before a run rather than during one.
  `docs/SECURITY-LAB.md` says what is proven and what is not, and `docs/WORKER.md`
  says where the daemon lives and what the channel carries. Everything else in the
  catalogue still runs as described above: the boundary is those readers' own, not
  the catalogue's.

## License

MIT, copyright (c) 2026 Nour Omar. The full text is in [LICENSE](LICENSE).
Tools are for testing assets you are authorised to test.

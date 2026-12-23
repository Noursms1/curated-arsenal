# The Android proof stage: four bounds, as refusals

A proof of concept against an Android app is testing, and testing is what a
program's policy governs. Capital.com's policy, read on 2026-12-22 at
`https://app.intigriti.com/programs/capitalcom/capitalcom/detail`, excludes

> Reports generated solely by automated vulnerability scanners or tools without
> manual validation, clear reproduction steps, and demonstrated security impact

under **Issues Without Demonstrable Security Impact**, and around that sentence it
closes the means by which a proof is usually built:

| section | what it closes |
| --- | --- |
| Issues Requiring Unrealistic or Compromised Environments | attacks that only work on jailbroken or rooted devices; runtime manipulation in modified environments; vulnerabilities requiring unrealistic user interaction, including installing malicious applications or extensions |
| Mobile-Specific Exclusions | clipboard or pasteboard leakage; shared links copied to clipboard; URIs viewable by other applications; snapshot/background leakage; crashes due to malformed URL schemes; path disclosure within the application binary |
| Missing Security Best Practices / Hardening Gaps | missing certificate pinning, obfuscation, root detection, anti-debugging |

The word that decides the design is **solely**. A harness that executed is not by
itself a report, and a separate harness does not become manual validation by being
separate. It becomes manual validation when the record shows that a human chose
the path, reviewed the hypothesis, ran the proof, reproduced it and explained the
impact. So the tool asks for that record, in code, and refuses in four named
classes when it is absent or when the proof needed something the program excludes.

## The four refusals

`engine/mobile_proof.py`. Each refusal carries its own code, its own sentence, and
the program's own words where the policy is the source.

| code | refused when | rests on |
| --- | --- | --- |
| `environment_modified` | the proof needs root, a repackaged or modified build, Frida-class instrumentation inside the app, or any runtime modification of the target | the two environment clauses, quoted; the sentence names which one the run needed |
| `requires_victim_install` | the impact exists only if the victim installs the harness or another app they would not realistically have | "Installing malicious applications or extensions", under the unrealistic-interaction clause |
| `access_without_boundary` | the exported component or deep link is reachable but crosses no trust boundary: no sensitive data, no privileged action, no authentication bypass, no meaningful state change | the mobile exclusions, which name exactly the classes reachability alone produces |
| `human_decision_missing` | the run records no human chain: who chose the path, the hypothesis reviewed, the proof run, the reproduction, the impact explained | the sentence that contains *solely* |

Every closed bound is returned, not only the first: a refusal a hunter meets one
at a time teaches them to stop asking. The first one is the verdict's reason.

## What the safe shape is, and what it is not

The safe shape is the unmodified store build, in an unmodified runtime, with no
instrumentation inside the app and no modification of the target. An emulator is
recorded as **an unmodified runtime environment for the app** - the shape the
proof runs in - and not as something the program permitted: the page never
mentions emulators, and that silence is recorded as silence. The same rule keeps a
program with no stage record from reading as a program that allows anything.

A zero-permission harness that stands in for an ordinary app already on a device
is a stronger argument than a malicious app, but the step from the program's
sentence to that harness is **our reading**, so it travels as an interpretation
marked `not_a_policy_quote` and never as the program's words.

## The finding record

Every finding carries the program's policy quoted, plus what it declares about
itself:

```json
{
  "component": "com.capital.trading/.Export",
  "evidence_class": "sensitive_data_leak",
  "method": "harness",
  "environment": {"root": false, "build": "store", "instrumentation": "none",
                  "runtime_modification": false, "device": "emulator"},
  "victim_install": "none",
  "boundary": {"kind": "sensitive_data", "evidence": "cursor column email populated"},
  "human": {"chose_path": "...", "hypothesis": "...", "ran_proof": "...",
            "reproduced": "...", "impact": "..."},
  "proof": {"pair": {"request": "...", "response": "..."}, "impact": "..."}
}
```

A declaration that is missing is not a bound that passed. A finding that does not
say what it ran in, what the victim must install, which boundary it crossed or who
did the work is `cannot_determine` with the missing declaration named.

## The verdict

The verdict is `engine/verdict.py`'s, not a second one. This stage only decides
which of its answers applies:

| state | verdict | meaning |
| --- | --- | --- |
| `proven` | `found` (`found_with_pair`) | every bound is open and the proof carries its pair and its impact |
| `cannot_determine` | `not-checked` with the refusal code, `proof_bounds_undeclared`, `proof_incomplete`, or `policy_unrecorded` | refused, undeclared, or nothing to admit |
| `check_broken` | `not-checked` (`check_broken`, with the survey's class beside it) | the run broke before it could look |

`not-checked` is never billable and never reads as clean. Silence is not a result
until the run shows it looked, and a refused finding is silence with a reason.

## Where it runs

`engine/mobile_intent_survey.py` is the stage's driver. `--program <handle>`
attaches the program's policy, quoted, to a survey's report; with `--finding
<path>` a probe run judges the finding it produced and writes the decision into
`probe.json` and the run summary. A probe with `--declared` sends the links the
build's manifest declares, not only the intent a caller named, so what the record
shows is the app's own surface being exercised: see "What the run extracts" in
`docs/PROOF-PACK.md` for what that records and what it deliberately does not. A
survey's ranked list is reachability, and the render says so: until a boundary is
recorded and a human chain written down beside it, the proof stage refuses the
candidate.

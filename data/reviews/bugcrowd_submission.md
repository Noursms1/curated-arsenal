# Bugcrowd Submission

Writes a finding as a Bugcrowd submission draft, with the Vulnerability Rating Taxonomy entry it maps to and the priority that entry carries.

Refuses what the platform's own form and terms would refuse: an out-of-scope or unlisted target, a finding the taxonomy does not describe, a class the engagement excludes, no proof of concept, a proof of concept hosted publicly, an over-length description, or an unattested report.

- **Group:** `web_surface`
- **Verified:** works - ran against a sample finding, scope, brief and attestation and printed the submission draft with its VRT entry
- **Checked:** 2026-12-22 by `scripts/verify_tools.py` against samples built from the documented schemas and the published taxonomy
- **Example:** `python bugcrowd_submission.py finding.json --manifest manifest.json --conduct conduct.json`
- **Merge state:** canonical

## Why it exists

A report written for one platform and translated at submission time is written twice, and the second writing is the hurried one. Bugcrowd's form is not HackerOne's and not Intigriti's: the severity is a pick from the Vulnerability Rating Taxonomy, the target is one of the engagement's own targets, the description is asked for as Overview, Walkthrough and POC, Vulnerability Evidence and Demonstrated Impact, and the platform's code of conduct requires a human to have reviewed the report before it is submitted. All of that is known before the report is written, so it is written once, here.

## The severity, which is a classification and not a score

Bugcrowd rates a finding by choosing a VRT entry: a category, a sub-category or a variant, each with a priority the taxonomy suggests (P1 Critical to P5 Informational). So this tool maps the finding into the taxonomy rather than converting a CVSS score:

- **a class with one honest entry** maps to it, and the entry's priority is the baseline severity (Subdomain Takeover is P3, for instance);
- **a class whose entry has variants** maps to the entry and says the priority is undecided until the variant is picked, because the five IDOR variants run from P1 to P5 and the choice is the severity;
- **a class the taxonomy does not describe** is refused, with the candidates a person can choose from. Two of the twelve classes this repository reports have no entry: a package built debuggable or allowing cleartext, and a package's requested permissions. Neither has a VRT entry that means it, and the nearest one is about a different subject.

A null priority in the taxonomy is "Varies", and it is never read as P5. The engagement's own `vrt_exclusions` are checked too: an entry the program excluded is refused, and a conditional exclusion is carried as a note with the program's condition.

## What it refuses, and why a refusal is the useful part

Each refusal names the field, the reason and the rule it came from:

- **a target that is not in the engagement's in-scope list**, or one that appears in its out-of-scope rows - Bugcrowd's terms put testing on the listed systems only, and an out-of-scope submission is also a behaviour point on the researcher's record;
- **a finding the taxonomy does not describe**, and a VRT entry the engagement excludes;
- **a description over 25,000 characters**, which is the form's own limit, or a report with no reproduction steps or no proof of concept, which the code of conduct closes and asks for again;
- **a proof of concept hosted on a public file or video site**, which the terms ask for as an attachment instead;
- **a class on Bugcrowd's non-qualifying list** - missing HTTP security headers is the one this repository can produce - unless the finding shows the chained attack the list asks for;
- **a report with no human-review attestation**, or one created with GenAI help whose confidentiality condition is not attested.

## Limits

- **It does not submit.** The Hacker API's create-submission endpoint is documented as coming soon, and the reference says of itself that it is not available yet. The draft is text for the web form.
- **It does not convert scores.** No CVSS score becomes a VRT entry, and no VRT priority becomes a CVSS score. The taxonomy's own CVSS mapping file exists; using it would make a priority look like a score, and Bugcrowd says the priority is a baseline the program may change.
- **It does not pick a variant for the researcher.** A class that lands on an entry with variants comes back with the variants and their priorities, marked as needing a pick.
- **It cannot see a prose exclusion**, for the same reason the manifest cannot: the structured scope and `vrt_exclusions` are what a decision is made from.
- **It does not redact personal data.** It carries the finding's evidence as given; the code of conduct's data-minimisation rule is the researcher's to apply before the text is pasted.

# Intigriti Submission

Writes a finding as an Intigriti submission draft in the fields their form asks for.

The severity comes from their five-level CVSS scale and the disclosure from their code of conduct, and a draft that could not be a submission is refused with the reason.


- **Group:** `web_surface`
- **Verified:** works - ran against a sample finding, program record and attestation, and printed the draft
- **Checked:** 2026-12-22 by `scripts/verify_tools.py` against samples built from the live API and the published guidance
- **Example:** `python intigriti_submission.py finding.json --manifest manifest.json --conduct conduct.json`
- **Merge state:** canonical

## Why it exists

A report written for one platform and translated at submission time is written twice, and the second writing is the hurried one. Intigriti's form is not HackerOne's: the asset is chosen from the program's own list, the severity is read from a CVSS score on a five-level scale, the impact is asked for as technical, user and compliance, and the code of conduct asks for the use of AI to be disclosed. All of that is known before the report is written, so it is written once, here.

## What it refuses, and why a refusal is the useful part

Each refusal names the field, the reason and the rule it came from:

- **an asset that is not in the program's in-scope assets**, or whose tier is `Out Of Scope` - the scope check and the report have to agree, or the report is filed against an asset the program excluded;
- **an endpoint that is not under the asset it is reported against**;
- **a severity that contradicts its own CVSS score** (a score of 8.1 is High; a finding that calls itself Critical is refused), and an informational finding, which has no level on Intigriti's five-level scale to sit under;
- **no evidence at all**, which is the unverified output the code of conduct says may be closed without response;
- **a proof of concept or recording hosted off the platform**, which the code of conduct asks for as an attachment instead;
- **no attestation, or an AI run with nothing said about how** - the same questions the run gate asks, asked again where the report is written, because the report is what the code of conduct is read against.

## Severity

Read from Intigriti's own scale, quoted in `config/intigriti.json`: Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-9.4, Exceptional 9.5-10.0. A CVSS score of 0.0 is unscored on that scale and is refused rather than forced into Low.

## Limits

- **It does not submit.** The researcher API has no submission endpoint; both `/programs/{id}/submissions` and `/submissions` answer 404. The draft is text for the web form.
- **It does not compute a CVSS base score from a vector.** It checks that a score is present, in range, and carries a CVSS 3.0, 3.1 or 4.0 vector, and it reports the score it was given. A vector whose arithmetic disagrees with the score is a difference this build cannot see.
- **It does not choose the vulnerability type.** Intigriti's form offers a list the API does not carry, so the value is the class library's name for the finding's class, marked `needs_pick` for the researcher to confirm.
- **It cannot see a prose exclusion**, for the same reason the manifest cannot: the tier is the only structured exclusion Intigriti publishes.
- **It does not redact personal data.** It carries the finding's evidence as given; the code of conduct's PII rules are the researcher's to apply before the text is pasted.

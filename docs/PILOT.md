# The pilot request, and what it refuses to take

`/pilot` is the one public way in. It is a request, not a submission, and the difference is
the whole design.

## What it asks for

| field | why |
| --- | --- |
| name, company or practice, professional email | a case belongs to a person and a business, and the answer has to reach them |
| the app's package name | the build is identified before it is ever sent, so the case can be checked against what the customer says it is |
| the kind of claim | one answer from a fixed list, so the record says something a person can act on |
| which evidence the customer already has | a case with no evidence is a case whose verdict will be `cannot_determine`, and it is better to say so at the door |
| what the right to test the build rests on | recorded as the customer's statement, tagged `client_attested` |
| the date the answer is needed | so the queue is ordered by something other than arrival |

## What it refuses to take

**No file. Not the APK, not the policy document, not the evidence.**

That is a security decision, and it is the reason this page is small. A public form that
accepted a build from an unauthenticated visitor would be the most dangerous surface in this
product: an untrusted APK, logs that may carry live tokens or somebody's personal data, and
containers that can be built to hurt a parser. Doing that safely needs an allowlist, a size
and count discipline, private storage under generated names, and quarantine before anything
touches the file. That is a project, and the pilot does not need it.

The page says so on the page, in the plainest words it has: do not send an APK, an API key or
token, customer data, or anybody's personal data at this stage, not here and not by email.

The transfer happens later, person to person, once the case is accepted, the terms are
agreed, and the right to hand the files over is confirmed in writing. `docs/RECEIPT.md` is
what the customer gets back from that transfer.

## What it records, and what it does not claim

A request is written to a document of its own beside the access state (`arsenal:pilot:v1` in
the same store, a file beside it locally), and the owner reads them at `/admin` under **Pilot
requests**. The record carries a case id, the time, the requester, the build, the claim, the
evidence held, the authorisation claim, the date needed and the note.

The authorisation is stored as:

```
"authorisation": {"basis": "client_attested", "claimed": "client", "checked": false}
```

`claimed` is what the customer picked. `basis` is `client_attested` because nothing on the
page checks it, and `checked` stays false until a person has actually checked it. A record
that said otherwise would be the first untrue thing in the case.

The form is rate limited per address: the shared per-minute limit, and a slower window of its
own, so a pilot request does not spend an access request's allowance or the other way round.

## What it does not do

- It issues nothing. No key, no access, no case work, no pack.
- It notifies nobody. The owner sees requests at `/admin`, which is the same gap the access
  requests have, and a notification is a decision about a channel rather than a page.
- It stores no file, so there is nothing to quarantine and nothing to expire.

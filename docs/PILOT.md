# The pilot request, and what it refuses to take

`/pilot` is the one public way in. It is a request, not a submission, and the difference is
the whole design.

## What it asks for

| field | why |
| --- | --- |
| name and professional email | a case belongs to a person, and the answer has to reach them |
| a practice, team or company name | it goes on the pack and the invoice. It is optional for a person working alone and required for a team and a company, because those two are buying as one |
| **the claim in one sentence** | the pack judges the evidence against a sentence. Classification, evidence and the right to test do not say what is being claimed, so the sentence is required and it is asked for near the top |
| the app's package name | the build is identified before it is ever sent, so the case can be checked against what the customer says it is |
| the kind of claim | one answer from a fixed list, so the record says something a person can act on |
| which evidence the customer already has | a case with no evidence is a case whose verdict will be `cannot_determine`, and it is better to say so at the door |
| what the right to test the build rests on | recorded as the customer's statement, tagged `client_attested` |
| the date the answer is needed | so the queue is ordered by something other than arrival |

## Three forms, one record

The intake is one page per audience, because the questions are not the same questions:

| form | who it is for | what it adds to the case |
| --- | --- | --- |
| `/pilot/individual` | one person, working alone | nothing. A practice or trading name is optional, and no company is required |
| `/pilot/team` | a team inside one organisation | the team and the organisation it sits in, the contact's role, who else reads the pack, who approves the fee |
| `/pilot/company` | a company buying on behalf of its clients | the legal entity, the contact's role, how many builds this covers, and who pays and needs a purchase order |

The case itself is the same on all three: the package name, the claim in one sentence, the
kind of claim, the evidence held, the right to test, the date and the note. Those keep one
name, one order and one wording, and `tests/test_pilot_forms.py` compares the three rendered
forms so that a change to one has to be a change to all three. A request keeps one shape
whatever door it came through: the audience and the audience's own answers sit in blocks that
are always present, empty where the serving form did not ask.

**The audience comes from the address, never from a field.** `/pilot/<audience>` serves the
form and writes the audience into the record from the same value, so a submission cannot file
itself as a different audience than the form it filled in, and an answer to a question the
serving form did not ask is not stored. `/pilot` is the chooser, and `POST /pilot` is still
accepted as the individual form because links to it were shared before the split.

No query parameter is read on this path. A link carrying a campaign's tracking parameter
(`fbclid`) lands on the same form as the bare one, and nothing in the URL can change what is
stored, who is notified, or which form is served.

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
requests**, where a row can be deleted by its case id (`DELETE /api/admin/pilot/<case_id>`,
admin secret only, exactly one row).

**It fails closed on a store that cannot keep it.** A Redis document survives a redeploy; a
file on a serverless host does not, and a request written there is one the owner will never
see while the visitor was told it was recorded. When no durable store is configured the
submission is refused with 503 and says nothing was recorded. At the document's cap of open
requests the form refuses the new one with the same plainness rather than dropping the oldest,
because losing an unseen customer request is the defect the form exists against. The record carries a case id, the time, the requester, the build, the claim, the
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

## Where the requests live

One field per request in a hash keyed by the case id, a separate time-ordered index, and a
tombstone hash that holds the id and the deletion time and nothing else. A delete is one
`HDEL` plus the index removal; a tombstone is written first so a write that lands after the
delete does not bring the row back. Nothing reads the whole document and writes it back, so
two submissions at once cannot lose each other.

The old single-document key (`arsenal:pilot:v1:state`) is left where it is. `migrate_legacy()`
copies it into the new shape and returns the count before and after; the old key stays readable
so the copy can be checked against its source.

## Configuration

| key | what it is |
| --- | --- |
| `TELEGRAM_BOT_TOKEN` | bot token from BotFather. Set in Vercel. Never in this repository, never logged, never echoed |
| `TELEGRAM_CHAT_ID` | the chat the bot posts to |
| `ARSENAL_PILOT_ADMIN_URL` | the `/admin` link that goes in the message |
| `TELEGRAM_API_BASE` | optional; defaults to `https://api.telegram.org`. A seam for a stub, not a destination |

The bot is the owner's own: made at BotFather, send-only, in no group, with no commands and no
webhook (`setWebhook` is never called). There is no fallback transport and no default chat.

`GET /api/admin/pilot/telegram-chat-id` (admin secret) calls `getUpdates` with the token from the
environment and shows the bot's latest chat id, so the value for `TELEGRAM_CHAT_ID` can be read
rather than guessed. It reads and displays; it sends nothing. Its refusal is identical whether
the token is absent, wrong, or the call failed.

With none of them set, a request is still stored and its announcement is marked `failed` with
`no destination configured`. The message carries the request id and the `/admin` link: no name,
no address, no claim, no evidence, no counts.

## The cap

500 stored requests. At the cap a new submission is refused with a message that says it was not
recorded and nothing was stored; the oldest request is never dropped to make room. A request
nobody has read is worth more than a full queue.

# The pilot request, and what it refuses to take

`/pilot` is the one public way in. It is a request, not a submission, and the difference is
the whole design.

## What it asks for

The three forms ask different things, and the company form is the only one that asks for a
case at all:

| form | fields | why |
| --- | --- | --- |
| individual | **name, email, and what they want it for** | three fields, and nothing else. A person registering does not have a case to describe yet, and the answer asks for one |
| team | **the team's own name, the program it is working, and an email** | three fields. The name is who the answer is addressed to, the program's name is what an answer can be written against, and the email is where it goes |
| company | the entity that pays, a contact and role, how many builds, who pays and needs a purchase order, then the case | a company is buying a review, so the case is asked here: **one to three claims, each in one sentence**, the app's package name, which evidence the customer already has, what the right to test rests on (recorded as the customer's statement, tagged `client_attested`), the date the answer is needed (optional, and empty means no fixed date), and a note |

What a form does not ask, it does not require. The two short forms record a request with no
claim in it, and `render_answer` says so rather than printing an empty case: "Claims: none yet
- this request describes no case, so the first answer asks for one". A case sent to a short
form by an API client is kept, because a claim that was given is a fact about the request.

## Three forms, one record

The intake is one page per audience, because the questions are not the same questions:

| form | who it is for | what it adds to the case |
| --- | --- | --- |
| `/pilot/individual` | one person, working alone | nothing: name, email, and what they want it for |
| `/pilot/team` | a team inside one organisation | nothing beyond the team's own name, the program it is working and the email the answer goes to |
| `/pilot/company` | a company buying on behalf of its clients | the legal entity, the contact's role, how many builds this covers, who pays and needs a purchase order, and the case |

The company form's case block keeps one name, one order and one wording, and
`tests/test_pilot_forms.py` asserts each form's field list exactly, so a field added to one
form cannot quietly appear on another. The two short forms carry no case question. A request keeps one shape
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

## One to three claims, and one shape

A request holds a list of claims, one to three, because that is what the price sells: 499 EUR
for one build with up to three claims, and a fourth is a quote. The form refuses a fourth by
name rather than dropping it silently.

- **The shared context is written once.** The build, the evidence, the right to test, the date
  and the note belong to the request; a claim carries only its own sentence, its class and its
  status. The shared questions asked three times would have been a form three times as long,
  which is the opposite of what the split is for.
- **The class is computed, not asked.** `pilot.classify()` derives it from the sentence using
  the class library's own vocabulary, and the record stores it as `derived` with the rule that
  fired as its `source`. A sentence no rule describes comes back `UNKNOWN`; nothing is pushed
  into the nearest heading, because a guess presented as a classification is worse than an
  admitted gap. A test asserts every rule names a class the library holds.
- **Status lives on the claim, and the request's status is derived from its claims.**
  `requested`, `accepted`, `rejected` per claim; `requested`, `accepted`, `rejected` or
  `partly_decided` for the request. A request with one claim rejected and two accepted is one
  row in the admin that says `3 claims - 2 accepted, 1 rejected`, not three rows. The admin
  sets a claim's status through `POST /api/admin/pilot/<case_id>/claim`.
- **A request written before this shape existed reads as a list of one.** `upgrade()` converts
  it on read, so the admin and the answer read one shape and never ask which shape they hold.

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
because losing an unseen customer request is the defect the form exists against. The record carries a case id, the time, the requester, the display name, the build, the
claims, the evidence held, the authorisation claim, the date needed and the note.

The authorisation is stored as:

```
"authorisation": {"basis": "client_attested", "claimed": "client", "checked": false}
```

**The display name is not a legal entity.** `requester.display_name` is what the pack prints:
a practice name for a person working alone, the team's own name for a team, the company for
a company. A team name is not an entity: `organisation.name` is empty for a team, so nothing
can mistake it for the organisation it sits inside. `organisation.name` is empty for an individual, so nothing downstream can
mistake a trading name for an organisation. `billing.legal_name` holds an entity only when the
company form asked for one and the requester gave it, and `pilot.invoice_identity()` refuses
rather than falling back: an invoice is not rendered from a display name, because a made-up
payer is worse than a refusal.

`claimed` is what the customer picked. `basis` is `client_attested` because nothing on the
page checks it, and `checked` stays false until a person has actually checked it. A record
that said otherwise would be the first untrue thing in the case.

The form is rate limited per address: the shared per-minute limit, and a slower window of its
own, so a pilot request does not spend an access request's allowance or the other way round.

## What it does not do

- It issues nothing. No key, no access, no case work, no pack.
- It announces a request to the owner's own Telegram bot, with the fields named under
  **Configuration** below. The announcement is a convenience: the request is stored whether or
  not the message is sent, and `/admin` is where it is worked.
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
`no destination configured`.

**What the message carries changed on 2026-12-26, deliberately.** It used to carry the request
id, the arrival time and the `/admin` link and nothing else. It now also carries the audience,
the display name, the number of claims, and the date needed when one was given. What it still
does not carry is the claim text, the evidence, the email address or anything about the build:
Telegram is outside this product's boundary, and the message's job is to say a request arrived
and which kind, so that whoever wants the detail opens `/admin`. The tests that pinned the old
wording were changed with it and say what they now assert
(`tests/test_pilot.py::test_the_announcement_carries_what_was_agreed_and_no_claim`,
`test_telegram_gets_the_agreed_fields_and_never_the_claim`).

## The cap

500 stored requests. At the cap a new submission is refused with a message that says it was not
recorded and nothing was stored; the oldest request is never dropped to make room. A request
nobody has read is worth more than a full queue.

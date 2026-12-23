# Run history

Every run is kept so a target can be compared with its own past: what a
researcher did, when, with which tools, and what it found.

## What a run holds

A run is `engine.history.make_run`: the program, the target, the route that
produced it, the scope asset it ran under, the tools and their versions, the
findings with their evidence, and the time. `engine/history.py` owns the shape;
the findings themselves are `engine.findings` records.

## Where it lives

The deployment's existing state store, under a key of its own:

- Redis REST (`ARSENAL_STATE_URL` / `ARSENAL_STATE_TOKEN`) at
  `<ARSENAL_STATE_PREFIX>:history:state`, which is what production uses;
- a JSON document at `<ARSENAL_STATE_PATH>.history.json` otherwise, which is
  what a local run and the tests use.

Nothing is written to the deployment filesystem, which is read-only on Vercel.

## The pruning rule

Two limits, both enforced on every write:

- **newest 200 runs** (`MAX_RUNS`);
- **4 MB for the whole stored document** (`MAX_BYTES`), measured as the UTF-8
  size of the serialized history.

Runs are dropped **oldest first** until the document fits both. The newest run
is always kept, even if it alone is larger than the byte budget: a history that
cannot hold the run just made is not a history. Every drop is counted in
`pruned_runs`, which `History.storage()` reports next to `runs_kept`, `bytes`,
`max_runs` and `max_bytes`, and `GET /api/history` returns it as part of the
listing.

## What a run costs

Measured on a synthetic run shaped like the slack.com recon: 3900 hosts, five
findings (one per step plus per-notable-host findings), three tools. Each
evidence excerpt is capped at 1500 characters by `engine.findings`, so a full
3900-host list cannot ride in one run.

| shape | one run | runs inside 4 MB |
| --- | --- | --- |
| one evidence block per finding | 23.0 KB | 177 |
| three evidence blocks per finding | 53.2 KB | 76 |
| eight evidence blocks per finding | 128.8 KB | 31 |

At the realistic shape the byte budget and the 200-run cap agree closely, and
the byte budget is what binds first. If a step starts emitting many evidence
blocks per finding, the byte budget prunes earlier and `pruned_runs` says so.

## Reading it

- `History.runs(program, target)` newest first;
- `History.latest_with_diff(program, target)` the last two runs and the diff;
- `History.diff(previous, current)` new, gone and unchanged findings, keyed by
  fingerprint, so a finding that persists across runs reads as unchanged
  rather than new;
- `History.export_markdown(run)` one run as a report document.

The routes are `GET /api/history`, `/api/history/target`,
`/api/history/run/<id>` and `/api/history/run/<id>/export`.

## Operational note: the default Google account is a revoked grant

Recorded 2026-12-19 so nobody trips on it silently. On this deployment the
default connected Google account is `nsmsos30@gmail.com`, and its grant is
revoked. The working account is `nsmsos123@gmail.com`, connection
`gmailacct-01MA7JDS6ZV6TVWQ7GWVEGDC5A`, and it is not the default.

A mail or calendar call that omits the account aims at the revoked grant. The
failure looks like missing mail rather than a dead grant, which is why this is
written down in the run record and in `engine/sessions.py` rather than left to
whoever notices. Name the connection id explicitly until the default changes.

## Operational note: the agoda test-account pair, and what a cross-account 404 does and does not prove

Recorded 2026-12-19. Two self-provisioned agoda accounts exist under the program's
own policy line ("Hackers should self-provision test account(s) on our
applications for security testing"): the working mailbox `nsmsos123@gmail.com`
and a plus-addressed variant of the same mailbox. Both sign in by emailed OTP
only, so neither has a password, neither has a vault entry, and neither session is
sealable from `document.cookie` because the auth cookie is httpOnly.

The check was an IDOR read on the trips BFF, issued from the second account's
session against a trip id owned by the first:

| caller | `GET /bff/trips/<id>/detail` |
| --- | --- |
| anonymous | 401 `AUTHENTICATION_FAILURE` |
| second account, signed in | 404 `DOWNSTREAM_NOT_FOUND` |
| owning account | 200, trip name and item counts |

The second account's own `/trips` page rendered normally in the same session
("No bookings, no trips!"), so the 404 is object scope rather than a broken
surface. Three answers to one object is the proof pair this check needed, and the
answer is the clean one: trip reads are scoped to the owning account.

What it does not say: one id, one endpoint. It is not evidence that every trips
route is scoped, and the anonymous 401 alone never was evidence of anything except
that authentication is required - never that ownership is checked. The trip id is
withheld here because this file is published; the record that carries it lives with
the run report.

Two operational details worth keeping: the trips BFF requires an
`AG-LANGUAGE-LOCALE` header or answers 400 `MISSING_REQUIRED_HEADERS`, and every
request to their applications carries the program's identifier header. The policy
asks for `hackerone-<your-hackerone-username>` in a request header, recommended in
`User-Agent`; a browser cannot override `User-Agent` on a page fetch, so the header
sent is `X-HackerOne-Research: hackerone-nsmso`, which the policy allows ("may also
put your identifier on other applicable and appropriate parameters, or in multiple
places"). Both sides of the check were re-issued with it and answered the same:
200 for the owner, 404 for the second account.

## Method: two accounts from one mailbox, by plus-addressing

This is the shape for the whole authorization class, not an agoda detail. An
authorization check needs two identities, and it does not need a second mailbox.

1. Read the program's policy for the account line before creating anything. Some
   programs forbid multiple accounts outright; that ends the check. Agoda's says
   "self-provision test account(s)", plural, and never forbids duplicates, so a
   second account is inside the program's own rules. Record the sentence relied on.
2. Create the second account on the same mailbox as the first, plus-addressed
   (`name+tag@domain`). Deliverability is not a question: the provider routes it to
   the same inbox, so one mail connection serves every account on the list.
3. Sign the second account in from a browser configuration that saves nothing. A
   saving browser would overwrite the first account's saved login, and the pair is
   the whole point.
4. If the program's sign-in is OTP-only, there is no password and therefore no vault
   entry. Do not invent one: a stored credential the account does not have is worse
   than an empty slot.
5. Prove each identity before comparing them. Fetch a page only that account can see
   and record what it shows: the second account's profile must show its own address
   and not the first's.
6. Ask for the object as the other account. Three answers to one object are the
   proof: anonymous, other-account, owner. A 401 for anonymous proves only that
   authentication is required; the 404 or 403 from a valid other account is the
   result, and the owner's 200 with content is the control that the object exists.
7. Two objects with two ids. One id is one exercised path: a 404 on a single id
   cannot separate "scoped correctly" from "this route never ran". Carry two ids per
   object class into every program on the list.

## Operational note: accounts created and programs stopped, 2026-12-19

Recorded so the repo says what was done on the programs where the run stopped,
not only where it produced a result. Two accounts were created tonight and
neither is usable as an attack surface; that is the honest state of both.

### twilio: created, email-verified, unusable

The trial account exists on `nsmso@wearehackerone.com` (the policy requires the
alias: "Register with your `@wearehackerone.com` email address"), first and last
name from the user, password generated by the vault and filled from it - the
vault entry is `Twilio (nsmso@wearehackerone.com)`. The email code was read from
the forwarded copy and accepted, so the account is email-verified.

It stops at 2FA. `auth.twilio.com/unified-mfa` asks for a phone number and sends
the code by SMS or by voice call; there is no authenticator-app route on that
screen. The account therefore cannot be signed into, and no request has been sent
to any twilio application host - only the signup flow itself. The user chose not
to put his number on the account, so it stays created and unusable rather than
deleted.

The policy requirements for the day it is usable: custom header
`X-Bug-Bounty: nsmso-twilio` on every request; assets named
`hackerone-<email>-<random-string>`; POCs named
`twilio-hackerone-poc-<random-string>` and deleted after triage; throttle
automated testing; only test accounts we created; no contact forms, support
tickets or interaction with real customers; no exfiltration.

### hubspot: policy read, nothing created

Read before touching the form, and stopped there by the user's decision, not by
a wall. Three things it settles for this class:

- Alias rule: "When signing up, please use your @WEAREHACKERONE.COM email
  address."
- Multiple accounts: explicitly allowed, with the method prescribed. "If you
  need more than one portal for testing cross portal findings, please create
  additional trial portals tied to your @wearehackerone.com address using email
  aliases. For example, Portal A - test@wearehackerone.com, Portal B -
  test+123@wearehackerone.com, and so on." Plus-addressing is the program's own
  documented way to hold two identities, which is why the method above is not an
  agoda trick.
- What the account unlocks, in their words: "With a trial account, it is possible
  to create an API key to send API requests", and the finding class they rank
  highest is "Cross-portal data leakage and access; i.e. if you are authenticated
  and authorized to access portal A, you should not be able to read/modify data
  in portal B."

No identifier or custom request header appears in the policy text read (a mirror
claiming word-for-word accuracy); that absence was not confirmed against
HackerOne's own page, and it should be before the first request. Out of scope
there and worth remembering: "Absent or misconfigured HTTP headers", so the
header scanner has no work on hubspot.

### doordash: phone-walled, not tried

Policy read, no account, no request. It permits everything we need on paper - the
alias rule ("create a DoorDash account using your wearehackerone.com email
address"), multiple accounts in writing ("use the 'plus addressing' format ...
`<your-hackerone-handle>+1@wearehackerone.com`"), and a mandatory
`X-Bug-Bounty:` header whose value the mirrored copy left empty and which must be
confirmed on the live policy before any request.

It is on the phone-walled list rather than the tried list because its consumer
signup is expected to demand an SMS-verified phone number, and the user had just
declined exactly that step on twilio. Starting it to rediscover the same wall
would put his number in front of another form for nothing. Also out of scope
there: missing or misconfigured security headers, and rate-limit or enumeration
findings, so no header scanning and no login probing on this program.

### Phone-walled list, and the rule for it

A program goes here when its signup cannot be completed with email alone. The
reason is recorded per program, and none of them is started until the user
decides once whether his number is acceptable across programs generally - not
once per program.

| program | state | why |
| --- | --- | --- |
| twilio | created, email-verified | 2FA screen at `auth.twilio.com/unified-mfa` wants a phone; no authenticator route |
| doordash | not created | consumer signup expected to require an SMS-verified phone |

Email-only is the proven shape: agoda signed in with an emailed OTP and no phone,
and it produced the cross-account trip read. Programs whose signup completes with
email alone are the ones worth starting.

## Run record: lyst, account created and session proven, object not yet found

Recorded 2026-12-20. The first program worked under the crowding order (lyst is
the least crowded of the 29 with a test account: 102 reports resolved, 156
hackers thanked, $34,550 paid).

Policy facts that shaped it, from the API: "You must only test against accounts
that you have created. You may register for accounts as long as you include the
suffix **+hackerone** before the @ in your email address ... You may be banned
for registering accounts without this string in your email address." So the
account is `nsmsos123+hackerone@gmail.com`, and a second account would be
`nsmsos123+lyst2+hackerone@gmail.com` - both end with the required string. Rate:
the policy enforces rate limiting without a number, so the pipeline default
applies. Missing headers are out of scope for this program.

What happened: signup at `lyst.com/account/login/` is email plus password, no
phone and no captcha. The account was created with a vault-generated password
(entry `Lyst (nsmsos123+hackerone@gmail.com)`, typed from the vault, never seen).

Session proven with a control: an authenticated GET of `/account/` answers 200
with the account's own address in the page, and the same request with
`credentials: "omit"` answers 403 without it. Two answers to one URL is the proof
the session is real; the anonymous answer alone would have proved nothing.

One object was created: a product saved through the heart on the feed, which the
site sends to `/services/pins/`. What is not done: no id-addressed object has
been found yet. `/saved/` renders no items, `/services/pins/` answers 400 to a
plain GET (it wants parameters it does not document), and the account pages are
server-rendered with no id-bearing API visible in the page's own resource list.
The next step is to find the object the account owns before asking for it as a
second account, because the three-answer pattern needs an object id, not a
session-scoped list.

Also recorded because it changes how account creation is done from here: the
cloud browser profile that saves cookies is signed into Google as
`nsmsos30@gmail.com`, so any site offering Google sign-in offers that identity
first. On lyst the "Continue" that sat beside the email field was not the one
clicked the first time and the flow jumped to Google's account chooser; nothing
was authorised there and the flow was abandoned and restarted through the email
form. A signup that must use a specific address has to avoid that button, and the
run record says so.

## Run record: lyst, the two-account check on the account surface, clean

Recorded 2026-12-20. Second pass on lyst, with the object question answered the
only way lyst's own product allows: the account has no id-addressed private
object. Its wishlist is empty after a save through the feed's heart, `/alerts/`
is empty, there are no orders, and the account pages carry no name field or other
free text we could mark. What the account does own is the account page itself,
which is session-scoped and private, so that is the object the class asked for.

Account B was created for it: `nsmsos123+lyst2+hackerone@gmail.com`, which still
ends with the string lyst's policy requires before the @, signed in from a
browser configuration that saves nothing. Its session was proven the same way as
A's: `/account/` answers 200 with B's own address in the page.

The three answers, same URL `https://www.lyst.com/account/`, marker =
A's address:

| caller | status | bytes | marker present |
| --- | --- | --- | --- |
| account A (owner) | 200 | 114,395 | yes |
| account B (second) | 200 | 65,508 | no - it carries B's own address |
| anonymous | 403 | 6,311 | no |

Verdict: clean. A 200 for the second account is not a divergence when the marker
is absent, and the class reads it that way by construction - the divergence test
is the marker, not the status. Recorded through `engine.verification`: claim
`observed`, evidence three responses with their sha256, proven "the owner sees
the object" and "the second account does not", unproven "whether another endpoint
exposes the same object", and the acceptance test that would settle it.

The marked-data class refused for lyst, and the refusal is the honest result: a
marker was never placed because lyst gives an account no free-text field to place
one in. A sweep with no placement proves nothing, so the class said so instead of
sweeping.

What this run does not establish: lyst has more surfaces than the account page -
`/account/wishlist/`, `/account/orders/`, `/account/follows/`, `/alerts/` - and
each was empty for both accounts at the time, so the class could not be asked of
them. A second pass with a populated wishlist and an alert would ask the same
three questions of two more objects, which is the "two objects with two ids" rule
and is not yet done here.

## Run record: the least crowded programs are the gated ones

Recorded 2026-12-20, working the crowding order after lyst. Three programs
checked in order, none attempted, each stopped by its own entry requirement
rather than by a rule of ours.

### clear - identity enrollment, so KYC

Its policy requires that "CLEAR accounts that you create solely for testing with
this program must follow the enrollment instructions", and its enrollment page
(`enroll.clearme.com/enroll/`) asks for first name, last name, email, zip code and
date of birth, and states the requirement in its own words: available to "U.S.
citizens and legal permanent residents 18 and older with a valid
government-issued photo ID, as well as citizens of select international countries
who have a valid passport". A CLEAR account is a verified identity, which is the
one thing the user's limits exclude. Stopped before creating anything.

Its testing rules are worth keeping for the day it is reachable: the header is
`X-Bug-Bounty: HackerOne-nsmso`, and their documented bootstrap is to visit
`https://www.clearme.com/?bug-bounty-program=HackerOne&bug-bounty-username=nsmso`
once, which sets that header on browser requests for a week and marks the lead
source on any enrollment. "Do not mass create accounts" and "creating over a
dozen accounts is most likely unnecessary" set the ceiling for a two-account
check.

### creditkarma - full SSN at signup

Its own support article for signup problems ("I'm having trouble signing up for
Credit Karma", reached from the signup URL) says the flow asks the applicant to
"Enter your full SSN" to verify the information on file. A credit-data account is
built on identity verification, so this is the same wall as clear. Not attempted.

### fronthq - a company name is required at signup

`front.com/signup` asks for email, first name, last name, company name, role, and
a phone number. A company name is a hard stop in the user's limits, so this one
goes to him rather than being filled with an invention.

## The pattern, and what it means for the order

The three least crowded programs after lyst are the three whose entry is gated:
an identity enrollment, an SSN, and a business trial. Crowding and accessibility
pull in opposite directions - a program is often quiet because few researchers
can get in, not because there is nothing to find. The crowding order is still the
right order, but it has to be walked with the entry check first, and each stop
recorded, or the queue reads as progress when it is a list of walls.

The programs after these three in the crowding order are urbancompany (224
resolved, phone-based consumer signup in India), wealthsimple (286, Canadian
financial, likely identity), omise (296, payments, business signup) and fetlife
(298, consumer signup, email). Each needs its entry checked before it is called
next.

## Recorded live runs

### 2026-12-20 - subdomain takeover over the allowed set

The first live run of `engine/takeover.py`, after its resolver proof passed.

- Programs: the 66 in the allowed class, using the hostnames their scope entries
  carry (three samples each, not the full asset list).
- Hosts: 117 distinct, one DNS lookup and at most one GET each, 0.35s apart,
  header `X-HackerOne-Research: nsmso`. About 50 seconds end to end.
- Result: 72 `no_cname`, 40 `unproven`, 5 `clean`, 0 `candidate`.

The 40 `unproven` are unproven by the classifier, not by the DNS: the check stops
before resolving a target whose service it does not know. They are almost all
large infrastructure - Akamai `edgekey.net`, `cdn.cloudflare.net`, Fastly, ELB,
`ghs.googlehosted.com`, and provider-internal names. Extending the suffix table
so those read `clean` with a reason is the next pass, together with pulling full
`structured_scopes` per program so the run covers the real host list.

Nothing was claimed, registered or created. No captcha was touched.

### 2026-12-20 - takeover again, with the infrastructure names classified

Same 66 programs and the same 117 hosts, after `engine/takeover.py` learned the
difference between a claimable service and the infrastructure that owns a name:
Akamai, Cloudflare, Fastly, ELB, Imperva, StackPath, Azure CDN, Google
infrastructure, and a CNAME that stays inside the host's own domain.

- Result: 71 `no_cname`, 34 `clean`, 12 `unproven`, 0 `candidate`.
- The 34 `clean` are not silence: each carries the reason - the CDN or load
  balancer that owns the name, or a CNAME that never left the host's own domain.
- The 12 `unproven` are first-party vendor names this check does not classify:
  `bydiscourse.com`, `lnkdns.net` (LinkedIn x2), `bitmex.network`, `avr53.com`
  (Files x2), `adobeaemcloud.com`, `redirect.valve.net`, `lnkdns.net` again for
  business.linkedin.com, and the provider-internal targets behind airbnb,
  spotify and greenhouse.

One host that answered with no CNAME in the first pass answered with one in the
second (`no_cname` 72 -> 71), which is the resolver's business, not the check's:
a single lookup per host is a sample, not a settled fact.

### 2026-12-20 - takeover over the full in-scope host list

The same class, run against every hostname the scope API returns rather than the
three samples per program. Scope pulled live from
`/v1/hackers/programs/<handle>/structured_scopes` for the allowed class: 1,910
asset rows across 47 programs, of which 640 distinct hostnames are `URL` assets,
bounty- and submission-eligible, and not wildcards. 45 programs are represented;
19 programs answered "Request throttled. Try again in 16 seconds" and were left
for a later pass rather than pushed through.

- Hosts: 640, one DNS lookup and at most one GET each, 0.3s apart, header
  `X-HackerOne-Research: nsmso`.
- Result: 362 `no_cname`, 228 `clean`, 50 `unproven`, 0 `candidate`.
- The 228 `clean` carry their reason: a CDN or load balancer that owns the name,
  or a CNAME inside the host's own domain.
- The 50 `unproven` are vendor names the classifier does not know. The largest
  families: `siteforce.com` (5, Salesforce Sites), `azurefd.net` (4, Azure Front
  Door), `wpenginepowered.com` (4, WP Engine), `remitly.com` (3, first-party but
  a different registrable domain), `airbnb.net` (3), `webflow.com` (2),
  `gitlab.io` (2), `superlogic.com` (2), `securegatewayaccess.com` (2).
  Classifying these is the next refinement, and `siteforce.com` in particular is
  a known takeover surface worth naming properly.

No candidate in 640 hosts, so nothing to report to a program. Nothing claimed,
registered or created; no captcha touched; no throttle pushed through.

### The vendor table is checked against a public reference, not memory

The suffixes `engine/takeover.py` treats as claimable, as infrastructure, or as
unknown are checked against EdOverflow/can-i-take-over-xyz (`fingerprints.json`,
read 2026-12-20) rather than recalled. Two entries changed as a result:

- `azurefd.net` is Azure Front Door, so a CNAME into it is not a takeover
  question. Added to the infrastructure table.
- GitLab Pages (`gitlab.io`) is listed there as "Not vulnerable". Added to the
  infrastructure table with the reference named in the label.
- Webflow (`webflow.com`) is listed as an "Edge case" whose fingerprint ("The
  page you are looking for doesn't exist or has been moved.") also matches
  ordinary 404 pages. It is deliberately left unclassified: a signal that fires
  on every soft 404 is worse than no signal.

`siteforce.com`, `wpenginepowered.com` and the first-party names stay `unproven`.
That is the check saying it does not know, which is the correct answer until one
of them is grounded the same way.

### 2026-12-20 - the throttled programs, read slowly

The 19 allowed programs that throttled during the first scope pull were read
again one at a time with an eight-second gap: 18 of them answered, every page
first time, no throttle. `fetlife` was left out on purpose - it stays parked
until the user decides whether it may have an account, and a parked program is
not worked in any class.

- Scope now covers 65 of the 66 allowed programs: 2,138 asset rows, 667 distinct
  in-scope hostnames across 60 programs.
- The 27 hostnames that were new: 15 `no_cname`, 5 `clean`, 7 `unproven`, 0
  `candidate`. The seven are the same first-party vendor names as before
  (`avr53.com` for Files x3, `lnkdns.net` for LinkedIn x2, `bitmex.network`,
  `bydiscourse.com`).
- What the eight-second gap shows: the throttle was a burst limit, not a refusal
  of the program. Read slowly, the same API answers everything.

Corpus after this pass: 667 hosts, 60 programs, still no candidate.

### 2026-12-20 - first CORS, exposure and header pass, 34 hosts

The first live run of `engine/exposure.py`, over the first 34 in-scope hostnames
in the corpus (68 URLs counting the base URL each exposure check derives), header
`X-HackerOne-Research: nsmso`, GET only, no redirects followed.

- 34 hosts: `exposed_file` clean on all 34, `cors_misconfiguration` clean on 16
  and unproven on 18, `missing_security_header` informational on 16 and clean
  (request failed) on 18.
- No finding in any class.
- The 18 `unproven` are requests that did not complete - TLS or connection
  failures on hosts that do not serve a page at the root (`app.rewire.to`,
  `access.remitly.com`, `access-sandbox.remitly.com` and others). Unproven is the
  right answer: nothing was read, so nothing is clean.

Pacing, recorded so the next pass can be planned: about 7.7 seconds per host,
because the exposure check reads five paths and several hosts take the full
ten-second timeout before failing. Covering all 667 hosts at this pace is roughly
85 minutes of wall clock, so the rest belongs in a scheduled pass rather than one
run.

### 2026-12-20 - response checks over 340 hosts, and four false positives that were mine

Continued the CORS / exposure / header pass to 340 in-scope hostnames (1,020
records: three checks each, GET only, header `X-HackerOne-Research: nsmso`).

- `cors_misconfiguration`: 258 clean, 82 unproven (the root does not answer).
- `exposed_file`: 275 clean, 65 unproven.
- `missing_security_header`: 258 informational, 82 unproven.
- No finding survives.

**The four that did not survive.** The first pass flagged `/.env` as exposed on
`app.geneva-staging.com` (bumble) and on `ads.`, `business.` and `store.snapchat.com`.
All four were my error, not the sites': the check counted any body containing an
`=` as a dotenv file, and a single-page app's `index.html` is full of them. The
marker is now a real one - a line starting `KEY=` at the beginning of a line, and
no markup at all - so an app shell cannot match. The four URLs were re-read after
the change and all four are clean. Two tests hold it: the app shell that fooled
the check, and a real dotenv file that must still be caught.

That is the control doing its job late rather than never: the stub tests passed
because the stub was written by the same hand that wrote the marker. The live
page is what showed the marker was too weak.

Also changed: the exposure check now stops reading paths after the first refused
connection instead of spending five timeouts on a host that is not answering, and
the request timeout is six seconds. The pacing went from about 7.7s a host to
about 2.9s.

### 2026-12-20 - the pass spreads across programs, and a reflected origin that was not a finding

The corpus is now walked round-robin by program instead of in file order, so a
partial pass is not one company's estate. Coverage: 382 hosts across 50 programs,
1,146 records.

- `exposed_file`: 316 clean, 66 unproven.
- `cors_misconfiguration`: 298 clean, 83 unproven, 1 informational.
- `missing_security_header`: 299 informational, 83 unproven.
- No finding.

**The one that looked like a finding.** `https://t.co/` (program `spacexsi`)
answered with `Access-Control-Allow-Origin` set to the origin we sent. Reflection
alone is not an exposure, so the check now asks the same URL again with no
`Origin` header and compares the bodies. `t.co` answers identically - it is a
public landing page - so the record is `informational`, with both hashes kept as
the evidence. A response whose body changes when the origin is present is a
finding, and that is what the new test holds.

The rule this encodes: a reflected origin is only worth something if the body it
would hand over is not already public. The second request is the control.

### 2026-12-20 - two more false positives, both mine, both from the same mistake

The pass reached 421 hosts (1,263 records). Two records came back as findings and
neither survived a second look.

- `community.ui.com` (program `ui`): `/.svn/entries` answered 200 with the
  Ubiquiti community page, and the marker `svn` matched the page's own markup.
  This is the `/.env` mistake again in a different file: a marker that a page can
  satisfy. The check now refuses any body that looks like markup before a marker
  is counted, and `/.git/HEAD` requires a real git ref line rather than the string
  `refs/` appearing somewhere.
- `x.com` (program `spacexsi`): reflected the probe origin and the body differed
  from the request without an origin. That difference is not evidence - X's page
  varies on its own. The check now makes two requests with no origin at all: if
  those two already differ, the page varies by itself and the record is
  `informational` with that stated.

Both were re-read after the change: `community.ui.com` clean, `x.com`
informational. Coverage: 421 hosts, 0 findings, 4 CORS records `informational`
(a reflected origin on a body that is public or unstable).

The pattern worth naming: every false positive in this class came from a marker
loose enough that an ordinary page satisfied it. The fix each time was to make
the marker something only the real file can produce.

### 2026-12-20 - a host that reflects any origin with credentials, and why it is a candidate

`https://tequila.kiwi.com/` (program `kiwicom`) answered `200` with
`Access-Control-Allow-Origin` set to whatever origin we sent and
`Access-Control-Allow-Credentials: true`. Checked twice with two different probe
origins: both reflected, so the reflection is general and not a special case. The
body is `text/html`, 3,949 bytes, byte-identical to the same request with no
`Origin` header at all.

So the configuration is real and the exposure at this URL is nil: the body is the
public landing page, and a page on any origin could already read it. What would
matter is whether an authenticated path answers the same way, and this run has no
session on kiwi.com and no account there.

The record is therefore `candidate`, not `finding`: it says the configuration is
there, that nothing private is readable at this URL, and that the authenticated
path is what would settle it. That is a two-account question, which needs the
user's decision about creating an account on that program before anything else
happens. Nothing was reported to the program.

Coverage: 468 hosts, 1,404 records, 0 findings, 1 candidate, 4 CORS
`informational`, 158 `unproven` across the three checks.

### 2026-12-20 - the response-check pass covers the whole corpus

All 667 in-scope hostnames, 2,001 records, three checks each, GET only, header
`X-HackerOne-Research: nsmso`, walked round-robin by program.

- `cors_misconfiguration`: 543 clean, 113 unproven, 9 informational, 2 candidate.
- `exposed_file`: 569 clean, 98 unproven.
- `missing_security_header`: 553 informational, 114 unproven.
- 0 findings.

The two candidates are the same shape: `https://tequila.kiwi.com/` (200) and
`https://one.airbnb.com/` (302) both reflect any origin with
`Access-Control-Allow-Credentials: true`, and both return the same body with or
without an `Origin` header. A configuration worth knowing, nothing private
readable at that URL, and the authenticated path is what would settle it - which
needs an account on the program.

The 325 `unproven` records across the three checks are hosts whose root does not
answer at all (TLS or connection failure). They are the one part of this pass that
is not a result: nothing was read, so nothing is clean.

### 2026-12-20 - what the unproven hosts actually are

The 116 hostnames that produced the 325 `unproven` records were classified by DNS
first, because "the request failed" is not an answer.

- 81 do not resolve at all - `A`, `AAAA` and `CNAME` all empty. These are names
  still listed in a program's scope that no longer exist in DNS. That is a fact
  about the scope, not a vulnerability, and it is recorded as such rather than
  retried.
- 35 resolve but serve nothing on 443 (`access.remitly.com`,
  `accountinfodirect.earlywarning.com` and similar).
- 16 of those 35 were also read over plain HTTP: 4 answered and were checked
  (clean or informational), 12 did not answer there either. No finding.

So the `unproven` bucket is now explained rather than left open: 81 dead names,
23 hosts with no service on either port, 12 checked and clean. The remaining 19
of the 35 are queued for the next pass; plain HTTP attempts are slow because a
host that refuses a connection costs the full timeout.

One thing worth passing to a program later, if the user wants it: a scope entry
that does not resolve is stale scope. It is not a finding and nothing here treats
it as one.

### 2026-12-20 - open redirect: the first 30 hosts

The corpus holds 30 hosts whose names look like a place a redirect would live
(`login`, `auth`, `sso`, `account`, `oauth`, `redirect`). Each was asked once per
parameter - `url`, `next`, `redirect`, `redirect_uri`, `return`, `continue` - to
send a link to `arsenal-redirect-probe.example`.

- 25 clean: no destination parameter produced a redirect off the site.
- 5 unproven: the request did not complete.
- 0 findings.

Nothing was followed: the check reads the status and the `Location` header, and
stops. The probe host is never contacted.

### 2026-12-20 - open redirect on the scoped paths, not the roots

A redirect parameter lives on a path, not on a homepage, so the pass was widened
to every in-scope asset that is a URL with a path: 25 of them, six parameters
each.

- 19 clean, 6 unproven (the request did not complete: three Epic Games service
  endpoints, three Early Warning SOAP endpoints).
- 0 findings.

Some of those entries point at third-party platforms (`apps.apple.com`,
`play.google.com`, `github.com/cloudflare`) - they are in the programs' scope as
assets, and asking them to redirect costs them nothing, but a redirect there would
be the platform's behaviour rather than the program's.

### 2026-12-20 - paused on the user's decision

The user stopped the autonomous loop. Nothing was deleted, nothing rewritten, no
result removed. What stands, exactly as it was produced:

- the takeover pass over 667 hosts in 60 programs, 0 candidates;
- 2,001 response-check records over the same 667 hosts: 0 findings, 9 CORS
  informational, 2 candidates (`https://tequila.kiwi.com/`,
  `https://one.airbnb.com/`) - recorded as candidates and never as confirmed
  findings, because a reflected origin with credentials does not by itself prove
  that sensitive data is exposed;
- the unproven classification: 81 dead names, 35 hosts with no HTTPS service;
- the open-redirect pass: 30 redirect-shaped hosts and 25 scoped paths, 0
  findings;
- the stopped-program register in `docs/ENTRY.md` with each gate named, now
  carrying the new `BLOCKED_BY_REGISTRATION` rule and `fetlife` removed;
- the false-positive rules in `docs/VERIFICATION.md` and every changelog entry
  with its commit.

What stopped: the 30-minute loop, every live request, every account flow, and any
use of a browser profile. The loop resumes only when he says so, and then on
authorized targets with stated request caps and a stated rate.

### 2026-12-20 - resumed, two candidates worked, both closed by registration

Resumed on the user's instruction with his rules: accounts only under the research
identity, no phone, identity document, SSN or invented company name, no captcha,
browser only in a profile guidance reports as not signed in.

Run parameters, stated before it started: one browser session on `config-h`
(guidance: not signed in to Google, checked at 07:57 local), single host at a
time, well under Kiwi.com's stated 2 requests per second per hostname, no
scripted requests at all - page loads through the browser only.

- `tequila.kiwi.com`: the only entry is a magic-link login. Submitted
  `nsmso@wearehackerone.com`, the address Kiwi.com's policy itself names, and the
  page answered "Unable to authenticate. Please verify your email and try again."
  Tequila is the affiliate portal and accounts are provisioned by Kiwi, so there
  is no self-service registration. `BLOCKED_BY_REGISTRATION`.
- `one.airbnb.com`: redirected to Google SSO with `hd=airbnb.com`, an Airbnb
  Workspace domain restriction - a staff application. Left without touching the
  prompt. `BLOCKED_BY_REGISTRATION`.

Neither candidate was promoted, and nothing was submitted anywhere. The two CORS
records stay `candidate` in the response-check output.

### 2026-12-20 - the contract and the counters, run over last night's results

`engine/acceptance.py` was run over the records from the night's passes, read from
their own output files rather than retyped:

- 9 records: 7 `false_positive`, 2 `candidate`, 0 `validated`, 0 `accepted`.
- Acceptance Rate: **n/a** - there is no validated record to divide by, and the
  module reports that as n/a rather than as zero.

The seven false positives are the ones the live answers overturned: four `/.env`
matches that were single-page app shells, `community.ui.com`'s `/.svn/entries`
that was its own markup, `x.com`'s body that varies by itself, and `t.co`'s
reflected origin on a public page. The two undecided are `tequila.kiwi.com` and
`one.airbnb.com`, both closed by registration rather than by testing.

That is the honest shape of the night: a real zero, with the rejections kept
visible instead of being folded into a denominator.

### 2026-12-20 - the governance model, and the counters over tonight's tests

`engine/test_governance.py` holds the ten-field contract and the eight-state
lifecycle. Run over the tests that actually exist from tonight:

- 5 tests: `kiwicom` and `airbnb` at `ACCESS_DOCUMENTED` (both closed by
  registration), `creditkarma` at `REGISTERED` (a door, contract not yet written),
  and `agoda` and `lyst` at `TESTED` (sessions proven, results recorded, no finding
  accepted).
- 0 accepted, 0 rejected, 0 inconclusive, 5 still open. Acceptance rate: n/a.

Nothing was moved to `VALIDATED` to make the number look better. A test reaches
`VALIDATED` only through a full evidence chain and the Evidence-First Finding
Contract, and none of tonight's five has both yet.

### 2026-12-20 - the Credit Karma contract, written and not started

`data/tests/creditkarma.json` carries all ten fields and passes
`contract_missing` with nothing missing. It is deliberately at
`TEST_CONTRACT_READY`, not `AUTHORIZED`, so nothing runs until the contract has
been read and approved: `can_start` answers "the test is not AUTHORIZED".

The contract's substance, in its own fields: the objective is the isolation
question the program names as a focus ("Horizontal privilege escalation"); the
positive control is the harness where B is handed A's object by construction and
must report a divergence; the negative control is the harness case that must stay
clean *and* the live check that A's object read anonymously carries no marker; the
stop condition is the first 403 on A's own object, any captcha, any 429, any
third party's data, or 30 requests at no more than one per second; acceptance needs
the three stored responses with hashes, a marker only A could set, B's session
provably B's, no third party's data touched, and one report.

Limits recorded in the file: no account created, no SSN or personal detail, no
third-party data, two accounts treated as two accounts and not as an authorisation
to cross the isolation between them.

### 2026-12-20 - Credit Karma: the policy question, answered honestly

Before any request, the policy was read for one question: does it explicitly permit
testing account isolation with the two accounts it provides?

What it says, quoted: the program hands a researcher two sets of credentials
through the claim-credentials feature; test accounts carry the full consumer
feature set; a researcher may "only interact with accounts you own or with explicit
permission of the account holder"; and the program's focus is "Auth, Session,
Horizontal privilege escalation and Critically Sensitive data exposure", which it
calls Critical findings.

So the class is explicit and the means are explicit, and no sentence joins them:
nothing says the two provided accounts may be pointed at each other. That is one
inference, and it is the user's to make, not the run's. The state stays
`TEST_CONTRACT_READY`; `can_start` still answers "the test is not AUTHORIZED".

A second blocker stands in front of it anyway: the two accounts have not been
claimed, and claiming them is a web action on hackerone.com, where every profile is
`SESSION_UNKNOWN` and automation is therefore forbidden.

Two of the user's conditions are recorded in the contract: a passing harness proves
the check fires, not that the live test is sound, so both controls must pass and
both accounts' validity must be documented first; and a 403 or 404 is evidence
about the case tested, not a general statement that the system is sound.

### 2026-12-20 - five more contracts written, none started

`data/tests/` now holds six contracts, each with all ten fields and none of them
AUTHORIZED: `creditkarma` at POLICY_VERIFIED with the owner's recorded decision,
and `omise`, `urbancompany`, `cloudflare`, `superhuman`, `ui` at
TEST_CONTRACT_READY.

Each names where its access comes from: omise's anonymous test mode ("You can
create test account without email (anonymous mode)"); urbancompany's own shared
account (phone +91 1029384756, OTP 1234) with the `X-Hackerone` header and its
10-requests-per-second ceiling, which I set to 1; cloudflare's free account with a
`@wearehackerone.com` address; superhuman's `hackeronetest_<h1username>` address;
ui's account at account.ui.com with Early Access enrolment.

Two limits are written into the contracts rather than left to judgement:

- `urbancompany` publishes one shared account, so the isolation question cannot be
  tested there without a second account, which would need a phone. The contract
  records that class as blocked and keeps only the authenticated-versus-anonymous
  question, which is what one account can answer.
- `ui` stays on cloud account and site objects; the policy puts local-network
  devices out of scope and the contract does not go near them.

### 2026-12-20 - the batch approved, five contracts AUTHORIZED

The user approved the batch in the ranked order, cited as
`chatevent-01MA93NFEN0000000000000000`. Each of `omise`, `cloudflare`,
`superhuman`, `ui` and `urbancompany` was moved POLICY_VERIFIED -> OWNER_APPROVAL
-> AUTHORIZED through `engine.test_governance.advance`, not by editing the state
field: the code refused nothing because every condition was met, which is the
point of doing it that way.

`creditkarma` keeps its approval but stays POLICY_VERIFIED: the batch covers the
five, and execution there waits on the credential claim, which is the user's to
make.

Execution order: omise, cloudflare, superhuman, ui, urbancompany. Per test, both
controls pass before the first live request; the stop conditions hold exactly as
written; three request/response pairs stored with hashes; the marker is one only
the owner could set.

### 2026-12-20 - execution started: two doors closed, one awaiting, two not reached

Controls first: `tests/test_authorization.py` and `tests/test_marked_data.py`, 11
tests, all passing before any live request.

- **omise** - closed by the provider. `dashboard.omise.co/v2/signup` answers
  "Under maintenance - Sign-up is temporarily unavailable due to maintenance. Try
  again later." No account, no request. Not a gate of ours and not a finding.
- **cloudflare** - closed by identity, not by the program. The only profile the
  stop was lifted for is signed in to `cloudflare.com` (guidance: signed in,
  checked 35h ago), so creating research-identity accounts there would mean
  operating his session. Recorded as `identity_in_authorised_profile`; it needs a
  profile with no Cloudflare session, or his decision to sign that session out.
- **superhuman** - awaiting delivery. The magic link was requested for
  `hackeronetest_nsmso@wearehackerone.com` at 08:58 and nothing had reached either
  connected Gmail inbox four minutes later. No account exists yet.
- **ui**, **urbancompany** - not reached in this run.

No live request was made against any target, so there is no three-answer table and
no claim word for any of the five. Nothing was worked around: no second profile was
used, no session was touched, no signup was retried past a wall.

### 2026-12-20 - clearing the three blockers: one cleared, two stand

**cloudflare - no clean profile exists to run it on.** The browser layer offers four
fixed configs and no action that creates a new one. Guidance reports config-h signed
in to `cloudflare.com`; config-b and config-c carry no signed-in record for
`cloudflare.com`, `accounts.google.com` or `hackerone.com`, so neither can be
confirmed clean; config-r is a partner route and may not be used here. The test was
not run rather than run on a profile carrying his identity.

**superhuman - the API cannot answer the alias question.** `/v1/hackers/me` returns
username `nsmso`, reputation 95, `signal: None`, rank 335195, and no alias or
forwarding field at all. So the alias configuration and its forwarding target are
not readable from here. The magic link requested at 08:58 had not arrived in either
connected inbox by 09:03, checked with `in:anywhere`. That is a delivery delay or an
alias that does not forward; the evidence available does not distinguish them.

**omise** - unchanged, still "Under maintenance"; a single retry belongs to the next
pass, not a loop.

**ui, urbancompany** - blocked on the same missing clean profile as cloudflare.

### 2026-12-20 - the four doors run on the profile in use: none opened

Controls first again (11 tests). Then, in the approved order, on the profile already
in use, with no new configuration and no request to any target:

- **omise** - still "Under maintenance - Sign-up is temporarily unavailable" at
  09:06. One retry, as instructed, and no loop.
- **superhuman** - no Coda or Superhuman message in either connected inbox at 09:06
  (`in:anywhere`). The link was requested at 08:58. Delivery, not the program.
- **ui** - `account.ui.com/register` asks username, email, password, confirm and the
  ToS box, and the form is guarded by reCAPTCHA. A captcha is a stop: no attempt was
  made and the door is recorded as blocked by captcha.
- **urbancompany** - `www.urbancompany.com/login` answers the site's own 404, and the
  shared account its policy publishes is an app surface. There is no web login to
  authenticate through.

No three-answer table exists for any of the four because no live request was made:
every one of them stopped before the first request, at a maintenance page, an
undelivered email, a captcha, or a missing web surface. Cloudflare stayed stopped as
instructed - the profile carries his Cloudflare session.

### 2026-12-20 - four door states recorded, and the first source scan

The four doors now carry the owner's decisions as states, not as pending questions:

| door | state | what it means |
| --- | --- | --- |
| superhuman | `BLOCKED_EMAIL_ALIAS_UNAVAILABLE` | no alternative address, no magic-link workaround; reopens only when he has confirmed the alias is configured on his HackerOne account |
| cloudflare | `BLOCKED_PERSONAL_SESSION` | the personal session is separated from the test profile; his account is not used for automated testing and no substitute session is created without an authorised means |
| creditkarma | `WAITING_FOR_POLICY_VERIFICATION` | the accounts are not claimed and the test is not run; the policy names horizontal privilege escalation as a Critical class and provides two accounts with the full consumer feature set, and says to interact only with accounts you own, but contains no sentence permitting the two provided accounts to be pointed at each other - so the earlier conditional approval does not cover it |
| gitlab | three stages | (1) scan and pattern analysis, leads with route evidence; (2) prove the problem exists in the code the policy covers; (3) demonstrate an acceptable security impact. Stage one cannot borrow credibility from stage three. |

**First scan, `gitlab-org/gitlab` at `c7e35d2c1492cab3c925e55cfae5e295f6193fc2`
(2026-12-20 06:57:30 UTC), 983 controller files, 1918 actions.** One lead.

The first run of the check returned **zero** leads, and that zero was the marker's
blindness rather than a clean tree: the marker knew `params[:id]`, while this codebase
writes `params.permit(:id)[:id]` and `permitted_params[:id]`. A grep found 85
`params[:id]` occurrences in the same tree that the marker could not see, and the
permitted forms besides. The marker now covers `params[...]`, `params.permit(...)[...]`,
`permitted_params[...]`, `params.fetch(...)` and the `||=` assignment form, and a
sensitivity test asserts it fires on each - a marker that cannot fire on the real
idiom produces a silence that means nothing.

The one lead: `app/controllers/admin/topics/avatars_controller.rb`, action `destroy`,
`@topic = Projects::Topic.find(params.permit(:topic_id)[:topic_id])`.

- **Route:** yes - `config/routes/instance_admin.rb:92`,
  `resource :avatar, controller: 'topics/avatars', only: [:destroy]`, nested inside the
  instance-admin namespace.
- **Authorization:** present, in the parent controller. `Admin::ApplicationController`
  includes `EnforcesAdminAuthentication` and `EnforcesStepUpAuthentication`. The action
  is admin-only, so a second account without admin cannot reach it.
- **Verdict:** not a finding. It is the recorded blind spot demonstrating itself: a
  static check cannot see authorization that lives in a parent controller's includes,
  which is exactly why the class library calls every record a lead by construction.

So stage one's honest output is: 983 files, 1918 actions, 1 lead, 1 route, 1 closed by
the parent controller, 0 findings.

### 2026-12-20 - second source pattern: policy rules, 426 files, 30 leads

The first pattern read controllers, which is where this codebase keeps the call. The
second reads policies, which is where it keeps the decision. Marker: a `rule { ... }
.enable :read_*` whose rule body references no parent ability (`can?`), no membership
condition (`*_access`, `owner`, `admin`, `member`), no `can_<something>` predicate and
no `Ability.allowed?`.

- First run: **47 leads**, and the first ten were `can_read_awardable`,
  `own_todo & can_read_target` and similar - gates written as method names that the
  marker did not know. A marker that cannot recognise how a codebase spells its checks
  reports its own ignorance as findings.
- After teaching it `can_*` and `*_allowed`: **30 leads** across 426 policy files in
  `app/policies` and `ee/app/policies`.
- The 30 are dominated by public-by-design reads: `read_user` enabled on `~anonymous`,
  `read_event` on `visible_to_user`, `read_work_item_type` on `type_present`. Those are
  deliberate, and the marker cannot tell deliberate from accidental - which is exactly
  the recorded doubt at the top of the module.
- **0 leads carry a marker that would need a parent gate and lack one.** No finding,
  and no lead promoted to one.

Controls: four, in `tests/test_policy_review.py` - a subject property alone fires, a
parent ability is silent, a membership condition is silent, a public predicate alone
fires. Two more guard against lying: write abilities are out of scope for this pattern
(a different question with a different exploit), and the zero-request contract is
asserted rather than claimed.

### 2026-12-20 - third pattern: API authorization, 1517 GraphQL files, 10 leads

The first two patterns read controllers and policies. The third reads the API surface,
which is where an authorization gap would be both real and reachable with two accounts.

Marker: `GlobalID::Locator.locate(...)` or `GitlabSchema.object_from_id(...)` inside a
method with no authorization call anywhere in it (`authorize!`, `Ability.allowed?`,
`visible_to`, `authorized_find!`, `find_object`, `unauthorized!`, `can?`, `authorized?`).

- **Files scanned: 1517** under `app/graphql`.
- **Leads: 10.**
- **Sensitivity check first:** the marker was proven to fire on both spellings this
  codebase writes - `GlobalID::Locator.locate` and `GitlabSchema.object_from_id` - because
  it has been blind twice today, once to `params.permit(:id)[:id]` and once to
  `can_read_target`.
- **`lib/api` was not scanned:** the sparse fetch of that path failed with GitLab's own
  "currently unable to handle this request due to load", which is a stop condition, so
  the REST half of the pattern is unexamined and is recorded as such rather than assumed
  clean.

**First lead inspected and closed:** `app/graphql/resolvers/board_list_resolver.rb` -
`find_list` locates a `::List` by global id with no check, but `resolve` calls
`authorized_resource?(list)` on the result. The authorization is one layer up, which is
exactly the recorded blind spot demonstrating itself.

**One lead worth a closer look, not promoted:** `app/graphql/types/member_interface.rb`
`merge_request_interaction(id:)` locates a `::MergeRequest` by global id and builds
`::Users::MergeRequestInteraction` for `object.user` without an explicit read check on
that merge request. Whether that discloses anything depends on what
`MergeRequestInteraction` exposes and whether the field is reachable for a member of a
different project - which is a question for a live test with two accounts, not for a
static scan.

## Who a run belongs to

A run belongs to the caller that made it: `owner` is the key label and the
caller id the access layer resolves it to, written on every run. Every read of
the history is filtered by it - `GET /api/history`, `/api/history/target`,
`/api/history/run/<id>`, its export, and `POST /api/validate/run/<id>`, which
can rewrite a run's findings.

That is a change to a live API, and this is what it breaks:

- **A key used to read every caller's runs.** One key could list another
  caller's targets and export another caller's report, which made the report
  paywall unenforceable: the thing being sold was readable with any key. Now a
  key reads its own runs and nothing else, and another caller's run answers
  `404`, not `403`, because whether that run exists is itself that caller's
  information.
- **Runs kept before this change belong to nobody.** They have no owner, so no
  caller reads them; the admin view reads everything. `POST
  /api/admin/history/claim` with `{"label": "..."}` hands every unowned run to
  one caller, once, and says how many it moved. Without that call, the owner's
  own history from before this change is in the admin view only.
- **The owner's own keys keep working unchanged.** `nour-laptop`, `nour-phone`
  and `arsenal-own-hunt` authenticate exactly as before and read the runs they
  make from now on. Their older runs are the unowned ones above, and the claim
  is what brings them back into the panel.

The admin view is the only reader that sees across callers:
`GET /api/admin/history` lists every run with the label it belongs to, and
`GET /api/admin/history/run/<id>` reads one. Both need `ARSENAL_ADMIN_SECRET`,
the same secret the rest of the admin surface uses.

# Anti-patterns

> A configuration is not a vulnerability, and a count of matches is not a count of
> anything.

Every rule below came from a case that got it wrong first. The enforcement lives in
`engine/anti_patterns.py`, so a run cannot argue its way past it; the case is here
so nobody removes the rule without knowing what it cost.

## The cases

**The `.env` marker that any `=` satisfied.** The exposure check counted a body
containing `=` as a dotenv file. Four single-page apps answered `200` at `/.env`
with their app shell - `app.geneva-staging.com`, and `ads.`, `business.` and
`store.snapchat.com` - and all four came back "exposed". They were not. The marker
is now a line starting `KEY=` with no markup in the body.

**The `.svn` marker that page markup satisfied.** Same mistake, different file:
`community.ui.com` answered `200` at `/.svn/entries` with its community page, and
the string `svn` matched the page's own HTML. The check now refuses any body that
looks like markup before a marker counts.

**`x.com` varying on its own.** The CORS check read a reflected `Origin` and a body
that differed from the request without one, and called it a finding. X's page
varies between two identical requests, so the difference proved nothing. The check
now makes two requests with no `Origin` at all; if those differ, the page varies by
itself and the record is `informational`.

**The reflected `Origin` with nothing behind it.** `tequila.kiwi.com` and
`one.airbnb.com` reflect any origin with `Access-Control-Allow-Credentials: true`
and serve a body byte-identical to the same request without an origin. A
configuration, worth recording, exposing nothing at that URL. Both are `candidate`
records and neither is a finding.

**The industrial version: 24,037 records, zero verified vulnerabilities.** Hudson
Rock's Cavalier reported 24,037 "compromised records" for `moe.gov.eg` and
presented the number as a risk score. Records of a credential appearing in an
infostealer log are not vulnerabilities in the site that received the login: they
are evidence that someone's machine was infected. Nothing about the count says a
single host is exploitable, and nothing in it was verified. This is the same
mistake as the four above, at scale: a number that counts matches, dressed as a
count of findings.

**The open redirect that contained its own payload.** `help.sketchfab.com` answered
`302` to `https://help.sketchfab.com/en/?return_to=//example.org/` - the same host,
with the payload carried along in the query - and three redirect tools called it a
finding, because the payload appeared in the `Location`. A browser sent there goes
nowhere. All three now read the destination host: a finding needs another host, and
that host has to be the one the payload asked for. One of them had been counting a
payload in the *body* as a redirect, which no page can be.

**The reflected string that was not a script.** The reflected-XSS check found its own
payload in the body and called it a reflection. The payload that survived was
`%3Cscript%3Ealert(1)%3C%2Fscript%3E`, which the tool sends double-encoded, so the
server received literal percent signs and echoed them unchanged; a `javascript:` URL
echoed as text was the same shape. A payload sent encoded that comes back encoded, a
`javascript:` URL outside an attribute, and a tag that came back encoded are inert now.
This one was the benchmark's only false positive, and the twin that caught it was
built to be clean.

Both cases share a shape worth naming: **a tool matched its own input as a substring
instead of reading what the answer did with it.** When a third appears, treat it as
the class and sweep the matchers rather than fixing one tool at a time.

## The rules

Each is stated so the code can hold a run to it, and each is implemented in
`engine/anti_patterns.py`.

**1. A hard scope gate.** A target enters a queue only from a program's
`structured_scopes` where the policy permits automation. A URL from any external
dataset - infostealer logs, paste dumps, leak lists - never enters a queue
automatically; it can only become a lead a human approves.
`admit_target(target, provenance=..., in_scope=..., automation_permitted=...)`
returns `queued`, `lead_only`, `out_of_scope` or `blocked_by_policy`, and
`provenance` must be `structured_scope`. It refuses on provenance before it looks
at scope, because a host that appears in a leak is not made in-scope by the
coincidence.

**2. Signals and findings are different objects.** A signal source can produce a
lead and can never produce a finding. `classify()` returns `finding`,
`informational` or `signal`, and a record whose impact is claimed but whose control
has not fired is a `signal`.

**3. Every finding carries an impact statement and the control that proves it.**
If the impact is "nothing", the record is `informational`. Enforced in the report
gate, not by discipline: `validate_finding()` returns `reported_as` = `finding`,
`lead` or `informational`, and only a stated impact plus a control that fired plus
fresh evidence comes back as a finding.

**4. Every counter counts proven items, never matches.** `count_proven()` counts an
item only when it says so itself (`proven is True`, or a verdict of `finding`).
`summarise()` reports `matched` next to `proven` and says in words that the matched
count is not a finding count. A number that counts matches is the anti-pattern
itself.

**5. Evidence decays.** Every observation carries its timestamp, a report shows its
age, and stale evidence cannot hold a finding open. `evidence_age()` reports the
age, `can_hold_open()` returns `stale` past the limit (72 hours by default), and
`validate_finding()` drops a stale record back to `lead`.

## The operational rule

**No credential from any leaked or infostealer dataset is ever touched, tested,
stored or used, whatever the scope says.** A leaked password is someone's
compromise, not a testing credential: using it means logging into an account that
is not ours, with a real person's data behind it. The scope gate does not launder
it, and a program's scope never asks us to.

## 8. A page that never renders is a stuck tab, not a wall

`account.ui.com/register` rendered a blank white screen, and `navigate` timed out with
"tab 1 is busy running the page's own JavaScript (it did not answer on a fresh
connection either)". Read as a wall, that would have closed a door that was open: a
new tab on the same config rendered the full form immediately, and the only thing
wrong was the tab.

- A blank, white or empty page is a symptom with three possible causes: a stuck tab, a
  single-page app that failed to boot, and a block page that has not finished
  resolving. Only the third is a wall.
- Before concluding a block: read the page again after a few seconds, then open a new
  tab and read it there. The tab is the cheapest thing to replace.
- A wall announces itself in words - "Access Denied", "You have been blocked", "Too
  many requests" - or in a captcha that will not clear. Silence is not a verdict.
- The cost of getting this wrong is a door recorded as blocked when it was merely
  stuck, which is a false negative in the register and hides a test that could have
  run.

## 9. A test that cannot pass is not evidence that the thing is broken

A message sent from his own mailbox to his own `@wearehackerone.com` alias on
19 December never arrived, and a search for `wearehackerone` in his inbox returned
nothing. On that evidence the alias was recorded as not configured, and three doors
were closed or narrowed on the strength of it.

On 20 December a Hyatt enrolment confirmation from `mail-forwarder@wearehackerone.com`
to `nsmso@wearehackerone.com` arrived in the registered inbox about thirty seconds
after the form was submitted. **The alias was configured the whole time.** A message
from his own mailbox to his own alias is exactly the case a forwarder drops, so the
test that "failed" could never have passed.

- Before recording a negative, ask what the test would have looked like if the thing
  worked. If that shape is impossible - a self-addressed mail, a check run on the
  wrong profile, a control built from the same assumption as the code - the negative
  is unproven, not established.
- The cheapest real test is the one an outside party performs for you: a third-party
  verification mail, a fresh account, a request from a different session.
- The cost of this error was concrete: an address strategy was changed for every
  door, a plus-address fallback was adopted, and Cloudflare was narrowed on a
  conclusion that was wrong.

## 10. An authorization test needs an object that carries a marker, and the markable objects cost money or are policy-gated

This is the wall the doors actually hit, and it explains a day of work better than any
door count.

An isolation test asks one question: can account B read an object that account A owns
and marked? That question needs three things - two accounts, an object, and a marker
inside the object. Registration failures kill the first. What killed the rest is the
third:

- **Hyatt** gave two accounts in ten minutes, per its own written convention, and then
  had nothing to mark: the only marker-bearing objects are reservations, and a
  reservation needs a payment card.
- **Cloudflare** cannot give two accounts at all, because one base address yields one
  account.
- **Credit Karma** hands over the object ready-made - two test accounts with the full
  consumer feature set - and is gated only by a sentence in its policy that does not
  exist.
- **omise** would be ideal: test mode gives charges and customers, no card, no phone,
  no email. It has been under maintenance on every attempt.

The rule that follows: **do not open another self-signup door hoping to find a
markable object.** Three doors ended the same way. Choose doors by whether an object
comes with the access, not by whether the front page looks approachable.

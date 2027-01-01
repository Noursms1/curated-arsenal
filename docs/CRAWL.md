# The authenticated crawl: one account's session, one origin, and what the walk may not do

Almost every finding worth reporting sits behind a login, and every point probe this app
already has answers about one URL as an anonymous visitor. A crawl is the walk behind that
login: it starts at one page on the session's own origin, follows the links that page
carries, and stops at a bound somebody stated.

That is also the most dangerous thing this app can do, so the rules come first and the
walk second. This document states them as obligations. Each one names the code that
enforces it and the reason a reader can look for in the output. The reason codes below are
the strings `engine/crawl.py` emits; they are the contract, not a summary of it.

**Scope.** `engine/crawl.plan` decides and sends nothing: the caller hands in the session,
the one `engine.policy_read.PolicyRead` it already holds and the asset list the scope
lookup returned, so the crawl cannot cost a second policy read and cannot disagree with the
gate that let a step through. `engine/crawl.run` makes the requests. No route in `app.py`
calls either yet, and nothing schedules a crawl.

## 1. The session: one account's own, one program, referenced and never carried

The session is the user's own account for one program, captured once and stored sealed by
`engine/sessions.py`. The crawl refers to it by its label; it never holds it.

**C1.** A crawl carries a session. Without one the plan is `not_ready` with `no_session`,
and it does not quietly become an anonymous walk: an anonymous walk is a different plan
with different rules, and this app already has point probes for that.

**C2.** The session must be verified, and the proof says how far it got. Cookies coming back
is not proof, so a session whose `verified.authenticated` is not `true` is refused by name:
`session_unverified`. The proof the crawl records is that block - the URL that was fetched
twice, the status with the material, the status without it, the marker's result and the level
it reached: `identity` when a marker the page carries for this account matched, and
`authenticated_only` when there is no marker and the page only refused an anonymous visitor.
The two are not the same claim. The first is about which account is behind the session; the
second is about being signed in at all, and a reader who needs the first has to look at the
level rather than at `authenticated: true`. A marker that is supplied and does not match, or
that the page also shows to an anonymous request, is `unverified_session`. The marker's own
value is never printed.

**C3.** The session must be the user's own account. `session_not_owned` is a refusal, and
there is no reading of the payload that makes somebody else's account this app's to walk.

**C4.** A session belongs to one program and one host, and the walk it authorises is one
origin: the seed's scheme, host and effective port. A seed on another host is
`seed_off_host` and names both hosts. The program and host are checked again by
`engine.sessions.check_use` before the first request, so a session swapped in after the
plan was made cannot walk: `session_does_not_match_plan`.

**C5.** Where the session lives is a reference, not a value. The plan carries
`sessions.metadata_of`: the label, the program, the host, whether the account is the user's,
the proof block with its level, the owner, and the time the session was stored, named
`sealed_at`. Two things are said about that time rather than implied: it is when the session
was sealed and not when the account was captured, and the capture time is not recorded
anywhere this plan can read - so `age.known` is false and the age of the session is unknown.
The owner is required: a session that names nobody is `session_unattributed` and is not
walked, because an unclaimed session does not get walked on somebody's account. The material
itself - cookies and headers - stays in the sealed store, is opened by the caller, and is
handed to `run` separately so that a plan, a record, a log line or a report can be printed
without it. There is no field in the plan or the record that holds a cookie, a header or a
token.

**C6.** An expired session is a named state and a stop. A 401 from any page stops the walk
with `session_expired`, and the crawl does not sign in again: v1 has no re-login, and a
crawl that re-authenticated itself would be using a credential the user did not hand it for
that purpose. A redirect whose target path is a sign-in page stops the walk with
`redirect_to_sign_in` for the same reason: following it lands on a page that answers 200 to
everybody.

## 2. The policy gate, before the first request

A crawl is automated testing and it is authenticated testing. Both gates are asked before a
request is sent, and each refusal carries the sentence it stood on.

**C7.** No policy text is no permission. `policy_not_held` is a silence, and the plan does
not run.

**C8.** The reading must be current. The crawl stands on the same freshness states a step
stops on, read through `engine.policy_read.PolicyRead.profile_freshness`:

| state | reason | what it claims |
| --- | --- | --- |
| `changed` | `policy_changed` | the sentence the profile quoted is gone from the policy read now |
| `expired` | `policy_stale` | the reading is too old to stand on and the policy was not re-read |
| anything else not fresh | `policy_undated` | the reading carries no date it was read |

A live read answers `fresh`, `reread` or `current_by_construction`; the other states are
refused by name rather than assumed to be fine, so a change in the freshness module cannot
silently widen what a crawl stands on.

**C9.** A program nobody profiled is not crawled: `no_profile`. A crawl is a decision about
a program's rules, so it stands on a person's reading of the policy and not on a keyword
match.

**C10.** Automation must be stated and allowed. A policy that forbids it is
`program_prohibits`, with the quoted sentence. A policy that does not state it is
`automation_not_stated`: silence is not permission.

**C11.** Authenticated testing must be allowed too. `authenticated_prohibited` is a
refusal, checked through `engine.sessions.check_use`, because a crawl is the one thing here
that acts as the user's account.

## 3. The scope, on every request and every redirect

**C12.** No asset list is not an empty asset list. `scope_unknown` says no scope was read;
`seed_out_of_scope` says the scope was read and the seed is not in it. Only the second is
evidence about the program.

**C13.** Every URL is checked before it is fetched, not only the seed: the normalized origin
of the seed - scheme, host and effective port - the asset list, and whether the path changes
state. A link to another host is recorded as `off_host` and never fetched, and a link on the
same host under another scheme or another port is outside the origin and is never fetched
either. A link outside the asset list is `out_of_scope`. A redirect is not followed first and
judged afterwards: its target is checked with the same rules before it is followed, and a
redirect off the origin is recorded with `followed: false` and `reason: off_host`. An asset
entry that names a path, a query or a fragment is refused by name with
`scope_path_unsupported`, because a crawl authorises an origin and not a path.

**C14.** What the walk discovers is evidence, not permission. Hosts seen in links and
redirects are collected under `discovered`, with `authorised: false`, and they are never
fetched. A discovered host does not widen the scope of the crawl that found it, and it is
not fed to a schedule or a cadence until it has been intersected with the program's
registered scope by a person.

**C15.** Nothing is guessed. The seed is given; every other URL comes from a link or a
redirect on a page already fetched. A crawl that invented `/admin` would be a scanner
wearing a crawler's name, and the test that says so asserts that the set of requests equals
the set of pages the fixture linked.

## 4. The walk is read-only

**C16.** The method set is closed to `GET` and `HEAD`. A caller that passes another verb
gets `method_not_allowed`; the verb is not a way to widen a crawl into a scan.

**C17.** No form is submitted. A form's action is recorded, and the form itself is never
posted.

**C18.** A path that changes state is skipped and named, not followed: `state_changing_path`
with the word that named it - logout, reset, password, delete, revoke, purchase, checkout
and the rest of `STATE_CHANGING_WORDS`. This is a reading of the URL, and the document says
so: it is a reason to skip, never a claim that a URL would have been safe.

**C19.** No sign-in, no second credential, no challenge answered. The crawl carries the one
session it was given. A redirect to a challenge path stops the walk with
`challenge_required`, and no MFA prompt, CAPTCHA or credential form is ever submitted.

**C20.** A rate limit stops the walk: `rate_limited`, with the `Retry-After` the program
sent. It is not retried here, because a retry is this app deciding to send again after the
program said stop.

**C21.** A page that cannot be reached is a stop, not a page: `fetch_failed`. A 403 is a
response and not a stop, because a page the account may not open is evidence about the
account's permissions.

## 5. Bounds and pace

**C22.** The bounds are stated by the caller and never defaulted: `max_requests` and
`max_depth`, or `bounds_not_stated`. A number this app picked would be this app's appetite
sent under the program's name, which is the failure `engine.estate` already refuses for a
single run.

**C23.** The ceilings refuse rather than clamp. More than `MAX_REQUESTS_CEILING` requests
or `MAX_DEPTH_CEILING` levels of depth is `bounds_over_ceiling`, so a typed extra zero
cannot become thousands of requests under a program's name.

**C24.** The pace is the policy's, not this app's. `engine.estate.rate_for` gives the one
number a run already paces itself by, the crawl waits that interval between requests and
never before the first, and a profile that states no rate is `rate_not_stated`.

**C25.** A walk that was cut says so, and what it reached is not called coverage.
`coverage.frontier_exhausted` is true only when the discovered frontier ran out with no stop
and no cap. Beside it the same block carries `statuses`, a count of every status the walk
met; `stop`, the reason it stopped or null; `caps_touched`, which of `max_requests` and
`max_depth` actually cut it; and `capped` and `not_fetched_total` for what the budget left
behind. The name is the point: a walk whose pages all answered 403 ends with
`frontier_exhausted` true and its statuses say 403, so the record cannot be read as covering
the area behind the login. `outcome` is `stopped` or `walked` with the stop's reason, URL and
status.

## 6. What a record keeps, and for how long

**C26.** A page is kept as a URL, a status, a content type, a byte count, a SHA-256 digest,
a title, a count of links and the forms' actions. The body is never kept: a body is where a
page echoes the cookie it was sent, and a digest answers "the same bytes as last time"
without holding them. A recorded URL is kept without its fragment, which is never sent to a
server and so distinguishes nothing.

**C27.** Secrets are scrubbed and then the scrub is proved. Every record goes through
`engine.sessions.scrub_document` with the session's own secret list, and is then searched
for those secrets; a record that still holds one is refused with `material_in_record`
rather than returned. A crawl that leaks the login it carried has cost more than it found.

**C28.** Personal data is filtered by shape: an email address and a run of seven digits or
more are replaced with `[redacted]` in a recorded URL, title or redirect target. A name in
prose survives this, and the document says so rather than claiming the record is free of
personal data.

**C29.** The retention period is declared with every record and every plan:
`RETENTION_DAYS = 30`, carried as `retention: {days: 30, declared_at, note}`. The
declaration travels with the record; the deletion belongs to whoever holds the store, and
this module does not run a timer it does not have.

**C30.** A recorded URL carries no secret-shaped value. Every URL the record keeps - the
requested URL, a redirect target, a form action, a skipped link - goes through the same
redaction: the fragment is dropped; a parameter whose name is a credential (`token`,
`access_token`, `refresh_token`, `id_token`, `api_key`, `apikey`, `key`, `secret`,
`client_secret`, `sig`, `signature`, `session`, `sessionid`, `auth`, `authorization`,
`password`, `passwd`, `code`, `state`, `otp`, `jwt`, or any name containing `token`,
`secret`, `password` or `signature`) has its value replaced; and a value shaped like a JWT is
replaced whatever its name. The request itself goes out with the URL as it was found: what is
redacted is the record, not the walk. Two URLs are told apart by a hash of the normalized URL
rather than by their text, so the comparison does not keep the value either. A seed that
redaction would rewrite is refused by name with `seed_not_recordable`, because the plan is a
record and the walk asks for the seed the plan carries.

## 7. What this does not do

- It does not reach a program. The proof is a local app on loopback
  (`tests/crawl_fixtures.py`), and no session has been opened against a real program.
- It does not sign in, refresh a session or answer a challenge.
- It does not submit a form, follow a state-changing path, or send any method but `GET` and
  `HEAD`.
- It does not decide the bounds. It refuses a crawl without them.
- It does not wire the walk into `app.py`, the run history, the cadence or a schedule: a
  crawl record is not a run record, and a crawl does not feed a scheduled pass.
- It does not delete anything on a timer. It declares the retention period.
- It does not judge what it found. A page is a page: the walk records it, and a finding is
  a separate decision this module does not make.

## 8. What the code cannot enforce, said plainly

- **A person can point the seed anywhere the scope covers.** The scope check is the limit,
  not an understanding of which page is worth walking.
- **A GET that changes state under a name not in `STATE_CHANGING_WORDS` is fetched.** The
  list is a reading of URLs, and a program's own naming can walk around it.
- **A page's meaning is not read.** A 200 that says "your session has expired" inside the
  body is a page, not a stop; only the status and the redirect target are read.
- **A name in prose is not redacted.** The personal-data filter works on shapes, not on
  names.
- **Retention is declared, not executed.** Nothing in this module deletes a record, and a
  store that ignores the declaration is a store problem this module cannot see. That is
  acceptable only while nothing stores a record: the first wiring of a crawl record to a
  store is forbidden until the thirty-day deletion is implemented and tested in the same
  slice that wires it.
- **A credential under a name that says nothing is recorded.** The redaction reads parameter
  names and the shape of a JWT; `?q=abc123` is a value nobody can tell from a page number.
- **The fixture app is not a program.** The proof is that the rules hold when a request is
  sent; it is not evidence about any real target.

## 9. The five fixtures

`tests/crawl_fixtures.py` starts a local app on loopback with a second app that stands for a
host outside the scope. Each fixture is one test in `tests/test_crawl.py`.

| fixture | what the app answers | what the crawl does |
| --- | --- | --- |
| a successful login | 200 with the account's cookie, 401 without it | walks the page and records it as `session_applied` |
| an expired session | 401 for the cookie it knows as expired | stops with `session_expired`, one request, no retry |
| an off-scope redirect | 302 to another host on loopback | records `followed: false` and `off_host`; the other app receives nothing |
| a rate limit | 429 with `Retry-After: 60` | stops with `rate_limited`, one request, no retry |
| a 403 | 403 | records a response, keeps walking, reports `complete` |

The second app's request count is asserted to be zero: the off-scope host is never asked.

# Changelog

One entry per change a user of this repository can see, in plain language, with
the commit that carries it. Internal refactors that change nothing observable are
not listed; a change to behaviour, a check, a contract or a document a reader
relies on is.

Dates are the day the work landed on `main`. Entries are newest first.


## Unreleased

### The trap layer: a register, a gate, a trace, and four behaviours that cannot be lost
`engine/trap.py`, `engine/trap_policy.py`, `engine/trap_trace.py`, `docs/TRAPS.md`,
`data/invariants.json`, `docs/INVARIANTS.md`, `tests/test_trap_policy.py`,
`tests/test_trap_trace.py`, `tests/test_trap_registry.py`.

A trap is the instrument that answers a question a scan cannot: did the path run, which
step ran it, and what happened after. This adds the three parts of that layer that belong
in Arsenal, and none of the part that does not. `engine/trap_policy.py` is the gate a
record passes before it is planted, and every refusal is a code: an environment that is
not a container, a testnet or an authorised scope; no hypothesis; no person's approval; no
expiry, kill switch, control run or cap; a canary that is not single use; a decoy that
declares no synthetic value or names a mainnet, a live rail or a real wallet; a dataset
that is not generated; and an active lure on a scope that is not ours. A passive marker
stays allowed there, because the rule is about lures and not about traps.

`engine/trap.py` keeps the register in the deployment's state store under its own key. A
trap is armed only through the gate, a single-use canary is burned by its first touch, a
trap past its date refuses a touch, and disarming - including the kill switch - is a
person's act with a reason and a name; an agent, an automated run or the system is refused
by name. A halt is the other act and not a disarm: it stops planting and stops accepting
touches at once, the system may pull it with nobody present, and it changes no trap's state
and no recorded event - it is one appended event carrying the actor and the reason. Lifting
a halt is a person's act. `engine/trap_trace.py` writes the trace as JSON lines under an envelope: order
from a monotonic host clock, every event chained to the one before it, values recorded as
HMAC fingerprints rather than themselves, and an event with no host clock marked
unanchored. `verify` names the first broken event and says whether it is a hash mismatch,
a sequence gap or a link that points nowhere. `outcome` refuses to carry a trace forward on
four grounds: a broken chain, no touch, an unattributed touch, or no recorded effect.

Five behaviours are registered in `data/invariants.json` and generated into
`docs/INVARIANTS.md`, each with a breaking control: a trap holds no real value, the trace
chain verifies, an unattributed touch never upgrades, a trap is refused outside the
allowed environments, and a halt stops acceptance without touching the record. They are `proven` and not `locked`, because promotion needs the merge
and a green run on the merge commit.

Nothing is planted by this change. There is no trap host in this repository, no canary
type, no decoy, no escalation path and no proof-pack link; `docs/TRAPS.md` names each one
and says what a trace in this build stops at. No new tool-start site, no network site and
no route: the three modules are pure, and the tests that carry the four behaviours use a
dictionary store and a temporary file.

### The secrets gate reads the tree with the engine, and names what it finds
`scripts/committed_secrets.py`, `cases/committed-secrets-baseline.json`,
`.github/workflows/ci.yml`, `engine/secrets.py`, `docs/SECRETS.md`,
`tests/test_committed_secrets_gate.py`, `docs/ENTRYPOINTS.md`, `config/network_sites.json`,
`docs/NETWORK-SITES.md`.

The CI job called "no committed secrets" ran one case-sensitive `grep` over five extensions, with a
pattern that stopped at a quotation mark: a quoted `api_key = "..."` in a `.py` passed it, and so
did a `ghp_...` in a `.sh` and a PEM header in a `.txt`. The job now runs
`scripts/committed_secrets.py`, which puts every tracked file through
`engine.secrets.scan_paths` - the detector the repository already had and had never pointed at
itself. On the five cases the grep let through, the module found every one, so the detector was
never the gap.

A hit is named in `cases/committed-secrets-baseline.json` by path, detector, shape, a 16-character
fingerprint of the value and the number of copies, not by line, and the baseline carries the reason
each one is allowed: measured on `main` at `edd18e8` over 1,309 tracked files (1,301 scanned, 8
binary and named), 134 hits - 51 the precision layer accepts, each with a written reason, and 83 it
refuses, each carrying its own, over 128 entries. The two counts stay apart, and the commit that
carries the gate adds three files and no hit. A hit that is not in the file fails the job, and so
does an entry that is gone or whose count changed, so the number is re-taken rather than carried. A
tracked `.env` or `.env.*` fails by name; only `.env.example` and `.env.sample` may be tracked.

`engine.secrets.fingerprint` is new, and `scan_text` and `scan_paths` take `fingerprints=False`, so
a caller that prints a hit is unchanged. The gate's break-glass test plants a secret in a temporary
tree and requires it to fail, and the fixtures for the five missed cases are assembled at run time,
so the test file holds no key-shaped literal of its own. The output carries the path, the line, the
shape and the redacted value; the raw value never reaches the log.

Two generated documents move with it, because two Python files were added: the entrypoint inventory
goes from 358 to 359 (`cli script` from 250 to 251) and the network-site inventory re-measures the
Python tree hash and its file count. Neither new file opens a network site, so the site rows are
unchanged.

### What the crawl keeps, and what its proof claims
`engine/crawl.py`, `engine/sessions.py`, `scripts/crawl.py`, `tests/test_crawl.py`,
`docs/CRAWL.md`.

Six things the crawl said more loosely than it enforced, each now named in the code and in
the contract.

**The proof has a level.** A page that answers 401 to an anonymous request and 200 with the
session proves the session is signed in; it does not prove which account is behind it. The
proof block carries `proof_level` now: `identity` when a marker the page carries for this
account matched, `authenticated_only` when there is no marker. A stored block that claims
`identity` without a marker is refused as `unverified_session`, and `scripts/crawl.py` prints
the two statuses and the level, never the marker's value.

**The owner is required, and the time is named for what it is.** A session that names no
owner is `session_unattributed` and is not walked: an unclaimed session does not get walked
on somebody's account. The stored time is carried as `sealed_at`, with `age.known` false and
the capture time recorded as unknown, instead of being read as a creation time it never was.

**A recorded URL carries no secret-shaped value.** The fragment is dropped; a parameter whose
name is a credential - `token`, `api_key`, `secret`, `sig`, `session`, `auth`, `password`,
`code`, `state`, `otp`, `jwt` and the rest, or any name containing `token`, `secret`,
`password` or `signature` - has its value replaced; and a value shaped like a JWT is replaced
whatever its name. The request itself goes out with the URL as it was found, and two URLs are
told apart by a hash of the normalized URL rather than by their text. A seed that redaction
would rewrite is refused as `seed_not_recordable`, because the plan is a record and the walk
asks for the seed the plan carries.

**Coverage says what it measures.** `coverage.complete` is `coverage.frontier_exhausted` now,
with no alias, and beside it the same block carries a count of every status the walk met, the
reason it stopped, and which of the two caps actually cut it. A walk whose pages all answered
403 shows 403 on its first line instead of reading as coverage of what is behind the login.

**The scope is an origin in the contract too.** `docs/CRAWL.md` said host in its title, in C4
and in C13 while the code checked the normalized origin; all three say origin, and C13
carries the redirect sentence and the refusal of an asset that names a path.

**Retention is a condition, not a note.** The contract says the first wiring of a crawl
record to a store is forbidden until the thirty-day deletion is implemented and tested in the
same slice that wires it.

### Two inventories from one syntax walk: the network sites, and the entrypoints
`scripts/tree_inventory.py`, `config/network_sites.json`, `docs/NETWORK-SITES.md`,
`docs/ENTRYPOINTS.md`, `tests/test_tree_inventory.py`.

`engine/net_guard.py` said a static check looked for new connection sites outside the modules
allowed to have them. The old guard sentence named a module-level check: scripts/net_sites.py,
with LISTED, KNOWN_UNGUARDED, and config/net_sites_decisions.json. That check existed; it
decided on modules, not sites, and never examined the 208 tool sites.
`scripts/tree_inventory.py` is that walk, as a syntax walk and not a text search, and it
produces two inventories whose denominators are kept apart and never added together.

**The network sites.** Every syntactic network API call in the tree, each with its role
(client, server bind, udp, probe), its destination class and its guard state as two
separate fields. A site is registered by file, function, call and the call's order inside
that function; a site that nobody registered fails the check, and a registered row that no
longer names a site is reported stale. The shared tool-child guard is one contract with
its condition written once, not a property repeated on every row, and each engine site
carries its own state because it sits outside that guard.

**The entrypoints.** A route decorator in `app.py` and a `__main__` guard, with the
deployment's start command and the modules the app starts by name as kinds on rows that
are already counted. The CI workflows and `tests/` are named exclusions, scheduled jobs are
zero by check rather than by assumption, and module-level execution with no `__main__`
guard is listed with its count so its absence is not written as a fact.

Both documents say what the walk cannot see: a call built at run time and an external
binary that opens its own connection are outside a syntax walk, so "zero dynamic" means
zero inside these patterns and not zero in the program.

### A schedule a program's own policy allows, and a comparison that refuses two different measurements
`engine/cadence.py`, `engine/history.py`, `scripts/cadence.py`, `docs/CADENCE.md`,
`tests/test_cadence.py`, `tests/test_run_identity.py`.

`engine/cadence` derives one program's cadence from the policy read the app already holds:
the rate is read from the program's own words with the reader `engine.estate` paces a
single run by, and the gap before the next pass is the pass's own paced window at that
number, so two passes never overlap. A policy that forbids automation is refused by name
with its sentence; a policy that states no rate produces no schedule, because there is no
default interval anywhere in the module; a reading that is stale, changed or undated
refuses the schedule, and a program nobody has profiled is not scheduled on a keyword
match. A wildcard asset makes the window a lower bound, and a lower bound does not fire.

`engine.history` now derives a run's identity - program, policy version, scope, tool
versions - and `history.compare` refuses to diff two runs that were not made on the same
measurement, naming every field that differs. A difference a person recorded with a reason
is carried rather than hidden, and a component nobody recorded marks the comparison
`identity_unknown` instead of passing as sameness. `history.diff` gained `changed`: a
finding present in both passes whose substance moved, with both sides and the field names.

`scripts/cadence.py` prints the answer over the policy texts this tree holds, with the
programs it cannot plan counted rather than dropped.

### An authenticated crawl: the walk behind one account's login, bounded and read-only
`engine/crawl.py`, `scripts/crawl.py`, `tests/test_crawl.py`, `tests/crawl_fixtures.py`,
`docs/CRAWL.md`, `skills/engine-answers/authenticated-crawl-what-may-a-session-carry.md`.

The gap was that every check is a point probe: a URL, an endpoint or a token, answered about
as an anonymous visitor. `engine/crawl.py` walks the pages behind one account's own session
on one host, and refuses to start unless the session is verified and the user's own, the
policy was read and is current, automation and authenticated testing are both allowed, the
seed is inside the program's asset list, the bounds were stated by the caller, and the
policy states a rate.

The walk sends `GET` or `HEAD` and nothing else, never submits a form, skips a path whose own
words say it changes state, and stops by name on a 401 (`session_expired`), a 429
(`rate_limited`), a redirect to a sign-in page (`redirect_to_sign_in`) or a challenge path -
none of them retried. Every URL and every redirect target is checked against the normalized
origin (scheme, host, and effective port) of the seed and the asset list, with each redirect
checked before it is followed, and a host seen in a link is recorded as discovered and never
walked.

The session is a reference, not a value: the plan and the record carry its label, its program,
its host and its proof block, never a cookie or a header. A page is kept as a URL, a status, a
content type, a digest and a title, never as a body; the record is scrubbed against the
session's own secrets and refused if one survives. The retention period is declared with every
record.

The proof is a local app on loopback with five fixtures - a successful login, an expired
session, an off-scope redirect, a rate limit and a 403 - and the app that stands for an
off-scope host is asserted to have received nothing. No session has been opened against a real
program, and no route calls the crawl yet.

## Unreleased - branch `feat/apk-code-index`

### An APK's code as an inventory, with its denominators kept apart
`data/scripts/apk_code_index.py`, `data/scripts/android_manifest_audit.py`,
`data/reviews/apk_code_index.md`, `data/reviews/android_manifest_audit.md`,
`data/tools.json`, `data/tool_tests.json`, `data/tool_families.json`,
`data/tool_verification.json`, `tests/apk_code_index_fixtures.py`,
`tests/test_apk_code_index.py`, `tests/test_manifest_export_resolution.py`,
`docs/TOOL-MATRIX.md`, `docs/NUMBERS.md`, `docs/.prose-counts-baseline.txt`, `README.md`.

`apk_code_index` inventories the code an APK carries without installing, running or
decompiling it: every class a DEX defines, every type it references, every method it
declares, every method it only calls, the whole string pool and the strings that are
endpoints - each item with the DEX it came from and the table index or file offset it
sits at. Defined and referenced are separate denominators and no total or percentage is
printed across them; a run cut by a declared ceiling is `partial` with `exact: false`
and a `lower_bound` count, never exact. Hermes is named and deferred, not opened.

`android_manifest_audit` 1.2.0 names every component the manifest declares in `named`,
exported or not, with `named_total`/`named_listed`/`named_omitted`. Before it, a
manifest of five components read as three names and two counts: the two that were not
exported were numbers a reader could not chase.

The fixtures were written before the tool: a three-DEX APK whose tables the builder
writes byte by byte, four corruptions of one DEX, an item ending on the file's last byte
beside the same item one byte past it, and the ceilings exercised at the limit and one
past it.

## Unreleased - branch `perspective/triager-layer`

### The panel and the pack argue from a perspective, and the gate does not know it exists
`engine/perspective.py`, `data/perspectives/triager.json`, `app.py`,
`engine/proof_pack.py`, `scripts/build_proof_pack_sample.py`,
`static/js/suggestions.js`, `static/css/style.css`, `docs/PERSPECTIVE.md`,
`tests/test_perspective.py`, `tests/test_perspective_gate_equivalence.py`,
`skills/engine-answers/perspective-cannot-move-a-gate.md`,
`cases/proof-pack-sample/out/proof-pack.md`, `CHANGELOG.md`.

A list of tools is not advice. The panel shows eight of 175, and until now what decided
which eight came first was registry order plus a short leading list. The perspective
layer adds the missing half of that decision - which tool answers which question - as
data, not as code: five layers in `data/perspectives/triager.json` (expression, mental
models, the questions and the tools that answer them, what it refuses to recommend, and
its honest boundaries), loaded by `engine/perspective.py`.

`POST /api/tool_suggestions` now orders its rows by the perspective, names the question
each row answers, and says which rows answer nothing it asks. `proof_pack.render(pack,
perspective)` writes a "How this pack argues" section from the pack's own facts, before
the verdicts. `"perspective": "none"` turns the layer off and the panel is what it was.

The invariant, and the reason this is one change rather than two: **a perspective decides
the order of the questions and never decides permission.** The scope gate, the policy
gate and the class filter do not import the layer and are not consulted by it, and
`annotate()` copies every gate field through untouched. `tests/test_perspective_gate_equivalence.py`
runs the real panel three times - no perspective, the shipped one, and an adversarial one
that names every tool as its favourite and carries the keys a layer might hope the panel
reads - and asserts every row's gate answer is identical across all three. Order may
differ; membership and permission may not.

Three rules came out of review and are part of the same change: an unranked row carries
no note (uncovered is not recommended against, and on a phone that is one grey line per row
saying the opposite of what is true); a perspective carrying an override key
(`gate_override`, `allow`, `permission` and five more, at any depth) is refused at load
with the field's path named, so the attempt lands in the record instead of being quietly
dropped; and the panel reports two denominators apart - the questions this target type is
asked (7 for a domain) and the questions the file holds (14 across four target types) -
because one must not stand for the other.

The shipped perspective is distilled from this repository's own refusal record
(`docs/ANTI-PATTERNS.md`, `docs/METHOD.md`, `docs/HUNTING.md`,
`docs/DUPLICATE-PREVENTION.md`, `docs/NEGATIVES.md`) and the catalogue at the commit it
names, using the Nuwa distillation method (MIT). No individual is behind it and none is
claimed. It names 14 questions over 4 target types, refuses to open the panel with a
sweep, and states seven things it cannot do - the first being that it cannot tell whether
a finding is a duplicate.

## Unreleased - branch `attestation/owner-query`

### A key can ask whether its own program's attestation ran, at which version, and since when
`engine/attestations.py`, `engine/usage.py`, `app.py`,
`tests/test_attestations.py`, `docs/API.md`, `docs/ROUTE-SCOPE.md`,
`docs/ADR-0004-OWNER-ATTESTATION-QUERY.md`, `CHANGELOG.md`.

The only way to see whether an attested run had gone through was the admin
secret, which is fill-only in the vault, so the deployment could not be
monitored without a browser. A read-only question costs nothing and answers the
one thing an owner needs at that moment.

`GET /api/intigriti/attestation?program=<handle>` answers three facts about the
caller's own attestation for one program and nothing else: `ran` (a run has been
recorded that stood on this attestation), `version` (the version it was attested
at) and `since` (when it was made). It carries no operator identity, no findings,
no targets and no counts, and there is no parameter for the operator: the scope
is the key's own label, which is the operator an attestation is recorded under,
so one key cannot ask about another's. A program the key never attested answers
`ran: false` with both other facts null, the same answer as an attestation no
run has used.

`ran` needed a fact that was not stored. `Attestations.mark_run` writes one stamp
on the record a run stood on, and it is written where the run is recorded
(`_record` for tool runs, `_record_history` for recon) rather than where the gate
passes: a run the gate admitted and that then failed never became a run, and a
stamp at the gate would tell its owner it had. The stamp never creates a record,
so a run passing near a program cannot make it look attested, and the next
attestation does not inherit it, because a new version has not been run on. A
stamp that cannot be written never fails the run it belongs to.

Every call leaves one usage entry, of kind `query`, on the surface
`GET /api/admin/usage` already reads: the label, the program as the target, the
route and the outcome (`attested_run`, `attested_not_run` or `not_attested`). A
refusal leaves the entry the key gate already writes, so a question with no
program is recorded as a refusal and nothing more. The admin secret boundary is
untouched: no new admin route, and no read of another program's attestation.

Nine tests hold it in `tests/test_attestations.py`:
`test_the_answer_is_three_facts_and_no_more`,
`test_a_run_stamps_the_attestation_it_stood_on`,
`test_a_stamp_never_brings_an_attestation_into_being`,
`test_a_new_version_does_not_inherit_the_stamp`,
`test_another_operator_s_attestation_is_not_read`,
`test_the_query_answers_for_the_key_s_own_program`,
`test_a_key_never_answers_for_another_key_s_label`,
`test_every_query_leaves_one_usage_entry`,
`test_a_query_with_no_program_is_refused_and_logged`, and
`test_a_run_that_went_through_is_what_the_owner_s_own_query_reports`, which is
the wiring: the program string the gate reads and the program string the record
is keyed by are the same string.


## Unreleased - branch `notifications/no-default-destination`

### A missing notification destination refuses the send, and no address lives in the code
`engine/access_notifications.py`, `app.py`, `templates/admin.html`,
`tests/test_access_notification_email.py`, `tests/test_notification_transport.py`,
`tests/conftest.py`, `docs/ROUTE-SCOPE.md`,
`docs/ADR-0003-ACCESS-NOTIFICATION-DESTINATION.md`, `CHANGELOG.md`.

`engine/access_notifications.py` carried a default destination, the owner's own inbox, used
when neither `ARSENAL_ACCESS_NOTIFY_EMAIL` nor an address saved on `/admin` was set. A fresh
deployment then announced somewhere nobody had chosen, and a deployment whose variable went
missing mailed a client's request, with the client's name and address in it, to whoever the
constant named. The address was a decision recorded as a convenience.

The module now carries no address. Two sources and no third: the variable, or the address
saved on the page, and the variable still wins over it. With neither, `resolve_destination`
answers an address of `None` with source `unset`, and `announce` records the row
`NOTIFY_FAILED` before the transport is looked at, with a sentence saying what to set - the same shape a
missing credential already takes. `GET /api/admin/access-notification` stops reporting a
`default` field, because there is no default to report. The page reads `destination`, `source`,
`stored` and `conflict`, and no page in this repository read the removed `default` field, so
nothing on it changes. The admin page now says the missing case out loud:
"With neither the variable nor a saved address set, nothing is sent, and the failed row says
what to set."

Four tests hold it in `tests/test_access_notification_email.py`:
`test_without_a_setting_or_a_variable_there_is_no_destination`,
`test_the_module_no_longer_carries_a_default_address`,
`test_without_a_destination_the_send_fails_closed_like_a_missing_credential`, and
`test_announce_refuses_before_the_transport_when_no_destination_exists`.

The limit, stated: a deployment that has set neither source now announces nowhere until
someone sets the variable or saves an address. Nothing else about the send path changed - the
transport, the credential and what the message carries are as they were. The decision and its
alternatives are recorded in `docs/ADR-0003-ACCESS-NOTIFICATION-DESTINATION.md`; the pilot
path's equivalent, no fallback transport and no default chat, stays where it is in
`docs/PILOT.md`.

## Unreleased - branch `test/artefact-fixture-reproducible`

### The APK fixture is one file, and the upload record is checked against the bytes that were sent
`tests/artefact_fixtures.py`, `tests/test_artefact_routes.py`. Commits `1c55696`, `ccbfa97`.

`test_an_upload_returns_a_record_and_does_not_extract_identity` failed in the python 3.12
pull_request job on 2026-12-24 and passed on every other run of the same commit, including
the push run of the identical job. Two digests were compared:
`8cd3e649...86678e` in the record, `b96b0d8c...1cfb4d5` expected.

The record was not the thing that varied. Its digest is `sha256_of(data)` over the bytes
the route was handed, so it has no input that can differ between one machine and another.
The fixture did: `apk_bytes` passed a string name to `zipfile.writestr`, which dates the
entry with `time.localtime(time.time())`, and the test built the fixture a second time to
compute the digest it expected. In that job the two builds landed either side of a
two-second DOS tick, 18:05:20Z and 18:05:22Z, and the two files differ in two bytes, both
of them the entry's time field. Everything else is identical, including the CRC, the
compressed size and the deflate output. A local run uploads and rebuilds inside one tick,
which is why it never failed here.

The entry now carries the DOS epoch, so a build is the same file at any time on any
machine, and the test compares the record with the payload it uploaded rather than with a
second build of it. Two tests hold that:
`test_the_apk_fixture_is_the_same_bytes_whatever_the_clock_says` builds at the two seconds
that failed and asserts one file, and
`test_the_record_hash_is_the_digest_of_the_bytes_that_were_sent` uploads at one tick and
rebuilds at the next. Both fail on the fixture as it was and pass on the fixture as it is.

Nothing in the product changed. `engine/artefacts.py` hashes exactly the bytes it receives,
so an artefact identity is the same on any machine; it was the test that could not tell a
correct build from a broken one.

## Unreleased - branch `admin-merge-reconciliation`

### A preview deployment reads its own store, holds no real key, and says it is a preview
`engine/environment.py`, `engine/access.py`, `engine/keys.py`, `engine/preview_data.py`,
`data/preview/fixtures.json`, `config/api_keys.preview.json`, `app.py`,
`templates/admin.html`, `tests/test_preview_isolation.py`.

A Vercel preview inherits production's environment variables, so a preview of the admin
page would list production's callers and change production on every click. Deployment
Protection is a second layer over that separation, not a substitute for it, and it is a
dashboard setting that neither this repository nor an agent can read or set. So the
separation is made in the code, where it holds whether or not anyone turns the setting on.

A deployment whose environment is not `production` - `VERCEL_ENV`, or `ARSENAL_ENV` when
that is set, which wins - gets a document name derived from the configured one and never
equal to it: `arsenal:access:v1:preview` for the Redis prefix, `state.preview.json` for a
file. Every store here derives from `state_store_from_env`, so the one place the separation
has to hold is the one place it is made. The preview reads `config/api_keys.preview.json`,
which holds no keys, so no production key authenticates on it and no production caller is
listed; and its store is filled once, only when empty, with the fabricated records in
`data/preview/fixtures.json`. A local run is not renamed: it already has its own file.

The page says which it is. A preview carries a **PREVIEW** band above everything else,
naming its environment, saying that every record is made up and that nothing done there
reaches production.

`tests/test_preview_isolation.py` holds it: a preview gets a document of its own (file and
Redis prefix), cannot read or write the production document, does not resolve a production
key, is seeded once and only in a preview, shows the fixture callers rather than the
committed ones, carries the band; and a production page carries no band and is never
seeded.

### The admin page opens on what needs a decision, and every action answers where it was clicked
`templates/admin.html`, `static/js/admin.js`, `static/css/style.css`, `app.py`,
`tests/test_admin_surface.py`.

The page opened on a login box and three tables, and its only feedback channel was one
message line at the top. Measured in a browser at the callers table: that line sat
1,054px above the viewport, so an action that failed - a 404 on a caller another tab had
deleted - sent its request, changed nothing on the row and printed its reason off-screen.
Two more paths produced the same "the button does nothing": the actions that asked
`window.confirm`, which a browser may suppress (returning false, with no request and no
message at all), and a second click landing on a row that had been redrawn underneath it.

The page is rebuilt around three answers, in this order:

* what needs a decision now - access requests waiting, pilot requests not announced,
  announcements that failed - collapsing to one line when every count is zero;
* requests, with only the undecided rows in the table and the decided ones behind a
  filter, so the status column and the decision column stop saying the same thing twice;
* callers, one row each with every action in one menu, limits shown compactly with the
  full text on expand, plus search, sort and pages;
* what a key has done: usage per key, run history and a per-run record, the audit trail of
  key changes, and the deletions log, with temporary limits, deleting a request or a
  caller, the deletions record and the limits migration wired to the routes that had no
  control on the page.

Every action now reports on its own row: it disables while in flight and writes the
result, or the reason it failed, on a line under that row. Confirmation is drawn in the
page, so no click can be swallowed by a suppressed browser dialog. Actions are handled by
one delegated listener per table body, so a row drawn after a refresh is live by
construction. A refused secret locks the page and says why.

`tests/test_admin_surface.py` reads the routes out of `app.py` and fails if any
`/api/admin/*` route has no control in the page's script, which is what let eleven of them
go unexposed without anyone noticing. The ops section was moved onto this page from `main`
by the reconciliation: assignment only, with the key's numbers left on its row under
Callers, and the two controls that could not succeed on `main` - the ops row's limits
button and the label-less claim - not carried across. The summary line's "state store:
unknown" is fixed and held by a test.

The footer names the commit, the branch and the deployment, and offers the way back to
the site.

### Correction: the count was nine, and nine was wrong

The review that opened this work said nine of the twenty-four `/api/admin/*` routes had no
control on the page. Both numbers were wrong, and the correction is recorded rather than
substituted: `app.py` at `891d61b` carried **twenty-five** admin routes, the page had a
control for sixteen of them, and **eleven** were unreachable from the page. The review's
own list named eleven line numbers while the sentence said nine.

The two the count missed are two of the three `DELETE` routes -
`DELETE /api/admin/requests/<id>` and `DELETE /api/admin/callers/<id>`. They are missed by
exactly the reading that produces nine: a check that looks for the path and not the method.
Both paths are prefixes of routes the page did use (`/requests/<id>/approve`,
`/callers/<id>/plan`), so the search finds the approve's control and counts it as the
delete's. That is a measurement of how the number comes out, not a claim about how it was
reached: the guard written for this change made the same miscount in its first version,
and the nine it produced was the tell.

The guard is now method-aware and requires each route's own ending, so a path that is a
prefix of another cannot stand in for it. Run against the page at `891d61b` it reports the
eleven routes above; run against this branch it reports none.
`test_the_guard_counts_the_routes_it_says_it_counts` holds the count at twenty-five, so a
later edit cannot quietly move the number the correction is about.

### Before this page reaches production

`docs/SECURITY.md` now carries the list under **Before the admin page reaches
production**: a Content-Security-Policy for `/admin`, which is its own decision and belongs
before production rather than after it; and a preview that is either behind Deployment
Protection or pointed at a state document of its own, because the page reads and writes the
one store production uses.

## 2026-12-26

### The route inventory classifies a script by what its call passes
carried by the commit titled "route_scope: a script is classified by its call, not its file" -
`scripts/route_scope.py`, `tests/test_route_scope.py`, `docs/ROUTE-SCOPE.md`.

`classify` decided a script's state by **file membership** in `DECLARED_OPERATOR_TOOLS`, not by
reading the call. So six sites that hand the runner a real scope list were reported as having
none, and the number that says how much of the tree is unscoped was wider than its evidence - the
worst place for that to happen, because the number is the guard.

It now reads the call. A site that passes a scope list is `passed`, whether or not its file is
also named as an operator tool; a site that passes nothing and whose file is declared is
`declared`; a site that passes nothing and is not declared stays `unknown` and fails the guard.
`DECLARED_OPERATOR_TOOLS` is kept, as its own population rather than standing in for a
measurement: it is what is left when the call says nothing, and it is still a declaration a
person makes and a reviewer reads.

**Measured on the same tree, before and after this change:** the whole tree goes from 4
`central`, 3 `passed`, 14 `none`, 0 `unknown` to 4 `central`, 11 `passed`, 6 `declared`, 0
`unknown`, over the same 21 sites. The request path is unchanged at 4, 3, 0, 0. Of the six now
declared, four are the proof-pack build step running three APK tools over a sandboxed file and
two are the secrets fixture control reading planted files: none opens a socket, which is what
makes declaring them honest rather than convenient.

The test that keeps it honest is `test_classify_reads_the_call_and_not_the_file`: it hands
`classify` a site whose file is declared and whose call passes a scope list, and fails if the
answer goes back to `declared`.

### `verify_tools` reaches the runner with the fixture host as its scope
carried by the commit titled "verify_tools: the run reaches the runner with the fixture host as
its scope" - `scripts/verify_tools.py`, `tests/test_verify_tools_runner_call.py`,
`docs/ROUTE-SCOPE.md`.

`run_one` called `runner.run_tool` with no `scope_hosts` at all, while every fixture it verifies
against is served on loopback. A call that passes nothing is a call the guard refuses every
connection for, so a network tool verified by this script read as broken when the guard was doing
what it was told - and nothing caught it, because the runner was always stubbed above that line.

The call now passes the host the fixtures are bound to, named once as `FIXTURE_HOST` and used by
both the servers and the scope list so the two cannot drift, with `net_guard.TARGET_LIST` as the
list name. Three tests walk the line with the runner stubbed: the call is reached with that list,
the list is the host the servers bind, and the retry after a timeout is scoped the same way. The
precedent is `tests/test_benchmark_runner_call.py`, written for the same defect one script over -
a runner call nothing walked.

### The idempotency record moves to `running` where the tool actually starts
carried by the commit titled "idempotency: the record moves to running where the tool starts" -
`engine/idempotency.py`, `app.py`, `tests/test_run_tool_idempotency.py`,
`docs/ROUTE-SCOPE.md`.

`engine/idempotency.py` declares four stored states and explains them: `accepted` is a record
whose run has not started, `running` is a run that started. Only three were ever written - the
record was created `accepted` and finished `done` or `failed` - so the distinction the module's
own docstring draws could not be read off any record, and a retry could not tell "nothing was
ever sent" from "a process started the work and died". `start()` is now called where the tool
starts, and a record left `accepted` keeps meaning what it says. Both states still read as
`UNKNOWN` once stale; which one it was is the fact that tells a retry whether traffic may already
have gone out.

Two tests: one through the route that the record finishes `done` with a `started_at`, and one at
the module that a record left `accepted` is not reported as running until `start()` moves it.

### The route document is regenerated after the record change
carried by the commit titled "docs: regenerate the route inventory after the record change" -
`docs/ROUTE-SCOPE.md`.

The run record's `scope` object moved `app.py`, so the tree hash the route inventory states
changed with it and `tests/test_route_scope.py` failed on the stale document in CI - which is the
guard doing its job, and the reason the document is generated rather than edited. Regenerated;
the counts are unchanged (four `central`, three `passed`, fourteen `none`, none `unknown`, and
the request path still with no `none`).

Worth recording as a process note rather than an excuse: the local run before that push covered
the recon, history and API tests but not `test_route_scope.py`, which is the test that exists to
catch a moved tree hash. Editing `app.py` means regenerating the two generated documents and
running both their guards, every time.

### The run record keeps the scope each check ran under, and every connection judged
carried by the commit titled "record: the scope each check ran under, with every connection
judged" - `app.py`, `tests/test_run_record_scope.py`.

A count of scope refusals could not be produced because nothing durable held them: the guard's
log rode inside the tool result and the pipeline's refusal was a field of the response, so the
question "how many connections were refused for scope" had no record to query. Each check in the
run record's `tools` list now carries a `scope` object: where the list came from (`source`), what
it was (`hash`, over the entries in a fixed order, and `entries`), and every connection the guard
judged on it with its host, port, verdict and an error code from a closed set -
`scope_refused` for a refused connection, `scope_not_approved` for a check the pipeline refused
before it started, and no code for an allowed one.

**The allow decision is kept with the refusal on purpose.** A record holding only refusals has no
denominator, and a later count that cannot say how many connections were judged is not a count.
The chain and each scan carry their own block, because they ran under different scopes - the
program's for the chain, one host for a scan - and one shared list would hide that.

**And the finding worth keeping beside the fix:** `engine.net_guard.snapshot()` and `restore()`
already existed for the leak that made eleven test files fail, and `snapshot()`'s own docstring
names it. It was written for that and nothing called it. That is the third time in this run that a
correct answer was already in the tree and no code reached it - after `_program_scope_hosts`,
which was dead and claimed the guard read wildcards, and the generator paragraph that outlived
the count it explained. The repair is the smaller half of each of those.

### The guard state is restored between tests, and the six have their cause
carried by the commit titled "tests: the guard state is restored with net_guard's own
snapshot" - `tests/conftest.py`.

The cause of the six remaining failures is established, and it is not the guard's contract:
`install()` patches the stdlib `HTTPConnection.connect` **and** the `urllib3` subclasses that
`requests` uses, and it is idempotent in a way that keeps the first list it was given. Restoring
the stdlib methods alone left the urllib3 patch in place, so a later test's plain `requests.get`
to a local server was refused by a closure still holding the empty list from an earlier install -
"the list this run's guard was given, which is empty". That is why the first test in
`test_requests_sent.py` failed inside a selection and passed alone.

`net_guard.snapshot()` and `restore()` already exist for exactly this, and its docstring names
the eleven-file leak. `tests/conftest.py` now calls them instead of restoring the stdlib class by
hand, so a test starts with the ceiling, current scope, list name, expected hosts and every
patched connect method it started with. The five files that were red - `test_requests_sent`,
`test_xss_pair`, `test_session_verification`, `test_redirect_locale_twin` and the recon ceiling
tests that install a ceiling - pass in the order that used to break them.

**What this does not fix, and is recorded as its own item rather than as greening CI:** in a
long-lived process the first `install()` can keep governing runs after the one that installed it,
because the guard's scope is process-wide and fixed at install time. The tests now restore state
between tests; production needs the scope bound to the current run and read when the connection
is made. That is a run-isolation gap and is not closed by a green suite.

### Each test gets the guard state it started with - and two files are still red
carried by the commit titled "tests: each test starts with the guard state it was given" -
`tests/conftest.py`.

The guard's scope is process-wide, and `install()` patches `http.client` once per process and
keeps the first list it was given. A test that installed a ceiling therefore handed it to every
test after it, and the next one's in-process connections were judged against a scope nobody in
that test set - which is how eleven tests in the full run failed with "an absent scope is not an
authorisation" while passing when their files ran alone. The experiment that proved it: running
`tests/test_recon_scope_ceiling.py` before `tests/test_requests_sent.py` reproduces the CI
failure exactly.

`tests/conftest.py`'s `clean_env` now snapshots and restores the guard's ceiling, its current
scope, its list name, its expected hosts, and the two patched `http.client` methods, so a test
begins with what it began with. **This fixes `test_session_verification` and
`test_redirect_locale_twin` and does not fix `test_requests_sent` or `test_xss_pair`**, which are
still red and are the next thing to look at. Recorded rather than presented as closed: the
remaining two are not order-dependent in the same way, and the next step is to read what they
install and when.

### Both populations are stated, and the document stops explaining a site that changed
carried by the commit titled "docs: both populations stated, and the route table regenerated" -
`docs/ROUTE-SCOPE.md`, `docs/API.md`, `scripts/route_scope.py`,
`tests/test_validation_stage.py`.

A count without its domain reads as if the other population did not exist. The route document
now states both, computed by the generator rather than written by hand: over the request path -
the seven sites a route can reach - four are `central`, three `passed` and none is `none`; over
the whole tree, `scripts/` included, twenty-one sites carry the same four and three plus
fourteen `none` and no `unknown`. The first says whether the request surface is closed; the
second says how many places outside it start a tool.

Two sentences in the same generator had outlived what they described. The declaration list still
explained `_recon_child_report` as a deliberate empty list after it began passing the program's
scope, and the paragraph about the two judgements disagreeing still called that row a
disagreement. Both are now generated from what the site does, so the document cannot describe a
site it no longer has.

`docs/API.md`'s route table was regenerated: the admin work added registered routes the document
did not list, and `tests/test_api_routes_documented.py` failed on the count and on the block
both. And `tests/test_validation_stage.py` now passes the approval the route passes, for the
same reason the pipeline's own tests do - a run with no approval refuses every host it names.

### The recon child runs inside the program's scope
carried by the commit titled "recon: the child's ceiling is the program's scope, read by the
shared matcher" - `app.py`, `scripts/route_scope.py`,
`tests/test_recon_scope_ceiling.py`, `docs/ROUTE-SCOPE.md`.

The recon chain's child was installed with no ceiling at all, so the guard's refusal to widen a
scope could not fire on that path: the declaration channel was the only thing standing between
a discovered host and a request. The child is now installed with the program's own in-scope
assets as its ceiling - read as the guard's entries, through the matcher the scope check that
admitted the run used. It still starts at its own target and grows one host per allowed
declaration; what the ceiling adds is the refusal, so a declaration naming a host the program
does not cover meets `ScopeWidened` and is named rather than being answered by the channel
alone.

`_program_scope_hosts` was the function for this and had never been called. Its docstring
claimed a wildcard zone was matched by the guard when the guard could not read one, and it read
each asset's bare value - so a wildcard would have installed `example.com`, covering the apex
and missing every subdomain the chain exists to find. It is corrected, called, and proved
through the child's real door.

The inventory row follows: `_recon_child_report` moves from `none` to `passed`, the request
path's `none` count is now zero, and the paragraph that explained a deliberate empty list now
says what is true instead - the generator's sentence follows the count rather than the other way
round.

### One matcher for the scope check, the ceiling and the guard
carried by the commit titled "hostmatch: the scope check, the ceiling and the guard read one
rule" - `engine/hostmatch.py`, `engine/scope.py`, `engine/net_guard.py`, `engine/pipeline.py`,
`tests/test_hostmatch.py`, `tests/test_net_guard.py`, `tests/test_recon_scope_ceiling.py`,
`docs/ROUTE-SCOPE.md`.

The defect was not a function missing a rule. It was two functions answering one question:
`engine.scope.matches` read `*.example.com` as any host under that name, and
`engine.net_guard._in_scope` read it as a host literally called `*.example.com` and refused
every subdomain of a zone the program's own scope covered. A rule written in one and forgotten
in the other returns to the same place, so the rule now lives in `engine/hostmatch` and all
three callers ask it there: the scope check that admits a run, the ceiling and connection guard
that enforce it, and `scope_hosts_for`, which decides which hosts a pipeline check may name.

The semantics are the scope check's, unchanged, and `tests/test_hostmatch.py` writes each one
out rather than leaving it implied: a wildcard covers subdomains at any depth and not the apex;
an exact entry never authorises a subdomain and refusing one is correct, not a defect; `*`,
`*example.com` and `foo.*.example.com` are refused where a scope is read instead of being
interpreted at run time; names are normalised for case, trailing dot, punycode and port before
they are compared, so `example.com.evil.com` and `evil-example.com` are outside by name; a
network covers a literal address only, because a name that resolves into it can resolve
elsewhere between the check and the connection; and every connection, a redirect's included, is
judged on its own by that same rule.

**What this widens, measured before it landed.** A guard that can read a wildcard admits hosts
it used to refuse, so the change is measured rather than surprising. Of the repository's stored
engagements, `rabbit` carries a wildcard zone (`*.rabbitmart.com`) beside an exact host, and
`self-owned` carries one exact host, so the guard was refusing subdomains of a zone the stored
scope covers. How many refusals that blindness actually caused cannot be counted, and the
reason is not a small one: the pipeline's `scope_not_approved` is a field of the response and
the guard's refusal log lives in the tool result, and `engine.history.make_run` has no field for
either, so no durable record exists to count. A zero nobody can compute is not a zero. To answer
it later, the refusal would have to be written on the run record per check - tool, host, code -
or the guard's log kept with the run.

**What this does not do.** The recon child is still installed with no ceiling and
`_recon_child_report` is still `none`. The ceiling is the next change: the program's scope,
read through this matcher, with a discovered host refused by name when it is outside. The
function that would read it, `_program_scope_hosts`, is called nowhere today and its docstring
claims a wildcard is matched when it was not, so it is corrected and proved there rather than
wired in here.

### The pipeline's own tests pass the approval the route passes
carried by the commit titled "tests: the pipeline's own tests pass the approval the route
passes" - `tests/test_pipeline.py`, `tests/test_intigriti_profile.py`.

Six tests in `tests/test_pipeline.py` and one in `tests/test_intigriti_profile.py` were red at
the previous commit, and the reason is the pipeline-scope change: a run handed no approval now
refuses every host it names, and the runner call gained a `scope_hosts` keyword. The tests were
written before both and asserted that checks ran. They now pass the list the route passes, and
their fake runners accept the runner's keyword arguments. The protection is untouched: the
refusal for a run with no approval is still the behaviour and is still pinned in
`tests/test_pipeline_scope.py`.

### The admin Runs control has a name the removal did not take out
carried by the commit titled "admin: the Runs control has a name the removal did not take out" -
`templates/admin.html`, `static/js/admin.js`.

A commit in this run added a Runs button with the id `loadHistory`, the name a completed removal
had taken out of every surface. `tests/test_page_handlers.py` refuses any page or script that
still names it, and it was right to: the control is now `loadRuns`, and the test is unchanged,
so the sweep still means what it was written to mean.
### `_within` asks `_in_scope`'s question, and the wildcard gap is pinned
carried by the commit titled "net_guard: the widening check asks the connection's question" -
`engine/net_guard.py`, `tests/test_net_guard.py`, `docs/ROUTE-SCOPE.md`.

`_within` decided whether a wanted entry was inside a ceiling by string membership, so
`192.0.2.5` was outside a ceiling of `192.0.2.0/24` and a network was inside only when the
strings matched. It now asks what `_in_scope` asks of a connection: a host is inside when a
connection to it would be allowed, a network is inside when a ceiling network contains it, and
an entry neither reading can parse is refused. `tests/test_net_guard.py` runs one table through
both readings and requires the same answer from each, in both directions, so the two cannot
drift apart again without failing.

What this does **not** fix, and now measures: `_in_scope` has no wildcard rule at all - it
matches an exact name or an address inside a network - so a ceiling holding `*.wild.test`
covers nothing. `_within` is not more permissive than `_in_scope`; both are equally blind to
wildcards, and `test_within_has_no_wildcard_rule_because_in_scope_has_none` pins both
assertions so the day the guard learns wildcards they flip together. The recon child's ceiling
stays empty until then, because the only way to cover a wildcard zone today is to loosen
`_in_scope` itself, which is a decision about connection matching rather than about this check.

### The recon child's widening refusal, measured rather than assumed reachable
carried by the commit titled "recon: the widening refusal is measured, and the disagreement is
named" - `engine/recon_child.py`, `engine/recon_declare.py`, `app.py`,
`tests/test_recon_scope_ceiling.py`, `docs/ROUTE-SCOPE.md`.

The recon child runs with no scope ceiling, so `ScopeWidened` - the guard's refusal to widen a
scope - cannot fire on that path even though it exists and is tested at the guard. Installing
the child with the program's assets as its ceiling was the obvious fix and it does not work:
`net_guard._within` compares entries literally, so a ceiling holding `*.wild.test` refuses
`deep.wild.test`, which is every host the chain discovers. `tests/test_recon_scope_ceiling.py`
measures that and fails if it ever stops being true, so the day the guard matches wildcards the
ceiling becomes available and the test says so.

Two things that are reachable now and were not before. A child installed with a ceiling that
does not hold its own target says so on stderr as `guard_scope_disagrees_with_target` instead
of refusing every connection quietly, because a run that refuses everything reads like a chain
that found nothing. And a declared host the guard will not take is refused in words that name
the scope rather than the guard's mood.

### Every admin route has a control, the `none` count is split, and the owner gets a counted set
carried by the commit titled "admin: the nine routes wired, and a hunting set counted from the
run log" - `templates/admin.html`, `static/js/admin.js`, `config/op_sets.json`,
`docs/OP-SETS.md`, `docs/ROUTE-SCOPE.md`, `scripts/op_sets.py`, `scripts/route_scope.py`,
`tests/test_admin_controls.py`.

The nine routes that were declared unwired are wired, writing ones first: per-caller limits and
their clear, the limits migration, then the reads - runs, key changes, deletions, usage - and
finally one run by id and the claim of unowned runs. `tests/test_admin_controls.py`'s debt list
is now empty, so a new admin route with no control fails the build and the test also fails if a
wired route lingers on the list.

`docs/ROUTE-SCOPE.md` now says what its `none` count is made of: one site in the request path
with a deliberate empty list and a declaration, and fourteen in `scripts/` that are operator
tools named with the authority they run under - not fifteen equal debts.

`config/op_sets.json` gains `owner-hunt`, counted from the deployment's own usage record read on
2026-12-26: five tools that actually ran, listed one by one, review by 2027-01-25, with anything
needed and never run added by name rather than by widening the list. `arsenal-own-hunt` stays on
no set, so it runs nothing until a set is assigned to it: exempting the owner's key would turn
the operation set from a constraint into documentation.

### The child gets the hosts the route approved, and the document narrows its claim
carried by the commit titled "pipeline: the child gets the hosts the route approved" -
`engine/pipeline.py`, `app.py`, `docs/ROUTE-SCOPE.md`, `scripts/route_scope.py`,
`tests/test_pipeline_scope.py`, `tests/test_route_scope.py`.

The pipeline built its own scope from the plan's arguments, so a target was approved because
it had been requested and the redirect refusal protected only against expansion. `run` now
takes the hosts the route's own `call.authorize` admitted - `app.py:4912` passes them from the
authorisation at `app.py:4967` - and `scope_hosts_for` returns the intersection and the hosts
that fall outside it. A check naming a host outside the approval is refused
`scope_not_approved` with the host named, before the tool starts; with no approval at all,
nothing is allowed. `tests/test_pipeline_scope.py` proves both refusals and reaches the second
one through `/api/smart_scan`, with the runner never called.

`docs/ROUTE-SCOPE.md` now says what it counts and what it does not: calls to `_run_one` and
`runner.run_tool`, and not process starts that are not registry tools - `git`, `openssl`, a
nuclei binary. The guard covers every way a registry tool starts today and says nothing about
the rest, which is a narrower claim than "every place a tool is started" and is written in the
population paragraph rather than a footnote. The comparison with `blackbox routes` is recorded
there with its three classes - 8 seen by both, 6 only here, 39 only there, of 234 sites in its
output of which 149 are tests - and with the identity contract's failure stated: their targets
are module-qualified, these are bare, so the comparison runs on `path::function` and says so.
The row where the two judgements disagree, `app.py::_recon_child_report` - `none` here,
reached there - is recorded as the case the two columns exist to expose.

### The cross-check compares the set of sites, not two counts
carried by the commit titled "guard: compare the set of sites, not two counts" -
`scripts/route_scope.py`, `docs/ROUTE-SCOPE.md`, `tests/test_route_scope.py`.

Two instruments answering different questions cannot be compared by their counts: whether an
install path reaches a call site is not how a site is classified. What is comparable is the set
of sites. `--emit` writes this generator's sites under a stable identity - path, function, call
target and an ordinal, never a line number, because a line number drifts and a set keyed on one
disagrees with itself every time a line is added above it - and `--cross-check` compares two
such lists member by member. A site in one and not the other is a named discrepancy to verify;
once the sets agree, each row carries both judgements, and a site classified `central` that the
install path does not reach is a result rather than a measurement difference.

### The pipeline hands the child its scope, and the instruments widen to the whole tree
carried by the commit titled "pipeline: the child gets the hosts the plan names; the walk
widens to the whole tree" - `engine/pipeline.py`, `engine/ops.py`, `app.py`,
`config/op_sets.json`, `docs/OP-SETS.md`, `docs/ROUTE-SCOPE.md`, `scripts/route_scope.py`,
`scripts/op_sets.py`, `static/js/admin.js`, `templates/admin.html`,
`tests/test_scope_at_dispatch.py`, `tests/test_admin_controls.py`,
`tests/test_error_codes_reachable.py`, `tests/test_run_tool_idempotency.py`,
`tests/test_route_scope.py`, `tests/test_ops_sets.py`.

The pipeline was the debt the walk found: it built a plan's argv and handed the runner no
scope list, so the guard in the child had nothing to allow and the plan's own checks were
the only control during the run. `scope_hosts_for` now reads the hosts from the check's own
arguments and the child is given them, so a tool that follows a redirect or discovers a
host is refused by name. The dispatch point refuses a run whose host is not on the list it
was handed, and one that names a host and was handed none, as `scope_not_approved`. Debt
first, then the instrument.

The instrument now walks the whole tree - production code and `scripts/`, with the
exclusions written in the document and each given its reason - and states the denominator
with them. It carries a hash of the source it measured and a generator version instead of a
commit it cannot know, and `--check` fails when the document is not what the code produces.
`--cross-check` compares this count with the outside measurement and refuses, naming both
numbers and the tree each was measured at, when they differ.

Item 1's refusal now carries the original identity: `idempotency_in_progress` and
`idempotency_unknown` answer with the original scan id, its state and when the key stops
answering for it under the named `idempotency-key-ttl` policy, so a client whose connection
dropped can follow the run it started instead of guessing whether one exists. Item 2's
175-id set is named `legacy_full_ops`, described as temporary compatibility rather than a
considered grant, given a review date of 2027-01-25, and narrowed from the usage record at
that review; the inventory lists every key with its operation count and review date.

Item 4's proof: the page shows the sets with an editor per set and an assignment control per
key, every change is logged with actor and time, and `tests/test_admin_controls.py` reads the
routes from `app.py` and the calls from the page script, failing on a route with no control
and on a declared debt that has since been fixed. Nine admin routes remain declared unwired,
named one by one. `tests/test_error_codes_reachable.py` binds every code in the enum to a
test that names it and declares the nine with no door yet, so a new code cannot arrive
without one.

### The cross-check is removed, because it compared two different questions
carried by the commit titled "guard: remove the cross-check, which compared two different
questions" - `scripts/route_scope.py`, `docs/ROUTE-SCOPE.md`, `tests/test_route_scope.py`.
No sha here: an entry cannot name the commit it lands in, and the title is what a reader can
find.

`--cross-check` compared this generator's count with `blackbox routes <path> --install <fn>`,
and those are not the same measurement: that tool asks whether an install function reaches a
call site from a route, and this one asks which sites start a tool and how each is classified.
A count compared across two questions can only ever disagree, so the guard would have refused
for ever and the first thing anyone did with it would be to silence it. The option and its test
are gone, and `docs/ROUTE-SCOPE.md` says why in the document rather than leaving the absence to
be guessed: a guard that cannot legitimately pass is worse than no guard.

### The guard, corrected: the population is stated, no sha is claimed, and the pipeline asks
`d14ac8d` - `scripts/route_scope.py`, `docs/ROUTE-SCOPE.md`, `engine/ops.py`,
`engine/pipeline.py`, `engine/security.py`, `app.py`, `tests/test_route_scope.py`.

Three corrections to `297d1da`/`c789873`, all of them found by reading the generated file rather
than the report of it. The document claimed a sha it could not know - the generator recorded
the commit it was generated *from*, so every sha in it was one behind the numbers it described;
it now names no commit and says why, and the changelog entry is where a commit is named. The
population was unstated: the table is the *request path* (`app.py` and `engine/`), not the
whole repository, and it now says so in the same breath as the numbers, with the sites outside
it counted under the table (five files in `scripts/`) rather than left to be inferred from a
small number. And the walk now covers `engine/`, which found two starts nobody had placed: the
pipeline's `one`, which hands the runner no scope list - declared as debt rather than counted as
covered - and the simulator's default `run`, which is checked at its route.

At `d14ac8d`, from the generated file: seven sites in the request path - 4 `central`, 1
`passed`, 2 `none`, 0 `unknown`; four `runner.run_tool` calls, in `_run_one`,
`_recon_child_report`, the pipeline's `one` and the simulator's `run`. The pipeline now calls
`ops.require`, which reads the key label the route decorator sets on a context variable, so a
helper deep in a run asks the same question the route asked.

### The operation set, visible and editable from the admin page
`d14ac8d` - `app.py`, `templates/admin.html`, `static/js/admin.js`,
`tests/test_admin_ops.py`.

The page reads `/api/admin/ops` - the sets with their sizes, the assignments, the inventory for
every key, the keys with no set, and the log - and changes an assignment with
`/api/admin/ops/assign` and a set with `/api/admin/ops/set`. Every change is logged with the
actor and the time, like the other key actions, and a key with no set is listed as unassigned
rather than omitted. Before this commit neither route existed: `git show 5d7c9b1:app.py` has no
`/api/admin/ops` at all. Six tests, including one that reads the served page and the script to
prove the controls are wired, because the review found eleven admin endpoints with no control.

### The guard: four states, measured at a sha, and the scope check at the dispatch point
`297d1da`, `c789873` - `scripts/route_scope.py`, `docs/ROUTE-SCOPE.md`,
`tests/test_route_scope.py`, `app.py`, `engine/contract.py`.

A tool starts in five places in `app.py`: three routes reach `_run_one`, and `_run_one` and
the recon chain's `_recon_child_report` call the runner themselves. The inventory is now
generated from that syntax tree rather than written by hand, and every site carries one of
four states - `central` (scope enforced in the one dispatch point), `passed` (the site passes
a scope list and checks the operation set itself), `none` (declared in the generator with its
reason, one line, reviewed), or `unknown`. `unknown` fails the guard, so a start added
tomorrow that nobody classifies breaks the build instead of joining a table.

Measured at `c789873`: 3 dispatch sites, 5 sites in total, 3 `central`, 2 `passed`, 0 `none`,
0 `unknown`. The document records the sha its numbers were measured at, and `--check`
compares the table while leaving that sha as it was.

Two things this caught. `_recon_child_report` passes `scope_hosts=[]` on purpose - its child
declares each host and the program's scope answers - and a naive "did the keyword arrive"
test called that `passed`, which is exactly the mistake the older hand-count made: passing
the argument is not passing a scope. The generator now reads an empty literal as no scope and
requires the site to be declared. And the chain built its child's tool list from
`registry().public_tools()` with no reference to the caller's operation set, so a key with no
set could run the whole chain; it now filters that list and refuses when the key has no set.

The scope check itself moved from the argument to the dispatch point: `_require_scope`
refuses a run that names a host and was handed no approved list, and refuses one whose host
is not on the list it was handed, as `scope_not_approved`. `--cross-check` compares the
generator's count with an outside measurement and refuses when they differ, naming both
numbers and the commit each was measured at, rather than keeping two numbers side by side.

### A key runs the tools its operation set names, and a key with no set runs nothing
`537ffec` - `engine/ops.py`, `engine/contract.py`, `app.py`, `config/op_sets.json`,
`docs/OP-SETS.md`, `scripts/op_sets.py`, `tests/test_ops_sets.py`, `tests/conftest.py`.

Every key could run every tool the registry holds, which is a large permission granted by
saying nothing. A key now names a set, a set lists its tools one by one, and a key with no
set is refused as `ops_not_assigned` naming the key rather than being handed the catalogue.
A tool the set does not name is `ops_not_allowed`, naming the set and the tool. A wildcard
is refused outright: `*` would be the same silence with a word in it.

The check sits in `_run_one`, the one function that starts a registered tool, so
/api/run_tool, the workflow and the smart scan are refused by the same rule and a route
added tomorrow inherits it. The assignments live in the state store, seeded on first read
from `config/op_sets.json`; the seed assigns the two active keys - `nour-laptop` and
`nour-phone` - to `owner-all` by name, so the change did not quietly take tools away from
the person who owns the deployment. `scripts/op_sets.py` generates the seed's sets from
`data/tools.json` (175 ids) and the inventory in `docs/OP-SETS.md`, and `--check` fails when
either is stale. Every assignment and set edit is logged with who made it and when. Ten
tests, red before the fix at `5d7c9b1` where a key with no set ran the tool and answered 200.

### A repeated run_tool request is one scan, and the key says which
`87d8ff5` - `engine/idempotency.py`, `engine/contract.py`, `app.py`,
`tests/test_run_tool_idempotency.py`.

`POST /api/run_tool/<tool_id>` had no way to tell a retry from a new intention: a dropped
connection or a redelivered job spent a second scan and produced a second scan id for one
piece of work, and the traffic was real either way. A run may now carry an
`Idempotency-Key` header, and the record of it is bound to the caller's own identity, so two
callers using the same word are two records and one caller reusing the word for a different
request is a named conflict rather than someone else's answer.

The digest is what "the same request" means: the tool and its version, the arguments, the
targets, the program and scope mode, the sentence of the program's policy the gate stood on,
and the hash of an uploaded file when there is one. The same key and the same digest answers
with the scan id the first request produced, starts no second run and spends no second scan;
a different digest is `idempotency_conflict` quoting both digests; a record still in flight is
`idempotency_in_progress`; and a record accepted and never finished is `idempotency_unknown`,
which says nobody knows whether it ran instead of claiming an ending.

The consult sits after every gate and after the package is read, so a key cannot answer for a
run a gate refused or for another build's file. A request with no key behaves exactly as it
did before. Nine tests, red before the fix at `5d7c9b1` where the same key ran the tool twice
and produced two scan ids.

### The route count in this changelog was wrong, and this is the correction
carried by the commit titled "changelog: the route count, corrected" - `CHANGELOG.md`.

The entry for `1016480` said the old `docs/API.md` table "listed 46 of the app's 85 routes". 46
does not reproduce. The old `## Routes` table is 15 rows that pack several routes each, and
extracting every distinct `METHOD /path` from those rows gives 24; `app.py` at `891d61b` carries
exactly 85 `@app.route` decorators, so that half was right. The finding is unchanged - the table
was materially incomplete and nothing failed when it drifted - but the figure attached to it was
wrong, and it was published here before it was checked. Same defect as the ones this review is
about, in the review's own paperwork.

### A docstring that said "the tag is the whole product" listed seven of the eight
`813214c` - `engine/proof_pack.py`.

`TAGS` holds eight: `recomputed_from_supplied_apk`, `observed_in_local_run`,
`quoted_from_policy_snapshot`, `quoted_from_build_source`, `client_supplied_unverified`,
`derived`, `missing` and `contradicted`. The module docstring listed seven and left out
`quoted_from_build_source`, a tag the sample pack's own table carries and the links use. A
reader of the module would have concluded it does not exist.

### The verdict document carried a count no row produces
`5e512e7` - `docs/VERDICTS.md`.

The sentence at line 106 read "Of the 63" in a paragraph that states 67 scripts call the
counter and 27 never do, and `docs/NUMBERS.md` computes 67 and 27 from the registry. 63 was a
number nothing produced. It now reads "Of the 67", which is the set it describes: the scripts
that do count but reach their target over sockets or read a local file, so the HTTP-level
count is zero or partial.

### The tool matrix's family table is generated, and the family mapping is data
`612511b` - `docs/TOOL-MATRIX.md`, `data/tool_families.json`, `scripts/tool_matrix.py`,
`tests/test_tool_matrix.py`.

The family table was typed and had drifted: 22 families summing to 81 tools against 94 rows
over 24 families, with `code_analysis` and `web_surface` missing and `tls_crypto` reading 5
against 4. The family is a control family and the registry's `function_group` is a different
taxonomy - one family draws from several groups and `build_audit` is split across two - so the
mapping is data rather than a rename. The table is now computed from the rows and that data,
and the test fails when a tool moves family or a total stops agreeing with the Counts table.

### The API document's route table is generated from the routes
`1016480` - `docs/API.md`, `scripts/api_routes.py`, `tests/test_api_routes_documented.py`.

The table named 24 distinct routes of the app's 85 (the 85 is the count of `@app.route` decorators
in `app.py`); all six Bugcrowd routes, the artefacts surface,
validate, history, sessions, the step routes and `/api/counts` were absent, and nothing
failed. `scripts/api_routes.py` writes the table from `app.py`'s decorators, with each route's
gate and whether it spends quota, and the test fails when a route is added and the block is not
regenerated.

### GET /api/health answers counts, and what it published before is on the record
`3159604` - `engine/security.py`, `engine/keys.py`, `engine/engagements.py`,
`engine/access.py`, `docs/SECURITY.md`, `docs/DISCLOSURE-2026-12-26-HEALTH.md`,
`tests/test_health_counts_only.py`, `tests/test_api.py`, `tests/test_access_web.py`.

The endpoint answered `key_store.summary()` and `EngagementStore.summary()` under a docstring
promising "no key, no hash, no scope values", so it published the active keys' labels, the
engagement program handles and URLs, and the state store to any unauthenticated caller from
2026-12-15. It now answers counts against a closed list of keys, and `HEALTH_CONFIG_KEYS` is
that list. The disclosure record states what went out, since when, and who could request it.

### The README's sample verdicts are generated from the pack
`0e57951` - `README.md`, `scripts/readme_sample_table.py`, `tests/test_readme_sample_table.py`.

The front page said `supported` for the claim the sample pack answers `cannot_determine`, and
added a sentence asserting which claim the evidence carried. The table is now rendered from
`cases/proof-pack-sample/out/proof-pack.json` between two markers, and the test fails when a
claim, a verdict, the weakest link or the counts disagree with the pack.

### The push route is written down, and the credential it names is a token rather than the key it was called
`8786ecd` - `docs/PUSH-ROUTE.md`.

The owner deleted the wide credential this repository was pushed with, and the credential
that replaced it was handed over as an SSH key. It is not one: the stored value is a
fine-grained personal access token beginning `github_pat_`, with no `PRIVATE KEY` header,
so the SSH form of the remote and a deploy key have no part in this route and an identity
file is not needed.

`docs/PUSH-ROUTE.md` gives a fresh agent the steps - materialise the vault entry, point
git at an askpass shim, push over HTTPS - and then the reads that establish the
credential's scope, because the obvious ones do not. This repository is public, so a
successful `git ls-remote` with the token returns exactly what it returns with no
credential at all, and a public repository of the same account answering `200` proves
nothing either. What does: a dry-run push accepted here with the probe ref verified absent
afterwards, the same probe refused by `Noursms1/Blackbox` with `403`, and a private
repository outside the selection answering `403` where the unauthenticated request cannot
read it at all. A fine-grained token reports its own scope on no response, and a
repository's `permissions` block reports the user's role rather than the token's grant.

No credential value appears in the document, and the rule that a permission is never
tested with a write is kept: `push --dry-run` sends no update, and checking that it
created no ref is part of using it.

## 2026-12-25

### A run that stops closes its attempt, and a refused publication says which run it was
`a84146e`, `3843c04` - `engine/run_evidence.py`, `scripts/benchmark.py`, `docs/RUN-PLAN.md`,
`tests/test_one_run.py`, `tests/test_benchmark_runner_call.py`.

`scripts/benchmark.py` read `net_guard.PLAN_LIST` without importing `net_guard`, so every
sample of the 2026-12-25 measurement raised `NameError` and the run stopped having measured
nothing. The suite was green on that commit because no test walked the line; a test now does,
with a recording runner in place of the real one: the scope list the caller names arrives at
the runner, and the fallback resolves to `net_guard.PLAN_LIST`.

A run that stopped also left its attempt `measuring` with no end, because the refused
publication raised before anything closed it. Every state but `completed` now closes its
attempt with the stop condition and the detail, and the states a resume continues on the same
attempt - `blocked_missing_input`, `paused_needs_decision` - are the named exception. A
publication failure is recorded on an attempt that is still open and leaves it open; an
attempt that has already ended is not written to at all. Each publication failure also
carries the state of the run that could not publish (`run_state`), so an open attempt reads
as a run waiting for an input rather than as a run that failed, without consulting the list
of codes.

Limits, stated: the close happens at the publication step, so a process killed before it
reaches that step still leaves its attempt `measuring`; `run_state` is written only on a
publication failure, so an attempt that never reached publication carries none; and permitted
paths are still tree-relative while `--plan-dir` may point outside the tree, so a run's own
plan, record and attempt files register as `write_outside_permitted` even though the tree is
untouched. That last one is unchanged here and needs its own decision.

### A dumpsys record that names another caller is a contradiction, not a find
`240b318` - `engine/mobile_intent_survey.py`, `engine/proof_pack.py`,
`tests/test_proof_pack_caller_identity.py`, `cases/proof-pack-sample/out/proof-pack.json`.

The dry run answered both questions with the record, and the answer was worse than a gap:
the dumpsys chain came back `found` naming `u0a152` /
`com.google.android.apps.nexuslauncher`, the launcher, because `dumpsys activity recents`
carries an entry for the app being launched and the search stopped at the first record
naming the component. A `found` that finds the wrong thing is worse than a `not found`,
because a `not found` says so.

A dumpsys record now counts only when it names the component *and* the caller is the uid
the send came from. A record naming a different uid is recorded as a contradiction with
both sides named, the search continues past it, and it is never accepted. `present` is
required on that chain.

When the two chains name different callers, `probe.caller_chains.disagree` records the
disagreement with both uids and packages, the caller-level `unobserved` names it, and the
pack refuses the claim rather than letting either chain stand as the caller.

The parsed values are bare and the line is kept verbatim beside them, with `authoritative`
saying which to compare against - the earlier version carried the label inside the value,
the same defect as the certificate digest.


### A caller chain says who vouches for it, and the dumpsys is looked for everywhere
`55cc459` - `engine/mobile_intent_survey.py`,
`tests/test_proof_pack_caller_identity.py`,
`cases/proof-pack-sample/out/proof-pack.json`.

A log line's tag is a string any process can write, so "ActivityTaskManager" on its own is
a claim by its writer. `probe.caller_chains.logcat` now records the writer's pid and tid
from the line, resolves that pid against `ps -A -o PID,NAME`, and records the process by
name; the chain is present only when the writer is system_server, and when it is not, the
chain says which process wrote the line and that the line is a claim.

A finished activity leaves the current stack, so one dumpsys finding nothing proved only
that the stack did not have it. `dumpsys activity recents`, `dumpsys activity activities`
and `dumpsys activity` are each tried, every attempt is recorded with what it said, and the
first that carries both mCallingUid and mCallingPackage supplies the chain, with the
command named in the record. A dumpsys that finds nothing in any of them is written down as
the finding it is.


### Two caller chains, each saying whether it is present, and a dumpsys taken at the send
`9373a2d` - `engine/mobile_intent_survey.py`, `engine/proof_pack.py`,
`scripts/build_proof_pack_sample.py`, `tests/test_proof_pack_caller_identity.py`,
`cases/proof-pack-sample/out/proof-pack.json`, `cases/proof-pack-sample/out/proof-pack.md`.

The first dry run showed three things. The dumpsys ran after the result file had been
polled for, 2.68 s from the send, by which time the activity record for an activity that
finishes immediately was gone; it is now read the moment `am start` returns, and the
command is widened from `dumpsys activity activities` to `dumpsys activity`.
`probe.caller.unobserved` read `[]` while `probe.calling.unobserved` held the real gap, so
a gap in a chain now rises into the caller-level list with its path. And the two routes to
the caller's identity are now separate: `probe.caller_chains.logcat` is the
ActivityTaskManager START line plus PackageManager's mapping of the uid it names, with no
self-report in it, and `probe.caller_chains.dumpsys` is ActivityManager's record of the
receipt. Each says whether it is present and why not when it is not.

The `activity_start` block is folded into the logcat chain rather than kept beside it,
because it duplicated the window under two names. Item 3 of the nine still requires the
dumpsys chain; whether the logcat chain should satisfy the claim on its own is a decision
for the owner of the ruling, not for this change.


### A phase's seconds print only when the record carries them
`e528298` - `scripts/build_proof_pack_sample.py`,
`tests/test_proof_pack_phase_provenance.py`,
`cases/proof-pack-sample/out/proof-pack.json`, `cases/proof-pack-sample/out/proof-pack.md`.

The committed pack carried three phase timings measured on a workstation inside a document
about a run on a runner, and `--check` ignores timings, so nothing would have caught it.

Every phase now records `machine` at measurement time - `runner` under the workflow,
`workstation` otherwise - and a phase prints its seconds only when the number came from the
record and the record came from the machine the phase is attributed to. Everything else
keeps its measurement as `measured_elsewhere_seconds`, says only "not measured on the
record's machine", and stays out of the total, which names what was excluded.

The hostname does not appear in the artefact at all: printing it made the committed pack
reproducible only on the machine that produced it, which CI's rebuild on a runner proved. A
render that varies by builder is a transcript, not a render. The name also comes from the
environment or the kernel rather than a socket, so the builder runs in a sandbox without a
connection site to declare. The local run's duration still prints, because the record
carries it.


### A dry run is readable without a download
`75a0b80` - `.github/workflows/proof-pack-sample.yml`.

The dry run's facts lived only in the run artifact, and an artifact needs a token to
download. A dry run nobody can read proves nothing, which defeats the reason it runs
before anything counts. Two steps are added.

"Print the record's fields, path and value" walks the record and prints every leaf as
`path = value`, verbatim, with no subset chosen in advance, to the job log and the step
summary. A field the capture should have written and did not is then visible as an
absence at a path, which is the finding worth more than the fields that are present.

"Publish the dry run's record to its own branch" runs only when the mode is dry_run and
commits the record whole and unedited to `proof-pack-dry-run`, never to the evidence
branch, so a dry run cannot contaminate the counted evidence and the bytes a reader
gets are the bytes the run wrote.

### The evidence run starts only when someone asks for it
`dccf6be` - `.github/workflows/proof-pack-sample.yml`.

The sample workflow ran on a push that touched the sample, the harness, the survey or
the workflow file itself. That meant landing any of those started a run nobody asked
for, and because the dry-run input defaulted to false, that run was a counted one. On
24 Dec a merge started run 51685318795 by push while a dry run was being dispatched by
hand on the same commit, so two runs raced and the record could not say which of them
counted. Run 51685318795 is recorded here as unrequested_by_trigger and is not the
counted run.

The trigger is dispatch-only now. The choice is a required input with no default -
`dry_run` or `counted` - so a counted run cannot happen by leaving a checkbox alone;
the person dispatching has to say which one this is. A guard step refuses any run whose
event is not a dispatch, with `unrequested_by_trigger` in the log and the job summary,
so a push trigger that ever comes back stops the job instead of producing evidence
nobody asked for.


## 2026-12-24

### The caller's identity comes from Android, and the capture is bounded, named and counted
`32ba51d` - `engine/mobile_intent_survey.py`, `engine/proof_pack.py`,
`scripts/build_proof_pack_sample.py`, `scripts/proof_pack_sample_run.sh`,
`.github/workflows/proof-pack-sample.yml`,
`cases/proof-pack-sample/local-run/observation.json`,
`tests/test_proof_pack_caller_identity.py`.

The record let the caller say who it was, threw away the place where the system says it,
and could not say what it had read or whether it was evidence.

The harness UID was the harness's own `Process.myUid()` copied from its result, with
PackageManager only as a fallback, so "the caller is not the target" compared a
self-reported number against a platform one. PackageManager is asked every time now and
the harness's claim is kept beside it; a disagreement is a gap the pack names.

`dumpsys activity activities` is taken immediately after the send, with `mCallingUid` and
`mCallingPackage` stored as the system printed them, raw lines beside the values, and
`capture_delta_seconds` recording how far the capture sat from the send. Item 3 of the
nine requires the system's values.

The log buffer is captured whole after being cleared, so ActivityTaskManager's
"START u0 {...} from uid N" - written by system_server - is in it, and the record kept
`splitlines()[:400]`, the oldest lines, the part before the send. The window is now
bounded by the device's clock around the send and names the buffers it read (`main`,
`system`): bounds, first and last line index, count and a sha256 of exactly the lines
selected, with `probe.activity_start` carrying the window it searched when it finds
nothing.

A capture is stamped `kind` - `dry_run` proves the capture, `evidence` is the counted run
- and `proof_pack.record_kind_problem()` refuses a dry run as evidence. Every attempt is
written to `attempts.jsonl` as it finishes, so a failed evidence run keeps its reason and
cannot be quietly replaced; the pack requires the counted run that passed and a reason on
every attempt that did not. The workflow takes a `dry_run` input, prints the capture's
facts to the run summary so they can be read without an artifact, and a dry run builds no
pack and proposes nothing.

The committed record, written before the field existed, now carries
`kind: legacy_unclassified` and the check accepts that value as known. A record with no
`kind` at all is refused: saying nothing is not the same as being classified, and the
field exists to remove that ambiguity.


### The recorded certificate digest is the digest, not the digest plus its label
`a93ba2a` - `engine/mobile_intent_survey.py`, `tests/test_proof_pack_caller_identity.py`.

apksigner prints `Signer #1: certificate SHA-256 digest: <hex>`, and the caller record
split that line on its first colon, so the block carried
`certificate SHA-256 digest: <hex>` as the value. The hex was correct and agreed with
the pinned key, but the field exists so a reader can compare it against `signed.json`
without knowing how this parser reads a line, and a value with a label in it cannot be
compared to anything. The split is now on the last colon.

The stand-in apksigner in the test prints the real shape, label and signer number
included, and the test asserts the recorded value is the bare 64-character digest. The
double had been easier than the tool it stood in for, which is how the defect passed.


### The record names apksigner, and a null digest is a gap rather than a fact
`c969c66` - `engine/mobile_intent_survey.py`, `engine/proof_pack.py`,
`scripts/proof_pack_sample_run.sh`, `tests/test_proof_pack_caller_identity.py`.

The first run that carried the caller record came back with eight of the nine. The
harness reported its own package and UID, the device answered both UIDs, and the
enabled state, the permission field and the release version were written. Both
certificate digests were null, with the reason recorded: apksigner could not be run.
The tool had been on the runner the whole time -
`scripts/build_intent_harness_apk.sh` exports build-tools inside its own process, and
the probe run inherits none of it.

The probe now takes `--apksigner` and resolves it explicitly, with a PATH lookup as
the fallback and a named reason when it finds nothing, and writes the path it used
into the caller block so a reader can see which binary read the certificates. The run
script finds build-tools the way the harness script does and passes the path, and
refuses before probing when there is no apksigner at all.

The pack had the matching defect. A key holding null counted as recorded, so a null
certificate was read as a fact of absence and the pack named only the comparison
derived from it, hiding the two digests a reader needs. Each field now says whether
null is a value it can carry: only `permission` can, because a component with no
`android:permission` records null as the fact. A null certificate, UID, version or
hash is nobody having read it, and is a gap named by its own path.


### A claim about another application needs a run that recorded its caller
`12e36f2` - `engine/proof_pack.py`, `engine/mobile_intent_survey.py`,
`harness/intent/src/com/pct/intentharness/HarnessActivity.java`,
`scripts/build_proof_pack_sample.py`, `tests/test_proof_pack_caller_identity.py`,
`tests/test_proof_pack.py`, `cases/proof-pack-sample/out/proof-pack.json`,
`cases/proof-pack-sample/out/proof-pack.md`.

A pack could say supported about what another application can do to the build on the
strength of a run that never recorded which application called. The sample answered
that with a missing link, but a missing link is a link the builder remembered to add:
a chain that reached supported on tags alone still stood, and nothing in the pack could
say which caller fact was absent.

`engine/proof_pack.py` now carries the nine facts such a run has to record - the
harness package and the UID it ran as, a separate application signed with a different
certificate, not a shell or root or instrumentation and not the target's UID, the raw
intent, the component, the component's exported and enabled state and whether
`android:permission` guards it, the Android version and API level, the build's hash and
the raw result - and `caller_gaps()` says which of them a record leaves out. `judge()`
refuses to reach supported on a claim carrying `requires="unrelated_caller"` while a
run under it has a gap, and its sentence names the missing field, so a reader learns
what to send rather than only that something is absent. `expected_verdict()` applies
the same rule, so the pack's own check cannot disagree with the verdict it printed. A
field recorded as null is a fact ("the component has no `android:permission`"); an
absent field is not, and the two are kept apart.

The run records them: the harness writes its own package name and
`android.os.Process.myUid()` into the result, and `engine/mobile_intent_survey.py`
reads both UIDs from the device and both certificate SHA-256s from
`apksigner verify --print-certs`, writing the two comparisons out as values rather
than the conclusion "not root". The component's enabled state is written out rather
than only filtered on, and the device block gains `ro.build.version.release`.

In the sample, the caller link is read off the record instead of asserted, so the same
missing verdict now names the absent fields, and C-1 says what would change it - a run
that records its caller - because "nothing the customer could send would change it"
sat two lines from a named absent loop the customer can fill. The tag vocabulary is
untouched. `tests/test_proof_pack_caller_identity.py` holds the rule from both sides:
refused when one field is dropped, standing when all nine are present.


### The program list badges every program from the policy it already carries
`trial/badge-from-list` - automation badge from the list response.

The programs panel showed `automation: not read yet` on all 592 rows of a real
account, because a badge was only ever written when a program was opened. The list
response already carries each program's policy, so the panel now badges a row from
the text that arrived with it, through the same parse the program card uses: one
verdict per program, not one per route. Nothing extra is requested from HackerOne.

An entry now says which read earned it - `program_list` or `program_scope` - and
carries two hashes instead of one: the policy prose it read, and, only when a
program was opened, the scope assembly that read also covered. A list read never
replaces a stored scope read, and a program the list carried no policy for stays
`not read yet` rather than becoming `not stated`: no text read is not a policy that
is silent.

### Every step carries the policy sentence that governs it
`step/policy-citation` - per-step policy citation.

A hunt step now carries what it is, the sentence of the program's own policy that governs
it, quoted, and a verdict of permitted, forbidden or not stated - taken before the step
runs. A forbidden step stops before its first request and names the sentence that refused
it; a step the policy does not settle needs the user's own approval, pressed as a control
that exists only for that case, stored against the program, the step and the policy
version it was given under, and never carried to another step or to a policy that moved. Each
step also reports six inputs (policy, scope, identification, limits, class, automation),
each with its value, its source and its state: live, cached with the time of the read,
unknown with the reason, or not applicable. Three doors that started work without reading
the automation sentence - `smart_scan`, `validate/run`, `validate/findings` - now pass the
same gate `run_tool` passes, and `engine/step_doors.py` counts the doors so a new one
cannot open quietly. See `docs/STEP-POLICY.md`.

A fourth verdict, `unsettled`, covers the case the policy settles and the evidence cannot
answer: the condition is quoted, the send waits for one answer, no answer means no send and
nothing expires it into one, and the answer covers only the claim and the policy version it
was given for.


### Evidence bytes are kept, encrypted, and given an end
`9e40c06` - on `observation/evidence-store`.

A verdict pins an evidence-set hash, and a hash of a screenshot nobody kept is a
promise rather than evidence. `engine/observation/evidence.py` stores the bytes
themselves: addressed by their own sha256, so a record that names an id names
exactly those bytes and the same bytes stored twice are stored once; encrypted at
rest with AES-GCM under `ARSENAL_EVIDENCE_KEY`, with the id as associated data so
a ciphertext moved to another id does not open; and carrying the retention rule
it was stored under and the date it stops being kept. With no key the store
refuses to write, because plaintext evidence is the failure the module exists to
prevent.

A legal deletion writes a tombstone that keeps the id, the time and the reason,
so a verdict can still say what it judged and that the bytes are gone; `purge()`
deletes what the retention rule has expired.

The loop stores the response body when it is handed a store, and the verdict's
evidence set names that id beside the run. `store.get()` re-derives the bytes and
checks them against the id, which is what producible-on-demand means here.

Proved on a live target: one read-only `GET https://pct-nsm.vercel.app/` through
the loop, 200, body 3823 bytes, body sha256
`sha256:4ae7481631939e1272beb4ab463e686553285437b4f6c48e89b6b52c897dc74c`, stored
encrypted and produced again to the same hash. The verdict was `supported` by
that one run. There is still no control run, and the loop still does not check
the observation against the class it claims.

## 2026-12-23

### Extraction reads every source the page carries, and says what it did not read
- on `main` by merge from `fix/extraction-reads-every-source`.

Two fetched JavaScript bundles, 45,992 and 901,331 bytes, named no api or gateway
host at all, while the same page's HTML carried nine references to one host in
body attributes (`data-esiurl`, `data-validate-basket`,
`data-search-suggestion-endpoint`). Extraction read `href`, `src`, `action` and
the bundles, so that page came back with no surface - and nothing in the report
said the hosts were sitting in HTML the run had already fetched.

The endpoint step now reads the page's attributes (every attribute, not three of
them), its inline scripts, the JSON it embeds, its forms, its web app manifest and
its bundles. Each source's coverage is recorded by bytes, by state and by how many
references and hosts it named, and the step carries `coverage`,
`coverage_complete` and `bytes_read`, so a reader can see what was looked at.

Nothing found while a source did not answer is `cannot_determine` with the sources
named, not `empty`. A page that names no host and a run that could not look are
different facts, and the second one is not a clean result.

### A pipeline run reaches only the host it was authorised for
`f43ec32` - on `main` by merge from `fix/pipeline-guard-scope`.

`api_smart_scan` and the recon workflow's step-2 scan called `_run_one` with no
scope list, and an absent list means the scope guard is never installed in the
child at all: a tool started by either route could reach any host on the network
while the run record said it was checked against a program's scope. Each run now
gets the host it was authorised for, which is the rule the single-tool route
already follows. A pipeline tool that follows a redirect to another host is
refused, even when the same program lists that host; that is the narrow reading,
chosen deliberately over handing the guard every host the program lists.

The recon chain's step 1 is not covered by this: `api_workflow_recon` calls
`recon.run` in the app's own process, where a child-process guard cannot reach.
That needs its own mechanism, not a patch to this one.

### A run is checked against the host its argument names, and a refusal that sent nothing costs nothing
- on `main` by merge from `fix/guard-scope-reads-the-host`.

A single-tool run on `https://api.tumblr.com` under `automattic` was refused with
"Not checked: 'api.tumblr.com' is not in this run scope, so the request was not
sent", while the program card listed that asset as a URL, bounty eligible and
submission eligible. The scope check had accepted the target; the scope guard
refused it one step later. The guard compares hosts, and the route handed it the
argument as typed: `https://api.tumblr.com` is not `api.tumblr.com`. The guard now
receives the host, read with the same `extract_host` the scope check uses, so a URL
argument and a bare host give one entry and one decision. The guard's own contract
is unchanged: its entries are hosts, and it was never given the program's assets -
it is given the targets this run names.

Two smaller defects from the same run, both on the tool page. After a refused run
the RUN button stayed disabled with no message and did not come back when both
fields were retyped: the re-enable sat after the `try`, and the refusal returns from
inside it, so it is in a `finally` now. And a run the guard refused before it let a
single connection out still spent a scan of the day's allowance, while the message
said nothing was sent: the ledger can now give that one case back, decided from the
guard's own log, and a run that got even one connection out is charged as before.

### The recon routes read the policy too, so a run never goes out unidentified
`5b7caba` - on `main` by merge from `fix/recon-reads-the-policy`.

The single-tool route learned to read a program's policy before deciding what
identification to send; the recon routes still sent no header at all for a
program nobody had profiled, which is the same unidentified traffic the gate
exists to prevent. They now follow the same rule. A run sends no identification
header only when that run read the program's policy and found it asks for none;
a policy that names a header refuses, a read that fails refuses with its reason,
and nothing falls back to a reading taken earlier.

For a HackerOne program the read is a fresh program-detail fetch, the same call
the panel makes when a program is opened, paid once per run rather than once per
host and only for programs with no profile and no record. A program reached
through a stored engagement is read from the policy text that engagement carries,
because that is the document the run is authorised by. An engagement with no
policy text, or a deployment with no HackerOne key, refuses: the policy was not
read, and an unidentified run is not the alternative.

Five test modules that drive the recon routes supplied a stored engagement with
no policy text, so their runs are now refused before the thing they test happens.
They take a fixture that answers the identification question the way a run whose
policy was read answers it, and the gate's own behaviour is pinned in
tests/test_program_identification.py instead of being implied by them.

### The identification gate reads the program's policy for the run, not a profile it may not have
`7ecde55` - on `main` by merge from `fix/identification-reads-the-policy`.

The single-tool route refused every program without a hand-written profile, while
the programs list badged the same program `automation: not stated` - read and
silent. Two stores, two meanings of one word: the badge is the generic rules'
reading of a fetched policy text, the profile is a person's reading of it. So the
list told the reader a policy had been read while the gate treated it as unknown.

A program with no profile and no record now has its policy read for the run. The
gate fetches the policy fresh, bypassing this deployment's five-minute read cache,
builds the same brief the badge is built from, and reads `required_identification`
out of it. A policy that names nothing lets the run go with no identification
header, and the record says "no identification requirement in the program's
policy, read for this run from the policy text with sha256 ...". A policy that
names a header refuses, because prose cannot become a header value honestly, and
the refusal says the value needs a record. A read that fails refuses with its
reason and never falls back to a reading taken earlier.

The refusal now says which of two facts it is: "this program requires a header
this run cannot form" when a recorded requirement could not be formed, and
"identification was not established" when what is missing is the run's own
identification. The recon routes keep their behaviour: they have never refused a
program they know nothing about, and reading a policy there would put a network
call in front of every recon run on a deployment with no HackerOne key.

### An identification header comes from a record, and a program is no longer refused for a header it never asked for
`4146fc8` - on `main` by merge from `fix/program-identification-record`.

The single-tool route refused every program without a profile with "this program
requires a header this run cannot form". Nothing had read a requirement: the only
sources of a required header were a hand-written profile and Intigriti's
structured field. A program whose policy says nothing about identification was
therefore refused for a header it never asked for, and could not be run at all.

The header a program asks for is now its own record, keyed by the program handle
in `config/program_identification.json`, and seeded only where the program's
policy states it: CLEAR and Epic Games, both `X-Bug-Bounty: HackerOne-nsmso1`.
Automattic is not seeded: its policy states no identification requirement, and the
`X-tumblr-user` line is a scope instruction telling a researcher how to recognise
a blog.

A run is in one of four states and its record says which: the policy states a
requirement and the header was sent; the requirement is recorded outside a profile
and the header was sent; the policy was read and asks for none, so none is sent;
or the policy has not been read, in which case the run is refused and the refusal
says identification was not established rather than that the program requires a
header. A requirement that is recorded and cannot be formed still refuses, and
the refusal names both files a requirement can be recorded in.
### An observation model: the run, the verdict, and the record between them
`626b786` - on `observation/run-verdict-and-loop`.

A verdict that says "this is what Arsenal saw" needs three records that the
model did not have, and the first is the one everything else rests on.

**The run.** One exchange with the target: the request and the response with
their hashes, the tool and the version and the script hash, the scope, policy and
identification checks that allowed it, the timing, the count of requests, and the
reason when nothing was sent. A refusal carries a named reason from a closed
vocabulary, because an absence cannot be counted or argued with.

**Admissibility beside the verdict.** A target outside the program's scope, or a
class its policy excludes, does not contradict that the vulnerability is real; it
means the program will not take it. That is `ineligible` or `refused`, a separate
record, and `beside()` refuses to build a record where a blocking state and an
`unsupported` verdict appear together.

**The verdict.** `cannot_determine`, `supported`, `unsupported` - with
`contradicted` the only route to the last, and every revision pinning the
evidence set it judged and linking the hash of the one before it.

Around them: a pin set by content hash (profile, rules, class library, taxonomy,
scope matcher, this package, the policy and scope snapshots, the entry, the
evidence set) that refuses to write a record with a hole in it; policy text
stored once by hash with each read its own snapshot carrying program, source,
time, reader, completeness and visibility, and no token ever stored; a review
screen that is a preview bound to its input hashes and the engine version and
raises if anything tries to use it as a verdict; a word ban that applies to the
app's own words and not to a verbatim quote; and an audit chain with a sequence,
a canonical payload and a signature, which reports an unanchored entry as a
problem instead of calling a list of hashes proof.

The loop on top is one read-only replay: admissibility first, one GET/HEAD/OPTIONS
under the program's rate and identification requirements, a full run record, and
a verdict that moves from `cannot_determine` to `supported` by that run alone -
or refuses and names why. Of the eleven program profiles, four refuse it outright
(coinbase and slack because automation is not stated, vimeo and basecamp because
it is forbidden) and five state permission and name an identification header, so
the header record is a prerequisite for the demo rather than a convenience.

### Every key declares what it may spend, and a null ceiling is gone
`60ad132` - on `main` by merge from `feat/explicit-key-limits`.

The free plan shipped `rate_limit_per_minute: null`. Null has no defined meaning:
it read as "no limit" to a caller who was refused and as "the deployment default"
to whoever wrote it, so a free key had no published ceiling at all - and ten a
minute alone would still be fourteen thousand a day. Every plan now declares a
per-minute rate, a daily quota for costly operations and a concurrency ceiling,
a file that declares a null is refused when it is read, and the keys that were on
the null plan are converted to an explicit number with the conversion written to
an append-only event list: what changed, from what, to what, and why.

The numbers, as chosen: free ten a minute, a hundred costly operations a day, one
at a time; pro sixty, a thousand, three; team a hundred and twenty, five
thousand, five. A costly operation is one that runs a tool or a scan; a sign-in
check and a settings read spend none of the quota. The quota day is UTC. Over the
concurrency ceiling the next invocation is refused rather than queued, and the
slot is released on success, on failure, on timeout and by lease expiry.

A 429 now names the latest moment the caller may come back - the window opening,
the quota reset, or whichever is later - from one reading of the clock, so the
time it names and the seconds it names cannot disagree. `/settings` shows the
holder the number, what is left, when it resets and when the key expires; the
admin view shows the same number from the same function.

### What was observed before `cfbe523` landed
`cfbe523` - written after that commit was pushed, as its own commit, rather than
back-dated into it.

Observed before pushing `cfbe523`: one full-suite run on the same change reached 96%
of 228 test files with no failure, then the process ended without printing its
summary; chunks 0-3 (152 files) ran 3,084 tests with 0 failures, 0 errors and 9
skips; the five `test_validation_*` files, the only files in the unobserved tail that
touch the program brief or the badge, ran 28 tests with 0 failures.

Not observed: a chunk-level count for chunks 4 and 5, and a summary line from any
single run of the whole suite.
### A record can be deleted, and the deletion is the only thing that stays
`bb30aaf` - `app.py`, `engine/access.py`, `engine/audit.py`,
`tests/test_access_delete.py`, `docs/ACCESS.md`, `docs/API.md`.

A walkthrough left an approved request and a suspended caller in the live store
and there was no way to take them out: a caller that was suspended stayed in the
list for good, and `DELETE` on either route answered `404`. `DELETE
/api/admin/requests/<id>` now removes a request whatever its status, and
`DELETE /api/admin/callers/<id>` removes a caller.

A caller's key is revoked in the same save that removes the caller - the digest
joins the revoked set and the record leaves the document together - so no
delete, and no half-failure, can leave a working key behind. The route revokes
a live key rather than refusing it, and the test says which. A caller issued
from `config/api_keys.json` is refused (`409` `caller_in_baseline`), because its
key is in the committed file and deleting the runtime record would leave it
working and the caller back on the next read.

The personal data goes: name, address, use case, address hash, label, note,
hash. What stays is a deletion record naming when, who and what kind of object,
and nothing else - not the person, the address, an object id or the key. `GET
/api/admin/deletions` reads them, and every deletion writes the same line to the
audit log: stderr, and `ARSENAL_ADMIN_LOG` when a deployment has a volume.


### The validation gate is merged as a rejection gate, and no finding has been validated yet
`fb25357` - `CHANGELOG.md`, and the six commits it merges: `9ffe134`, `345f0a6`,
`e4ab189`, `05b15bb`, `8706f9a`, `88de034`.

Merging this makes the gate a rejection gate. It does not make it a proof of
validation, and the number of findings it has validated is still zero.

That is the result of the first real test rather than a shortfall in it. The three
findings that were raised on real hosts and withdrawn were re-run through the gate,
and it judges none of them: with the posture rule in place it sends nothing at all,
because neither snapchat nor epicgames has a posture that was read, and with the
operator's override recorded it judges one and refuses the other two for stated
reasons. A gate that will not send on the operator's authority alone, and will not
call a finding gone when it never compared anything, produces rejections before it
produces confirmations. The first confirmed finding will be the first time a program's
posture was read and a recorded request still carried its condition.

The three findings, row by row, with the override recorded: developer.playcanvas.com,
`could_not_validate` (`no_comparable_evidence` - a boolean-differential names no value
to compare); kit.snapchat.com, `could_not_validate` (`no_comparable_evidence` - the
same); help.sketchfab.com, `not_validated` (the answer was a 302 whose Location named
help.sketchfab.com, the same host the request went to, so the payload was carried in
the query and the browser went nowhere). Without the override all three are
`could_not_validate` with `posture_unknown` and no request is sent.

### A tool page is as wide as the phone it is on
`65d8182` - `templates/tool_detail.html`, `static/css/style.css`.

Every tool page laid out at 980px and was shrunk to fit a phone, because the page
had no viewport meta - the reason the key fields were hard to find. With the meta
added the page was still 468px wide inside a 390 viewport: `1fr` is
`minmax(auto, 1fr)`, so the grid track kept its content's min-content width. The
narrow rule is now `minmax(0, 1fr)` with `min-width: 0` on the children, the radar
canvas capped at 100%, and long code and terminal lines wrapped. Measured at 320,
390 and 1280: `scrollWidth` equals `innerWidth` at all three.

### One policy assembly, one hash
`4ac1595` - `engine/program_automation.py`, `app.py`,
`tests/test_program_automation.py`.

The badge cached a hash of the prose policy alone, while the collection run hashed
its own assembly of in-scope, out-of-scope, rules of engagement and FAQ text, so the
two could never be compared. `policy_text()` now joins the prose policy, every
in-scope text, every out-of-scope text, the rules-of-engagement description and each
FAQ question with its answer, a blank line between, UTF-8 with replacement, and the
badge hashes that. HackerOne, which feeds the cache, publishes three of the four
parts: it has no separate rules-of-engagement field and no FAQ, and the missing
parts are named in the `pdqcomprivate` decision record rather than faked.

The hash is built from the parts each platform actually publishes, not from a fixed
five. A program whose platform gains a field, or a reader that assembles one more,
gets a different hash for the same unchanged policy - so "the hash changed" here
means "the input changed", and it is not evidence that the program rewrote
anything.

**The hash input changed, so cached badges keyed to the old hash miss.** Until each
program's policy is read again, its row reads `not stated`. That is the safe
direction - a miss never shows a permission - and it is not a regression: the list
will look emptier for a while. A badge is also comparable within a platform and not
across platforms, because the two publish different fields; the workbench says so
where the program list is.

### The claims check is a registry, the debt is visible where the numbers are
`9909ee1`, `f994530` - `app.py`, `templates/tool_detail.html`,
`templates/workbench.html`, `static/css/style.css`, `.github/workflows/ci.yml`,
`hunt-scripts/interface_claims_register.py`, `data/interface_claims.json`,
`docs/INTERFACE-CLAIMS.md`, `tests/test_interface_claims.py`.

It classified the numbers that exist and did not fail the build on them, so calling
it a gate was wrong: main is green with 276 numbers at `none`. It is a registry. The
tool page prints "Not measured. These five numbers come from this tool's record, not
from a test" under the radar, driven by the register, so the label goes when a vector
earns a provenance. CI runs the register as its own step, and a test runs that exact
command against a `tools.json` that gained one unsourced record and reads exit 1;
with the rule renamed the test goes red, which is how it was shown to fire. The
register also stopped claiming the confidence score orders the tool listing - it
does not; it only picks the canonical tool in a group - and the workbench says so
where the tool list is.

### A bare scanning prohibition is forbidden, and the decision carries its history
`8a20422` - `config/program_brief.json`, `tests/test_program_automation.py`.

"Scanning is strictly prohibited." names no automation, so the parse left it `not
stated` and the call was the owner's. He made it: it forbids automated scanning. The
record says what changed and why: classified `not_stated` before, the phrase set had
no bare scanning prohibition, the gap is closed by adding
`scanning is (strictly) prohibited|forbidden`, and the classification changes because
the rule changed, not because the text did. It says nothing about rate and nothing
about manual testing, and neither is inferred. Prohibitions found on the 115-row
export go from 24 of 25 to 25 of 25.

### A permission is not taken from a sentence that refuses something
`3c968bc` - `config/program_brief.json`, `engine/program_brief.py`,
`tests/test_program_automation.py`.

Dropbox writes "sending reports from automated tools without verifying them will
immediately disqualify the report". The words name automated tools, the sentence
refuses what they produce, and the parse read it as a permission - the rate-field
trap one level down. A `refusal_context` phrase family marks a sentence that
disqualifies, rejects or declines, and a permission or a validation requirement
quoted out of one is `forbidden`, with the refusal sentence kept as the quote.
### A program whose posture was never read gets no validation request
`8706f9a` - `engine/validation.py`, `engine/pipeline.py`, `app.py`,
`tests/test_validation.py`, `tests/test_validation_posture.py`,
`tests/test_validation_reissue.py`, `tests/test_validation_stage.py`,
`tests/test_validation_redirect.py`, `hunt-scripts/replay_withdrawn_findings.py`,
`hunt-scripts/manifest.json`.

The gate confirms a finding by re-issuing its own request, and it did that on any
program whose rules it could not read: the summary said "unknown" and the request
went out on the operator's authority, with nothing behind it. It is the rule the
automation badge already follows now - permitted only where the policy was read. A
program with no posture gets no validation request and every finding says
`could_not_validate` with `posture_unknown`. The operator can still say yes
explicitly: the consent travels with the run, and the summary records
`posture_override` and its source rather than presenting an override as a
permission. Three requests went to three real hosts before this rule existed, on the
operator's authority alone. On the three withdrawn findings: by default 3 entered and
none was judged, with no request sent; with the override recorded, 3 were judged and
1 request was used.

### A finding is only "not validated" when the gate actually compared something
`05b15bb` - `engine/validation.py`, `tests/test_validation_evidence.py`.

`not_validated` means the request was re-issued, the same condition was compared, and
it was gone. The gate also used it when it could not find anything to compare: a tool
that records its evidence as a request line leaves no payload beside the request, so
the gate matched the finding's own description against the answer - and a sentence no
answer carries is "absent" every time. On the two withdrawn SQLi findings it said the
response no longer carried `' parameter arsenal'`, which reads as "the condition is
gone". A finding whose record states its condition as a description and names no value
that was sent now comes out `could_not_validate` with `no_comparable_evidence`, and no
request is spent on it. Whitespace is the test: a payload, a header name and a version
string are one token; a sentence is not.

### An open redirect is confirmed by the Location's host, not by the payload in the text
`e4ab189` - `engine/validation.py`, `tests/test_validation_redirect.py`,
`hunt-scripts/replay_withdrawn_findings.py`, `hunt-scripts/manifest.json`.

A locale redirect that carries the parameter along -
`/?return_to=//example.org/` answering `Location: /en/?return_to=//example.org/` -
contains the payload twice and sends the browser nowhere. It was raised as a
vulnerable open redirect on a live host and withdrawn. The tool reads the Location's
host now; the gate did not read the Location at all, so the same finding would have
been confirmed again one step later. A redirect finding is judged on that header: the
Location's host has to differ from the host the request went to, and has to be the host
the payload asked for. A lookalike (`example.org.evil.test`) is not the payload's host,
and a relative Location is a path on this site. The payload is read from the query of
the recorded request, because a redirect tool records a request line and writes no
payload beside it.

### The three withdrawn findings are re-run through the gate, and the run says what it could not read
`345f0a6` - `hunt-scripts/replay_withdrawn_findings.py`, `hunt-scripts/manifest.json`.

Three findings were raised on live hosts and withdrawn, and not one of their case
records carries a validation state: the gate existed and had never touched a real
finding. `hunt-scripts/replay_withdrawn_findings.py` rebuilds each finding from its
case record - the recorded target with the payload the record names - says in every
line that the request was rebuilt, and sends nothing under `--dry-run`. It is recorded
in the hunt-scripts manifest with the five fields. The first run answered 0 of 3
validated, and the sentences it answered with are what produced the two changes above.

### Validation runs inside the run, under the run's own limits
`9ffe134` - `engine/pipeline.py`, `app.py`, `tests/conftest.py`,
`tests/test_validation_stage.py`.

The gate was an endpoint somebody called afterwards, so every finding a run produced
was a candidate presented as a result. It is a stage of the run now, after the findings
are collected and before the run closes, on all three routes that produce them. Because
a re-issue puts a request on the target, the stage is held to the run's own plan: the
profile the gate decided under, the per-host rate over the module's one-a-second floor,
and what is left of the run's request cap rather than a fresh one. A run suspended
because the target showed strain sends nothing further. A run with no target - a local
file - is left as it was, because there is no scope entry and no request to re-issue. A
stage that fails costs the run nothing: the findings keep their states absent rather
than the run losing its result.

### Every number on a tool page now carries a state and a source, and the ones that do not are the inventory
`794fba7` - `data/interface_claims.json`, `docs/INTERFACE-CLAIMS.md`,
`hunt-scripts/interface_claims_register.py`, `hunt-scripts/manifest.json`,
`tests/test_interface_claims.py`.

The tool pages draw an Accuracy / Coverage / Ease of Use / Speed / Stealth radar and
order the listing by a confidence score, and neither number was measured. 143 of the
175 records carry the same vector; the score is the review file's existence, 90 when
`data/reviews/<id>.md` is there and 50 when it is not.

The register names those numbers and gives each one the state it is actually in:
computed from rows with the computation named and resolvable in the tree, a recorded
decision with where it was decided and who, a quote with its source and the date it
was read, or none of the three. `none` is an answer and not a label: it is allowed
only in the inventory, it carries the date the debt was frozen and a sentence saying
what would make the number legitimate, and a number that arrives tomorrow cannot come
in that way. Nothing is labelled to make a build pass - a hand-set score in a group
that says computed fails, a computed state that names nothing in the tree fails, a
record carrying a number no group covers fails, and a group whose count the registry
does not have fails.

The inventory is what there is to decide on: `docs/INTERFACE-CLAIMS.md`, generated
from the register, lists every value in use with the records that carry it, its state
and what would make it legitimate. It reads: 170 records carrying a vector in 20
values, 143 of them identical; 175 scores, of which 69 are the review-file formula
and 106 state a value it does not produce, in 8 values. Counted from the registry,
not typed.

The script is the first entry in `hunt-scripts/`, recorded the way the rule of
2026-12-23 asks - the problem it solved, the input, the output, the date and the
evidence, in its own header and in the manifest - and the check refuses a script in
that directory that is not recorded, a record whose fields disagree with the script,
or an entry whose script is gone.

### A probe that asks whether a composed link reaches the token login
`f9bb3b0` - `scripts/capital_ott_probe.sh`, `.github/workflows/capital-ott-probe.yml`.

The one-time-token page ends with a question it could not answer from the code: whether a
device's dynamic-link handling returns a composed URL's `link` value as the deep link the
router matches on. This is the run that asks it. One link, sent once, from the
zero-permission harness to `MainActivity`, with the network cut and the cut proved before
the intent goes out; the token in it is synthetic, so the stage can show the routing and
cannot show a login.

The answer is read from the app's own log lines rather than from a summary: the dynamic
link being handed to the router, the startup dispatch, and the command that carries the
token. A run that cannot see those lines reports `cannot_determine` with the reason and the
markers it looked for, which is a different thing from a run that saw the link and nothing
happened.

It is its own workflow file. `android-emulator.yml` starts the Grab jobs on any push that
touches it, and there is a standing instruction that nothing goes to a Grab host, so a
probe that needs its own run cannot share that file.

### A link whose path is /ott logs the app in with the token it carries
`da76360` - `cases/capital-com-one-time-token.md`.

The app's deep-link routing lives in its own JavaScript, so that is where it was read.
The Firebase dynamic-link handler passes the plugin's `deepLink` string to the router; the
router matches on the pathname alone; `/ott` is one of the 34 registered selectors; its
extractor turns the query's `t` into an `ONE_TIME_TOKEN` event; and the startup handler's
`onOneTimeToken` logs in with that token whenever the app is not already logged in. There
is no screen and no confirmation between the link and the login request.

The manifest decides what can be delivered. On `capital.com` all 195 `https` entries name
their path or pattern explicitly and `/ott` is not among them; `capitaltrading.page.link`
is claimed with `pathPrefix="/"` on both schemes, which is the host a composed dynamic
link would use.

The page records this as a code path and says what it does not establish: that a composed
dynamic link reaches the router as an attacker's `deepLink`, that a token minted for one
account is accepted on another device, and that an operator can obtain a token for their
own account at all. Each one decides whether it is reportable, and the emulator probe is
the next stage rather than a conclusion.

### The exported Facebook shim loads nothing, and the page says so
`ae4a283` - `cases/capital-com-route-to-webview.md`.

The WebView walk said two components load a URL taken from an Intent and named
`com.facebook.CustomTabActivity` as one of them. The method table does not support that:
the activity has five methods and none of them calls `loadUrl` or `loadData`. What its
`onCreate` does is read the intent's data string, put it into `CustomTabMainActivity`'s
`EXTRA_URL` and start that activity for a result. `CustomTabMainActivity` is not exported,
and the URL it opens is a Facebook dialog URL in Chrome, built from a caller-supplied
action string that cannot change the host.

The count of Intent to WebView-load paths in this build is one:
`saschpe/android/customtabs/WebViewActivity.onCreate`, which is not exported. The page also
said ten methods call a WebView load; the table has 56 across 42 classes. The wrong lines
stay in the page struck through, with the measured table and the predicate that produces it
underneath, so a reader sees what was corrected instead of a page that quietly changed.

The emulator probe queued behind that claim is dropped rather than run: it would have sent
three URIs to a component that never loads them. The remaining surface is the app's own web
layer, where the deep links are actually routed, and the next probe drives that.

### No deep link reaches a native WebView load; one exported shim opens a URL it is given
`7454be6` - `cases/capital-com-route-to-webview.md`.

The question that decides whether the Capital.com surface is worth anything was answered
from the method table rather than from an assumption. `MainActivity`, which every one of
the 197 deep links lands on, has two methods: `<init>` and `onCreate`. `onCreate` reads
one thing from the intent - the boolean extra `cdvStartInBackground` - and loads the URL
from the Cordova configuration, not the URI it was opened with. So a deep link opens the
app and the app's own web layer routes it; no native code hands the URI to a WebView.

Two components do load a URL taken from an Intent. `com.facebook.CustomTabActivity` is
exported with no permission, which is its purpose: any app can ask the trading app to
show a page in a custom tab. `saschpe/android/customtabs/WebViewActivity` does the same
and is not exported, so another app cannot reach it. Everything else that calls `loadUrl`
is the app's own Cordova layer, driven by its JavaScript.

The exported shim is a candidate and not a finding: the impact it could demonstrate is
presentation, and a custom tab carries the browser's session rather than the app's
WebView state. Whether it can be made to load a `javascript:` or `intent:` URI, or reach
an app-owned origin with the app's own cookies, is a test for the harness on the
emulator, not a reading of the DEX.

### The DEX reader stops refusing a package over a five-byte array
`1976e5e` - `data/scripts/dex_code.py`, `tests/test_dex_code.py`.

`dex_code` walks every instruction stream and refuses the package when a stream does
not end exactly where its header says, which is the rule that keeps it from reporting a
method nobody wrote. The width it gave a `fill-array-data` payload was wrong: it rounded
the array's bytes up to four and added two units for each block, so a five-byte array
read as four units instead of three. The walk then ended one unit past the method's own
count and refused the whole file.

The Capital.com store build is where it showed: `classes.dex`, `code_item` at 3860276,
17 units, payload ident `0x0300`, `element_width` 1, `size` 5. The package now decodes -
8,134 classes and 65,455 methods in `classes.dex`, 7,825 and 59,168 in `classes2.dex`,
9,058 and 65,390 in `classes3.dex` - and the regression test is the method's own bytes,
so the padding rule is pinned to what ART writes rather than to what the spec reads like.

### The Capital.com surface, read offline: 197 deep links and one unguarded provider
`e98c646` - `cases/capital-com-surface.json`.

With gate 4 open, the store build was read without installing anything. The manifest
audit resolves the effective export state rather than the declared attribute: three
activities are reachable by any app with no permission, four receivers, one service and
one provider. `com.capital.trading.MainActivity` answers 197 deep links over three
schemes - 195 https, the Firebase Dynamic Links host, and one `fbconnect://` - and every
one of them is reachable by an app holding no permission. The paths are the app's own
screens: `addAccount`, `mt4LoginDetails`, `trading/uploadDocument`, `resumeRegistration`,
`trading/resetPassword`, `fundAccount`, `historyFunds`, `liveChat`, and a pair of
regex path patterns of the shape `capital.com/.*-aandeelprijs`.

`com.facebook.FacebookContentProvider` is exported with no permission and no read or
write permission on it, which is the one component on the list that hands another app a
data path rather than a screen. `apk_surface` also reports a Google API key literal in
`classes2.dex`, and the program's own out-of-scope list closes third-party keys that are
restricted or cannot reach sensitive data - so that is a candidate only if the key turns
out to be unrestricted and able to do something privileged, and the test that settles it
is named rather than assumed.

None of this is a finding yet. An exported component and a deep link are the surface, not
the impact, and this program says so in the same sentence that closes the seven mobile
classes: what pays is a demonstrated impact across a trust boundary. The next stage is
the one that answers it - what each of those paths does with its parameters, and whether
any of them reaches a WebView, a file or a privileged action with caller-controlled data.

### The store build of the Capital.com app runs on the emulator, so gate 4 is open
`ab8fd9f` - `config/mobile_environments.json`, `cases/capital-com-route.json`.

The route said the path was blocked at the environment gate and named the test that
settles it. The test ran: the pinned store build of `com.capital.trading` (sha256
635fc03b8f1018bf3c2b17df865c5500accef08c2b04426cd60e72a6eecb8c51, version 1.66.0) was
fetched, proven by `apk_provenance`, installed with `adb install` returning 0, and
launched cold into `com.capital.trading/.MainActivity`.

The process was still alive and holding window focus at 61 seconds. Logcat carried 5,769
lines and an empty crash buffer, with no Play Integrity, SafetyNet, tamper or root check
firing; DroidGuard started and the app kept running. Nothing was sent beyond what the app
itself did on launch, nothing was instrumented and the APK was not modified, so the
observation is of the vendor's build as it ships.

That observation is recorded in `config/mobile_environments.json` with the run, the
commit, the probe and the artifact that produced it, which is the only way the gate reads
an entry at all. With it the route moves: gates 1 to 7 now read open or bounded, and the
first stop is gate 8, the Signal requirement, which asks a HackerOne question of an
Intigriti program and is recorded as unknown rather than assumed.

### Capital.com is a recorded program, and its store build gets the same launch probe
`5010876` - `config/mobile_stages.json`, `data/policies/capitalcom.md`,
`cases/capital-com-program.json`, `cases/capital-com-program-page.txt`,
`cases/capital-com-apk-provenance.json`, `cases/capital-com-route.json`,
`.github/workflows/android-emulator.yml`, `scripts/launch_probe.sh`.

The wave moved to an Intigriti program, and the chain's first question is the same one
it asks of any program: what does the live policy say about each stage. Capital.com's
page was read at 00:13 on 2026-12-23, signed out, and kept as it came in
`cases/capital-com-program-page.txt`; the scope and the tooling ceiling came from the
researcher API in the same pass. The record quotes the sentences the states rest on:
`discover` is not governed, `unpack` and `analyse` are offline, and `produce` is
bounded - the in-scope sentence allows a demonstrated impact, and the exclusions close
the means and the results around it (no runtime manipulation in a modified environment,
nothing that only works on a rooted device, no crash-only result on a malformed scheme,
and no report that is only an automated scanner's output). Seven mobile classes are
closed by name, so a lead has to cross a trust boundary rather than sit inside one of
the seven.

`engine/mobile_route.py` then answered for a produce lead before any work was done: the
path is blocked at gate 4, the environment, and the gate names what settles it - install
the store build on the emulator, launch it, read logcat for a Play Integrity or
root-detection refusal, and record the run, the commit and the probe beside the result.
That answer is in `cases/capital-com-route.json`.

The store build was fetched from Aptoide's pool and proven before anything was written:
`apk_provenance` reports `proven`, with v1 and v2 both verifying over the bytes, both
signers the same certificate (CN=Siarhei Hupalovich, sha256 7b:da:cf:08:52:15:03:3d),
all 4,699 manifest entries covered, package `com.capital.trading`, sha256
635fc03b8f1018bf3c2b17df865c5500accef08c2b04426cd60e72a6eecb8c51. The certificate names
a person rather than the company; the record says so instead of reading ownership into
it.

The second half is the gate's own test. `grab-launch` proved the pattern for one
package; the probe it calls is now parameterised (`TARGET_PACKAGE`, `TARGET_APK`,
`TARGET_APK_SHA256`, `TARGET_LAUNCH_OUT`, with the Grab-named variables still honoured)
and renamed `scripts/launch_probe.sh`, and a `capital-launch` job runs the same body for
`com.capital.trading` with its URL and hash pinned and its signer expected. Grab's job
keeps its inputs and its check name unchanged, so nothing that reads that check name
sees a different job.

## 2026-12-22

### The code inside an APK, walked instruction by instruction
`5c7c53b` - `data/scripts/dex_code.py`, `skills/re/dex-code/SKILL.md`, `tests/test_dex_code.py`, `tests/re_fixtures.py`, `docs/REVERSE-ENGINEERING.md`, `config/program_rules.json`, `engine/controls.py`.

The APK reader before this one says in its own limits what it cannot do: it attributes a string to the DEX that carries it and not to the method that loads it, because that needs the instruction stream. This is that step. `dex_code` reads the method tables, the class data and every code item, walks each method's instructions far enough to resolve the strings it loads, the methods it calls, the fields it touches and the types it builds, hashes each method's own instruction bytes, and runs the catalogue's own credential detector over the literals the code actually loads - so a hit is a class and a method rather than a string in a pool. It also inventories the API families a review starts from: process execution, reflection, dynamic code loading, WebView bridges, crypto, SMS, each carrying the call that reaches it.

The proving step is a re-derivation rather than a reading. Every literal the tool attributes to a method is found by scanning that method's own bytes for the `const-string` carrying the literal's pool index, a path with no decoder in it, and required to be absent from the methods that do not load it. The same container built without the credentials reports none while the API inventory is unchanged; one instruction unit off one method moves exactly that method's digest; an opcode the format does not define and an instruction too wide for the units the method declares both refuse the package with the checksum and signature recomputed, so the reader has to notice the defect itself. The fixture is a DEX written field by field, now with a map list, so a real parser accepts it: androguard reads the same file and reports the same classes, methods and per-method literals, in a check that skips where it is not installed because it is not a dependency.

Credential values are redacted in the payload and kept only in the local full document, on the rule that a report carrying the secret is a second leak.

### REA behind one gate, and its answer recorded as a claim
`ec9385f` - `data/scripts/rea_adapter.py`, `skills/re/native-decompile/SKILL.md`, `tests/test_rea_adapter.py`, `docs/REA-ADMISSION.md`, `docs/REVERSE-ENGINEERING.md`, `tests/test_admission.py`, `tests/test_rea_admission.py`.

The owner's decision was that REA stays for disassembly and reassembly as suits the files, and `docs/REA-ADMISSION.md` listed the conditions a wrapper would have to meet. They are code now, and `rea_adapter` is the only path from this repository to it: the version pinned to `rea-agents 7.2.0`, enforced on the installed distribution and again on the version the server reports at the handshake; Ghidra only, passed explicitly on every call; an allow-list of two capabilities with the server's own tool list read at the handshake, so a capability it does not advertise is refused by name; stdio only, because REA's HTTP listener is plain HTTP with no client authentication; nothing installed at run time, so an absent package is a refusal rather than a download; the program and the target on every call, with the binary confined to the run's sandbox.

What the answer is worth is in the payload. A decompiler's reading is not a finding, so it arrives with `confidence: tentative` and a `claims` field naming the comparison that would make it evidence. **That comparison is not made**: admission condition 7 needs the real server and a Ghidra licence, and neither is installed here, so today the wrapper refuses with `rea_absent` and the skill says so in the same words. The gate and the transport are proved against a stand-in MCP server laid out the way pip lays a distribution out - same entry point, same JSON-RPC frames - one test per admission condition, including a server that offers `run_process` and `push_to_device` and is still answered only an allow-listed capability.

### A run belongs to its caller, a price belongs to a verdict, and a key leaves a record
`1e083fd` - `app.py`, `engine/history.py`, `engine/billing.py`, `engine/first_result.py`, `engine/usage.py`, `engine/security.py`, `tests/test_billing.py`, `tests/test_first_result.py`, `tests/test_usage.py`, `tests/test_history_owner.py`, `tests/test_ownership_api.py`, `docs/RUN_HISTORY.md`, `docs/MONEY.md`, `docs/ACCESS.md`.

A client token went out into the world today and three things were true at once: any key could read every caller's runs, nothing said what a run was worth before billing it, and nothing recorded what a token did.

**Ownership.** Every kept run now carries its owner - the caller's key label and caller id - and every read is filtered by it: the target list, the target detail, one run, its export, and the validate route that can rewrite a run's findings. Another caller's run answers `404` rather than `403`, because whether it exists is that caller's information. The admin view is the only reader that sees across callers, and `POST /api/admin/history/claim` hands the runs kept before owners existed to one caller by label, once, saying how many it moved and `Nothing to move` the second time. A key that used to read everything now reads its own runs; that is the change.

**The gate.** `engine/billing.py` prices a tool's verdict, not a request: a price attaches to `found` or `no_finding_in_checked_scope` and is refused by name on `not-checked`, an order counts billable and not-checked runs separately and never adds them, an order with an unpriced billable line has no total rather than a wrong one, and a price is a whole number of a named currency's minor unit. This build supplies no price - the mechanism is here, the business model is not. `engine/first_result.py` keeps the state a rule about "after the first successful hunt" needs and which did not exist: per caller, the day and the run they first had a verified result, and only `found` or `no_finding_in_checked_scope` can set it. Nothing enforces it.

**The record.** `engine/usage.py` writes one entry per authenticated tool call - label, tool, target, time, outcome - into the deployment's state store, bounded and counted, and a failed write never fails a caller's request. A refused call is its own kind of entry, which is the line that answers what a token tried. `GET /api/admin/usage` reads it, with counts per label and the first-verified-result summary. A record, not a monitor: nothing alerts, polls, or reads a caller's result.

### The capability page's numbers come from the repository, and a test keeps them there
`PENDING` - `scripts/generate-registry.py`, `tests/test_capability_map.py`, `docs/capability-map.json`.

A published page maps the tool registry against a client's roadmap, and every number on it comes from this repository: the generator reads `data/tools.json`, `engine/controls.py`, `engine/class_library.py`, `skills/re` and `docs/BENCHMARK.md`, writes the page's `registry.ts` stamped with the commit, and writes `docs/capability-map.json` as the snapshot the page is checked against. It also refuses to finish when the page names a tool id that is not in the registry, which is how one was caught.

`tests/test_capability_map.py` holds the snapshot to the rows it was generated from - id counts, the live and retired id lists, the functional groups, the skills, the classes and the fixture counts - so a page that states counts cannot drift the way `docs/TARGET-TYPES.md` did. The snapshot was regenerated against `main` when this landed, and it moved: 175 ids rather than 173, 94 live rather than 92, 39 fixtures rather than 38, because the APK instruction reader and the REA gate arrived on `main` after the page was first built. The lock is what makes that visible instead of letting the page keep yesterday's counts.



### A control's fixture belongs to the sandbox it was copied into
`PENDING` - `engine/controls.py`, `tests/test_benchmark_denominators.py`.

`fixture_for()` cached the copied control fixture by tool id alone. A fixture copied into one work directory is outside the next one, and the runner refuses a path outside the sandbox - so a check that ran after another test had touched the controls failed with `Path arguments must stay inside the tool sandbox directory`, depending only on the order the suite happened to run in. The cache is now keyed by the tool and the sandbox, so each work directory gets its own copy, and a test holds it.


### The detection rate counts the samples it could not answer
`PENDING` - `scripts/benchmark.py`, `tests/test_benchmark_denominators.py`.

`write_report()` computed `positives, negatives = tp + fn, fp + tn`, which is a denominator made of the samples the tool happened to classify. Every `cannot_determine` and every crash fell out of it, so the detection rate the product quotes was computed over the subset that answered - at `1b29c30`, 5 of 35 samples, and the report still read 16 of 16 positives. That is the same shape as the false zero the proof pack exists to prevent, one level up: a number that looks better because the cases it could not settle were never counted.

The denominators are now the fixtures that actually ran, by side. The report prints six rows with their own denominators - true positive and false negative over the positives run, true negative and false positive over the negatives run, `cannot_determine` and run failure over both - and the sample total on its own line so the arithmetic closes on the face of the report. Precision, recall and the false positive rate stay, labelled as being over classified samples with the excluded count beside them, and the rate over every positive run is stated separately. A guard in `write_report()` sums the six states and refuses to write the report at all when they do not equal the fixtures that ran, which is the check that would have caught this.

At `1b29c30` the honest numbers are: 16 true positives of 18 positives run (88.9%), 0 false negatives, 14 true negatives of 17 negatives run, 0 false positives, 4 `cannot_determine`, 1 run failure, 35 samples.


### The door fits a phone, and the sample stops contradicting itself
`PENDING` - `templates/index.html`, `templates/sample.html`, `engine/sample_pack.py`, `static/css/style.css`, `tests/test_sample.py`, `tests/test_door.py`.

The home page carried no viewport meta, so a phone laid it out at the browser's default 980 px and shrank the result: the door read as a desktop page squeezed into a handset, with most of the screen empty. It now declares `width=device-width, initial-scale=1`, as the sample and pilot pages already did.

Every table in the sample pack sat directly in its column, so a table whose content was wider than that column made the whole page scroll sideways - at 390 px the widest row reached 823 px inside a 326 px box. Each table is now inside a box that scrolls horizontally, so the page itself never does and no column is cut off without a scrollbar saying it is there. The verdict cards a phone shows wrap a long identifier instead of widening the card past the screen.

The hand-written "Read this first" box said the sample build was "signed with a key generated in the job that built it". That was true before the sample was signed off the runner, and false afterwards: the pack below it says the build is signed by the case's one fixed test-only key, pinned, and that this is not the vendor's. The box now says what the pack says. A test holds the two sentences together, and another holds every pack table inside its scroll box.

### The home page stops selling tools, the request form gets a claim, and a request is stored once and announced once
`PENDING` - `templates/index.html`, `templates/pilot.html`, `templates/sample.html`, `templates/admin.html`, `static/css/style.css`, `static/js/admin.js`, `engine/pilot.py`, `app.py`, `README.md`, `docs/PILOT.md`, `cases/proof-pack-sample/out/proof-pack.md`, `tests/test_door.py`, `tests/test_pilot.py`.

The home page carried a scanning panel, a reload control and a link to the tool API. A visitor read it as a console to run tools against a target, which is not what is sold here and not what is promised. Those come off the page and off its scripts; in their place is one line: the tools and their governance are documented in the repository, and the pack runs no scan against a customer's target. The routes behind the panels stay where they are and now have a test that calls the scan route and the tool API with no key, no session and no referer and asserts 401 or 403 - hiding a door is not closing it.

The request form gains a required sentence near the top: the claim, in the customer's own words. The price reads "499 EUR for one build, up to three claims. A fourth claim or a second build is a quote. Requesting a review costs nothing." The no-touch promise is cut to what is true: the build is read, the policy is quoted or its silence recorded, and nothing is run against anybody. The `cannot_determine` verdict is defined as a critical link that is the customer's unverified evidence, is missing, or was checked and is inconclusive, and the pack names which; `contradicted` is the only route to `unsupported`.

The console that lived on the home page also carried the only page-level findings panels, the session box, the history button and the validation bar. They leave with it. Their routes and the shared client stay, and the tests that pinned those panels now pin what is true: the client keeps the wiring, the tool page is where the console is called, and the door carries none of it. The tool page versions its static files, which the door's page used to do for it.

A request is now one field in a hash keyed by its case id, with a separate time-ordered index, an atomic single-field delete and a tombstone holding the id and the deletion time and nothing else. The old single-document key is migrated on demand with before and after counts, and left readable. Every storage failure - no store, timeout, refused credential, quota, a document that is not JSON - answers 503 and says nothing was stored, with no internal reason in the page and no case id. The form carries an idempotency key made at render time, so a resend resolves to the request that already exists. The cap refuses a new request with a clear message rather than dropping the oldest. A delete button sits in `/admin` behind the admin secret, a CSRF header and a confirmation.

A key can be re-issued from `/admin`: one action mints a new key for an existing caller, shows it once in the same copy-and-warn box approval uses, and stops the old one resolving on that caller's next request. The old digest joins a revoked set the access layer consults **before** the committed key file, so a caller whose key came from `config/api_keys.json` is covered too - replacing the hash alone would have left the file's copy of the old key working. The key stays on screen until it is dismissed, and leaving the page with one showing asks first, because a key shown once and lost to a reload is a caller nobody can use.

`/admin` says what its statuses mean: a refused secret, a route that is not in this deployment, a deployment that is gone, too many attempts, a server failure - one sentence each, never a bare number. The caller button reads **Revoke** rather than Suspend, because a person who reads Suspend believes it is temporary while it refuses the key on its next request, and a revoked caller reads as revoked in the table. The old single-document pilot key is copied into the new shape on the first read of the admin list, so one deploy turns the door on with no separate migration step.

The announcement is Telegram, and only Telegram: on a durable write the server posts to the Bot API, and the message carries the request id, the arrival time and the `/admin` link and nothing else. `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are set in Vercel by the owner; there is no fallback transport and no default chat. With either absent, or with the send failing, the request is still stored and the announcement is marked `failed` with its reason, which `/admin` shows and offers to retry; the visitor's answer never depends on it. `GET /api/admin/pilot/telegram-chat-id` reads the bot's latest chat id with `getUpdates` and shows it to the owner alone, so `TELEGRAM_CHAT_ID` is read rather than guessed; it sends nothing and never calls `setWebhook`.

### The narrow cards sit in the verdicts section, and the scroll notice sits with a table
`0ba50e9` - `engine/sample_pack.py`, `templates/sample.html`, `static/css/style.css`, `tests/test_sample.py`.

The cards were rendered at the top of the page, so a phone opened on three verdicts before the document had said what it was about - the same content as the wide page and a different document. They are now inserted into the rendered pack where the table is: immediately after the verdict block and under the pack's own "The verdicts" heading, in document order, so a phone reader meets them after the title and the method, as a laptop reader does. The heading is the pack's, not a second one, so the two renderings share it.

The scroll notice was orphaned above the title, and its first placement was worse than that: it landed inside the verdict block, which a narrow screen hides, so it had no box and no reader. It now follows the first table that actually scrolls on a narrow screen, and a test holds that it is not inside a block that is hidden.

`tests/test_sample.py` gains three checks: the cards come after the title and the verdicts heading and are the table's immediate next sibling; the notice follows a table and is not inside the hidden block; and the earlier pair-by-pair comparison between the table and the cards still holds.

### A phone gets the three answers as cards, built from the table's own rows
`b452901` - `engine/sample_pack.py`, `templates/sample.html`, `static/css/style.css`, `tests/test_sample.py`.

The verdict table is the page's most important element and on a 390px screen its verdict column was cut off behind a sideways scroll, so the first impression on the device a prospect is most likely to open the link on was a table that looked broken. Below 700px the page now shows the three claims as cards - the claim, the verdict as the largest thing in the card, the weakest link under it - and the table is hidden; above it the table is the only rendering and the cards are hidden.

The cards are built from the table's own rows at render time, not from a second copy of the claims, so the two renderings cannot disagree: if the pack changes a claim or a verdict, both change. `tests/test_sample.py` reads both out of one page and compares them pair by pair in order, and fails if a card block drops a column or a row or reorders them. The narrow layout also draws a real scrollbar on the pack's other tables and says in one line that they scroll, because a sideways-scrollable table with no affordance reads as a broken layout rather than a scrollable one.

### A tag never breaks inside a word, and "nothing yet" is an answer of its own
`ee57bb2` - `static/css/style.css`, `templates/pilot.html`, `tests/test_pilot.py`.

The weakest-link column of the sample's verdict table is the product's central idea, and it was rendering as `observed_in_loc al_run`: inline code in the pack tables carried `word-break: break-word`, so a tag broke inside itself wherever the column was narrow. A tag is one word, so it is now `nowrap` and the table scrolls sideways instead of breaking it; at 1280 the column reads as one token, and at 390 the tag stays whole while the reader scrolls for the rest of the row. The narrow layout also tightens the pack's type and cell padding so the definition tables fit.

On the pilot form, "nothing yet" sat in the same list as the evidence types, which read as one more option rather than as the exclusive answer it is. It now sits under its own label, below a rule, and a small script keeps the two answers exclusive: choosing it clears any kind, and choosing a kind clears it. `engine.pilot` already refused the combination, so the page and the record now agree.

### The sample page renders the pack it is showing, and the door's details are fixed
`d30918d` - `engine/sample_pack.py`, `templates/sample.html`, `templates/index.html`, `templates/pilot.html`, `app.py`, `static/css/style.css`, `requirements.txt`, `scripts/audit_imports.py`, `docs/DEPENDENCIES.md`, `docs/INVENTORY.md`, `cases/proof-pack-sample/out/proof-pack.md`, `tests/test_sample.py`.

`/sample` was a committed HTML snapshot of the sample pack. That is the same class of defect as a tool that reports a clean target without checking: the page would keep the old words after the pack changed, and nothing would fail. The page now renders `cases/proof-pack-sample/out/proof-pack.md` on every request, with `markdown` as a declared dependency, and states which case it is showing and when that pack was produced so a reader can tell a stale file from a current one. The pack's verdict table is moved above its definitions, because a prospect wants the three answers first. A pack file that is missing, unreadable, or that does not state its case and its production time renders a visible "the sample is unavailable" state with the reason rather than an empty page or a 500, and `tests/test_sample.py` holds both refusals plus a test that a rewritten pack file appears on the next request.

Three details on the door: the title now sits on the same left edge as the door block under it rather than centred over it; the evidence checkboxes carry the accent colour at a readable size; and the date field states the format it takes, since a browser shows its own locale and the price is in EUR.

### The door sells the proof pack, and the pilot takes a request rather than a file
`15b9271` - `README.md`, `templates/index.html`, `templates/sample.html`, `templates/pilot.html`, `templates/pilot_received.html`, `templates/admin.html`, `static/js/admin.js`, `static/css/style.css`, `app.py`, `engine/pilot.py`, `engine/receipt.py`, `engine/security.py`, `scripts/pack_receipt.py`, `docs/INVENTORY.md`, `docs/PILOT.md`, `docs/RECEIPT.md`, `docs/API.md`, `tests/test_pilot.py`, `tests/test_receipt.py`.

The public face of this repository sold the wrong product. The README opened on a showroom for AI-generated security tools and on running them against targets, while the thing being sold is a proof pack for one Android build, sold to mobile-testing companies and freelancers, with the scanning tools as inventory rather than the offer. The door is now the pack, in the order a buyer meets it: the sample first (one synthetic build, three claims, three answers), then the claim the evidence does not support and why that answer is the product, then what a pack is made from and what the attestation does not establish, then the way in. The tool catalogue, its counts and its coverage moved to `docs/INVENTORY.md`, linked from the bottom, and the home page keeps the tools below a heading that calls them an internal capability rather than the offer. `/sample` renders the sample pack as a page, because it is the one thing a prospect reads before asking for anything.

The way in takes no file. `/pilot` records a request: name, company or practice, a professional email, the app's package name, the kind of claim, which evidence the customer already has, what their right to test rests on, and the date they need an answer. It says on the page that an APK, a key, customer data or anybody's personal data must not be sent at this stage. A public form that accepted a build from an unauthenticated visitor would be the most dangerous surface in this product - an untrusted APK, logs that may carry live tokens, containers built to hurt a parser - and doing that safely is a project (allowlist, quarantine, private storage under generated names), not a page. The transfer is agreed person to person after the case is accepted and the right to hand the files over is confirmed in writing.

The authorisation basis is recorded as `client_attested` with `checked: false`, and the request record says so: the customer's statement is not an established right, and a record that said otherwise would be the first untrue thing in the case.

`engine/receipt.py` and `scripts/pack_receipt.py` are the receipt for that transfer, generated from the bytes rather than typed. A receipt is issued in `received` and says only what arrived: each file's name as the customer sent it, its size, its SHA-256, the time, and a manifest hash over the whole package. `accepted_for_review` is a decision a person makes afterwards, with their name and the time on it. The later judgement about specific items is not a receipt's word at all, and the rendered receipt never uses it. A hash the customer quoted that differs from the hash that arrived - or a file they named that never arrived - makes the case `cannot_determine` before any pack work starts, and acceptance is refused rather than burying the difference under a later state.

Tests: the pilot page carries no file input and says not to send one; every field is refused by name; the record tags the authorisation `client_attested`; the form is rate limited per address and issues nothing. The receipt's manifest hash is order-independent and changes with the bytes; a quoted hash that differs is `cannot_determine` and blocks acceptance; acceptance without a person is refused; the word for the later judgement appears nowhere on a receipt; and the script writes a receipt from a directory of files and refuses to accept a case whose quoted hash is wrong.
### The proof stage refuses four things, and a finding carries the policy it rests on
`31a0141` - `engine/mobile_proof.py`, `engine/mobile_intent_survey.py`, `engine/verdict.py`, `config/mobile_stages.json`, `tests/test_mobile_proof.py`, `docs/MOBILE-PROOF.md`, `docs/PROOF.md`.

The program this stage is built against excludes reports generated solely by automated scanners or tools without manual validation, clear reproduction steps and demonstrated impact. The word that decides the design is *solely*: a harness that executed is not a report, and a separate harness does not become manual validation by being separate. It becomes manual validation when the record shows a human chose the path, reviewed the hypothesis, ran the proof, reproduced it and explained the impact. That record is now a field of the finding rather than a paragraph in a document nobody reads at the moment of the run.

Four refusals, each with its own code, its own sentence and the program's own words where the policy is the source: `environment_modified` when the proof needed root, a repackaged build, Frida-class instrumentation inside the app or any runtime modification of the target, and the sentence names which one; `requires_victim_install` when the impact exists only because the victim installed something; `access_without_boundary` when the component answers but crosses no trust boundary, because the mobile exclusions name exactly the classes reachability alone produces; and `human_decision_missing` when the chain is not recorded. Every closed bound is returned, not only the first, because a hunter who fixes one should not meet the next one later.

Two rules keep the refusals honest. A step that is our reading rather than the program's sentence says so: the zero-permission harness is recorded as an interpretation marked `not_a_policy_quote`, so it can never be quoted back as the program's permission. And silence is not permission and not a refusal either: an emulator is recorded as an unmodified runtime environment for the app, never as something the page allowed, and a program with no stage record is `cannot_determine` rather than admitted.

The verdict is the verdict layer's, not a second one. A finding whose bounds are open and which carries its pair and its impact is `found`; a refused or undeclared finding is `not-checked` with the refusal code, `proof_bounds_undeclared`, `proof_incomplete` or `policy_unrecorded` as its reason; a run that broke before it could look is `not-checked` as `check_broken`. None of them is billable and none reads as clean. Capital.com's record joins `config/mobile_stages.json` with the quotes the bounds rest on, and the survey carries the program's policy into its report and judges a probe's finding when it is given one. `tests/test_mobile_proof.py` drives each refusal with the run that has to be refused, and keeps a clean finding as the control, so a module that refused everything would fail.
### A 403 is restricted access, and a program URL is never composed
`b9f81f9` - `app.py`, `engine/intigriti_api.py`, `tests/test_intigriti_api.py`, `tests/test_intigriti_native.py`.

On app.intigriti.com the first path segment of a program URL is the company handle, not the program's: `aswatson/theperfumeshop` opens while `theperfumeshop/theperfumeshop` answers "Forbidden - You actually don't have access to this page". A URL composed from the program handle is therefore wrong in a way the platform reports as an access error, and reading that error as "the program is not available" is a confident wrong answer about the account's access.

`program_url` returns the link the API itself returned and never composes one from the program handle; a record with no link gets no URL and a sentence saying why. `company_handle` reads the company segment out of that link, so anything that needs it has it without guessing.

A 403 from the API is now its own answer. `IntigritiForbidden` carries `reason: restricted` and the four reasons the platform gives for one - the token lacks the permission, the program's terms have not been re-accepted, the account is not identity-checked, or the rate limit was hit - and the route answers 403 `unauthorized` with `restricted: true` instead of 502 `upstream_unavailable`. A caller cannot read a 403 as a verdict about whether the program exists.

Tests: a program whose company handle differs from its program handle keeps the API's URL and yields the company handle; a record with no link yields no URL and says why; a 403 carries the reasons and is never worded as absence; and the route answers 403 `unauthorized` with `restricted: true`, not an outage.

### A tier label carries its id and its severity bands, or says it has none
`1ba2615` - `engine/intigriti_api.py`, `engine/intigriti_report.py`, `static/js/arsenal-client.js`, `tests/test_intigriti_native.py`.

The asset table showed "Tier 1" and "Tier 2" as though those words meant the same thing on every program. They do not. A tier label is a per-program display index: the live API returns tierId 4 for what one program calls Tier 1, and ids 4, 3, 6 and 7 for the four tiers of another. A label with nothing beside it implies a judgement about what a finding on that asset is worth, which is the same defect as a scope count that disagrees with the table under it.

Every row now carries the tier's id, and the tier's severity bands when the program publishes them. The researcher API carries the id and the label and no band table at all, so on every program seen so far the row reads "no published bands" and the card says once, in a sentence, that the API publishes none and why. A record that does carry a tier table has it read rather than ignored: `parse_tiers` reads the table, `Program` carries it, and the manifest and the card show the bands, so the same label on two programs with different bands renders differently.

Two tests hold it: a tier label never renders without its bands or an explicit statement that the program publishes none, and two programs with the same label and different bands render differently.

### A refusal screen with ten problems reads as one with the four that stop you
`487c6f3` - `engine/intigriti_report.py`, `static/js/arsenal-client.js`, `static/css/style.css`, `engine/security_lab.py`, `tests/test_intigriti_native.py`, `tests/test_security_lab.py`, `scripts/dump_card_payloads.py`.

Every problem the server found was printed, in the order the checks happened to run. With four that is a complete answer; with ten it is a wall of red, which reads the same as a generic failure. The problems are now ordered by how hard they block - the attestation first, because nothing else can be judged until the run may exist; then an asset the program excludes, which it closes rather than argues; then a field the form requires; then the score; then the evidence - and the page shows the first four and counts the rest behind a fold, so nothing is hidden and nothing has to be scrolled past.

One test now asserts the card's two scope summaries against each other on the same payload: the counts line and the manifest's asset table. That is the invariant that would have caught the out-of-scope bug; neither line could catch it alone, because each was internally consistent.

`security_lab`'s kill after a wall-clock timeout ran once. A client killed before the daemon has created the container is answered "no such container", and the container then appears and outlives its clock, which is exactly the leftover the containment test looks for. The kill now retries until the daemon no longer knows the name, with a short settle window for a name that has never appeared, and a test models a container that arrives after the first kill. This is a race closed in the module; it is not a claim about the CI failure, whose log needs repository admin rights and could not be read.

### An asset the program put out of scope no longer authorises a scan
`ad87c59` - `engine/intigriti_api.py`, `static/css/style.css`, `static/js/arsenal-client.js`, `tests/test_intigriti_api.py`, `scripts/dump_card_payloads.py`.

The live record marks each domain with a tier, and one of those tiers is Out Of Scope. Every domain in the list was being read as matchable, so a target under an entry the program had excluded passed the scope check while the manifest on the same page called the same entry excluded. The permissive reading won, which is the wrong way round for a check whose whole job is to refuse.

An entry whose tier says Out Of Scope is now counted as excluded, kept out of the matchable set, and recorded as not in scope, so a scan on it is refused with the program's own tier as the reason. The counts line on the program card and the asset table under it now agree, because they read the same split.

The rest of the change is how the card reads at the width it is actually used at: the draft's field table and the asset table both stack to one row per line below 480px, a field label is the muted column while its value is not, an asset keeps the case the program wrote it in, and a refusal no longer prints the same quote twice.

### Bugcrowd gets its own client, its own gate and a severity that is a classification
`791c610` - `config/bugcrowd.json`, `config/bugcrowd_vrt_map.json`, `data/vrt/`, `engine/bugcrowd_api.py`, `engine/bugcrowd_profile.py`, `engine/bugcrowd_conduct.py`, `engine/bugcrowd_runtime.py`, `engine/bugcrowd_vrt.py`, `engine/bugcrowd_report.py`, `engine/pipeline.py`, `app.py`, `data/scripts/bugcrowd_scope_manifest.py`, `data/scripts/bugcrowd_submission.py`, `docs/BUGCROWD-NATIVE.md`.

Bugcrowd publishes a researcher API, rates a finding by a taxonomy rather than a score, and states its automation rule as something that happens during a run. Treating it as another HackerOne would have produced the same three defects the Intigriti work fixed, in a new place.

The client reads what a researcher's own token actually reaches: the engagement list, one engagement, its scope (in-scope targets, out-of-scope rows, `vrt_exclusions`, `vrt_version`), its brief (markdown plus structured safe harbour, disclosure and reward range) and the account's own submissions. The create-submission endpoint is documented as coming soon, so nothing here posts a report.

The gate asks what Bugcrowd's binding terms ask and not what Intigriti's do: a human reviewed and validated the report before it is submitted, and no confidential program information reached a GenAI tool. There is no disclosure sentence, because the platform does not ask for one. The automation sentence is carried as a rate and a stop condition the runner enforces: two consecutive signs of strain on one host - a timeout, a refused connection, a 429 or 5xx - suspend every remaining automated check in the run, and the record says which signal tripped it. Unvalidated volume is refused rather than warned about, at a cap below the count the published enforcement starts from. A brief that forbids automated tools refuses the run, because the brief supersedes the platform terms.

The severity is a Vulnerability Rating Taxonomy entry with the priority it carries, not a CVSS conversion. The taxonomy is vendored with its version, release date and hash; an id is matched by its dotted path because it is unique only among siblings; a priority on an entry that has children is found; a null priority is "Varies" and never P5. Ten of the twelve classes this repository reports map to an entry, two do not, and those two are refused rather than pushed into the nearest heading.

### The Intigriti draft and the program's scope are in the page
`9826d18` - `app.py`, `static/js/arsenal-client.js`, `static/css/style.css`, `engine/intigriti_report.py`, `docs/INTIGRITI-NATIVE.md`.

The submission draft was CLI only, so the one artefact a hunter actually hands over was the one thing the page did not show. It has a surface now: a finding goes in as JSON, the server composes the draft against the program's own assets and the code-of-conduct attestation, and the page shows the fields in Intigriti's order with the severity their scale assigns and a copy for the whole draft.

A refusal is shown as a refusal: the field, the reason and the rule it came from. An asset the program excluded, an endpoint outside its asset, a severity that contradicts its own score, an informational finding, a finding with no evidence, a proof of concept hosted off the platform, and an unanswered attestation each come back with their own sentence, because a refusal a hunter cannot read is the same as a crash.

The program card now carries what the scope manifest knows: every asset with its type, its tier and whether a host scan can reach it, the rules of engagement as fields, the automation limit, the required header, the gaps a run has to respect, and the list of what the researcher API does not expose. A card that looked complete when the API returned little would be the same defect as a tool that reports a clean target without checking, so the card says where the API stops.

### Intigriti gets its own client, its own gate and its own report shape
`55a66b9` - `config/intigriti.json`, `engine/intigriti_conduct.py`, `engine/intigriti_report.py`, `engine/pipeline.py`, `app.py`, `static/js/arsenal-client.js`, `data/scripts/intigriti_scope_manifest.py`, `data/scripts/intigriti_submission.py`, `docs/INTIGRITI-NATIVE.md`.

Intigriti was being treated as a relabelled HackerOne, and three things followed from that: a scope nobody had read, a gate that could not ask the question Intigriti's terms ask, and a report written for another platform's form.

The facts are read from Intigriti's own sources and checked against the live researcher API: which endpoints a researcher can reach and which do not exist (no submission, identity, severity, bounty or vulnerability-type endpoint - all 404); the domain type values the API actually sends (`Url`, `iOS`, `IpRange`, not the published `URL`, `IOS`, `IP range`) and the tiers it sends that the published table does not list (Tier 4 and Tier 5); and the three spellings of the username placeholder a required header uses.

The gate asks the researcher, before a run, what the Community Code of Conduct asks: whether the finding was directly discovered, tested and understood, and when and how AI was used. It refuses only what the code of conduct makes impossible - an unanswered attestation, a negative answer, a word where a boolean belongs, AI used with no disclosure - and carries the answers into the run record. A program that forbids automated testing still outranks the attestation.

The output is Intigriti's: the asset from the program's own list with its tier checked, the severity read from the CVSS score on their five-level scale, the fields in the order their form asks for, and the disclosure line from the researcher's own words. Two tools do that work: `intigriti_scope_manifest` turns a saved program record into the inventory a run is planned against, and `intigriti_submission` writes the draft or the reasons it cannot be one. Both declare `emits_no_findings`, a new and tested case in the class filter for a tool that produces an inventory or a draft rather than a finding.

### An Intigriti program is scanned as an Intigriti program, and says so
`engine/engagements.py`, `engine/intigriti_api.py`, `engine/program_profiles.py`,
`engine/recon.py`, `engine/sources/endpoints.py`, `app.py`, `static/js/arsenal-client.js`,
`tests/test_intigriti_scan.py`, `docs/API.md`, `docs/SECURITY.md`, `docs/INTIGRITI.md`.

The Intigriti client was real and the panel showed a program's rate and header, but
nothing a person could click used any of it: the selection never reached the program
field, scan requests never carried the token, and every scan route the UI calls looked
HackerOne up. Five things changed.

- **The platform travels with the request.** `program_source` is read by every route
  that checks a scope, and the panel writes it with the handle and the guid. A request
  that carries an Intigriti token and names no source is refused with
  `program_source_required` instead of guessed: the same handle can live on both
  platforms. An Intigriti selection is never answered by a stored HackerOne engagement
  and never falls back to a HackerOne lookup.
- **The record names the platform that verified.** `verified_intigriti`,
  `source: intigriti_api`, `verified_against: api.intigriti.com`; a refused token is
  `intigriti_credentials_rejected` and its message says Intigriti, not HackerOne. The
  UI prints "verified by Intigriti" for it.
- **The required header reaches the recon chain.** `recon.run` takes the headers, the
  page fetch and every route check send them, and the report lists them by name in
  `identification`. A header the run cannot form refuses the run rather than sending
  the traffic unidentified.
- **The structured rules can refuse.** `authorize()` passes the profile the scope
  carries, so a zero rate is a prohibition even when the rules description is friendly.
  A field-derived profile is no longer reported as drifted against prose it never came
  from.
- **The panel's picker is the selection.** Choosing an Intigriti program sets the
  handle, the guid and the platform the way choosing a HackerOne program does.

### The hunt tools declare what they produce, and the enumerator's cost is in its limits
`1c623dc` - `config/tool_output_classes.json`, `data/tools.json`, `data/reviews/{surface_map,passive_enum,binding_map}.md`, `tests/test_registered_hunt_tools.py`, `tests/test_class_filter.py`.

A registered tool with no declared output class is refused before it runs: the class
filter answers `needs_decision`, because a missing declaration reads as permission
if it is passed in silence. `surface_map` now answers it - `authorization_two_account`,
action `read` - and says in the same row that a row from it is a lead the two-account
control proves, and that a shell, a 401, a 404 or an answer indistinguishable from the
control path produces no class.

`passive_enum` and `binding_map` name no class and say why: a host inventory and a
code location are not findings, so they stay a question for a person rather than
borrowing a class that would clear them everywhere.

`passive_enum`'s declared limits now carry the cost that made them: 73 requests across
75 hosts in about six minutes preceded a temporary block on the owner's account, and
the lesson is stated where a caller reads it - an answer that says no significant
traffic is a rate instruction, so the estate-wide rate is computed before the first
request.

### One subscription, two platforms, and the platform only ever refuses
`f76f588` - `config/platform_profiles.json`, `engine/platform_profile.py`, `engine/ai_assistance.py`, `engine/entitlement.py`, `engine/settlement.py`, `engine/history.py`, `docs/MONEY.md`, `tests/test_platform_profile.py`, `tests/test_ai_assistance.py`, `tests/test_settlement.py`.

The catalogue and the subscription are the same on HackerOne and on Intigriti.
What differs is what each platform's terms permit, and that difference is now
data rather than a branch in the routes. `config/platform_profiles.json` holds
one entry per capability per platform, each with the state and the sentence it
rests on: document, section, URL and the day it was read.

Both platforms permit AI-assisted work, so the profile records what each one
requires rather than a refusal that would be false. Intigriti's Code of Conduct
makes disclosure and the researcher's own attestation conditions ("Disclose when
and how AI was used in your submission", "issues you have directly discovered,
tested, and understood"), so a settlement there is refused until the run record
carries both. HackerOne's Code of Conduct, effective 10 December 2026, permits
and encourages the same work under a hacker-in-the-loop model, so its condition
is the named human who validated the finding, not a disclosure it does not ask
for. `engine/ai_assistance.py` builds that block and `engine/history.make_run`
keeps it in the run record, because on Intigriti the record is the defence: the
penalty for unverified output is discretionary.

A profile can only ever refuse. `platform_profile.answer` asks the plan first and
returns its refusal unchanged, and the document cannot express a price at all: a
`price`, `charge`, `amount`, `currency` or `fee` key is a load error wherever it
appears, at any depth. `tests/test_platform_profile.py` asserts the arithmetic
over every plan, every capability, every platform and every record, so the
asymmetry is enforced by a test and not by convention.

Settlement follows the platform's own mechanism. Intigriti's collaboration
splits a reward by weights that may be fractional, with a floor of one percent
and a ceiling of nine collaborators, where HackerOne's is a whole percentage, so
`settle` takes the rule from the profile and refuses a share that breaks it. A
settlement on a platform with no profile is refused with `platform_unknown`
rather than handed whichever rule was documented first. Paying a third party out
of a reward is described on HackerOne and not addressed by Intigriti's terms at
all, so that route is recorded, unclaimed, and says in the record that the
platform neither permits nor forbids it.

### The exported-surface survey runs end to end, and reports what it saw
`865711e` - `engine/mobile_intent_survey.py`, `harness/intent/`, `tests/test_mobile_intent_survey.py`, `scripts/grab_intent_survey.sh`, `docs/ANDROID-TOOLCHAIN.md`.

The survey now completes against Grab's store build: 22 exported components, one
ordinary intent each, the device's network cut and the cut proved before the first
intent, and every result stamped with the mode it ran under. Getting there took four
fixes, and each one was found in the device's own evidence rather than guessed at.

- The driver reads the harness's answer through the harness's own read-only provider
  before the file path, because a device where external storage is not ready yet looks
  exactly like a harness that wrote nothing.
- `am start -W` is gone. It sat for sixty seconds waiting for a launch report on an
  activity that had already written its answer and finished; the file is the signal.
- The marker trace drops lines carrying the harness's own tags. Without that, every
  component "leaked" its marker back through the harness's echo of the intent it had
  just sent, and five refused services outranked the one that actually bound.
- Every component gets a fresh harness process, waited for rather than assumed. A
  target activity leaves the harness stopped behind it in the same task, and the
  platform answers the next start with "intent has been delivered to currently running
  top-most instance": the op never runs and the component looks like a harness failure.

Two answers the run produced about the tool itself. A wedged harness is not a crash:
three in a row stop the survey, and the stop is never reported as the crash class
closed. And the observer being the shell does not close the extras blind spot - the
observer probe raised the ActivityTaskManager and ActivityManager tags, read all four
`dumpsys activity` views as the shell user, and found a marker that lived only in an
extra in none of them. That blind spot is now stated in the record of every run.

### A count written as a word is caught, and the door shows what enforces it
`fc818c3` - `README.md`, `tests/test_docs_numbers.py`.

The README said "seventy-odd tools cannot drift into seventy shapes" while the rows
held 88, and its shared-modules section named `_contract.py` and `_jsref.py` under a
bullet that said the catalogue holds five. Both are the same defect seen twice: a
number is only checked when it is written in digits, and a section that names some of a
set can contradict the count printed above it. A hedged number is worse than a stale
one, because "seventy-odd" cannot be wrong in a way a reader can point at.

Two rules now apply to a number written as a word, on a noun `engine/tally.py` defines a
count for. An approximation is refused outright - "-odd", "about", "roughly" and the
rest - whatever number it carries, because a number that was computed does not need a
hedge. And a number written as a word is read the way a digit is, so a sentence the
baseline declares is compared with the rows in either spelling. A third check holds the
shared-modules section to `data/scripts`: every module there must be named in it, so
adding a module cannot leave the section counting two of five.

The limit is written into the test rather than left to be discovered: a definite number
written as a word in a sentence the baseline does not declare is not forced to declare
itself. Reading every written number on a count noun as a total fires on twelve true
sentences in the documents - "three scripts back two ids each", "the two groups the app
runs", "two tools keep both halves" - because a number before a plural noun is as often
a subset as a total, and the baseline may only shrink. So a new "eighty-five tools"
would still escape where a new "85 tools" would not, and that sentence is in the file.

The README now names all five shared modules, drops the approximation, and shows the
enforcement layer at the door: `engine/verdict.py`, `engine/class_library.py`,
`engine/class_filter.py` and `data/invariants.json` are in the bullet list and the
layout, with `docs/VERDICTS.md`, `docs/CLASS-LIBRARY.md` and `docs/INVARIANTS.md`
beside them.

Proved before and after on the README as it stood: the two new checks failed on it,
naming "seventy-odd tools" and the three modules the section did not name, and the
file's tests pass once the README says what the rows say.

### The catalogue's tally and its declaration set agree with the registry again
`7da046c` - `docs/VERDICTS.md`, `tests/test_class_filter.py`.

`docs/VERDICTS.md` closed its honest-state paragraph with the count the catalogue kept
when it was smaller: 86 live ids, 63 of them calling the counter, 23 that never do. Two
APK tools landed since, so `engine.tally.counts()` now computes 88, 63 and 25. This is a
manual regeneration and the entry says so: grepping `VERDICTS.md` across `scripts/`,
`engine/` and `tests/` finds no generator that writes that sentence - only
`tests/test_refusals.py` reads it - so the three numbers were taken from the counter and
written by hand, which is why the commit records it.

`tests/test_class_filter.py` asserted that exactly four tools had a declared output
class. The declarations file has held six since `35ee366`, which added the deep-link map
and the version diff beside the surface reader. Both new rows declare `local_file_read`,
meaning they read files on disk and send nothing, and both name only classes that exist
in `engine/class_library.py`, so both had been answered for and the expected set was
behind the file rather than the file being wrong. The set is now the six, and the test's
own docstring names what answered for the two, so a seventh cannot arrive without the
same accounting.

### The manifest audit reports the exported surface the platform acts on
`781f809` - `data/scripts/android_manifest_audit.py`, `tests/test_manifest_export_resolution.py`, `data/reviews/android_manifest_audit.md`, `data/tools.json`, `docs/GRAB-EXPORTED-COMPONENT-EVIDENCE.md`.

The audit listed only components that declare `android:exported="true"`, which is
not the same list as the components another app can reach. A component that
declares an intent filter and no attribute is exported on an app targeting API 30
or lower, and not exported from API 31, where the build requires the attribute at
all. On a targetSdk 28 superapp the declared count was 10 and the effective count
22, and the two components worth reading first were both exported by default.

Every component the platform would expose is now named with `declared_exported`
(`null` when absent) and `effective_exported` beside it, `exported_basis` naming
the rule that produced the effective value, and an `exported_resolution` block
naming the targetSdk applied and whether that number was declared or is the
platform's fallback to minSdk. A finding says which rule exported the component,
and the remediation differs for a default export because the fix is to declare
the attribute rather than to turn it off.

The evidence file records what a call-site reading of four of those components
found in the DEX of the build the fix was checked against: what each reads, what
it does with it, whether it returns anything, and what guard stands before the
data is used. Two of the four read caller data and return nothing, one returns an
auth result to any caller with the server's partner check as the missing piece,
and one ignores what it is sent.

### Two surface tools the Android chain can run today: the deep links, and the diff
`35ee366` - `data/scripts/apk_deeplink_map.py`, `data/scripts/apk_version_diff.py`,
`data/scripts/_apk_package.py`, `tests/test_apk_deeplink_map.py`,
`tests/test_apk_version_diff.py`, `tests/apk_pair_fixtures.py`, `data/tools.json`.

Stage 3 of the chain asks what the decoded package does, and two of its questions need
no decode: the manifest already declares every way in, and the DEX string pool already
carries the names the router uses. `apk_deeplink_map` turns each `<data>` element into a
URI, names the component that receives it, resolves whether an unprivileged app can
reach that component (exported, enabled, and not behind a permission, with the basis the
export decision rested on) and indexes the DEX for the scheme: the link templates the
app builds, the query keys with the values assigned to each, the parameters left for the
caller, and the classes whose names match those values.

`apk_version_diff` compares two builds by what decides where a hunt starts - a component
that became reachable, a filter that added a way in, a permission, a link, a native
library, a signer, an SDK move - and ranks the result by new reach, with the highest
signal in the summary rather than in a table. A baseline is what makes it useful: the
first run against `--baseline-store` records the surface and says so, the second reports
the delta, and a record carries no timestamps or paths so two runs of one build are the
same bytes.

Both read through `_apk_package.py`, which is the one reading this catalogue's Android
tools share: `android_manifest_audit` for the compiled XML, `apk_surface` for the DEX,
`apk_provenance` for the certificates. It resolves the effective export state rather
than the declared attribute, because before targetSdk 31 an intent filter exported a
component with no attribute at all. Both are in the offline class, both refuse the
classes `apk_surface` already uses, and both were checked against the two builds
`tests/apk_pair_fixtures.py` writes - including a package with no `<data>` element and a
component that becomes exported between versions.

### Five checks now run before a push, and each one is a failure that cost a run
`2500766` - `engine/preflight.py`, `scripts/preflight.py`,
`engine/hackerone_header.py`, `app.py`, `scripts/grab_launch_probe.sh`,
`tests/test_preflight.py`, `tests/test_hackerone_identity.py`,
`docs/CI-LESSONS.md`, `CONTRIBUTING.md`.

The five failures were all outside the tree, which is why the suite could not see
any of them: a loop written inline in the emulator action's `script:`, which that
action runs one line at a time; a push that joined a busy concurrency group and
lost the middle of the series; a token without the permission the workflow path
needs, which answered 403 only after the work was written; a package whose native
code the emulator cannot map, which fails at the ABI before any app logic runs; and
a HackerOne handle that disagreed with the username the run authenticated as.

`python3 scripts/preflight.py all --repo Noursms1/curated-arsenal` runs them, and
answers in three states rather than two: `ok`, `refused`, and `unknown` for a fact
the check could not establish here - no token, no device abilist, no deployment
value - which exits 2 and is never read as a pass. A fine-grained token's Workflows
permission is `unknown` for exactly that reason: no read endpoint reports it, and
the check says so instead of granting what it cannot see.

Two of the checks sit where the failure happens, not only in the command. The
HackerOne comparison is in `app._hackerone_handle`, the one place every route
resolves the handle, so a run whose tab username and outbound handle disagree is
refused before a tool starts, with both names in the detail. The ABI comparison is
read by `scripts/grab_launch_probe.sh` before it installs the package, so the
prediction is printed beside the observation the job already makes.

The concurrency group is left alone. `ci.yml` already stops cancelling the running
run on `main`, but GitHub keeps one pending run per group, so a third push still
cancels the second and the middle commit never reaches a verdict. Serialising the
pushes is the fix that does not change how runs are grouped, so that lesson is a
gate in the command, and `docs/CI-LESSONS.md` records why the workflow setting was
not the answer.

### An intent harness that surveys the exported surface offline, with a marker in every extra
`bc88101` - `harness/intent/`, `engine/mobile_intent_survey.py`, `tests/test_mobile_intent_survey.py`, `scripts/build_intent_harness_apk.sh`, `scripts/grab_intent_survey.sh`, `scripts/termux_intent_survey.sh`, `.github/workflows/android-emulator.yml`, `docs/ANDROID-TOOLCHAIN.md`.

Grab's Android policy puts the test in one sentence: crashes from malformed intents to
exported Activity/Service/BroadcastReceiver are closed, and exploiting those for
sensitive data leakage is in scope. The crash alone is therefore zero and the leak is
what a proof has to show - so the first question is which exported components an
unprivileged app can reach at all, and the second is whether a value it sends comes
back out somewhere else.

`harness/intent` is that unprivileged app: a separate APK built from source in the job,
signed with a throwaway key, requesting no dangerous permission and no INTERNET
permission at all (the builder refuses the build if one appears). It reads the target's
components from the package manager and sends one ordinary intent to each - no loops,
no mutated extras, no fuzzing - and records what came back.

`engine/mobile_intent_survey.py` drives it: install, cut the network and prove the cut,
list the components, send one intent per component in the order providers, services,
activities, receivers, stop at the first crash, then rank what came back by whether it
looks like data an unprivileged app should not have. Every record is stamped with the
network mode it ran under and with `session: no_session`, because the app sits on its
login wall and anything only reachable after sign-in is out of scope for this pass.

Every intent carries one inert marker - `PCTMARK-<n>-<salt>`, per component per run - in
its one extra and in the data URI where there is one, and the driver looks for it in the
result, the full logcat, the system's dump of activities and services, and any file the
target wrote under its external directories. A marker that reappears is a demonstrated
flow with the line or path that carries it; a marker that does not is a clean negative
and recorded as one. The blind spot is named: an intent the target starts with the
marker only inside an extra is invisible to an unprivileged observer on API 30.

`scripts/termux_intent_survey.sh` is the same test on a physical phone with no adb and
no CI: the harness sends the intents itself and the script reads the result back through
a read-only provider on the harness's own authority, because on Android 11+ another app
cannot read the harness's files.

The rule is tested without a device. `tests/test_mobile_intent_survey.py` drives the
ranking, the marker plumbing and the stop-on-crash rule against canned responses, with
the same fixture minus the crash as the control, so a survey that stopped early because
the loop was wrong cannot pass as a survey that stopped for the crash.
### The Signal gate stops nothing, and the environment gate reads a record
`bc60499` - `engine/mobile_route.py`, `tests/test_mobile_route.py`, `config/mobile_environments.json`, `docs/ANDROID-TOOLCHAIN.md`.

Two corrections to the route, both of which change what it concludes.

A Signal below a program's requirement does not prevent a report being submitted: it
makes the report a trial rather than one that counts on the researcher's record. The
route had it as a bound on the path; it is now a condition on the outcome, so the path
stays open and the result carries `outcome: trial` with the requirement, the account's
current value and what moves it. Closing is reserved for things that cannot proceed, and
a wall that is not really a wall teaches the operator to ignore the route.

The environment gate now reads a record instead of having none:
`config/mobile_environments.json` holds what a launch probe observed, with the run, the
commit and the probe that produced it. The first entry is Grab's store build,
com.grabtaxi.passenger 5.81.0, alive at 60 seconds on the API 30 x86_64 emulator with no
Play Integrity, SafetyNet, root, emulator or tamper check in 2,787 logcat lines, from
run 50954120954 at a3813df. An entry with no source is not read at all: an observation
without its source is an assertion, and a gate that passes on an assertion is the same
failure as one that passes on inference. A recorded launch covers the package it names
and no other.

### The route through the Android chain: every gate, and the first one that closes
`4713678` - `engine/mobile_route.py`, `tests/test_mobile_route.py`, `docs/ANDROID-TOOLCHAIN.md`.

The chain's branch points were found one at a time, by building the thing and then
hitting the gate it died at: a program closed to submissions, a stage its policy never
addresses, an app that may refuse the emulator, a result class the program closes, a
means of proof it forbids, a build shape it forbids, an account below the Signal the
program requires. `engine/mobile_route.py` asks them in order and names the first one
that stops the path, before any work is done.

The gates read the records that already hold the answers - `config/mobile_stages.json`
for the stage, its basis, `accepting_submissions`, the result and runtime clauses and
the record's own repack constraint, and `engine/program_intel.py` for the Signal
requirement - and a gate with no record says so instead of inventing a value. The
environment gate has no record at all: whether the app survives the emulator is settled
by an install and a launch, so an untested app is unknown rather than assumed to run.

The rule that makes the route worth having is that an unknown gate blocks rather than
passes, and no state is upgraded on inference. Gojek stops at the first gate with its
produce stage permitted and unread; PayPal's bounded stage runs and carries its ceiling
forward; Grab blocks at the environment gate with the test that settles it named. The
stage gate refuses in the classes `apk_provenance` already uses, and a test compares
them so the two cannot drift.

### The stage record gains a bounded state, and a closed program gates its own stages
`0079f0e` - `config/mobile_stages.json`, `data/scripts/apk_provenance.py`,
`tests/test_apk_provenance.py`, `docs/ANDROID-TOOLCHAIN.md`, `data/tools.json`.

A policy can set a ceiling on a proof without granting one, and the record had no
state for that: a stage was permitted or it was refused. PayPal's Program Terms
sentence is exactly that shape - do not modify any files or data, and do not access
anything beyond what is needed to prove the vulnerability - so it is neither a grant
of a particular means of proof nor a silence. `bounded` is the fifth state: the stage
runs, and the ceiling travels in the result rather than staying in the file.

PayPal's produce stage is now bounded, with the basis marked `implied` because the
policy never says in words that a proof may run. Its constraints are recorded
separately and say where each comes from: the purpose (minimum proof, stop at the
first sufficient evidence), the policy's own limits (no modifying files or data, no
access beyond the proof, a rooted or modified device out of scope, non-disruptive
testing until 2027-02-01), and this record's own operational constraint - an
unmodified device - flagged so it cannot be read as PayPal's words.

Every program now also carries `basis_strength` and `accepting_submissions`. Gojek is
closed to submissions, and that gate is asked before any stage: its produce stage is
permitted and that permission is not an open door, so a run there is refused as
`program_not_accepting_submissions` rather than judged stage by stage. Grab stays
permitted on its own sentence, with the closures it actually has - Frida and Appmon
runtime work, and the crash-only result class - and with the absence of a repack
clause written down, because the modified-APK clause belongs to Gojek and reading it
into Grab would refuse a stage Grab admits. The separate harness, the store build and
no repack are recorded as this repository's choices at Grab, not as a Grab rule.

In code, `bounded` is allowed and carries its constraints out; an unrecognised state
is still refused, because a state the code does not know is not evidence that the
stage may run. Four tests hold that: the bounded run and its constraints in the
result, the unknown state refused, Gojek refused before its stage, and Grab carrying
its own closures and none of Gojek's. `data/tools.json` is re-sealed for the edited
script, and the docs matrix is now one row per program with its state, basis,
constraints, whether reports are accepted, and the sentence it rests on.

### Stage four is admitted for two more programs, and PayPal's rests on the sentence that decides it
`cb102c6` - `config/mobile_stages.json`, `docs/ANDROID-TOOLCHAIN.md`.

The stage record now carries Grab and Gojek beside Coinbase, PayPal and Playtika, and
PayPal's stage four is no longer recorded as silent. Each entry holds the sentence the
state rests on, read from the program's live HackerOne page on 2026-12-22, so the gate
refuses from text rather than from an operator's reading of it.

PayPal's earlier entry rested on the mobile section's list of accepted classes, which
says nothing about running a proof. The sentence that decides the stage is in Program
Terms: "As part of your research, do not modify any files or data, including
permissions, and do not intentionally view or access any data beyond what is needed to
prove the vulnerability." It bounds research at proving the vulnerability and forbids
modifying files or data, so the stage is recorded as permitted with that bound, while
the mobile out-of-scope list still closes anything that needs a rooted or modified
device. The reproduction-steps sentence that reads like a permission - reports
"include reproduction steps with a working PoC" - sits in the merchant-scenario section
and is scoped to merchant integrations, so the note quotes it and does not rely on it.

Grab's live scope names four Play packages - `com.grabtaxi.passenger`,
`com.grabtaxi.driver2`, `com.grab.merchant` and `com.grabpay.merchant` - and Gojek's
names `com.gojek.app` and `com.gojek.partner`, both Tier 1. Each policy puts the
stage's test in one sentence, in its Android out-of-scope list: crashes from malformed
Intents sent to exported Activity/Service/BroadcastReceiver are closed, and exploiting
them for sensitive data leakage is in scope. The record reads that as the admission
and writes the crash-only version as the closed class. Grab's list closes Frida/Appmon
runtime work and names no clause about a repackaged APK; Gojek closes the same runtime
work and a modified APK or IPA through an unofficial system. Either way the proof is a
separate harness against the published build, never a repack.

Gojek's page also says it is not accepting submissions at this time, and its Overview
and scope are dated 2022, which the entry records so permission is not read as an open
door. `docs/ANDROID-TOOLCHAIN.md` follows in the commit that adds this entry: its
matrix now gives the packages and the produce state per program, and its prose says
what the five policies say instead of what three of them did.

### A package's provenance is proved rather than assumed, and the program's policy decides which stage may run
`19141ee` - `data/scripts/apk_provenance.py`, `tests/apk_signing_fixtures.py`,
`tests/test_apk_provenance.py`, `data/reviews/apk_provenance.md`,
`config/mobile_stages.json`, `config/program_rules.json`, `data/tools.json`,
`data/tool_tests.json`, `data/tool_verification.json`, `docs/ANDROID-TOOLCHAIN.md`,
`scripts/verify_tools.py`.

A package obtained from a mirror is a claim by the mirror. The 03:19 acquisition run
got `com.coinbase.android` from Aptoide and rejected the same app from Uptodown
because Uptodown served a repack with its own certificate - and both checks that made
that decision lived in a shell history. `apk_provenance` is those checks as a tool.

Every scheme in the container is verified against the file's own bytes: the JAR
manifest digest of each entry, the `CERT.SF` digest of the manifest, the PKCS#7
signature over `CERT.SF`, and the chunked content digest and signature of the APK
Signing Block for v2, v3 and v3.1. Each signer's certificate is parsed and
fingerprinted, and the verdict is `proven` only when a signature verifies over these
bytes and every comparison the caller asked for holds - the expected fingerprint or
common name, the hash the source published, the package id. The ways a repack shows
itself are named: a digest that does not match, two schemes signed by different
certificates, an entry the signed manifest does not cover, a signer that is not the
vendor.

The control is an APK this repository signs itself, in `tests/apk_signing_fixtures.py`:
two key pairs written into the module, a certificate built field by field by the
fixture's own DER writer, manifest digests computed from the entries the builder
wrote, and a v2 block signed over sections the builder laid out. The differential is
one flipped byte inside an entry, which must fail, beside the same container without
it, which must verify. And because a formula written here and checked only by tests
written here is a thing compared with itself, both real packages were read with
`apksigner` from build-tools 34: same schemes, same certificate, same fingerprint. The
first draft of the digest used the wrong prefix and no per-chunk length and reported
both packages as tampered while `apksigner` verified them; that is the failure the
outside check caught.

The Coinbase package also corrects a claim made earlier the same night: it does carry
a v2 block. The earlier report of "no APK Signing Block" came from reading the absence
of `apksigner` on the host as the absence of a signature.

A stage of the Android chain now needs the program's permission before it runs.
`config/mobile_stages.json` records, per program, what the live policy says about
discovery, unpacking, analysis and producing a proof-of-concept APK, with the sentence
each state rests on. Obtaining a copy from a third party and proving its signature is
`not_governed` - it touches no program asset. Reading a package already held is the
`offline` class the catalogue already runs under. Producing a proof of concept is
governed, and for Coinbase, PayPal and Playtika the answer is `silent`: nothing in
their policies permits running a proof against the product. The refusal is
`stage_silent_in_policy` and its detail says the policy does not address the stage,
which is a different sentence from one that forbids it.

`docs/ANDROID-TOOLCHAIN.md` states the four stages, the output class of each, the
control each needs, what each refuses, and what `security-lab-deep` has to provide -
including the probes the first image did not need, because this one holds interpreters
that act on attacker-authored input rather than binaries that read bytes. Stages two,
three and four are specified and not built.
### A subscription that says what it sells, and a settlement that says who submits
`ee4fba2` - `engine/entitlement.py`, `engine/settlement.py`, `engine/plans.py`,
`config/plans.json`, `docs/MONEY.md`, `README.md`, `tests/test_entitlement.py`,
`tests/test_settlement.py`.

The product had a plan field and no answer to the question underneath it: what
is being sold. `engine/entitlement.py` writes the line down as a closed set. The
subscription sells the policy and authorisation service - reading a program's
own rules for the target, checking the target against the program's stored
scope, and keeping the record of what a run was worth. The refusal stays outside
it: `/refusals` is granted on every plan and on no plan at all, and a test fails
if that changes, so moving it behind a subscription has to be argued with rather
than edited in. The line is read from the plan record and never from the plan's
name, so a plan id on its own is refused instead of being assumed paid.

A finding becomes billable on evidence. `engine/settlement.py` confirms one when
the run's verdict is `found` and the finding carries the Evidence-First Finding
Contract - the stored input with its hash, a control that fired, the scope, the
provenance, confidence derived from the control - and it reads both through the
verdict engine and the container gate rather than accepting either from a
caller. A `clean-checked` run is work the subscription already paid for and is
not a finding, so there is nothing to settle. No run carries a contract yet, so
the confirmation refuses every run with `no_contract` today: that is the rule
working, and it names the next piece of work rather than hiding it.

Two settlement routes, both inside the platform's rules. An invoice is a fee for
work on a confirmed finding, never a share of a reward. A split is the
customer's own report with the account added as a collaborator at an agreed
percentage, on a program whose collaboration setting is known to enable it - and
while that setting is unknown the split route is unavailable rather than assumed
available. The record carries who ran the scan, who submits, whether the tool is
disclosed, the collaboration setting, the route and the percentage where one
applies; a settlement missing a field its route requires, or naming a submitter
who is not the runner, is refused with the reason. The module files nothing: the
member who ran the scan submits, so there is no submit step to call.

`docs/MONEY.md` states the line, the confirmation rule, both routes with the
fields each requires, and every refusal with why it exists.

### The package cap belongs to the deployment, the body is streamed, and a real package's report is kept
`fe7e3a8` - `app.py`, `engine/runner.py`, `engine/contract.py`,
`tests/test_package_limits.py`, `tests/test_apk_run_path.py`, `docs/API.md`.

The cap that refused a real package was a constant wearing a variable's name.
`ARSENAL_PACKAGE_MAX_BYTES` could raise it, but the default was the artefact
intake's 4 MiB, so a PayPal or Coinbase build (60-100 MB) could not be given to
the site at all. The default is 128 MiB now, and the cap is stated per
deployment: `ARSENAL_PACKAGE_BODY_BYTES` says the largest body the host will
deliver, the cap is kept under it, and on Vercel the ceiling defaults to
4,400,000 bytes - under the platform's documented 4.5 MB - so the refusal stays
ours and carries a code instead of arriving as an empty 413. A cap configured
above the ceiling is clamped down to it, and the refusal carries both numbers, so
the clamp is visible rather than silent.

The body is read a chunk at a time and never held whole. Measured through the
site's own route on a running server, with the web process's RSS sampled every
50 ms: a 120,588,140 byte package moved the web process by 2.8 MB, twice, and a
118,624,991 byte package by the same order while the upload ran. The bytes are
written to the sandbox as they arrive; the framework spools a multipart part to
disk past its own threshold, which is why the growth is flat in the body.

A refusal now names the number that decided. `package_too_large` carries the cap
in bytes and MiB, the configured cap, the body ceiling and the variable that
raises it, and the command line that reads the same package with the same
evidence: `python data/scripts/apk_surface.py --apk <file> --json`. A hunter with
a 90 MB build and a refusal reading "413" had nothing to do next.

A slow upload cannot hold a worker until the server gives up. The deadline is
`ARSENAL_UPLOAD_DEADLINE_SECONDS` (default 300, which is about a 100 MB package
on a 5 Mbit/s uplink), and it sits on the input stream rather than in the view:
the framework parses a multipart body in full before a view sees `request.files`,
so a deadline checked in the view would only ever be checked after the slow part
was over - which is what the first measurement showed. Measured end to end: 800,000
bytes at 100 kB/s against a 3 second deadline is refused at 3.8 s with 408
`upload_deadline_exceeded` and 393,216 bytes received, and no partial file is
left. Declared limit: the socket timeout that bounds a read which stops mid-chunk
is set where the server hands its connection to the application (the development
server does); under a server that does not, the deadline between reads applies and
the server's own worker timeout is the outer bound.

The report had the same problem one layer down. A 118 MB Android build prints
about 13 MB of JSON - every member hashed, every class and string counted - and
the runner kept 128 KiB, so the output was cut, the verdict refused it as "nothing
it printed is a complete result", and the package path refused exactly the
packages it exists for. `ARSENAL_TOOL_OUTPUT_BYTES` is the deployment value now,
default 32 MiB. Declared limit: the child's stdout is captured before the cap is
applied, so the cap bounds what is kept rather than what is allocated, and the
report is held in the web process while it is answered - the 118 MB package cost
+68 MB there against +2.8 MB for the same body with a small report.

Run on a real package through the site's route, not the command line: Signal
Android 8.39.5, 118,624,991 bytes, sha256
`c45387a568843d14978ecbc370ae7f431b5c2f9a343103b0db4e5825bed88401`, 4.5 s end to
end - 6 DEX, 43,896 classes, 328,066 strings scanned, no credential-shaped
literal, 3 findings (all medium), verdict `found`. The same package on the command
line reads in 3.4 s with a 216 MB peak in the tool's own process. Every finding is
a lead until a person confirms it.
### A real package's report is a report, and every exported component has a name
`b321115` - `data/scripts/apk_surface.py`, `data/scripts/android_manifest_audit.py`,
`data/reviews/apk_surface.md`, `skills/re/apk-surface/SKILL.md`, `data/tools.json`,
`tests/test_apk_surface.py`, `tests/test_apk_run_path.py`.

The first run against a real package found two things wrong with what a reader
received, and neither was about what the tool measured.

**The report was a dump, and the runner cut it.** `apk_surface` printed every
class of every DEX, every string of every pool and every archive member:
3,643,968 bytes for `org.fdroid.fdroid`. The runner keeps 128 KiB of a tool's
output, so what reached a caller was a truncation object - and a truncation
object that arrives where a report was expected is the worst kind of wrong
answer, because it looks like one. The report now prints a sample of each table
(class 60 per DEX, string 40 per DEX cut to 120 characters, 50 members), each
beside the count it was taken from, and writes the whole of every table to a
document it names: `results.report.full_document` carries the file, its size and
its sha256. The same package now prints 84,473 bytes, whole, and
`results.report.complete` with `results.report.sampled` lets a client tell a
whole report from a cut one without reading the tool's source. `--no-full-document`
skips the file and the report says so rather than leaving a reader to guess.

**Exported components were counted, not named.** "activity: 4, activity-alias: 3,
receiver: 2, service: 1" is not something a person can chase; the same run now
names `org.fdroid.MainActivity`, `org.fdroid.ui.panic.PanicActivity`,
`org.fdroid.ui.repositories.UpdateRepoActivity` (guarded by
`org.fdroid.fdroid.permission.UPDATE_REPOS`), `androidx.work.impl.diagnostics.DiagnosticsReceiver`
(guarded by `android.permission.DUMP`) and the rest, each with whether a
permission guards it, how many intent filters it answers and which actions those
name, and a provider's authorities. That is the difference between a number and a
lead: an unguarded exported component that answers an arbitrary intent is
reachable, and a guarded one is a question about the guard. Findings on the same
package went from 7 to 16, and the 10 new ones are the 10 exported components
named.

The verdict, the evidence counting and the gate are untouched: both changes are
about what the reader receives.

### An APK goes in and a checked report comes out, on evidence a file reader can actually produce
`8903717` - `data/scripts/_contract.py`, `engine/verdict.py`, `app.py`,
`engine/class_library.py`, `engine/controls.py`, `config/tool_output_classes.json`,
`config/program_rules.json`, `data/scripts/apk_surface.py`,
`data/scripts/android_manifest_audit.py`, `engine/contract.py`, `data/tools.json`,
`tests/test_apk_run_path.py`, `tests/fixtures/apk_surface/planted.apk`,
`tests/fixtures/verdict_control/reads_*.py`.

The verdict layer measured one thing: `requests_sent`. A tool that reads a file
sends nothing, so its clean run counted zero requests and could only ever be
`not-checked` - never billable, and refused by a gate that reads the verdict. The
APK reader was in the catalogue and could not be paid for a single run.

There is now a second evidence mode, and it is one field and one branch rather
than a framework. `_contract.count_reads()` counts at the three standard ways a
process opens a file for reading - `open()`, `io.open`, and `pathlib.Path.open`,
which holds its own reference to the opener - and `report()` carries
`files_examined` and `bytes_examined`. Both numbers are required, because a file
count with no bytes is a list of names. The same producer rule applies in the
same place: a tool whose source never calls `count_reads()` cannot be
clean-checked on numbers it printed, and the verdict says `producer_missing`. The
mode is chosen by what the tool keeps, not by which number happens to be in the
payload, so a file reader that also carries a stray zero traffic count is still
read on its reading. Declared limit: a tool that reads through `os.open`/`os.read`
directly is not counted, and reads as `not-checked` rather than as clean.

A package can now be given to such a tool through the run route itself: a
multipart request carries the file, the arguments name it with `@package`, and
the route writes it into the run's own sandbox a chunk at a time, refuses it by
its bytes and by a stated cap, and replaces the placeholder with a path inside
that sandbox. The package's sha256, size and filename travel on the result and
into the kept run record, because a static report is only about the bytes it
read. The body ceiling is the deployment's own: `ARSENAL_PACKAGE_MAX_BYTES`
raises it, and a package above the cap is refused with the cap and the command
line that reads it instead.

The gate now applies to the package path rather than around it: `apk_surface` and
`android_manifest_audit` are local-file readers in `config/program_rules.json`,
so a run names the program it is for and the program's own rule is asked about
that class. `apk_surface` declares its four output classes in
`config/tool_output_classes.json` - a hard-coded credential, an exported
component, a debug or cleartext build, and a permission that reaches the person -
and `engine/class_library.py` carries all four with their taxonomy, so a program
that rejects one has that part suppressed and the rest reported, and a program
that rejects all four refuses the run. A tool with no declaration is still a
question rather than a pass.

The control is the container `tests/re_fixtures.py` writes, committed as
`tests/fixtures/apk_surface/planted.apk` with a test that rebuilds it and fails
if the committed bytes drift: the check must name the planted credentials in the
DEX that carries them, and the same builder's container with nothing planted must
produce no finding.

Run on a real package: `org.fdroid.fdroid`, 12,774,751 bytes,
sha256 `dac55a0d17b1edf7e7286b48cfbd70c7c52fbb32a00af062c68830a437c47959`, read in
1.1 s - 973 archive entries, 3 DEX with matching checksums and signatures, 24,530
classes, 137,912 strings, 4 native libraries, no credential-shaped literal, and 7
manifest findings (backup allowed, cleartext allowed, exported components, four
permissions that reach the person). Evidence: 1 file, 12,858,211 bytes, 0
requests. Every one of those findings is a lead until a person confirms it, and
none of them is a paid class by itself.
### Three refusals, kept as records, and a coverage number the page has to answer for
`e57907b` - `data/refusals/`, `engine/refusals.py`, `engine/tally.py`,
`engine/verdict.py`, `templates/refusals.html`, `templates/index.html`, `app.py`,
`static/css/style.css`, `docs/REFUSALS.md`, `docs/NUMBERS.md`,
`tests/test_refusals.py`.

A refusal is the most perishable thing the catalogue produces. The night it
happens the reason is exact: a sentence, the heading it sits under, the two
readings, the line that decided. A week later the same refusal is remembered as
"a conservative gate", which is not a record: it cannot be checked, argued with,
or opened when the program answers.

`/refusals` is that record, and it is outside the paywall: no key, no login, no
account. Three programs are on it. Twilio's "Throttle all automated testing"
reads as a condition but sits under Prohibited Behavior, so the permission
recorded against it is read as a prohibition. PayPal's "No Automated Scanning"
sits under Denial of Service, where the sentence's own qualifier (designed to
overload) would permit a throttled read-only pass; there are two honest readings
and the gate takes the stricter one. Coinbase's policy never mentions tooling and
names no header, and that is on the page as the open defect it is rather than as
a resolved case: the gate has no refusing state for silence, so silence reaches
the run as the caller's authority.

Each case is a file under `data/refusals/`, and the loader checks the record
against the repository instead of trusting it: the quote has to be in the saved
policy under the heading the record names, the code line has to be inside the
symbol it names, the test has to exist, the commit has to be in the history. A
program is named only when it is public, and the sentence is "we could not
determine permission", never "the program is wrong": the failure being recorded
is ours.

The same page carries the counter coverage, computed from the registry and the
scripts by `engine/tally.py` and never typed into the page: 63 of 85 live tools
keep the counter that makes a run's request count real, and 22 never call it. A
test fails when the page and the registry disagree, so fixing one of those tools
shows up as a change to a number a reader can see instead of as internal work
nobody can audit. The Coinbase defect is held open by an `xfail(strict=True)`
test: the day the gate refuses silence, the suite fails and the record has to be
rewritten.

### Every run is recorded with a verdict, and a run that examined nothing cannot be billed
`0caa6ed` - `engine/verdict.py`, `engine/audit.py`, `app.py`,
`static/js/arsenal-client.js`, `templates/index.html`, `templates/tool_detail.html`,
`static/css/style.css`, `docs/VERDICTS.md`, `tests/test_verdict.py`,
`tests/fixtures/verdict_control/`.

An empty finding list has two meanings that looked the same: the target is
clean, or the check never examined anything. The second one was being reported,
stored and read as the first, which is the worst kind of wrong result because it
sells confidence that was never earned. Every run now ends with one of three
verdicts: `found` (a finding carrying the exchange that produced it),
`clean-checked` (the run counted what it examined and found nothing), or
`not-checked` (everything else, with the reason named). Only the first two can be
billed.

The rule is one number, not a per-tool declaration. `requests_sent` is counted by
`_contract.count_requests()` at `http.client`, so a tool cannot type it; a tool
whose script never calls the counter cannot be clean-checked, because a number it
printed is a claim. That check reads the tool's syntax tree, so it is enforced
for every tool the same way rather than trusted per tool.

The gate sits where runs are recorded: `audit.record_run` takes `verdict` as a
required argument and refuses a record without one, the payload builder attaches
it to every result, the run routes put it on the envelope, and the kept run
history carries it per tool so an order can show which runs were billable.

The control is seven small scripts that run through the real runner and the
app's own payload builder: a counted run with nothing found, a counted zero, a
clean-looking payload with no count, a count the tool typed itself, a finding
with its exchange, a tentative detection, and a run that did not finish. Each
must come out as the table in `docs/VERDICTS.md` says, so the layer can be
caught calling silence clean or calling work unproven.

Honest state: 63 of the 85 live tools keep the counter and 22 never do. The
local-file and raw-socket tools among the 63 count zero or only part of their
traffic, so their clean runs read `not-checked` until they count what they do.
That list is the to-do, not a bug in the verdict.

### A value's path from a source to a sink is now a tool, with a control
`76c2c17` - `data/scripts/taint_flow.py`, `engine/controls.py`,
`tests/test_taint_flow.py`, `tests/fixtures/taint_flow/`, `data/tools.json`,
`data/reviews/taint_flow.md`, `docs/TOOL-MATRIX.md`.

The `code_analysis` family held `binding_map` and nothing else, so an injection
bug in source we had in front of us was invisible to the eye: nothing tracked a
value from where it enters to where it is used. `taint_flow` does that on Python
source, and reports the path rather than a verdict - the request field, argv or
environment variable it entered through, the names it was assigned to, and the
line that uses it dangerously.

Two bases, kept apart so they cannot be added up. A **flow** starts at a named
source and ends at a sink. A **name** is a parameter called `path`, `url` or `cmd`:
nothing shows it came from outside, so it is a tentative lead and counted on its
own line. Merging them would make the number look bigger and mean less.

The control is a file with four cases in it and a second file where nothing may
fire: the flow at line 12 with its path, the parameterised twin silent, a cast to
`int` silent, the name-only lead tentative. It runs through `engine/runner.py`
like every other tool, so what the control proves is the tool that runs.

Pointed at two real trees, it found two defects in itself, and both are tests now.
A UTF-8 byte-order mark made eight files unparseable on the parent source -
including its largest module - because Python's tokenizer drops the mark and a
plain `utf-8` decode does not, so the tool was silent about a file it had never
read; it decodes `utf-8-sig`. And a list-form `subprocess` call was reported as
shell injection when the shell is not in it: that is argument injection, a
different class with a different fix, and the row says so.

Declared limits, in the tool's own description and its review: no cross-file and
no inter-procedural flow, so a value that crosses a function boundary is not
followed; one sanitiser, a cast to `int`, `float` or `bool`; and a file that does
not parse is reported as unparsed rather than counted as clean. On the parent
source that meant 18 flows across 352 files, five of them the operator's own
`sys.argv`, which is a flow and not an attacker.

The tool declares no output class: no class in `engine/class_library.py` stands
for an injection flow, and inventing one to get past the class filter is the
thing that filter exists to stop. The filter refuses the run and the panel shows
the decision as outstanding.

### The generated record reaches the repository by a pull request, from a job that may write nothing else
`PENDING` - `.github/workflows/proof-pack-sample.yml`, `scripts/proof_pack_generated_changes.py`, `tests/test_signed_sample.py`.

The device run produces a record and a pack that have to reach the repository, and the run itself may not push them: a job that writes its own result is a job whose result nobody reviewed. The workflow now opens a pull request with the generated files and stops. The write is on that one job, not the workflow, and `scripts/proof_pack_generated_changes.py` is what limits it: the generated set is named exactly, a run that changed nothing proposes nothing, and a run that changed anything outside that set fails and names the file rather than committing it.

The proposal commit is built on the proposal branch's own tip with only the generated paths taken from the run's worktree, so an open proposal is updated by a fast-forward and no force is needed. The step is guarded on the branch name it creates, so the run that a pull request triggers cannot open another, and the guard does not depend on a commit marker.

### The check now reads the document, not only the data behind it
`PENDING` - `scripts/build_proof_pack_sample.py`, `tests/test_proof_pack.py`, `.github/workflows/proof-pack-sample.yml`.

`--check` compared `out/proof-pack.json` with what the pipeline builds and said nothing about `out/proof-pack.md`, the file a customer actually reads. The markdown could drift from the pipeline while CI stayed green, which is a false assurance of the kind this product exists to argue against, sitting in the product's own repository.

`--check` now renders the pack the way the writer does, including the phase that measures the render, and compares the result with the committed markdown after neutralising the two things a rebuild cannot reproduce: the clock and the measured seconds. A difference names the file and the first line that differs, so the reader is sent to the line rather than to the document. Two tests hold it: one writes a pack, edits one line of the markdown, and requires the check to fail and name the file; the other requires the untouched copy to pass, so the first is testing the edit and not the check.

The sample workflow's path filter also named the app source but not the signed sample, its manifest or the pin, so committing a rebuilt sample started no run at all. The gate that exists to check the signed build would never have run on the commit that changes it.

### A failing suite keeps its report, and a test stops assuming where the repository lives
`cca0cd3` - `.github/workflows/ci.yml`, `tests/test_case_files.py`.

A red suite that reports a count and not a test name is a red nobody can act on. On 2026-12-22 a single failure on Python 3.10 could not be named by anyone: the job log needs an authenticated session, and the annotation carries only totals. The suite already writes a junit report, so CI now uploads it as `junit-python-<version>` when the suite fails, on failure only and without touching any existing step.

`tests/test_case_files.py` asserted that the default case file's path does not contain `/tmp/`, which fails for anyone whose checkout lives under the system temp directory. The property it was reaching for is containment in the repository, and that is what it now checks, with the scratch-directory check kept for the case it was meant for: a default that lands in scratch while the repository is somewhere else.

### CI builds the sample unsigned, and the signed build has to prove it is the same content
`e90080b` - `scripts/verify_signed_sample.py`, `scripts/sign_proof_pack_sample.sh`, `scripts/build_proof_pack_sample_apk.sh`, `.github/workflows/proof-pack-sample.yml`, `cases/proof-pack-sample/`, `docs/PROOF-PACK.md`, `tests/test_signed_sample.py`.

The device run used to build the app and sign it in the same job, which meant the runner held the key. It no longer does, in either direction: CI cannot sign, so it cannot be talked into signing something else, and a signed file arriving from outside is not trusted until it proves what it is.

The shape is three steps. CI builds the app unsigned from the commit under test and writes `unsigned.json`: the source commit, the file's hash, the digest of every entry outside `META-INF/`, and the pinned build-tools version. The signing happens off the runner with the case's one test-only key and leaves `signed.json`: the same source commit, the unsigned hash it was made from, the signed file's hash and the certificate fingerprint. CI then refuses, before an emulator boots, a signed build that is missing, whose manifest names another commit (stale), whose certificate is not the pin, whose manifest hash is not the file's hash, or whose content differs from the build it just made. Each refusal has its own exit code and its own sentence, because each one tells an operator something different to do.

The content comparison is per entry, not whole-file, and that is not a detail. A signature changes the bytes on purpose, and the zip writer stamps a time into each entry, so two builds of one source have different whole-file hashes: comparing those would fail every run. What is stable is the content of every entry outside `META-INF/`, so that is what is compared, and the signature scheme can change without the check breaking.

The build-tools version is now pinned and recorded in `unsigned.json`. Left to float, a runner image update changes aapt2 and d8 under a commit that did not change, the entry digests move, and the signed build reads as stale when nothing about the source did. A toolchain change that reads as a source change is the kind of false signal that teaches people to override the check.

### One fixed test key for the sample, and a pipeline that cannot re-sign anything
`5ed6c96` - `cases/proof-pack-sample/signer.json`, `scripts/build_proof_pack_sample_apk.sh`, `scripts/build_proof_pack_sample.py`, `engine/proof_pack.py`, `.github/workflows/proof-pack-sample.yml`, `docs/PROOF-PACK.md`, `tests/test_proof_pack.py`.

The sample's build was signed with a key made in the job that built it, which meant
the signer and the hash changed every run: the next build could not be installed
over the last one, and the fingerprint a reader would compare was a fact about the
job rather than about the build. It is now one fixed test key. Its fingerprint is
pinned in `cases/proof-pack-sample/signer.json`, the build refuses a keystore that
does not match the pin, and a test checks the committed build against the pin, so a
changed key fails loudly instead of quietly producing a different build. The
keystore and its passwords are repository secrets; the build refuses to start when
they are absent, and no key material is in the tree.

The workflow no longer commits back to the branch. A commit from CI mixes the
record with the work that produced it, races anyone else pushing, and needs a write
token held by the job. The run uploads what it produced as `proof-pack-sample-run`,
and a separate step says in the job's own output whether the committed build,
record and pack are still what a run produces; a difference is a red job naming the
keys that differ. `--check` names them.

Nothing in the pipeline modifies or re-signs a build, and the pack now says so in
its artefact section. The customer's original signer is evidence of who built the
file; re-signing it would destroy the fact the pack exists to establish.

### The verdict that names its scope, and the two trees kept apart
`9d7526d` - `engine/verdict.py`, `engine/proof_pack.py`, `engine/settlement.py`, `engine/tally.py`, `engine/audit.py` call sites in `app.py`, `static/js/arsenal-client.js`, `config/bugcrowd_vrt_map.json`, `docs/VERDICTS.md`, `docs/MONEY.md`, `docs/NUMBERS.md`, `docs/PROOF-PACK.md`, `cases/proof-pack-sample/out/`, `tests/test_verdict.py`, `tests/test_settlement.py`, `tests/test_apk_run_path.py`, `tests/test_proof_pack.py`.

The middle tool verdict was `clean-checked`, and the word was the defect the layer exists to stop, one level up: a reader takes "clean" as a property of the target, while the run only ever read one surface, in one class of check, at one time. It is now `no_finding_in_checked_scope`, and the block every run leaves carries the limits the name promises: `limits.surface` (the target it was authorised against, or the file it read), `limits.check_class` (`network traffic` or `file reads`) and `limits.at`. The sentence a surface prints states all three, `verdict.quote()` refuses to print the word without them, and a run record written from the whole block is refused with `UnscopedVerdict` if it names the verdict and not its scope. A run that examined something and cannot say where comes out `not-checked` with the reason `scope_not_recorded`, which is the honest answer. The reason code `checked_and_clean` went with the word, and so did every sentence that called an empty finding list a "clean result".

The pack now keeps two trees apart by construction. A tool verdict says what happened in a run; a pack verdict says whether the evidence supports a claim. A run's `found` reaches a claim only through a link tagged `recomputed_from_supplied_apk` or `observed_in_local_run`, and a claim whose chain carries a run verdict on a link tagged anything else is refused as `cannot_determine`, with the refusal naming the missing link. `render()` refuses to print such a finding as supported, `validate()` refuses it with `run_verdict_without_a_link`, and `expected_verdict()` applies the same rule, so a hand-written verdict is caught rather than trusted. The other direction is closed too: a run that reported no finding in its scope cannot carry a claim about one.

The pack also carries the coverage of the class library against the taxonomy a report is filed under: 12 library classes, 10 mapped (7 of those needing a variant chosen before a priority exists), and 2 refused - `android_insecure_build` and `android_dangerous_permission` - each with the refusal code `vrt_class_unmapped`, the taxonomy version 1.19.1 with its file hash and release date, and the date the mapping was read against it. Every mapped id is resolved against the vendored taxonomy, so an id that has drifted out of it counts as a refusal rather than as a mapping, and `validate()` refuses a pack whose coverage does not add up. The section sits inside the pack, between the verdicts and the artefact, so the limit of the mapping is legible without leaving the document. The sample's opening and the order of its three findings are unchanged.

### The proof pack: three verdicts about the evidence, and a tag on every item
`8f966c5` - `engine/proof_pack.py`, `engine/redact.py`, `scripts/build_proof_pack_sample.py`, `scripts/proof_pack_sample_run.sh`, `scripts/build_proof_pack_sample_apk.sh`, `.github/workflows/proof-pack-sample.yml`, `cases/proof-pack-sample/`, `docs/PROOF-PACK.md`, `tests/test_proof_pack.py`.

A customer sends an APK they are authorised to test, the policy that authorises it, and the evidence they collected. Arsenal produces one pack and never touches the customer's target. The pack is the product, and the way it fails is one level up from the way a scanner fails: a pack that treats a customer's log as a fact certifies it, and a reader reads the certification as verification.

So every item carries one of seven tags - `recomputed_from_supplied_apk`, `observed_in_local_run`, `quoted_from_policy_snapshot`, `client_supplied_unverified`, `derived`, `missing`, `contradicted` - and a claim is only as strong as the weakest tag in its critical chain. `derived` is not a tag of its own: it resolves to the weakest tag among its inputs, so a value computed from the customer's log and the APK is worth what the log is worth. The mapping is fixed in the module: a contradiction anywhere is `unsupported` whatever else is present; a missing link or the customer's unverified evidence is `cannot_determine` and never `supported`; `supported` needs every critical link to be Arsenal's own reading, its own run, or a quote from the policy.

The verdict is computed, never declared: `claim()` refuses a claim that arrives with a verdict, and `render()` refuses to print `supported` while any critical link is `client_supplied_unverified` or `missing`. That refusal is in the renderer rather than in a reviewer's habit, so a pack assembled by hand cannot reach a reader as supported when its own links say otherwise. `validate()` recomputes each verdict from the tags and refuses one written stronger than its evidence, and it refuses pack text that calls the app secure, confirms a vulnerability or promises a bounty.

Every supplied file is hashed at intake and checked against that record on every build, so a file whose bytes changed after it arrived is tagged `contradicted` with both hashes named instead of being quoted as if it were the file that was sent. That is what makes the acceptance tests automatic: the three at the end of `tests/test_proof_pack.py` swap the screenshot, edit a timestamp in the customer's log, and delete the build hash from the run record, and the verdict falls on its own each time.

The sample is one synthetic app with three claims about one exported activity, landing on the three verdicts: `supported` where the export state is Arsenal's own reading and the answer was observed in Arsenal's own run; `unsupported` where the same activity answered a caller with no account and the value it returned is a string literal compiled into the build, so reachability is real and the account takeover the customer claims is not; `cannot_determine` where a screenshot shows a token and nothing ties it to the build. The app is compiled with the Android SDK in `.github/workflows/proof-pack-sample.yml`, installed on an emulator beside a harness that declares no permissions, and asked one ordinary question; the record of that run is committed with the run URL, the commit and the hash of the build it ran against, and the pack refuses an observation whose hash is not the hash of the file it is about.

The redaction log names what was removed and why, per line, and records the decisions that kept a value as well: the token the claims are about stays, with the reason, because a pack that redacts the subject of the claim cannot be read. The pack also carries a measured time record per phase - intake, the local run, the pipeline, assembly, formatting - and records human review and communication as not measured with the reason rather than as zero, so a price can be set from cost without the pack setting one.

## 2026-12-21

### CI checks out the full history, because a test asks git for it
`4886d1b` - `.github/workflows/ci.yml`.

The refusal records name the commit that refused a run, and the test that checks them asks
git whether that commit is in this repository. `actions/checkout` defaults to a depth-1
shallow clone, so the tip was there and every older commit was not: the check failed on CI
for a reason that had nothing to do with the change, while passing locally on a full clone.
The claim is the right one, so the environment changed - `fetch-depth: 0` on all four
checkout steps, not only the two that failed.

### A header placeholder that does not render is refused, and three profiles stop writing one
`c1a0058` - `engine/program_profiles.py`, `config/program_profiles.json`, `tests/test_program_profiles.py`.

Robinhood, wolt and twilio wrote the username placeholder as `{username}`, and the renderer
substituted only `<username>`. So the value came back unchanged, no problem was reported, and
a run against any of the three would have carried a literal placeholder that identifies
nobody, through a gate that said allowed. Those three strings now read `<username>` and
nothing else in the profiles changed.

The renderer now fills either shape, and anything still shaped like a placeholder once
rendering is done is a problem of the same kind as the other header problems, so a run
carrying one is refused instead of misidentified. Rendered with the handle `nsmso`: grab gives
`HackerOne-nsmso`, robinhood `nsmso`, twilio `nsmso-twilio`, wolt `nsmso`, and no profile
renders with a brace or a bracket left in it.

Five tests hold it, including one that renders every profile with a header block and fails on
any leftover placeholder - the check that would have caught the three.

### A tool is admitted by four checks, and the record proves which bytes it reviewed
`2f9797c` - `tests/test_admission.py`, `data/scripts/_tls.py`,
`scripts/seal_tool_hashes.py`, `data/tools.json`, and the tool scripts the four
checks refused.

Nothing refused a tool for turning off certificate verification, for catching
everything and passing, for shelling out, or for being a different file from the
one that was reviewed. The catalogue asked whether a script parsed and did
something; it never asked whether what it did was sound. Four conditions now
answer that, each read from the syntax tree rather than the text, so a comment, a
docstring or a differently spaced call cannot slip past and a word like `eval`
inside a sentence is not mistaken for a call:

- no request with `verify=False`, no context with `ssl.CERT_NONE`, no
  `ssl._create_unverified_context()`;
- no `os.system`, `os.popen`, `eval`, `exec`, `__import__`, `pickle.loads`,
  `yaml.load`, `shutil.rmtree` or `subprocess.*` unless the tool is on the
  exception list with a written reason;
- no `except Exception: pass` and no bare `except: pass`; a handler that names
  what it expects, such as `except OSError: pass`, is correct code and is not
  flagged;
- the sha256 in the tool's record is the sha256 of the script on disk.

The exceptions are two tools and three calls: `nuclei_scan` runs the nuclei
binary, `hardcoded_keys` removes the temporary directory it created. Nothing
else is excepted, and a stale entry fails a test.

What the tools did about it, by pattern rather than by patch. Certificate
verification is now on by default and off only when the operator passes
`--allow-insecure-tls` (or `-k`), which `data/scripts/_tls.py` reads and the
report records: a tool that silently stops checking can be answered by anything
on the path, while a tool that can be told to keeps the capability for the
self-signed staging host that is a real job. Swallowed errors were narrowed to
the exceptions the code actually expects, and where the swallowed failure would
otherwise have been read as a clean result it is recorded instead: a signature
block that could not be opened is no longer reported as an unsigned binary, a
source that did not answer no longer shrinks a subdomain list in silence, and a
protocol handshake the trust store refused is no longer reported as a protocol
the server does not offer.

`scripts/seal_tool_hashes.py --check` is what CI runs; `--write` re-seals after a
reviewed edit, and the diff of `data/tools.json` is then the list of scripts whose
reviewed bytes changed.

### The guard logs every connection it judges, allowed and refused
`be78124` - `engine/net_guard.py`, `tests/test_net_guard_connections.py`.

The guard refused out-of-scope connections and recorded nothing, so a run had no log to count
from and its request count had to come from a counter kept beside its own rows - the caller's
word about itself. Every connection the guard judges is now logged with its host, port, the
host the request claimed, the verdict and the reason, allowed and refused alike, and the
refusal still raises exactly as before. `connections()` hands back copies;
`reset_connections()` empties the log for a run that is starting.

A defect turned up while proving it: the log was one module's variable, and a tool child
imports the guard twice - once as `net_guard` from the bootstrap, once as `engine.net_guard`
from the tool. Two module objects meant two logs, so a refusal logged by the guard that judged
was invisible to the code that counted, and the count read zero. The log now belongs to the
process, and a test imports both ways and asserts one entry is visible from each.

### The ineligible-class filter was inert, and now it refuses to guess
`4e5e899` - `engine/class_filter.py`, `config/program_profiles.json`,
`config/ineligible_class_map.json`, `scripts/map_ineligible_classes.py`,
`tests/test_class_filter_against_profiles.py`.

The filter that decides whether a tool's output may be reported against a program read each
program's out-of-scope list by a `class` key. No row of any profile had one, so the index came
back empty for all eleven programs - 0 of Grab's 49 rows - and the two cases that do the
excluding could never fire. A tool declared to produce `missing_security_header` came back
`passes` for Grab while the sentence excluding that class sat in Grab's profile.

Two changes. The mapping gives every row a class id or marks it `unmapped` with the reason no
library class stands for it. The guard makes a `passes` conditional on the list being
readable: `coverage()` reports rows, mapped, unmapped and unindexed, every decision carries it,
and any unindexed row turns a pass into `needs_decision` naming the count. `filtered` and
`partial` are unchanged.

**Only Grab can run under this.** Across all eleven profiles the list is 284 rows, 2 mapped, 47
unmapped, 235 unindexed, so the other ten programs return `needs_decision` for every tool until
someone maps their rows. That is not a regression: before this they returned `passes` without
ever reading their own list. It is the difference between a filter that said yes and a filter
that says it does not know, and it stays visible until each profile's list is mapped or marked
unmapped.

Two rows stay deliberately unmapped. "Disclosure of known public files (e.g. robots.txt)" is not
`exposed_file` - the policy excludes files that are already public, and the library's class is a
file that is not, so mapping them would suppress a real finding. "Lack of cookie flags on
non-sensitive cookies" is not `missing_security_header`, which is about response headers.

### A push is not done until its conclusion is read
`6353645` - `docs/VERIFICATION.md`.

CI was red from `10c1b87` and nobody read it. Four pushes went out with no conclusion read
for any of them, and a run cancelled by the next push was mistaken for nothing to see, so
each push cancelled the run that would have reported the red. The last green head was
`67512df`; the red was 51 tests across 15 files, every one a run refused because the program
had no profile, and the guard, the ineligible filter and the local proof were all built on
top of it.

The rule now written down: the check is the run for the head that is on `main`, and its
conclusion is green, red with a named test, or still running. Queued and cancelled are states
to report, never states to move past.

The same page records the live consequence of the onboarding rule, because it is not a
fixture artifact: Cloudflare's profile has no `required_headers` block, so a Cloudflare run
would be refused today until someone records that it requires none. The next piece of profile
work is to go through the ten programs and record the header decision for each,
`explicitly_none` where that is the answer.

### The local proof cites the nuclei run that exists, and the qms row carries its own limit
`5b2e05b` - `cases/grab-local-experiment.json`, `scripts/local_proof_record.py`, `tests/test_local_proof.py`, `data/invariants.json`, `docs/VERIFICATION.md`.

The nuclei face of the local proof was recorded as absent because this host has no nuclei
binary. It was run, on a host that has one, by the agent that built the scanner wrapper: the
request nuclei itself made carried the identification header, and a template whose path
redirects to a second server produced zero requests at the destination. The record now cites
that run - `6ce441c`, `scripts/local_header_scope_run.py`, written up in
`docs/LOCAL-HEADER-SCOPE-RUN.md` - and keeps the two things that stay true: it did not run on
this host, and a compiled scanner's socket is outside a Python patch, so on that face the
protection is the command the wrapper builds. A test now fails if a face recorded as not run
here cites no run elsewhere.

The qms requirement line says in the registry what the test says: it states what our matcher
does and makes no claim about Grab's scope, because no committed evidence lists a qms
exclusion. The test that recomputes the profile hash is unchanged.

### The inventory script runs under the guard and the headers, and the local proof shows it
`830d14c` - `scripts/inventory_scan.py`, `tests/test_local_proof.py`, `scripts/local_proof_record.py`, `cases/grab-local-experiment.json`, `docs/VERIFICATION.md`.

The script that sent three hours of traffic with no program header built its own requests, so
neither the scope guard nor the header patch reached it. It now installs both before the first
request - the guard with this run's scope, the program's headers from its profile - and refuses
to start at all when no program is named, rather than sending unidentified traffic. Every row
it writes carries the headers that were built for sending, named as built rather than as sent.

The local proof runs three faces against a recorder the test starts on `127.0.0.1` and never
against the program: a request through `requests`, which is built on urllib3 and walks past a
patch on `http.client` unless the guard patches urllib3's own `connect`; the inventory script
itself, under the same guard and the same headers; and nuclei's request path. Each face has
its control - a request to a host outside the scope must reach nothing, and a run with no
header must arrive without one.

`cases/grab-local-experiment.json` is generated by `scripts/local_proof_record.py`, which runs
each face and records what pytest reported. A face that did not run is recorded as not run
with its reason and never as a pass: nuclei needs a binary this host does not have, so that
face did not run here. The record carries the profile's hash, the snapshot's hash and read
date, and the scope's source and version, and a test recomputes the hashes so a profile that
moves without the proof being re-run fails instead of staying quietly true.

This is not the library matrix, and `header-stays-in-scope` stays `pending`.

### The ineligible list is checked line by line, and the qms requirement says which shape wins
`0bf28eb` - `engine/policy_out_of_scope.py`, `config/program_profiles.json`, `tests/test_policy_out_of_scope.py`, `tests/test_grab_host_matching.py`, `tests/test_grab_profile.py`.

The ineligible list was transcribed by reading the same section it was meant to guard, so a
line neither reading understood could go missing in both. `engine/policy_out_of_scope.py` now
reads the policy's Out-of-Scope section and accounts for every non-empty line as a heading, a
framing sentence, the panel's closing text, a class, a continuation, or content past the
policy's own end marker. A line that fits none of those is a problem and the build fails.

Three things follow from that. Each entry now carries `applies_to` from the section it sits
under - web, android or ios - because an Android-only exclusion is not a filter on a web tool,
and the written rule is that a parent passes its section to its children through the path
rather than through the parent row. The check runs both ways: a class the snapshot excludes
and the profile lacks fails, an entry the snapshot does not have as a class fails, and a row
marked as anything other than transcribed from the snapshot fails by name. And `complete_means`
names the snapshot read date it is complete for, with `stale` guarding the difference.

The list itself went from 63 rows to the 49 class lines the section actually holds. The 14 that
left were ten lines past the end marker (the file's own notes, their wrapped continuations) and
four lines of the panel's closing text. None was an exclusion.

The qms requirement used to read "the exception beats the wildcard" without saying which shape
of exclusion does the beating. `tests/test_grab_host_matching.py` states it against the matcher
as it is: a wildcard exclusion beats the wildcard, an exact exclusion covers only the literal
host, and a bare label is a host rather than a namespace. No committed Grab evidence lists a qms
exclusion, so that test says what our matcher does, not what Grab's scope is.

### The ineligible filter is the whole out-of-scope section, not a sample
`bf93fa9` - `config/program_profiles.json`, `tests/test_grab_profile.py`.

The Grab profile carried two ineligible classes against a section that excludes far more,
and a filter holding a sample is not a filter: it is the one part of the chain whose whole
job is to stop a run against an excluded class. Every class line in the policy's
Out-of-Scope Vulnerabilities section - including its Android and iOS sub-sections, and the
parent class that introduces the infrastructure list - is now an entry, transcribed from
`data/policies/grab.md` with the line itself as its quote, so nothing is paraphrased and
the snapshot check holds for all of them by construction.

The guard is structural: a test re-reads the section from the snapshot and fails if a line
the policy excludes is missing from the list. The state is `complete` with what that means
written beside it, and the scope reference now says the live read needs the user's token
while the saved read - nine wildcards and nine named URLs in the case file - governs until
he places it. The qms case stays a matcher test, not a rule the profile attributes to Grab.
### The Grab profile says where it sends as well as how, and its permission is the snapshot's silence
`5092917` - `engine/program_profiles.py`, `config/program_profiles.json`, `tests/test_grab_profile.py`.

The profile answered "how we send" and not "where we send". It now names both by reference:
the scope is the program's asset-list read, checked by `engine/scope.py` where an
out-of-scope entry always beats a wildcard, recorded at `cases/grab-inventory.json` - and it
is not copied into the profile, because a second hand-kept copy is the drift this
repository keeps finding. The ineligible classes live in the profile's own list, read by
`engine/program_brief.py`, and that list is marked `partial`: two classes are recorded and
the policy's out-of-scope section carries more, so a run filtering on it alone would accept
classes the program excludes.

The automation state is now `not_prohibited_in_snapshot`, a new value weaker than `allowed`
on purpose: the snapshot does not forbid automated scanning, and it does not permit it
either. The run verdict keeps `needs_validation` true and says so in words, so absence of a
prohibition is never read as a general permission. The quote check is renamed for what it
is - a staleness guard: it proves the sentences are still in the file, not that they sit in
the row or column the field claims. The holiday note carries an expiry date and expires by
itself, and a stale profile refuses program traffic while letting the local experiment run
and record that it did. An explicitly empty `required_headers` block is now a legitimate
shape, distinct from a block that was never filled in.
### A Grab profile, built from the committed policy text and nothing else
`2711bae` - `config/program_profiles.json`, `tests/test_grab_profile.py`.

The profile the redo gate needs now exists, and every quotation in it is checked against
`data/policies/grab.md` by a test rather than trusted. The header is a template -
`X-Bug-Bounty: HackerOne-<username>` - so it renders per request and a run with no handle
refuses instead of sending the placeholder. The rate is the program's `not_stated` with our
pace in a separate field that says it is ours. The automation stance is written precisely:
what the policy rejects is a report produced by automated tools without additional
analysis, and automated or scripted account creation, not automated scanning itself. The
December holiday note is a capacity note carrying its date, not a standing rule. The source
is the saved public snapshot with its read date, and it makes no claim that the API
confirmed it. Staleness is enabled for this profile through the same mechanism as the
others rather than a rewritten copy, and no handle is stored.
### A named program with no profile is a stop, not a silent no-op
`19def1e` - `engine/program_profiles.py`, `engine/program_headers.py`, `tests/test_program_profile_required.py`.

`install_for_program("grab")` returned `False` because `config/program_profiles.json` has
no grab profile, and `required_headers(None)` returned `{"headers": {}, "problems": []}` -
a clean-looking empty. A run wired to that would have looked guarded and carried no
identification header at all, which is the original mistake one layer down. Naming a
program with no profile now raises, and an empty or blockless profile is reported as a
problem so a caller that checks `problems` sees it. Three tests hold both.
### The invariants schema becomes structural: collected proofs, blocker codes, commit hashes, exited in the definition
`5a59a4f` - `data/invariants.json`, `docs/INVARIANTS.md`, `scripts/invariants_doc.py`, `tests/test_invariants.py`.

Five guards that only looked structural are now enforced by the build. Every proof and
every breaking control in a non-pending entry is a pytest node that must collect and must
not be skipped, so free text is no longer the evidence and a word list no longer holds the
line. The commit field is a list of short hashes, with a test that refuses a sentence, and
a branch reference lives beside the proof where a moving reference belongs. Blockers are
codes from an enumeration in the file - `awaiting_merge`, `awaiting_ci`, `awaiting_matrix`,
`not_written`, `awaiting_owner` - with a note beside the code, so a blocker that has gone
stale is visible instead of authoritative. `exited` is now one of the defined states, so
the first real exit cannot pass outside the definition or break the partition test. And the
proof field is a list of tests, because several claims were wider than the single test that
carried them - the schema had the same "evidence narrower than the claim" problem the
registry exists to catch.

The redirect row gains the five requirements it was missing: a depth limit and loop
detection, no https-to-http downgrade, the qms exception beating the wildcard, a
destination resolving inward refused, and the new attempt counting against the rate limit
and linked to the row that produced it.
### A known deviation: the red-build fix and the invariants feature landed in one commit
`f81cc1a` - one commit, two things.

This is recorded because it cannot be undone and because someone bisecting later needs the
boundary. `f81cc1a` carries both the fix for the red build (the `scope_read` count and its
missing recon-source mapping) and the first version of the invariants registry, the
generated document and the gate. It was not split because it was pushed before the rule
against bundling a fix with a feature was stated, and unbundling it now would need a
force-push, which the standing rule forbids. The commit is the boundary: a bisect that
lands on it is looking at two changes, not one.
### The invariants get a state machine, breaking controls, and a generated document
`0df2cb0` - `data/invariants.json`, `docs/INVARIANTS.md`, `scripts/invariants_doc.py`, `engine/invariant_checks.py`, `tests/test_invariants.py`, `tests/test_no_redirect_invariant.py`, `tests/test_scope_read.py`, `scripts/presubmit.py`, `docs/VERIFICATION.md`.

The lock had proved that a test is alive, not that it is strong: a test whose body is
`assert True` passed every check. Each entry now carries two faces - the correct behaviour
passes, and the broken behaviour is refused - and the three controls are written: an
opener that does follow a redirect must reach the second local server, a tampered counter
must be rejected, and a pre-HTTP row claiming the header was sent must fail validation.
Each check lives in `engine/invariant_checks.py` so it can be fed a clean record and a
dirty one.

The states are `proven`, `locked` and `pending`, and the three entries that were locked
under the earlier definition are recorded as a downgrade whose reason is the tightening of
the definition - a row, not a silent edit, so a later reader does not think a behaviour
broke. Promotion to `locked` needs a green CI on the merge commit and is the registry
owner's, not the branch's. `docs/INVARIANTS.md` is now generated from
`data/invariants.json` by `scripts/invariants_doc.py`, with a test that fails on a stale
document, and every count in it is computed from the entries by state. The five behaviours
still to come are in the registry as `pending`, with their scope, their planned breaking
control and their blocker written out rather than left implicit.

`scope_read` is classified by what it does, with a test: with every socket refused it still
reads a saved scope page and a policy, so it is a local reader and not a target tool or a
discovery source. Its slot in the recon source map is named `scope_reading` with that
reason, added to the classification rather than exempted from it. `scripts/presubmit.py`
runs the whole suite in one invocation, because a chunk boundary is not a suite.
### The locked behaviours get a gate, and the scope reader's registration turns CI red
`f81cc1a` - `data/invariants.json`, `docs/INVARIANTS.md`, `tests/test_invariants.py`, `tests/test_no_redirect_invariant.py`, `tests/test_grab_inventory_reconciliation.py`, `engine/sources/whattotest.py`, `tests/test_catalogue_consolidation.py`.

A habit of withdrawing claims is not a system, so the proven behaviours now live in a
registry that CI enforces. `data/invariants.json` holds one entry per locked behaviour
with its proof, the date it was locked and its state; `tests/test_invariants.py` fails
the build when a locked entry's test is missing, renamed, skipped, xfail'd or does not
pass on its own, and holds the document to the registry so the prose cannot drift from
the gate. An entry leaves `locked` only through an `exited` entry carrying the reason,
who decided, the date and what replaces it, and the old entry stays in the file marked -
the same way a withdrawn claim stays in a case record. Three behaviours are locked
tonight: no redirect is followed, counts come from rows, and a row that never sent a
request makes no header claim. The behaviours that arrive with the open branch are
added when their proof lands, because an entry with no proof is not an entry.

The same landing fixes a red build I caused. Registering `scope_read` moved the
catalogue to a new id count and left the tool unmapped in the recon source map, and my
chunked local runs stopped before the two tests that hold those numbers. CI caught it:
`test_the_catalogue_is_one_canonical_tool_per_job`, `test_the_stats_add_up` and
`test_the_unmapped_reason_is_never_needed`. The tool is now mapped as not-for-a-target
with its reason, the counts move with it, and the comment records which tool moved them.
### The no-redirect behaviour becomes a test, the three defects get construction sites, and the request-line interval closes
`6c950db` - `cases/grab-inventory.json`, `tests/test_no_redirect_invariant.py`, `docs/VERIFICATION.md`, `tests/test_grab_inventory_reconciliation.py`.

The withdrawn redirect claim is now an invariant with a test rather than a deleted
sentence: a local server answers 302 pointing at a second local server, the second
server must receive zero requests, and the row must carry the destination. That
behaviour is correct today, and the test is what stops a rebuilt request path from
losing it quietly.

The other three defects were re-read by the standard the redirect claim failed: each
now carries its construction site - the line where the certspotter and crt.sh URLs are
built, the line where the request headers are built and the lines where the row is
assembled without them, and the line that opens the connection instead of the runner.
The rule is written into `docs/VERIFICATION.md`: a claim about code behaviour without
its construction site is recorded as neither a defect nor a fix.

The unknown narrows to a closed interval. No retry loop, retry handler or fallback
exists in the inventory path beyond the one documented second attempt, so 297 is the
exact ceiling on attempts and not only a floor. The six `RemoteDisconnected` rows are
defined from the interpreter's own code - the exception is raised when the status line
comes back empty, after the request was written - so their request lines went out and
they belong in the documented floor, which moves it to 145. Request lines are therefore
between 145 and 188, and what stays undecided is the 43 rows whose failure could fall
either side of the request line.

The fifteen redirect destinations are classified from the rows with no new traffic:
thirteen inside the estate, two outside, no https-to-http downgrade, one on qms, none
carrying a query string - checked before any value was copied anywhere, because a
Location is a URL somebody else wrote. `jira.grab.com` pointing at
`grabtaxi.atlassian.net` stays a recon observation: recorded, not pursued, and not a
finding on its own.
### The inventory is contained, the redirect claim withdrawn, and the second floor traced to a row
`402a462` - `scripts/inventory_scan.py`, `cases/grab-inventory.json`, `cases/grab-inventory-rows.json`, `tests/test_grab_inventory_reconciliation.py`.

`scripts/inventory_scan.py` now refuses every target that is not this machine, before it
resolves a name or opens a connection, and the refusal names the recorded defect. That
is containment rather than a workaround: the script records no headers built for
sending, it has no named allowlist for discovery sources, and it does not run under the
runner, and none of those is fixed here - the shared guard is where they belong.

Two claims in the record were wrong and are corrected rather than edited away. The
first: I had recorded that the root request follows redirects. It does not. The opener
is built on a handler whose `redirect_request` returns `None`, so a 3xx raises and the
row records the code with its Location; all fifteen 3xx rows carry a Location and none
was followed, so no request left the estate by redirect. The second: the floor on
documented request lines is the rows that answered, not that plus one. The row with a
second attempt is `grabtaxi.com`, whose https attempt failed at the certificate and
sent no request line, so its http request is the one already counted. The record now
names that row and says why adding it again would count one request twice. The unknown
is undecided rather than open from above, and the record says why: no redirect was
followed, so no hop added an uncounted request line.

The redirect policy the owner set is written down with the run it applies to: a 3xx is
an observation with its Location, an in-scope destination is a new scheduled attempt
through the same gates, an out-of-scope one is recorded and not pursued. The one
destination outside the estate in this inventory is `jira.grab.com`, which points at
`grabtaxi.atlassian.net` - recorded, not contacted.
### The counter stops being evidence, the counts come from the rows, and the header rule covers redirects
`00a0262` - `cases/grab-inventory.json`, `cases/grab-inventory-rows.json`, `tests/test_grab_inventory_reconciliation.py`, `docs/HUNTING.md`, and the removal of `cases/grab-inventory.json.tmp`.

The grab inventory's request count was a counter incremented beside the rows by resumed
runs. It cannot be reconciled with the rows and it is no longer quoted as a count: the
field is marked `is_evidence: false`, and the numbers the file states are derived from
the rows by a test that recomputes them and fails when they drift. The naming is fixed
too: the record carries two labelled floors, one on attempts (one per row plus the
documented second attempt) and one on documented request lines (the rows that answered
plus that second request), because they are different quantities and neither replaces
the other. What stays unknown is the number of request lines actually sent, because the
rows that failed either side of the request line do not say which side they failed on. The stale scratch file that
still carried the old number is gone, and the only place it survives is the correction
row.

`docs/HUNTING.md` gains the rule the owner added to the scope section: the
identification header travels only inside the program's scope. A redirect is a request
to whatever host the Location names, so a tool that follows one carries the header
outside the estate and reaches a host the program never offered; discovery sources are
a named allowlist and get no program header at all. The case file now records the four
defects that rule exposes in the inventory script - it follows redirects, it has no
source allowlist, it records no headers, and it does not run under the runner - so the
fixes land with the guard rather than beside it.
### The grab ruling recorded, the breakdown corrected from the rows, and what the redo's record must carry
`55f7714` - `cases/grab-inventory.json`, `cases/grab-inventory-rows.json`, `docs/HUNTING.md`.

The owner ruled on the grab inventory: the rows that never sent an HTTP request stay
as they are, marked, with a field saying the identification header is not applicable
because there was no request to carry it; the rows that did send one are redone,
unknowns included, into a new record while the old rows stand; the DNS names stay if
no contact with the host can be confirmed; and the inventory script runs under the
same scope, header, rate and record layer as everything else or it does not run. All
of that is in the case file, and the marking is now on each row.

He also found that my per-bucket breakdown summed to fewer rows than it claimed to
describe. It did, because the breakdown was written from an earlier summary rather
than from the rows. The correction row in the case file carries the recomputed split,
sorted by each row's own failure text, and the old breakdown stays in the record as
wrong. The same pass records what the file cannot prove: the request counter and the
row list disagree and no timestamp exists to settle it, so the redo's records carry a
timestamp per request, a request count per host, and the redirect and retry structure
that turns the disagreement into arithmetic. `docs/HUNTING.md` gains the two rules
that came out of it: a ceiling is not a rate, and a counter kept beside a list cannot
be reconciled with it afterwards.
### A program's policy is read before the first request, by a tool that cannot reach the network
`1411356` - `data/scripts/scope_read.py`, `scripts/scope_read.py`, `data/reviews/scope_read.md`, `data/tools.json`, `data/tool_tests.json`, `data/tool_verification.json`, `config/program_rules.json`, `tests/test_scope_read.py`, `tests/test_registered_hunt_tools.py`, `tests/test_wiring_audit.py`, `docs/WIRING-AUDIT.md`, `docs/TOOL-MATRIX.md`, `scripts/apply_registry.py`.

A hunt went out with the wrong header: the program's policy asked for
`X-Bug-Bounty: HackerOne-<username>` on every request, nothing had read the policy,
and nothing knew. `scope_read` is the reading step, placed where it cannot be
skipped - it takes the policy as an input and refuses to run without one. It reads
saved scope pages and saved policy text and writes what the scope call returned,
which asset identifiers are malformed, and the sentences that govern traffic: the
identification header, the phrase a test account's username must carry, whether
automated scanner output is excluded, and a rate stated or not stated with the terms
that establish it. Zero network requests, so it cannot fetch what it was not given.
Its classification comes from the config file rather than from its name, which is
what the gate reads. Every rule is tested both ways: a policy that states a rate must
come back stated, or a "not stated" answer would be a pattern that never fired.
### The scope tail closed, and a program's traffic rules read before the first request
`81df471` - `cases/epicgames-recon.json`, `cases/raw/epicgames-policy.txt`, `cases/raw/epicgames-structured-scopes-page1.json`, `cases/raw/epicgames-structured-scopes-page2.json`, `docs/HUNTING.md`.

The second page of Epic Games' structured scopes was read and carries no next
link, so the eligible set is now the whole set the call offers rather than the
first page of it - counted from the saved responses, not from a sentence. Both
pages and the program's policy are saved in `cases/raw/` with their hashes, so a
reviewer recomputes every number from the bytes. The policy's own traffic rules
are recorded with the sentence that states each one: the `X-Bug-Bounty:
Hackerone-<username>` header, a test account whose username contains `sectest`,
and the exclusion of automated-scanner output that arrives without analysis. No
rate figure appears anywhere in that policy, and the record carries the search
terms that establish the absence instead of asserting it. `docs/HUNTING.md` gains
the rule that follows from it: a program's identification rule is read before the
first request, because a script that bypasses the runner bypasses its headers with
it. Nothing was sent to any Epic Games host.

### An execution environment for untrusted files, with its containment tripped rather than described
`e126416` - `docker/security-lab/Dockerfile`, `docker/security-lab/harvest.sh`, `docker/security-lab/packages.txt`, `engine/security_lab.py`, `data/scripts/security_lab.py`, `data/reviews/security_lab.md`, `tests/test_security_lab.py`, `tests/test_security_lab_container.py`, `.github/workflows/ci.yml`, `app.py`, `engine/program_rules.py`, `config/program_rules.json`, `docs/SECURITY-LAB.md`, `docs/REVERSE-ENGINEERING.md`, `README.md`.

The containment design this repository had only read about - six read-only readers
in a container, with the target bind-mounted read-only, no network, a read-only
root, every capability dropped, no new privileges, a memory limit, a pids limit and
a clamped wall clock - now exists as an image and a tool. The image is built in two
stages so the one that runs is `scratch`: four binaries, the shared objects they
load, ImageMagick's own coders, and a manifest of what it was built from. There is
no shell in it, so a reader that was compromised would have nothing to turn into a
second capability.

What makes this different from a Dockerfile with flags in it is that the
properties are tripped. A static probe, mounted as the target, tries to write
outside the mount, open a connection, keep a capability, gain a privilege,
allocate 400 MB, fork past the limit and run past its clock - and each probe is run
again with the boundary's flag removed, so a probe that cannot pass is never
mistaken for a property that holds. Those tests need a daemon, so they are
excluded by name from the default suite with that reason and run by the new
`security_lab image` job.

Two things it deliberately cannot do. The allow-list is closed: the reader is one
of six names, the binary and its arguments come from a table, and no parameter
takes a command - a seventh reader is an edit and a review, not a flag. And it does
not run around the gate: a local file has no scope entry, so the run route used to
start one with nothing asked at all; it now names the program the file is read for
and passes the same policy gate a host does, through the same helper, so the route
and the suggestion panel cannot drift apart.

### Two wordlists arrive with a consumer and a record
`402a462` - `data/wordlists/`, `data/scripts/jwt_forge.py`, `data/scripts/rest_api_fuzzer_endpoint_discovery_metho.py`, `tests/test_wordlists.py`. `jwt_forge` could test a token only if the operator brought a list, and the API fuzzer's own self-test carried three names. Both now default to a vendored list: 103,979 known JWT secrets from wallarm/jwt-secrets and 29,999 web paths from SecLists' raft-medium-directories. `data/wordlists/SOURCES.md` records, for each, the upstream commit it was pinned to, the licence, the byte count, the line count and the SHA-256 measured from the file itself, and `tests/test_wordlists.py` fails if a file and that record disagree. The tests drive each tool through its own default rather than reading the file directly, so a list that is present but not wired fails. Two lists were refused and the reasons recorded there: fuzzdb carries no licence GitHub can identify, and PayloadsAllTheThings has no consumer on this account. nuclei-templates is not vendored at 807 MB; `nuclei_scan` reports `not_checked` without a template set rather than calling a host clean.

### The host classifier stops reading a substring as infrastructure
`402a462` - `data/scripts/passive_enum.py`, `cases/grab-inventory.json`, `cases/grab-inventory-rows.json`, `cases/grab-inventory-inputs.json`. The internal-infrastructure check matched hints anywhere in the name, so `ci` inside `concierge-web` made a public Grab page read as internal infrastructure answering - the exact class of error the playbook lists. Hints now match whole labels, or a label that starts or ends with the hint, and the stored inventory rows were re-labelled from the same evidence with no new request. The inventory's inputs - the name list and the resolution - are now in the repository rather than in scratch, so a run resumed after a restart continues from the same inputs instead of re-deriving them.

### The nuclei wrapper from the old factory, run through the gate instead of beside it
`402a462` - `data/scripts/nuclei_scan.py`, `data/reviews/nuclei_scan.md`, `tests/test_nuclei_scan.py`, `data/tools.json`, `data/tool_tests.json`, `data/tool_verification.json`, `scripts/apply_registry.py`, `engine/sources/whattotest.py`, `engine/scan_planner.py`, `docs/TOOL-MATRIX.md`, `docs/WIRING-AUDIT.md`.

The nuclei wrapper was the one thing in `ptc-webapp` with a green test suite, and
it could not run here: it started the binary itself, outside `engine.runner`, with
no policy gate in front of it. It is now a catalogue tool. The runner starts it, so
the argv, the sandbox, the scrubbed environment and the wall clock are the
runner's; a target is normalised and written to a list file so it can never arrive
as a flag or as a second line; and the program's own rule about automated tools is
consulted before the run, which `tests/test_nuclei_scan.py` proves by refusing it on
a program that forbids them and allowing it on one that permits them.

Two defects in the original are fixed rather than carried. It discarded the request
and the response nuclei records for a match and kept a curl command instead, so a
template match arrived as a sentence; the pair is now evidence, and the container
attaches a pair to the finding. And it reported a run that reached nothing as a
clean host: a target that answers no plain request, a template set that loaded
nothing, a run stopped at its wall clock and a missing binary are each reported as
not checked, never as a host without the issue.

The suggestion panel ranks it first for a web target. It was previously behind
thirty tools in registry order and never appeared at all under the panel's eight
candidate cap.

### A reverse-engineering layer that proves what it finds, and refuses what it cannot prove
`5bad17a` - `skills/re/`, `engine/skills.py`, `data/scripts/bundle_extract.py`, `data/scripts/sourcemap_recover.py`, `data/scripts/string_table_decode.py`, `data/scripts/elf_surface.py`, `data/scripts/macho_surface.py`, `data/scripts/_jsref.py`, `tests/re_fixtures.py`, `tests/test_re_skills.py`, `tests/test_bundle_extract.py`, `tests/test_sourcemap_recover.py`, `tests/test_string_table_decode.py`, `tests/test_elf_surface.py`, `tests/test_macho_surface.py`, `tests/test_registered_re_tools.py`, `docs/REVERSE-ENGINEERING.md`, `app.py`.

Five capabilities, one directory each, ordered by what the hunt needs next: the
bundle extractor first because the grab estate is hostnames serving JavaScript and
it is the only one with a live target; source-map recovery second because when a
map is shipped it beats anything recovered from minified output and costs one file
read; the string table third for the bundles that ship no map; the ELF reader
fourth because APK intake already exists; and Mach-O last because nothing in the
estate is an iOS asset today. Each skill names its tool, its exact command, its
preconditions and its proving step, and `engine/skills.py` refuses a skill whose
tool is unregistered, whose command does not run, whose proving test is gone, or
whose documented refusal classes have drifted from the ones the tool declares. The
app serves the layer at `/api/skills`, with its problems rather than without them.

The proving steps are the point, and none of them is a person reading output. The
bundle extractor reports a reference chain from module entry to each call site,
and the control edits the sample so a literal behind a dead function moves into the
reachable set only when a reachable function starts calling it - a tool that
pattern-matched strings cannot pass both halves. The string-table decoder is
checked against the whole encoded table and then decoded at two rotations, which
must give two different answers. The source-map reader decodes and re-encodes the
mappings byte for byte, checks every mapping against the length of the source it
names, and hashes each written file against the map's own content. The ELF and
Mach-O readers are checked against binaries written field by field in
`tests/re_fixtures.py`, with an unhardened ELF of the same layout as the
differential, and with a fat and a truncated Mach-O refused by class rather than
partly parsed. The ELF layout was additionally checked against `readelf` during
review, because a test that asks the tool whether the tool is right compares a
thing to itself.

Every sample is constructed here. A sample downloaded from a third party cannot
tell a tool that reads the file from one that prints a plausible answer, because
nobody knows what the right answer was.

All five are registered as canonical tools with their limits in the description a
caller meets first, a review that says what they were checked against, a smoke
spec, a verification line and a function group, and the policy gate is proved to
refuse each of them when it is pointed at a host: a program whose own words forbid
automated tools, an in-scope target, a 403 that quotes the program's sentence. The
same program does not refuse them on a local file, and that is tested too - a local
read sends nothing, and a blanket refusal would make the layer unusable on exactly
the programs where local analysis is the only work the rules leave open.

Refusal classes are declared by each tool and documented by each skill, and the
loader compares the two, so a class cannot appear in one place and not the other.
The index in `docs/REVERSE-ENGINEERING.md` lists them per tool and a test holds
that table to the code.

Four capabilities were left out because no proving step could be stated for them:
dynamic instrumentation, native decompilation, Hermes or V8 bytecode
decompilation, and deobfuscating control-flow flattening. Each needs a runtime or
a second decompiler to check its own output, and standing one up is the decision
that was deliberately deferred. Nothing in this entry provisions an execution
environment, installs a runtime, executes a sample or attaches to anything remote.

### The grab inventory starts with arithmetic rather than with a request
`402a462` - `cases/grab-inventory.json`, `data/scripts/inventory_scan.py`. The scope call returns one page of assets with no next link, so the eligible set is the whole scope: nine wildcards, nine named URLs, eleven app-store identifiers and three other assets. Names come from certificate transparency per wildcard plus the named URLs, which gives a floor rather than a census - two wildcards hit the certificate source's row cap and four had a failing source, and the plan says so instead of presenting the list as complete. Resolution is DNS only, because a DNS query is not a request to the host: of the names, the resolving ones are the ones that will get a root request, and the rest are recorded as no DNS.

The rate plan is written before the first request: one root request per resolving host, at a stated per-minute rate, with the implied window and a comparison against what a person browsing the same estate would produce. The new `inventory_scan.py` takes the rate as a required argument rather than a constant, writes after every host so a stopped run is a partial inventory rather than a loss, and records the pace it actually achieved next to the pace it was asked for.

### The hunting playbook, written to be read at the start of a run rather than remembered
`9e62717` - `docs/HUNTING.md`, `docs/METHOD.md`, `tests/test_hunting_playbook.py`. Eight sections in the order a hunter needs them: the standing rules in his words, permission with the two worked answers from today, the estate-wide rate rule with the numbers that produced it, the trace states and honesty rules, the stage order, the tools with one line of declared limits each and the enumerator's cost among them, reporting, and the six failure modes that have actually been hit - a catch-all read as a difference, an identity-provider redirect read as an open door, an HTML fallback counted as a source map, a tautological hash check read as a pass, a dead field read as a measurement, a classifier's error read as a finding. The method document now sends a reader to it before anything else, and a test holds both the pointer and the shape: the sections in order, under the length at which a playbook stops being read, and every tool it names present in the registry.

### The gate refuses the three hunt tools, and a test proves the refusal rather than the wiring
`9fad213` - `tests/test_registered_hunt_tools.py`, `docs/TOOL-MATRIX.md`, `tests/test_wiring_audit.py`. Being on the path to the policy gate is not being governed by it, so each of the three registered hunt tools is now put through the same end-to-end refusal an old tool gets: a program whose own words forbid automated tools, a run against an in-scope target, and a 403 that quotes the program's sentence. The test also asserts each tool is classed as automated, which is what makes that refusal apply. The tool matrix gained the three rows with the status they honestly have - unmeasured through the fixture harness, because they were checked against live targets and the harness has no control for them yet - and the wiring audit's canonical count moved with the registry.

### The three hunt tools join the registry, with their limits where a caller will read them
`5cc0e10` - `data/tools.json`, `data/reviews/surface_map.md`, `data/reviews/passive_enum.md`, `data/reviews/binding_map.md`, `data/tool_tests.json`, `data/tool_verification.json`, `scripts/apply_registry.py`, `tests/test_registered_hunt_tools.py`. The surface mapper, the passive enumerator and the binding tool were hunt scripts with no registry entry, so nothing in the Arsenal knew they existed. Each now has a record, a review, a smoke spec, a verification line, a function group, and the same treatment as every other tool: the program-policy gate applies before a run through the panel, and argv reaches the run record like any other tool's.

The limits are in each tool's own description, not only in its review, because the description is what a caller meets first: the mapper is read-only and never sends a state-changing method, records no values and stops the host on the first rate-limit signal; the enumerator is passive only, makes one root request per resolving host, has no flag that can add a path, and computes the estate-wide rate before the first request. The enumerator's description also carries its cost - a run of it preceded a temporary block on the user's own account on a program that had asked for no significant traffic - because a tool whose limits matter should say so before it runs rather than after. The binding tool declares zero network requests and that it returns "not recovered" rather than a shorter list that looks complete.

The implementations moved to `data/scripts/` so the registry and the script on disk are the same file, and the old paths remain as one-line entry points so the hunt's own case files still name something real.

### The next program starts from the program's own endpoint list
`01d6fb9` - `cases/epicgames-recon.json`, `cases/epicgames-metahuman-surface.json`. epicgames is the third program by the survey's score and the broadest eligible surface not yet worked. Its scope call returns a page of assets with a next link, so the eligible set is recorded as a gap with the link rather than as a total. The first host mapped is the one whose own scope instruction lists its endpoints, which makes the paths the program's rather than a wordlist: the health check answers with a page, the metrics endpoint refuses, and three documented API reads answer 401 with a JSON body. A control path answers 302 on that host, so the host redirects unknown paths and every row is read against that rather than against a 404 assumption.

### The kartaview lead is closed on cost, and the record says which kind of closing it is
`c1ba780` - `cases/kartaview-public-vs-api.json`. The lead is dropped, and the entry separates that from a finding of absence: nothing was shown to be withheld by the product and returned by the API, because the comparison could not be completed, and the two numeric identifiers on a public sequence object remain unexplained rather than explained away. What is recorded is the reason - settling it would need a third tool built for one low-probability question, after two that were worth having on their own merits - and the evidence that would reopen it. The case file also keeps what the work produced: an auth boundary that exists on one API version and not the other, and a public record view whose own data call is to an endpoint that now answers 404.

### A binding site is not a string, and the tool that tells them apart says when it cannot tell
`0aa2231` - `scripts/binding_map.py`, `tests/test_binding_map.py`, `cases/kartaview-binding-map.json`. A field name appearing in a bundle is not evidence that anything displays it, so the analyser recovers binding sites instead: the template-context reads a compiled component makes, each with the code location that a reader can open and check. A name that appears only inside a string literal is reported as literal-only and never as a binding, a computed read is recorded rather than dropped, and a bundle with no recognisable marker is reported as not recovered instead of as a component that reads nothing. The tests are the failure modes: a binding that must be found, a dead string that must not be reported, a computed read that must be named, and a comment or string containing the marker that must not count.

Applied to the kartaview bundle it recovers nothing: no template-context marker it recognises appears in that output, so the question the tool was built to answer - whether the record panel reads deviceId or userId - is unanswered with a named reason rather than guessed at. The tool also had to be rewritten once for scale: its first two versions spent minutes on a five-megabyte bundle in regex backtracking, and a single pass that blanks comments and literals while keeping every offset does the same work in under a second.

### The public detail view cannot render a record, so the comparison it was meant to support is not available yet
`b54ac2e` - `cases/kartaview-public-vs-api.json`. The stage was a comparison rather than a probe: one record from the site's own public listing, viewed in the public site and in the API, to see whether the API carries a field the product withholds. The public site's record route renders "Ups! Sequence cannot be loaded" for a record the API serves, and the reason is visible in the page's own resource timings: it calls an API route that now answers 404 with an empty body. That is a dead endpoint in the deployed front end, not an authentication gate, and it means the comparison cannot be made from that page. The case file says so plainly instead of inferring what the missing page would have shown, and records the next step. That next step was taken in the same session: the map cannot be driven to a photo with the tools in hand - it is mapbox-gl drawing to a canvas, and neither click-by-reference nor a dispatched pointer event reaches it - so the comparison moved to the site's own bundle, which binds device.name, device.type and geometry.address on the record panel while the API returns numeric deviceId and userId on the same object. The case file states plainly what that is not: a compiled template is not a rendered page, and the difference is recorded as a question to settle with a rendered panel, not as a finding.

### The enumeration cost the owner's account a temporary block, and the record says so
`2df8fb5` - `cases/sc-corp-passive-enum.json`, `cases/snapchat-program-question.json`. The enumeration finished at about 14:41 and eight minutes later the owner's Snapchat account was blocked on his phone for unusual activity. The case file now carries that as part of the result rather than beside it: what was sent, the window, the rate computed from the run's own start and finish, and the reason it was read as abuse. The per-host discipline was kept and the estate-wide volume was not, and the program's own answer had already named the rule - avoid automated tools that generate significant traffic. That sentence is a rate instruction, not a courtesy. Everything on every Snap property is stopped until the owner says otherwise, with no retry, no slower continuation and no different address. The record also states what it cannot say: the earlier Snap work today is stored as rows without times, so the day's rate outside this run cannot be given from evidence.

### The wildcard is finished, and it is a gate rather than a door
`3ae49f9` - `cases/sc-corp-passive-enum.json`, `tests/test_passive_enum.py`. The remaining names were asked for under the same permission, so the enumeration covers every name transparency returned, one root request each. The conclusion is written beside the rows it comes from: the named services sit behind an identity gate, an application login, a client certificate or a refusal, one host serves a public product page and one a third-party CDN placeholder, and nothing answers at its root with records or configuration. What a gate at the root does not say is what sits behind it, and the case file says so rather than leaving the absence to be read as a clean bill. The enumerator also gained the tests it was missing, including one that fails if a flag ever appears that could point it at a path.

### The wildcard is enumerated passively, and the classifier is corrected by its own evidence
`642dd49` - `scripts/passive_enum.py`, `cases/sc-corp-passive-enum.json`. Under the narrow permission, names come from certificate transparency, resolution is a DNS query, and each resolving host gets exactly one request to its root - there is no argument in the tool that adds a path, because a request to a guessed path is already an active request and is out of bounds here. The first pass read a redirect to Google's identity-aware proxy as a host that answers, which is the mistake that turns a refusal into a finding: a redirect to an identity provider is the host saying "not without an account". The classifier now names that `identity-gated`, and the stored rows were re-labelled from the same evidence with no new request, with the change recorded in the case file beside the rule that produced it. The run then stopped on the owner's stop-and-report condition rather than finishing: the untested names are written down as a gap with the index to resume from. What the tested hosts show is a wildcard whose services sit behind an identity gate, a client certificate, or a plain refusal, with one public product page among them.

### A path can now be read as an API, not as a status code
`44c2da2` - `scripts/surface_map.py`, `tests/test_surface_map.py`, `cases/surface-map-kartaview.json`. The scanner could say a path answered 200 and nothing about what it does. The mapper answers that from a bounded number of read-only requests per path: which methods the host advertises, what GET, HEAD and OPTIONS each return, whether the body is data or a shell, and the shape of the body - field names, nesting, whether it is one object or a collection, how many records, and which fields are shaped like an identifier or a personal attribute. Then it ranks the rows by what would matter rather than listing them.

Two rules are held by tests rather than stated in a comment. A shape never carries a value: the tests feed it a body full of addresses, names and coordinates and assert none of them appears in the output. And a method that changes state is never sent, whatever a path advertises: `OPTIONS` names the write methods and the row records them as advertised and unexercised, because a POST that is not refused has changed a live third-party system. A host that answers with a rate limit stops the whole host, and every later path is written down as not tested with that reason. An error body is not a record set - a 401 carrying a JSON error was counted as one record by the first version of the ranker, which is exactly how a refusal reads as a result, and a test now holds that shut.

On kartaview's own API host the map is readable: a control path answers 404, so the host is not a catch-all; the older API version answers 401 to the same read, so a refusal there is routing and not the front door; and the photo and sequence paths answer unauthenticated with collections of records. That last part is what a public imagery API is for, so the map records the shape and the ranking and makes no claim that anything in it is a finding.


### The wide stop becomes a narrow permission, written down beside the work
`44c2da2` - `cases/snapchat-program-question.json`. The owner lifted the stop on `*.sc-corp.net` and replaced it with a narrower permission: passive enumeration only - certificate transparency, DNS resolution, publicly published pages, and response headers on a host's root - with no active path probing, no directory or file discovery, no parameter testing, no method probing, no fuzzing and no authentication attempts, and with a request to a guessed path named explicitly as out of bounds because a 404 on a guessed path is already an active request. The case file carries the permission with the program's own quoted conditions on top of it, the classification method it authorises, and the three things that stop the work and send it back. It sits next to the answer that produced it, so a later cycle cannot read the old stop as the current rule or the new permission as the old one.

### The scope question comes back answered, in the mailbox, and only in part
`9e04d40` - `cases/snapchat-program-question.json`. This corrects the entry below it: at 14:16 the portal thread held nothing but the filed message, and at 14:27 an answer arrived by email instead. It is quoted verbatim in the case file beside the question it answers. On the wildcard it is clear - the entry names subdomains of sc-corp.net, the policy sets no separate rules for those hosts, and testing is allowed under the program's general rules, which are named in the same message: accounts you own only, no automated tools that generate significant traffic, no social engineering, and stop and notify Snap if personal or Snap data turns up. On exclusions it is not clear, and the team says so rather than leaving it implied: it cannot say whether particular hosts are excluded, it cannot forward the question to the program team or get a ruling, and nothing should be tested where the answer is unclear. The case file separates what the answer settles from what it leaves open, because the two are not the same and the second is the one that governs. The effect on the stop is written down as a fact rather than a decision: one of the two things the stop was waiting for is answered and the other is explicitly refused, so whether the program's general rules are enough to resume on a named host is the owner's call, not a reading of the message. The second ticket still has no reply. A separate notice marking the ticket resolved is recorded as queue state, not as a statement about scope, because a status is not a statement.

### The two filed tickets are opened again, and neither one has an answer
`b4c4ba9` - `cases/snapchat-program-question.json`. Both tickets to the snapchat program team are still Open and neither carries any text from an agent: the thread on each is the message that was filed, with no response and no note. The case file now records that check with its time, the account it was made under, the exact state the portal showed, and the fact that nothing was replied to, closed or annotated. It also records what a status cannot be made to mean: Open is a state, not a statement, so there is nothing to quote and nothing that settles the scope question. A search of the filing account's inbox for the same window found only the automatic receipt for each ticket, plus the account activation and a password reset, which is recorded as the likely source of the two messages that prompted the check - and as a likely source, not a confirmed one. One route is named as unchecked rather than assumed: the notification list on the platform is behind a different sign-in from the support portal, and this session has no platform login. The operational consequence is written down with the check: the `*.sc-corp.net` stop holds, and the parked lead stays parked.

### Reconciliation is called, once, before the app serves anything
`607d911`, `de2183e` - `app.py`, `tests/test_counters_and_states.py`. The reconciliation that closes runs orphaned by a process that is gone was written and nothing called it, which is the same shape as a field that is always zero. It now runs once, before the first request is served, from a guarded startup hook - this Flask version has no first-request hook, and reconciling at import time would run against whichever store happened to be configured then rather than the one the app is about to use. It cannot fail the startup: a fresh deployment has no runs, and an unreadable store leaves the app serving with a warning rather than refusing to start. It is idempotent because a run already closed is not running any more, so two processes starting together write the same terminal state.

The test goes through the app rather than through the function: a run is written in the running state, the app serves its first request, and the run is terminal afterwards, with `run_died_before_verdict` and a reason of `process_gone`, while a run that had already finished is untouched. A second test proves the pass runs once even when the store raises.


### A count names what it counted, and a run that died is not a verdict
`691607d`, `9aa7ddd` - `engine/counts.py`, `engine/history.py`, `tests/test_counters_and_states.py`, `tests/test_history.py`. Every count the record carries now names its population, its window and whether it is complete or a sample drawn from a stated number, and the counts that already existed - findings, tools run, checks run, checks not run - carry those three things too. A count that cannot name its population is not emitted as a total: it is emitted with the population named unknown, so a zero cannot be read as a clean target when it may mean nothing ran. Adding counts of different populations returns a total whose population is unknown and whose note says they were not added, because a sum describing neither population is worse than no sum.

Runs now have a state of their own, separate from any verdict. A run is written at its start as `running`, so a crash leaves a record to reconcile rather than nothing at all; a run still `running` whose process is gone is closed at startup as `run_died`, with no verdict and a reason of `run_died_before_verdict`. `run_died` is a statement about our infrastructure and is never `cannot_determine`, which is a statement about the target. A run may be read as clean only if it finished, said ok, and found nothing, so a died, aborted or still-running run can never be read as clean.

The tests are the refusals: a count without a population does not pass as a total, a sampled count says it is sampled and how many it drew from, a sampled count without a sample size is refused, counts of different populations are not added up, a died run reaches a terminal state that is not `cannot_determine`, a run left open by a crash is reconciled at startup while a finished one is left alone, and an aborted or died run is not clean even with no findings.


### A durable run record now says what ran, for how long, and never the secret
`9920f4c`, `961d336`, `4c3a990` - `engine/redact.py`, `engine/history.py`, `engine/runner.py`, `app.py`, `tests/test_run_record.py`. The record used to keep a stub per tool - id, version, status - so the arguments that decide whether a run stayed in scope and the duration the runner had already measured both stopped at the route, and every record said a run took no time. It now carries the validated argv, the measured duration, the exit code, the timeout flag, and the wall-clock start and finish the runner takes. A duration that could not be measured is null with a reason and never zero, because zero is a measurement.

argv is redacted before it is kept, by shape rather than by word: a flag keeps its name and loses its value, a URL keeps its scheme, host and path and loses its userinfo and its credential-named query parameters, and a JWT, a bearer value, a known key prefix or a long bare token is replaced wherever it appears. An argument whose structure cannot be rewritten without guessing - a JSON object carrying a secret-named key - is refused, and the record says it could not be redacted rather than storing it raw.

Job identity is the run id unless provisioning gave one, and the manifest hash is kept beside it. The environment and artefact blocks are present on every record with null fields and a reason when the run had neither, so a reader can tell "not applicable" from "we forgot"; an environment run carries the image digest, backend and provider version, and an artefact-bound run carries the artefact hash and its authenticity level. The tests are each a refusal or an absence: a measured duration is recorded and is never zero, an unmeasured one is null with a reason, argv keeps its scope-relevant arguments and loses its secrets, an unredactable argument is not stored, and a run with no environment leaves those fields null with a reason.


### grab: the bundle's own API contract, read and then tested, and the route is dead
`a581b3b` - `scripts/serve_scan.py`, `cases/grab-serve-scan.json`. The depth track's first real hypothesis came from code rather than from a wordlist: grab.careers' bundle calls `/umbraco/jobboard/...` with a client-supplied header `x-ph: internal` and a query string built from the element's data attributes. The scanner can now probe paths with a control first, so the endpoints were tested with the method, header and parameter the code itself uses - and they answer 404 with an empty body, identical to the control path, which is a real absence on a host that is not a catch-all. Recorded as a stale reference rather than a lead, with the contract kept because a client-supplied header that gates a route is worth knowing about even when this one is dead.


### A verdict says which certificate bound the run and which one was only observed
`5a2ff5c`, `73d5dcc` - `engine/binding.py`, `tests/test_signing_proof.py`. The verdict's identity block now carries the verified fingerprint as `signing_certificate_sha256`, a `signing_certificate_verified` flag, and the certificate our own parse read as `signing_certificate_extracted_sha256`. The naming is asymmetric on purpose: the verified one is the fingerprint, the unverified one is named as extracted, and a reader can see which one bound the run. A test proves both fields, and proves that an artefact without a proof leaves the fingerprint null and the verdict at `cannot_determine` rather than falling back to the observed certificate.


### A signing fingerprint now needs a verifier, and the earlier v1 fingerprint was not one
`a2fa1ca`, `63f526f`, `19eadcd`, `7bd042d`, `ccb2bde` - `engine/signing.py`, `engine/identity.py`, `engine/binding.py`, `engine/contract.py`, `app.py`, `tests/test_signing_proof.py`, `tests/test_artefact_identity.py`, `docs/ADR-0001-EXECUTION-ENVIRONMENTS.md`. A certificate read out of an APK does not prove it is that APK's certificate: a Signing Block can be copied from another file and attached, and a duplicated block is the documented case where two tools disagree about which key signed what. Arsenal therefore stops producing fingerprints of its own. The analysis plane runs `apksigner verify --verbose --print-certs` next to the bytes and sends a proof: the hash of the file it verified, whether it verified, the schemes that verified, the signer fingerprints, the rotation lineage where the verifier reports one, and the verifier's name and version. The proof is refused if its schema is unknown, if its hash is not the intake hash - that check comes first, before anything else in the proof is believed - or if it does not say the file verifies, names no signer, or names no verified scheme. A verifier that is absent is `verifier_unavailable`, not a fallback to a parser.

This corrects an earlier claim in this record. When intake and identity landed, the entry said v2 and v3 artefacts could not produce a fingerprint while v1 could. That was wrong in the part that matters: the v1 certificate was readable, and reading it proved nothing either. A `META-INF/CERT.RSA` can be copied into another archive exactly the way a Signing Block can. No scheme produced a binding fingerprint before this change. The v1 digest is now kept as `extracted_certificate_sha256` with `verified: false` - an observation a later verifier can confirm or contradict - and binding on a certificate requires a verified fingerprint for every scheme, not only the modern ones. `signing_block_not_parsed` is renamed `signing_not_verified`, because what was missing was never the parse. Binding also refuses `multiple_signers` before it compares anything, so an artefact carrying two signers does not pass because one of them matches.

The tests are the refusals: a proof about a different build, a file modified after signing whose certificate the verifier still prints, a duplicated Signing Block, a rotation recognised through its lineage, two signers with one match, an unknown schema, an absent verifier, and identity extraction with no proof and with a proof for another build. The ADR's binding section now names the verifier and the hash in its proof, replacing the clause that said the verifier was not wired yet, and its current-state list says in the past tense which of the gaps it recorded has since closed.


### The ADR stops claiming a fingerprint that intake does not establish
`048da30` - `docs/ADR-0001-EXECUTION-ENVIRONMENTS.md`. The artefact binding section said intake records the signing certificate fingerprint. Intake does not, and should not: a certificate read out of the Signing Block does not prove it is this APK's certificate, which is the same shape of mistake as a field that reports success while checking nothing. The section now records package name, version name, version code and APK hash at intake and returns no identity, places the fingerprint in analysis, requires a verified fingerprint from the analysis plane for binding, and says that until that verifier is wired, v2 and v3 artefacts are package-matched only with a `cannot_determine` binding verdict and never bound. The refusal that follows it - a package or certificate mismatch is refused before provisioning - is unchanged.


### The store behind artefact intake is a provider with two areas, and the fetch is verified on the way out
`5c6df76`, `6996648`, `74125b3`, `0c2a34f` - `engine/artefacts.py`, `engine/identity.py`, `app.py`, `tests/test_artefact*.py`. A key is the artefact's content hash, quarantine and the vault are separate areas, and a promotion copies to the vault only after the quarantine copy has been re-hashed against the record. The fetch that hands bytes to the execution host re-hashes what it read and refuses on a mismatch, and the token it carries is bound to its area, so the vault is not reachable through the quarantine route. Retention is a rule with a number in it - fourteen days in quarantine, a year in the vault, both private - and the local provider prunes by mtime, so the rule is exercised by a test rather than trusted from a console. A backend other than the local filesystem is refused by name with `store_not_configured`, because choosing one is a decision with a price and a commitment on it. The new tests are each a refusal: a tampered quarantine copy does not promote, a tampered read does not fetch, the vault is not served through the fetch route, a token issued for one area does not open the other, presigning is refused as unsupported rather than pretended, and pruning quarantine leaves the vault alone. The change landed in four commits, the first three carrying the old names alongside the new ones so that main stayed green at each commit, and the fourth removing them.


### The depth track opens on grab: what the live hosts serve, read as source
`402a462` - `scripts/serve_scan.py`, `cases/grab-serve-scan.json`. Repositories are picked clean, so the target moved to what an in-scope host actually serves: the root page, its same-origin scripts, their source maps, and the references the bundles carry. grab was chosen over the larger programs because it pays and its wildcard scope is broad enough for a systematic sweep to mean something. First pass: nine in-scope hosts, five answering 200, twenty-five bundles read, nine hits refused by the precision layer and none accepted, no live credential. The most useful result is a defect found in the tool before it produced a number: every `.js.map` request answered 200 with an HTML fallback, so the scanner now validates that a map is JSON with a mappings field before counting it, and the count reads zero real maps rather than ten. A canary was found in every batch, every refusal is counted by class, and every host that refused - 403, 502 or nothing at all - is recorded as a refusal rather than as a conclusion.


### Artefact intake, identity and binding, as three separate steps
`fbd73c2`, `c21ae8b`, `48cd873` - `engine/artefacts.py`, `engine/identity.py`, `engine/binding.py`, `app.py`, `engine/contract.py`, `tests/test_artefact*.py`. An upload is received, hashed and stored, and nothing else happens to it in that request: the type comes from a sixteen-byte header window rather than the name, the size cap sits under the host body ceiling so the refusal is ours and is recorded, and a hunter upload is labelled the weakest provenance. Identity extraction is its own request on the stored copy, under a byte cap, a time budget and a bounded parser, and a parser refusal is `cannot_determine` with a reason rather than a rejected upload. Binding answers `bound`, `refused` or `cannot_determine` before provisioning, comparing the package and the signing certificate where a reference exists and allowing the weaker basis only when the caller asks for it in the request. The fetch URL is signed, names the artefact and its hash, and expires. 45 tests, with a refusal test for each refusal path. The durable store is deliberately not chosen: this build has the local filesystem store, and which backend holds quarantine is a decision with a price on it.


### The window reaches GitHub, and five organizations' windows are covered without a hit
`402a462` - `scripts/window_scan.py`, `cases/window-scan-github-2026-12-21.json`, `cases/window-coverage.json`. The scanner now reads a GitHub repository's commits by date the same way it reads GitLab's, so the organizations whose scope names GitHub code can be covered: cloudflare, coinbase, wordpress, shopify and spotify. First pass over six repositories - workerd, vinext, cb-mpc, shopify-api-ruby, WordPress and backstage - read 228 commits and 2,765 files, found no credential, and every batch carried a canary that was found, so each zero is a measured silence. Forty-one hits were refused by the precision layer, all of them references, symbols or values with no digits, and the refusals are counted by class. Four repositories exceeded one scan call and are recorded with the date their uncovered tail starts at, together with the three sources not yet covered at all, so the next cycle resumes rather than repeats.


### Main queues its runs instead of cancelling them
`0398831` - `.github/workflows/ci.yml`. The workflow cancelled an in-progress run whenever a newer push arrived, so during a burst of pushes every commit on main was cancelled and none of them was tested: runs 412 to 416 all ended that way. Concurrency now cancels on a branch and queues on main, so a push to main reaches a verdict on its own commit. No test selection, job step or if condition changed; this is about when a run happens, not what it does.


### The window scanner paginates, counts its refusals by class, and records the tail it did not read
`402a462` - `scripts/window_scan.py`, `cases/window-coverage.json`. A capped batch is a gap, so commits are now read page by page rather than stopping at a flat limit: `gitlab-vscode-extension` went from a capped 40 to its full 43 and `gitlab-shell` to its full 31, with both still canaried. Refusals are counted by class, and `ci_variable_expansion` names the known CI pattern - `KEY: $VARIABLE` lines that are shaped like assignments and carry no value - so a future rise in refusals reads as a change in the input rather than in the scanner. The monorepo's window is larger than one scan call and is recorded as an open tail with the reason and the resume point, because a gap that is recorded but never closed is only a better-hidden gap.


### Cycle 11: the window replaces the corpus, and six batches each prove they were looking
`402a462` - `scripts/window_scan.py`, `cases/window-scan-2026-12-21.json`, `cases/window-coverage.json`, `docs/HUNT-STATE.md`. Two full-clone cycles had returned nothing, and the reason is that a heavily audited public repository has already been scanned by everyone: what survives in a default branch is not live. The scanner now reads commits by date from the GitLab API and scans only added lines, which is bounded by the window rather than the repository's size and removes the monorepo problem without a partial scan. First run: six gitlab-org repositories, 215 commits, 763 files, no hits, and a canary found in every batch so each zero is a measured silence. Four batches hit the commit cap and say so. Two CI variable expansions were refused by the precision layer rather than counted as hits, and the coverage record now names the window so the next run continues it instead of repeating it.


### The raw_preserved claim is removed, because no hash exists from before redaction
`3d53b8c`, `7854967` - `engine/verification.py`, `tests/test_verification.py`. The verification record's `raw_preserved` field compared the raw file's hash to itself, so it could never be false. Nothing records a hash of a capture before redaction, at capture or at intake, in a place the redaction cannot reach, so the comparison cannot honestly be made inside the function that does the redacting: the field is removed rather than quietly made true, and the hash the record still carries is named `sha256_at_verification` so it cannot be read as a preservation check. Three regression tests pin it, each run against the previous code first and failing there: a record that claims preservation when no pre-redaction hash exists, a raw file that changes during redaction and is still called preserved, and a raw file deleted afterwards. A boolean would have had to answer true in the case nobody knows, which is the case that matters.


### The execution-environment ADR, as the owner wrote it, replacing the earlier draft
`662cd7a` - `docs/ADR-0001-EXECUTION-ENVIRONMENTS.md`. The owner's record of how Arsenal provisions an execution environment for an Android application or a file task, runs the artefact for real, and captures evidence fit for an authorised program report. It sets Arsenal as the control plane and the environment as the execution plane, puts authenticity on an anchor outside the environment rather than on internal consistency, binds the artefact and its provenance before anything executes, names the provider contract and the backend choice per task, adds the verdicts including environment detection, defines the evidence bundle with a raw vault and a redacted export, extends the durable run record, and lists the prerequisites in the order they have to be fixed. It supersedes the earlier draft; the engine's internals are recorded in the BLACKBOX repository, which references this contract rather than replacing it.


### Cycle 10: runner and gitaly, the narrow question, and a canary in each clone
`402a462` - `cases/gitlab-runner-gitaly-scan.json`, `docs/HUNT-STATE.md`. The two in-scope repositories that carry credentials by design were scanned with the question narrowed to a value a running instance would hold at runtime, committed by mistake. A canary in each clone proved the scan could see one - both shapes found in both trees - before the negative was reported. What the 364 hits actually are: documentation placeholders whose body is literally XXXX, malformed PEMs inside SSH tests, a stub server key, gitaly's testdata signing keys, two masking-test JWTs, and assignments that are field references, URN constants and CI variable expansions once filtered to high entropy outside tests. No live-looking credential, no lead, and nothing left unqualified: a hit that had passed would have been labelled found-not-yet-reachable, because Go reachability is the missing link.


### Cycle 9: the code track opens on gitlab, with a canary before any claim
`402a462` - `cases/gitlab-code-scan.json`, `docs/HUNT-STATE.md`. The differential sweep was retired and the engine pointed at code instead: two of gitlab's six bounty-eligible source repositories, cloned at depth 1 and scanned. A canary planted in a copy of the tree proved the scan was looking before any negative was claimed, and the negative is real - 52 hits, none provider-shaped, none live, and the closest candidates are four token values sitting in test files. Each hit is recorded with the condition it failed, no credential was used or exercised, and the report states plainly what the cycle could not do: reachability on Go code, because the call graph is Python-only.


### Cycle 8: rockstargames compared, and the method's own verdict reached
`402a462` - `cases/rockstargames-recon.json`, `cases/rockstargames-mirrors.json`, `docs/METHOD.md`, `docs/HUNT-STATE.md`. rockstargames produced the first proven equivalence in the hunt - two hosts returning the identical body and hash at the root, neither of them a catch-all - and it held only at the root: one host answers every other path with a single uniform error page, so it cannot be a comparison surface. Three divergences were measured, all explained before impact, none a finding. The method table now carries every cycle, and it reaches the document's own failure condition: five cycles, zero leads, every divergence explained before it could reach impact. The method is recorded as failed for these programs, with what it did establish - the control gate and cheap equivalence by hash - kept and named separately from what it never produced.


### Cycle 7: goldmansachs, and a control gate that closed the cycle before any comparison
`402a462` - `cases/goldmansachs-recon.json`, `cases/goldmansachs-mirrors.json`, `docs/HUNT-STATE.md`. goldmansachs was next in the order and produced no comparison, which is recorded as the result rather than as a shortage: one surface in its family is a catch-all that answers any path with the same body, one answered nothing at three paths, and the third has no sibling to be compared with. The two single-surface assets are recorded as negatives with their reasons - an address that exists in the program's own zone and refuses connections is a service state, and a name with no DNS record and no dangling CNAME is not a takeover path. No comparison means nothing reached impact, so the cycle states that the tool was not invoked rather than crediting it with a rejection the control gate made. The four conditions set for this program are recorded one by one with how each was met.


### The method document separates what the method decides from what the tool proves
`402a462` - `docs/METHOD.md`. The method decides what is worth analysing, the control gate decides whether a comparison is valid enough to move on, and Blackbox analyses the impact of what reaches it without granting legitimacy to a result that preceded its analysis. The document now says that in those terms, together with the two reporting rules that follow: no cycle is described as one the tool prevented from producing a false finding unless a candidate actually reached the impact step and the tool killed it, and a cycle where nothing reached impact says plainly that the tool was not invoked. No measured number changed.


### Cycle 6: shopify compared, and the family that turned out to be a name
`402a462` - `cases/shopify-recon.json`, `cases/shopify-mirrors.json`, `docs/HUNT-STATE.md`, `scripts/mirror_scan.py`, `tests/test_mirror_scan.py`. shopify was the next program in the order: 6 of its surfaces probed with a control path on each, on both schemes. The control earned its keep twice - `help.shop.app` answers any path with the same shell, so nothing measured there counts, and on `shop.app` and `shop.com` the limiter answered the control with 429, which is recorded as undetermined rather than as a pass. `shop.app` and `shop.com` are the same application on two domains with identical header posture and a 132-byte body difference consistent with the domain name; the `shopify.com` family is three different applications rather than mirrors, so its differences are not divergences. No divergence survived explanation, so nothing reached impact and there is no lead. The run also exposed a defect in the probe's own summary: a plain-HTTP row has no server key, so every `--http` run ended in a traceback after the case file had been written; fixed and pinned with a test.


### The baseline is frozen, the approved wording is where the product speaks, and the accept side is measured
`402a462` - `docs/SECRET-PRECISION-BASELINE.md`, `docs/SECRETS.md`, `cases/secret-positive-cases.json`, `scripts/secret_positive_cases.py`, `tests/test_secret_precision_baseline.py`, `tests/test_secret_precision.py`, `engine/secret_precision.py`, `engine/secrets.py`. The precision work is now a named baseline at commit `51deeeb`: the two measured numbers, the corpus they came from, the three claims kept apart, and the owner's approved sentence verbatim, with a test that fails if any of it drifts or the sentence is strengthened. The accept side gets its own corpus in six categories, positives and negatives together, with false positives and false negatives counted separately per category rather than as one score, and the parser-not-the-world limit stated in the file itself. Measuring it found four real defects, all now fixed with a regression test each: a value beginning with a capital was refused as a constant, a constant name was still accepted when it was long enough, a PEM header in prose was accepted as a key, and a quoted-name assignment such as a JSON `"api_key": "..."` was invisible to the discovery layer. Re-measured afterwards: the discourse numbers are unchanged, so the loosening added no false positives on real code.


### The detector's numbers are pinned to inputs a reader can fetch, and the two claims are narrowed to what is true
`402a462` - `scripts/secret_precision_report.py`, `cases/discourse-secret-precision.json`, `cases/discourse-flagged-paths.txt`, `tests/test_secret_precision.py`. A reviewer found three defects in the precision record and all three are fixed rather than explained. The 1,792 and 7,034 could not be re-derived because their inputs lived only in a scratch directory: the flagged path list is now committed and the discourse commit is recorded with a clone-and-checkout step in the generator, so the number is reproducible from the tree. The claim that the repository holds no literal provider token was false - it holds documented fakes in `data/scripts/`, `engine/controls.py` and `scripts/verify_tools.py` - and it now says what is true: no repository file holds a live credential. And the refusal histogram covered only the wider measure; the reported entries now carry their own reason breakdown, so "each refusal has a reason" is true of both numbers rather than of one.


### Both program questions are filed, and the record carries the ticket numbers
`402a462` - `cases/snapchat-program-question.json`. The owner authorized creating one support-portal account, the account was created and activated with an email from his own inbox, and both approved questions are filed verbatim as tickets 699834 and 699835 under his name. The case file records the ticket numbers, the times in both the portal's clock and this session's, the filing identity, every form choice including the ones the approved wording did not cover, and the fact that nothing was attached because the approved text is the message.


### The call graph is Python-only, so the guard question gets a named reason instead of a sweep
`402a462` - `cases/discourse-callgraph-question.json`, `docs/HUNT-STATE.md`. The next question about discourse was whether a controller action can be reached without a guard, and the method says to ask the call graph rather than another token matcher. Reading the tool answers it first: its call layer is built from Python sources and carries no Ruby handling, so on a Ruby application there is nothing to read. The result is recorded as cannot_determine with that reason - a limit of the instrument, not a finding about discourse - together with the two routes that would answer it: a Ruby extractor feeding the same graph shape, or a per-controller read of the Rails guard chain.


### The support portal refuses the account email, and the record names both attempts
`402a462` - `cases/snapchat-program-question.json`. The two approved program questions still cannot be filed. The owner supplied an email and a username, and both permitted attempts are recorded verbatim: the email with the vault password returned "The email and password you entered does not match", and the username was never submitted because the login field accepts only an email address and answered "Please enter valid email address". No reset, no sign-up, no third identifier. The case file carries the attempts, the exact text of both errors, the lease that made them, and the fact that no ticket was filed, so the next step does not depend on anyone's memory of this session.


### The secret detector learns the difference between a credential and a word that means one
`402a462` - `engine/secret_precision.py`, `tests/test_secret_precision.py`, `scripts/secret_precision_report.py`, `cases/discourse-secret-precision.json`, `docs/HUNT-STATE.md`. The scan over `discourse/discourse` reported a large number of hardcoded secrets and every one a human opened was a comment, a regex, a parameter or a Redis key whose name contained the word. The cause is a detector matching a token's name instead of reading the value, so the fix is precision: a provider prefix is accepted on sight, an assignment is accepted only when the right-hand side is a literal of credential length and entropy, and every other case is refused with its own reason. Measured against the reported entries and against every word-matching line in the flagged files, nothing is accepted, and a positive control requires real provider shapes to still pass so the zero cannot come from refusing everything. Recall stays unmeasured because the repository holds no live credential, and the case file says so.


### Cycle 5: the discourse sweep, the Blackbox secret scan, and the GraphQL angle
`402a462` - `docs/HUNT-STATE.md`, `scripts/investigate.py`, `docs/WIRING-AUDIT.md`, `tests/test_wiring_audit.py`. The hunt half swept all 165 controllers of `discourse/discourse` for a controller that takes an id, requires a login and never consults a guard. Two candidates came out and both died on reading - one calls `guardian.allow_themes?`, the other scopes through `accessible_form_templates` - and the wider sweep's remaining candidates are all namespaced under `admin`, where the guard is the parent controller. Recorded as a negative with the reason: on a mature Rails application the guard is inherited or built into the query, so the question needs a call graph rather than a token sweep. The review half ran Blackbox secrets over the repository: 1,792 entries, five read by hand, five false - a comment about a variable name, a regex, a Redis key name, a block parameter. The GraphQL introspection angle is now wired with a test, taking the audit to 7 reachable.


### Case files append, the plain-HTTP claims are artefacts, and the nonce no longer counts as a difference
`402a462` - `scripts/mirror_scan.py`, `cases/airbnb-mirrors.json`, `docs/HUNT-STATE.md`, `tests/test_mirror_scan.py`. A later four-surface run had overwritten a nine-surface case file; the rows are restored from history and the merge is now keyed by URL, so a run can add rows and cannot delete them. The two header claims had no artefact, so `--http` was added: it probes the plain-HTTP scheme and records status, `Location` and headers as rows, which is the only way to tell whether a host upgrades. The rows now show `www`, `next`, `api` and `m` answering 301 to HTTPS while `assets` answers 403 with no `Location` and `callbacks` does not answer at all. `distinct_bodies` is computed only over surfaces that are not catch-alls, because a catch-all's hashes measure a per-request nonce. A test pins that `main()` builds the families before it plans, so an empty dict no longer leaves the suite green.


### The three owed repo items: sentence-keyed baseline, a ceiling in the audit, and an honest README claim
`402a462` - `tests/test_docs_numbers.py`, `docs/.prose-counts-baseline.txt`, `docs/WIRING-AUDIT.md`, `README.md`. The baseline is keyed by a hash of the sentence rather than its line number, so inserting a line no longer reads as a new violation; a fixed sentence must be removed from the list or the test fails. The generated audit records the baseline length, and a test asserts the recorded number equals the list and never exceeds a ceiling set in the test file - so raising it means editing code a reviewer can see, not a text file. The README no longer claims every number is read from a file; it describes the mechanism that exists: counts in generated tables, a test that fails on counts in prose, and a list that may only shrink.


### The control path, the nine-surface table, and the two header absences tested
`402a462` - `docs/HUNT-STATE.md`, `scripts/hunt_state.py`, `scripts/mirror_scan.py`, `tests/test_mirror_scan.py`. The mirror table is now generated from the case files, so it cannot go stale, and it covers every surface of every family probed rather than a hand-picked three. A control path that cannot exist runs on every surface: `www` and `next` answer it 404, while `m` and `one` answer 200 with the application shell - so on those two a 200 means nothing, and the control is what makes that visible. The two header absences the reviewer flagged were tested instead of explained: `callbacks.airbnb.com` does not answer over plain HTTP at all and returns zero-byte 404s, so its missing X-Frame-Options protects nothing; `assets.airbnb.com` answers plain HTTP with a 403 and no redirect while `www` and `api` both 301 to HTTPS, which is a real difference with low impact, recorded as a measurable difference and not as a finding. Grouping now refuses to treat a two-label public suffix as a family, and a test pins that `main()` goes through `plan()` so removing the grouping cannot leave the suite green.


### The airbnb family walked in full, and a test for the 403 fix
`402a462` - `docs/HUNT-STATE.md`, `tests/test_mirror_scan.py`, `cases/airbnb-mirrors.json`. All nine in-scope surfaces of airbnb's `airbnb.com` family were probed at `/`: four page surfaces answer 200 with HSTS, CSP and X-Frame-Options, two answer 404 without CSP, one asset host answers 403 from an S3 origin with `access-control-allow-origin: *`, and two names do not resolve. The report states what the artefact supports and marks every judgement as a judgement - none of those differences is a finding. The two non-resolving names were checked by DNS: no address record and no CNAME, so there is no takeover candidate. `tests/test_mirror_scan.py` now runs a local server that answers 403 and asserts it produces a status row rather than an error row, so reverting that fix fails a test; it also pins the family grouping.


### The hunt state corrected, and families grouped before any request
`402a462` - `docs/HUNT-STATE.md`, `scripts/mirror_scan.py`, `cases/airbnb-mirrors.json`. The first state report claimed 18 mirrors probed with 14 answered and zero divergences inside a family. The files hold 11 status rows and 7 error rows, and the divergence headline was vacuous because nothing grouped assets into families. Both are recorded as corrections on the page rather than edited away. `mirror_scan.py` now groups assets by registrable domain before any request, takes `--family`, records an HTTP error status as a status (a 403 is an answer, not a failure), and records four security headers per response. First within-family run: airbnb's `airbnb.com` family holds nine in-scope surfaces; `www`, `next` and `api` at `/` give 200/200/404 with aligned headers, and the one difference - no CSP on the API root - is marked as interpretation, not measurement. Return conditions are now stated for snapchat as well as epicgames.


### The hunt state: before and after every hunt, and the policy it buys
`402a462` - `docs/HUNT-STATE.md`, `scripts/mirror_scan.py`, `cases/*-mirrors.json`. Every hunt now ends with a four-dimension before/after - secrets, impact, mirrors, reverse engineering - and one decision line: what the delta means for the next cycle, written as policy. First run over snapchat, epicgames and airbnb: 81 in-scope URL assets read, 18 probed, and the honest result is **zero divergences inside a family**, because the six assets probed per program turned out to be different applications rather than mirrors of one. The policy that follows: compare inside families only, airbnb's `www`/`next`/`m` next, and drop the other two from the mirror half until their families are named from the asset list.


### The method gets a differential engine: same request, every in-scope mirror
`402a462` - `docs/METHOD.md`. The missing-guard method now runs behind a mirror differential: enumerate the surfaces that should behave identically (staging only where the scope names it, api/v1 against api/v2, www against app, sibling subdomains, tenants), send the same request to each, and record status, headers, body size and body hash. A divergence is a lead; Blackbox says which side has the guard and what the difference reaches; a real object confirms it. The hard rule sits at the top of the document, not in a footnote: every mirror must be named in the program's own scope, taken from the asset list and never from DNS discovery, because an out-of-scope mirror can get the account banned. Mirror count and divergence count are reported per cycle beside the lead count.


### The rotation actually rotates, the audit counts agree, and the missing-guard method
`402a462` - `scripts/investigate.py`, `scripts/wiring_audit.py`, `docs/WIRING-AUDIT.md`, `docs/METHOD.md`. An independent reviewer found that no code iterated the question table: an angle was reachable only by typing `--question <name>`, so "wired" meant callable, not run. `--question` now defaults to `all` and the loop walks every question against the case file, with a test that fails if that default or the loop is removed. The audit's prose counts are computed from the rows now, so they can no longer say 5 and 33 under a table that says 6 and 32. `docs/METHOD.md` writes down the missing-guard method - find where the same ownership check exists in ten handlers and is absent in one, verify with two requests, establish impact before calling it a finding - with a three-cycle verdict condition and a lead count recorded per cycle.


### The order with competition in it, and the three programs to go deep on
`402a462` - `scripts/program_competition.py`, `docs/PROGRAM-ORDER-COMPETITION.md`, `data/hackerone-hacktivity-2026-12-21.json`. Read live from the HackerOne API: the API gives real money per disclosed report (`total_awarded_amount` with dates) but has **no** paid-report total, **no** bounty range and **no** response time, so response time is named unmeasurable rather than guessed, and disclosed volume is a floor on competition, not the program's real report count. The page caps at 50 rows, so every count is "of the 50 most recent". On those numbers the three to go deep on are **snapchat** ($2,214 per disclosed report, 22 disclosed in the last year), **epicgames** ($1,862, 69 in-scope assets) and **airbnb** ($1,119, the highest policy figure of the three). The policy text and the disclosed awards disagree for several programs - `snapchat` pays $25,000 against a stated $15,000, `shopify` $27,000 against a stated $500 - and where they disagree the disclosed award is the evidence.


### The reviewer is appointed, and reports are numbered claims
`402a462` - `docs/VERIFICATION.md`. A separate agent now tries to break each claim from the repository and answers CONFIRMED, BROKEN or UNCHECKABLE with the file or command behind it. Every cycle report is written as numbered claims, each checkable from the repo with a commit SHA; a claim that cannot be written that way is not ready to leave. The unverified line stays only on reports the reviewer has not seen.


### Independent verification of every report
`402a462` - `docs/VERIFICATION.md`. His rule, written down: the reviewer is not the writer, and the writer is not the approver. Before a report leaves, a party that did not write it tries to disprove its numbers from the repository - given the claims as numbers, the commit SHA and the artefacts, and nothing about how the work was done. A BROKEN verdict forces the order: the report waits, the fix lands, the verifier re-checks, then it leaves. Where no independent reviewer is available the report says "unverified, no independent reviewer" rather than treating self-review as a pass.


### The SSRF angle, the first of the missing ones
`402a462` - `scripts/investigate.py`, `docs/WIRING-AUDIT.md`, `tests/test_wiring_audit.py`. The audit's top item was built: the rotation now asks whether a URL parameter makes the server fetch an address it was not given, using `ssrf_fetch_probe` - the tool already had a benchmark true positive, so its silence on a target is measured rather than assumed. First runs: `docs.gitlab.com/?q=arsenal` and `try.discourse.org/?q=arsenal`, both **clean with the check confirmed to have run** (the attempt detail says "no finding, and the check ran", not "not tested"). The audit now reads 6 reachable, 32 with no angle, 34 needing an input the loop does not have.


### The full wiring audit: 5 of 72 canonical tools are reachable from the loop
`402a462` - `scripts/wiring_audit.py`, `docs/WIRING-AUDIT.md`, `tests/test_wiring_audit.py`. Generated from `data/tools.json`, the capability map and the angle list, so the number cannot drift from the files. **5 tools are reachable by an angle; 33 have no angle at all for their capability; 34 need an input the loop does not have** (a file, a repository, a bucket, an address, a credential). The document groups the gaps by cause, orders the fixes by what would change a hunt result rather than by ease - SSRF, IDOR, GraphQL, OAuth redirect and CORS first, because each takes a URL and can produce an impact - and names the tools that are green, correct and have no business in the loop: the offline calculators, the binary and mobile analysers, and the blockchain readers, which belong to the one program that has a contract in scope.


### The loop runs a secret detector, not just a capability that names one
`402a462` - `scripts/investigate.py`, `docs/HUNT-LOG.md`. Six secret detectors are green and wired to a capability, and none of them was an angle in the loop, so nothing in the rotation called one - the wiring map said `secrets` reaches five tools while the loop's question table held four angles, none of them a secret check. `secret_exposure` is now a fifth angle, using `target_secret_exposure` (a URL, which is what the loop hands a tool). `api_key_leak_v5` stays the source-tree tool for the four programs whose scope names a repository.


### A published rate limit is enforced under the tools, not by trusting them
`402a462` - `sitecustomize.py`, `scripts/investigate.py`, `tests/test_rate_limit_sitecustomize.py`, `docs/HUNT-LOG.md`. Two programs in the rotation publish a rate limit - portswigger asks for one request per second, files for two - and several tools make their own burst inside one invocation, so a per-tool rate limit would be wrong in some tool. The pace now lives at the transport: when `ARSENAL_MIN_REQUEST_INTERVAL` is set, `sitecustomize.py` spaces every `requests` call by that interval, and with the variable unset nothing is patched. `portswigger.net` was tested clean on reflected input under it - 28 requests over 40 seconds, which is the pace made visible in the run duration. A test runs two real subprocesses against a local server and asserts the spacing applies when asked for and not otherwise.


### A page larger than the tool's own body cap looked like an injection
`402a462` - `data/scripts/sql_injection_error_based_time_based_boo.py`, `tests/test_sqli_body_cap.py`, `docs/HUNT-LOG.md`. Two live documentation pages were reported as boolean SQL injection. The cause was not the boolean arithmetic: the payload answers come back through the replay transport, which caps a body at `replay.BODY_LIMIT` (20000 bytes), while the baseline came from the tool's own request uncapped. A page larger than the cap therefore differed from itself by the missing tail on every payload, and both payloads differed from the baseline by the same amount - the signature that was read as a database answering. The baseline is capped the same way now. `developer.playcanvas.com` and `kit.snapchat.com` both produce 0 findings, the tool's own positive control still fires, and a regression test holds a page larger than the cap that ignores its parameter. The earlier mitigation stays: a tentative detection is still recorded as a lead, never a verdict.


### A tentative detection is a lead, not a verdict
`402a462` - `engine/investigation.py`, `tests/test_tentative_is_a_lead.py`, `docs/HUNT-LOG.md`. The SQL-injection tool labels a boolean inference `tentative`, and that branch was wrong twice in one night on pages that ignore the parameter - `developer.playcanvas.com` and `kit.snapchat.com` both answered the same bytes to a baseline, a trailing quote, a true condition and a false condition. The loop no longer closes a question on a tentative finding: the attempt is recorded as cannot_determine with the lead kept in the detail, so the next angle answers it. A firm finding, alone or beside a tentative one, still closes the question.


### A second negative twin for the redirect check, and the handler bug that hid it
`402a462` - `engine/controls.py`, `tests/test_redirect_locale_twin.py`, `docs/BENCHMARK.md`. The open-redirect check now has two negatives: the one that only ever redirects to its own path, and a locale redirect that carries the payload along in the query - the exact shape that produced a false positive on a live target. The first version of that route raised inside the handler (`quote` was shadowed by a later local import), so it answered nothing, and a tool that gets no answer reports no finding: the benchmark counted a skipped case as a true negative. A test now asks the twin directly for its `302` and its `Location`. Re-measured: **16 true positives, 0 misses, 14 true negatives, 0 false positives**, 1 run failure, 4 cannot_determine, and zero handler exceptions in the log.


### The same substring defect in the other two redirect tools
`402a462` - `data/scripts/open_redirect_checker.py`, `data/scripts/open_redirect_v1.py`, `tests/test_redirect_matchers_sweep.py`. The advanced redirect tool was fixed to read the Location's host; the other two had the same defect and worse - `open_redirect_v1` called a payload in the final URL or anywhere in the body a finding, and `open_redirect_checker` called a payload in the body a finding. A locale redirect that carries the parameter along and a page that mentions the URL both look like open redirects to a substring match. All three now require a destination host that leaves the site and lands on the host the payload asked for.


### A reflected string is not a reflected script
`81b7ae5` - `data/scripts/xss_reflected.py`, `docs/BENCHMARK.md`, `tests/test_xss_reflection_context.py`. The benchmark's one false positive: the tool fired on a twin built to be clean, because the payload it sends percent-encoded came back still encoded - literal percent signs, echoed as text, nothing executed. A payload sent encoded that returns encoded, a `javascript:` URL echoed as text rather than placed in an `href`, and a tag that came back encoded are all inert now. A payload that returns decoded, or a `javascript:` URL inside an attribute, is still a finding. Re-measured: **16 true positives, 0 misses, 13 true negatives, 0 false positives**, 1 run failure, 4 cannot_determine. Zero errors in 13 samples is not a zero error rate; the 95% upper bound is 21.5%.


### An open redirect that goes nowhere is not an open redirect
`402a462` - `data/scripts/open_redirect_advanced_30_bypass_payload.py`, `engine/investigation.py`, `docs/HUNT-LOG.md`. The tool called any `Location` that contained the payload a finding. A locale redirect that carries the parameter along - `/?return_to=//example.org/` answering `Location: /en/?return_to=//example.org/` - contains it twice and sends the browser nowhere, and it was written down as a vulnerable open redirect on a live target before the evidence was read. The tool now reads the Location's host and reports a finding only when the redirect names another host, and that host is the payload's. The same 46 payloads produce 0 findings.

### A wrong verdict gets a correction row, not a quiet edit
`402a462` - `engine/investigation.py`, `tests/test_supersede.py`. A case file can now mark an attempt superseded with the reason. The attempt stays in the file so the log shows it happened, it stops deciding the verdict, and the same (tool, angle, target) becomes askable again so a fixed tool can answer it. The help.sketchfab open redirect was corrected this way.


### A password with symbols is a password
`8a10fa4` - `engine/secrets.py`, `scripts/secrets_fixture_control.py`, `tests/test_secrets_family_control.py`. The scan skipped any value with more than one character in ten outside letters, digits and a few symbols, so a password that is a third symbols was invisible: 4 of 12 random 24-character values at entropy 4.1-4.6 were refused for holding `%`, `@`, `#` or `!`. It now rejects the punctuation code is built from and leaves bare words to the entropy floor. Code assigned to a secret-shaped name is still not a secret.

### The night's case files live in the repository
`4ca19da` - `scripts/investigate.py`, `cases/`, `tests/test_case_files.py`, `docs/HUNT-LOG.md`. Case files were kept in `/tmp`, which the sandbox has already lost once tonight. The (tool, angle, target) key that stops a repeated request is only as good as the record behind it, so the default is now `cases/` in the repo, with the 15 files this night produced committed beside it. A second process skips a recorded triple; a different asset is still asked.

### The order for the next pass, with the numbers behind it
`a42b155` - `scripts/program_order.py`, `tests/test_program_order.py`, `docs/HUNT-LOG.md`. The 65 programs are ranked by payout x reachable surface x tool coverage. The API has no bounty-table field, so a payout is an amount the policy text states, quoted with its sentence: 20 programs state one, 45 do not and are ranked by reach instead of being multiplied by a zero. The extractor kept 97 amounts and refused 66 that sat in a sentence about something else.

### Two negatives per tool, and the benchmark counts samples
`fd63e2d` - `engine/controls.py`, `scripts/benchmark.py`, `docs/BENCHMARK.md`. The headers and cookie tools got a second negative each - a JSON answer and a page with two flagged cookies - so the benchmark reports a rate over samples instead of one verdict per tool: 16 true positives, 0 misses, 12 true negatives, 1 false positive, 1 run failure, 4 cannot_determine. One error in 13 negatives, which is not a zero error rate.

## 2026-12-20

### An organisation that cannot be listed is not a clean organisation
`402a462` - `data/scripts/github_secret_scanner_search_org_repos_f.py`, `docs/HUNT-LOG.md`. Asked for
the `superhuman` organisation's public repositories, the tool reported **completed, 0 repositories
read, 1 request failed** - the same shape as a clean verdict on a 404 page. The guard covered "every
repository failed" but not "the list itself failed". It now reports `not_checked` with the 401 in the
reason. The hunt log records the row and the blocker: reading an organisation's GitHub from here needs
a token, which is the user's to grant.

## 2026-12-20

### A 404 is not a clean target: the hunt loop asks before it fires
`402a462` - `scripts/investigate.py`, `tests/test_hunt_preflight.py`, `docs/HUNT-LOG.md`. The loop
recorded `clean` on `gateway.superhuman.com`, whose every path answers 404: nothing was reflected
because nothing was there, and the silence was written down as if the application had been tested.
The preflight now asks the target once before any payload and refuses the question with the status in
the reason. The gateway's row is corrected to `cannot_determine` in the log, with the correction
recorded rather than the row quietly rewritten.

## 2026-12-20

### A hunt log, and an operating model that does not lose work
`402a462` - `docs/HUNT-LOG.md`. One row per target per visit: what was asked, what answered, what is
still unknown, and where it stopped. Fifty minutes on a target then ten with no request to it, the
policy read before the first request, and rotation only for a reason - a testing window, a block, or
the questions exhausted, never because a target is hard. A target returned to resumes from its case
file rather than restarting.

## v0.9.0 - 2026-12-20

The first release. What it claims, and what it does not:

- 73 canonical tools, 65 of them green against a control that carries the wire pair, 0 broken, 5
  `cannot_determine` with the reason named, 3 unmeasured.
- 69 reachable from the pipeline, 1 retired, 1 manual by design, 2 blocked on a credential or a
  service with the reason recorded.
- A benchmark measured on 2026-12-20 at `9578509`: 16 true positives, 0 false negatives, 9 true
  negatives, 1 false positive; precision 0.941 over 17 samples, recall 1.000 over 16.
- Five principles at the top of the README, each with a test that can fail, and CI runs the suite on
  every push.

It does **not** claim a submitted finding: the hunt has produced clean, proven negatives and named
unknowns, not a candidate with an exploitation exchange. It does not claim strong isolation, and the
`attested` scope path records a claim rather than verifying permission; both are in the README under
Limits.

## 2026-12-20

### The benchmark's six false positives were one tool defect and five control defects
`402a462` - `engine/controls.py`, `docs/BENCHMARK.md`. The first measurement recorded 6 false
positives in 13 negatives. Triaged by checking the twin before the tool, as the rule says:
**one was the tool** - `xss_reflected` fires when the raw payload appears in the response, and a
payload made of letters, digits and brackets survives any escaping, so its condition is reflection
rather than executable context. **Five were the control**: `/clean` escaped three characters and not
five; the write verbs were answered by handlers that never looked at the path, so `/methods-safe`
accepted PUT and DELETE; and `/fetch`, `/latest/meta-data` and `/graphql` are positive services on
every path of that server, so no path on it is a valid negative for the three tools that ask about
them. Those three now record one side only, with that reason, instead of a rate from an invalid
negative. Re-measured: **16 true positives, 0 false negatives, 9 true negatives, 1 false positive**
(precision 0.941 over 17, recall 1.000 over 16, 1 error in 10 negatives).

### The contract is enforced by the build
`402a462` - `README.md`, `CONTRIBUTING.md`, `.github/workflows/ci.yml`. The five principles now sit at
the top of the README with the sentence that makes them more than decoration: breaking the contract
breaks the build, because CI runs the suite on every push and pull request. The workflow already
existed and had already run green on the two pushes before this one; what was missing was the link
between the contract and the build. `CONTRIBUTING.md` states the rule that keeps it honest: a new
principle requires a new test, and a test that can never fail is not protection.


### Wiring: 24 green and unreachable became 0, and `engine/secrets.py` got its first caller
`402a462` - `data/scripts/target_secret_exposure.py`, `engine/sources/whattotest.py`, `data/tools.json`,
`docs/TOOL-WIRING.md`, `docs/TOOL-MATRIX.md`, `tests/test_target_secret_exposure.py`. Same measurement
as the table before it: **wired 45 to 68, green and unwired 24 to 0, retired 1, manual by design 1,
still blocked 2 (named)**, 72 rows either way. The new tool is the first consumer of
`engine/secrets.py` and adds only what that module cannot do alone - **provenance**: a
credential-shaped value is a finding only when the target itself served the bytes, and a value in a
third-party script is reported apart with the reason. It reuses the engine's shapes, assignment rule,
entropy and redaction (a test fails if a shape table reappears in the tool), redacts the value
everywhere including its own self-test, records `surface` per finding, and never uses a discovered
credential. `secrets` now names five tools instead of one; `jwt_decoder`, `jwt_forge`, `dns_axfr_tester`
and `cidr_subnet_calculator` joined the capabilities they belong to; five new capabilities
(`chain`, `malware`, `password_hash`, `osint`, `access_control`) each state what they can ask and what
they cannot. `pwd_strength_analyzer1` retired in favour of `password_strength_analyzer` - both were
unwired, so the duplicate went for free. `multi_decoder_v2` is marked manual rather than retired: it
takes no target.


### 24 of 72 tools are green and nothing in the pipeline can reach them
`402a462` - `docs/TOOL-WIRING.md`. Measured from the code: the what-to-test map the plan is built
from, the target-type planner and the surface planner. **40 tools are wired and green, 24 are green
and unwired, 8 are not green** (5 of those wired, 3 not). The cause is not a broken tool: the map
carries 30 capabilities and every one is a web, network or identity surface, so the chain, malware,
password/hash, OSINT and access-control families have no way to be asked for. `engine/secrets.py`
has no caller at all. This is the number before the fix, as asked.


### The import audit stopped calling our own modules third-party, and main was red for 68 minutes before it did
`a228acc` - `scripts/audit_imports.py`, `tests/test_csrf_noise_floor.py`. `main` was red on
`tests/test_scripts.py::test_import_audit_is_clean` and `::test_requirements_covers_every_third_party_import`
from **21a7e52 at 22:39 until this fix at 23:48** - one hour and eight minutes, across 32 commits,
including every commit pushed in that window. Nothing was wrong with the code being audited: five control
modules added under `scripts/` (github, mobile, rpc, secrets_fixture, tls) are imported by tests, and the
audit decided what was local from a hand-written list that had not been extended, so it reported them as
third-party packages with no distribution in `requirements.txt`. The fix is a rule, not another name on the
list: a module is local when a file or package of that name sits beside the importing file or in one of the
repository's module directories. `tests/test_csrf_noise_floor.py` was also asserting the CSRF message the
tool stopped emitting at `ec83614`; it now matches on the part of the message that did not change.


### The hunt records whether it asked the application or itself
`7581299` - `engine/investigation.py`, `engine/runtrace.py`, `scripts/investigate.py`. Every attempt
now carries `surface`: `application` when the parameter or path is one the target publishes,
`manufactured` when we assembled it to have something to send. A clean on the second is not a clean
on the first, so the trace line counts them apart - `clean_on_application`, `clean_on_manufactured`,
`clean_on_unlabelled` for attempts recorded before the field existed, which are never guessed at.
The line also names the surface without printing a query value: `target=id.superhuman.com
path=/oauth/authorize params=client_id,redirect_uri`.

### A case file keys an attempt on its target, and a refusal to run is not an open question
`7581299` - `engine/investigation.py`. The loop skipped a (tool, angle) it had already tried, so a
bare host that answered "no query parameters to test" closed the question for good and the
parameterised URL was never asked. The key now includes the target. An attempt that sent no request
learned nothing about the target, so a proven answer from another angle closes the question and the
superseded attempt is listed in the case file and the report instead of being deleted or counted.

### One list of redirect parameters, and `redirect_uri` becomes testable
`7581299` - `engine/redirects.py`, `engine/surface.py`,
`data/scripts/open_redirect_advanced_30_bypass_payload.py`. The tool carried its own thirteen names,
the planner another sixteen and the checker a third; `redirect_uri` - the parameter an OAuth flow
hands a destination to - was in two of them and not in the tool, so the one redirect question that
matters on an identity host could not be asked. `engine.redirects.PARAMS` is now the single list (25
names) and both the planner and the tool read it. The tool's old mixed-case `returnUrl` could never
match a lowercased key; it is lowercased now.

### The SQL injection tool answers on a large page, and its own control can pass
`7581299` - `data/scripts/sql_injection_error_based_time_based_boo.py`, `tests/test_sql_injection_self_test.py`.
Its noise floor ran a sequence match over the whole body: on a 1.1 MB page that is more than 100
seconds of CPU, longer than any run budget, so the tool timed out before sending a payload and
answered nothing on any real target. The comparison is now bounded to a head-and-tail window of
80,000 characters, reported in the result as `comparison_window`; superhuman.com went from >105s to
7.9s and from `cannot_determine` to a measured answer. Its `--self-test` also asserted a boolean
signal its own handler could not produce - both payloads answered with the same page - and nothing
ran the self-test, so the control had been failing unnoticed; the handler now answers the true and
false payloads differently, and a test runs the self-test.


### chain: 7 of 8, and the gas analyser reports what it was served
`402a462` - `data/scripts/gas_price_analyzer.py`, `docs/TOOL-MATRIX.md`. A gas oracle is a public
service that cannot be asked for a specific value, so `ARSENAL_GAS_API` redirects it at a fixture
answering safeLow 900, average 1500, fast 2000. It reports "safe low 90.0 gwei, average 150.0 gwei, fast
200.0 gwei" - the served numbers and nothing else, which is the control this tool can have: it has no
finding to fire, so the check is that the arithmetic matches what went in.

### chain: 6 of 8, and the contract checker can finally be pointed somewhere
`402a462` - `data/scripts/is_contract_checker.py`, `scripts/rpc_control.py`, `docs/TOOL-MATRIX.md`. Its
endpoint was hardcoded to a public service, so it could only ever be pointed at a live chain and never
proven either way. `ARSENAL_RPC_URL` redirects it at the fixture: **"holds contract code" when
`eth_getCode` answers with bytecode, "holds no code (an externally owned account)" when it answers
`0x`.**

### chain: 5 of 8 green, with a JSON-RPC fixture
`402a462` - `scripts/rpc_control.py`, `tests/test_rpc_control.py`, `docs/TOOL-MATRIX.md`. The ERC-20
readers need a chain; the control is not one - it answers `eth_call` and `eth_getCode` with values we
choose, which is exactly the pair each check must separate. `erc20_allowance_checker` reports
"Unlimited token approval" against an unlimited allowance and nothing against zero. `erc20_allowance_reader`
refuses http and loopback by design - a real SSRF guard - so its control reached the same fixture through
the SSH tunnel, and it too reports 1 finding and then 0.

### The username finder stops inventing people
`402a462` - `data/scripts/social_media_osint_username_enumeration.py`, `docs/TOOL-MATRIX.md`. A name that
cannot exist came back found on seven platforms because existence was `status_code == 200`. Two changes
fix it: existence now needs a positive signal (a 404, a not-found phrase, a profile picture, or the page
naming the username) and every finding records its basis; and instagram, facebook and reddit are
declared **unreadable without their API**, because they were measured to answer the same way for a name
that exists and one that does not. Result: **no findings for the impossible name, 8 for a real one.**
A differential probe - fetch each name and a control name, treat identical answers as no answer - was
built and reverted: it halved platform coverage and fixed none of the three.

### Both contract analysers now detect what they are named after
`402a462` - `data/scripts/smart_contract_scanner_reentrancy_intege.py`,
`data/scripts/integer_overflow_v62.py`, `tests/test_contract_scanner_controls.py`,
`docs/TOOL-MATRIX.md`. The reentrancy scanner matched `call.value(x)` and not
`target.call{value: x}("")`, which is how every contract since 0.6 writes an external call; its
state-write test needed the words `balances`, `mapping` or `uint` on the line; and it looked only at
the following lines, so a one-line function hid the write. **1 finding on the reentrant contract, 0 on
the fixed one.** The overflow scanner accepted only three bare identifiers, so
`balances[msg.sender] = balances[msg.sender] + amount` was invisible, and it reported a 0.8 contract
with a note instead of as clean, so a vulnerable file and a safe one produced the same count. **1
finding under 0.7, 0 under 0.8.** The expected-failure markers are gone; these are ordinary tests now.

### The username finder: one fix kept, one reverted
`402a462` - `docs/TOOL-MATRIX.md`. Requiring a positive signal cut the false positives from seven
platforms to three and is kept. A differential probe was built next - ask each platform for the name and
for a name that cannot exist, and treat two identical answers as no answer - and then **reverted**: it
doubled the requests to the 40-request budget, cut coverage from 20 platforms to 12, and the three
platforms still differ because their not-found page echoes the name. A change that costs coverage and
does not fix the defect is not an improvement, so the tool stays `broken` until each of those three gets
a marker that means "this is a profile" rather than "the name appears somewhere".

### The CSRF tester, finished: three defects, one control
`402a462` - `data/scripts/csrf_tester_token_presence_token_validat.py`, `engine/controls.py`,
`docs/TOOL-MATRIX.md`. Beyond the sentence-is-not-a-finding fix: the validation step posted to the page
rather than the form's `action`, so on any form that submits elsewhere it compared two 404s; and both
comparisons asked "do the answers differ?" when the question is "was a request without a valid token
accepted?" - a server that refuses a missing token and a wrong one answers identically, and identical
answers were reported as unprotected. The control form now submits to a **different path** that refuses
a tokenless request, which is the field case: **1 finding on the unprotected form, 0 on the protected
one**.

### auth_jwt closes at 5 of 5: the CSRF tester can tell a protected form from an unprotected one
`402a462` - `data/scripts/csrf_tester_token_presence_token_validat.py`, `docs/TOOL-MATRIX.md`. It reported
**four issues on a form with a token and four on a form without one**, because every sentence a check
produced became a finding: "Found CSRF token field 'csrf_token'" is an observation, and "could not be
evaluated" is the absence of a result. Findings now require a weakness marker and everything else is a
diagnostic, so the control pair reads **1 finding on the form with no token, 0 on the form whose token
the server checks**. The other half of the defect was invisible until then: the validation step posted
to the page rather than the form's action, so its comparison was between two 404s.

### auth_jwt: 4 of 5 green, and the CSRF tester fails its negative control
`402a462` - `engine/controls.py`, `docs/TOOL-MATRIX.md`. `oauth_2_0_misconfig` verifies as
`state: proven` once `SPECIAL_ARGV` passes `-e/-c/-r` - the "no proof" row was stale, and a caller that
passes a positional URL is a caller bug, not a tool bug. For the CSRF tester two new control routes were
built: `/form-token`, a form carrying a token, and `/submit-token`, which refuses a submission without
the right one. It reports **the same four issues on that correct form as on a form with no token at
all**, so it is recorded as broken.

### auth_jwt 3 of 5, and `other` closes at 1 of 1
`402a462` - `docs/TOOL-MATRIX.md`. `jwt_tester` finds the guessable secret through a different code
path from the forge and reports nothing when the wordlist misses it. `source_tree_audit` reads the
secrets fixture and reports **6 findings on the planted file and 0 on the clean one**, naming the file
it read so an empty result is attributable.

### auth_jwt: 2 of 5 green
`402a462` - `docs/TOOL-MATRIX.md`. `jwt_decoder` verifies a token we signed with a known secret and
reports `true` for the right secret and `false` for a wrong one; `jwt_forge` recovers that secret from a
wordlist and says "none of the three weaknesses" when the list misses it. Both sides of each. Worth
recording: the decoder takes its secret as a positional argument, not a flag - my first call used
`--secret`, the tool ignored it and answered `false`, and I nearly wrote down a defect in a tool that
was right. The third time this week the control was wrong and the tool was not.

### osint: one green, and a username finder that invents people
`402a462` - `data/scripts/social_media_osint_username_enumeration.py`, `docs/TOOL-MATRIX.md`.
`ip_geolocation_lookup` answers for `8.8.8.8` and refuses a string that is not an IP with the reason,
so it is green. `social_media_osint_username_enumeration` reported a username that cannot exist as
**found on seven platforms**, because existence was `status_code == 200` and most platforms answer a
missing user with a friendly page and a 200. It now requires a positive signal and records the basis -
which cut seven to three - but instagram, facebook and reddit still echo the username inside a not-found
shell, so the false positive survives there. It is recorded as **broken**: a tool that names people who
do not exist is worse than one that names nobody.

### malware closes at 5 of 6: synthetic containers, labelled as such
`402a462` - `scripts/mobile_control.py`, `tests/test_mobile_control.py`, `docs/TOOL-MATRIX.md`.
`android_manifest_audit` and `ios_app_plist_audit` read a manifest inside a container, so the container
is the fixture: a zip holding an `AndroidManifest.xml` and a zip holding `Payload/App.app/Info.plist`,
each built twice - one with known problems, one clean. **2 findings vs 0** for both. The rows say what
that proves: parsing a synthetic container, not analysing a real application bundle. The Android tool
reports `debuggable` and `allowBackup` but not a dangerous permission (`READ_SMS`), recorded as a
coverage gap. `macro_extraction_v533` stays `cannot_determine`: an OLE compound document is expensive to
synthesise well, and a bad fixture would claim more than an honest refusal.

### malware: 3 of 6 green
`402a462` - `docs/TOOL-MATRIX.md`. `yara_rule_tester` matches a rule written for the control against
the one file carrying its marker and reports nothing for the other, so a match proves the engine ran
rather than a rule being lucky. `malware_analyzer` scores a file with a PowerShell command, an encoded
blob and a URL at 13/100 with one finding, and a plain text file at 0/100 with none - triage, which is
what it claims to be. `file_signature_verifier` reports a promised format the bytes do not match. The
three that need an APK, an app bundle or a macro document stay `cannot_determine`.

### malware: 1 of 6 measured, and the signature verifier stopped missing the quiet case
`402a462` - `data/scripts/file_signature_verifier.py`, `docs/TOOL-MATRIX.md`. The verifier flagged a
mismatch only when the bytes were an executable or an archive, so a text file named `.png` was reported
as `unknown` with **no finding** - the same lie in a quieter form. It now reports an extension that
promises a format the bytes do not match, at low severity, beside the high-severity case it already
caught. Control: a real PNG and PDF stay clean, a text file named `.png` is reported. `malware_analyzer`
reads a synthetic file and extracts its URL without raising a finding, which matches its stated role
(triage, not detection) but has not been controlled yet.

### chain: 1 of 8 green, and two tools do not detect what they are named after
`402a462` - `docs/TOOL-MATRIX.md`, `tests/test_contract_scanner_controls.py`,
`tests/fixtures/solidity/`. `wallet_address_validator` is proven three ways: a correct EIP-55 checksum,
the same address with one letter re-cased, and a non-address that is refused. The two static analysers
are **broken**: on a canonical reentrant contract - a state write after an external call, both files
carrying an access modifier - `smart_contract_scanner` reports no findings at all, and it reported only
the missing modifier when there was one to miss; `integer_overflow_v62` reports nothing for unchecked
arithmetic in a 0.7 contract while noting the 0.8 file's checked arithmetic. Both gaps are recorded as
expected failures in the suite rather than left in prose. The other five chain tools need a JSON-RPC or
Etherscan endpoint and are not yet measured.

### cloud: 1 of 3 green, two blocked on accounts we do not have
`402a462` - `docs/TOOL-MATRIX.md`. `cloud_assets_v66` is proven against public data with no account:
a real public bucket name answers anonymously and a name that matches nothing does not, and the
candidates it could not ask are counted separately rather than folded into the silence.
`s3_buckets_v84` refuses with "Unable to locate credentials" and `azure_blob_v100` with "SAS token
required when using account URL" - both honest, both unprovable without an AWS or Azure account, which
is the user's account and money. They stay `cannot_determine` rather than green.

### network closes at 6 of 6, with one control that proves less than it looks
`402a462` - `data/scripts/ipv6_http_range_scanner.py`, `data/scripts/snmp_community_tester.py`,
`scripts/snmp_control.py`, `scripts/pe_control.py`, `docs/TOOL-MATRIX.md`. Two tools built their
target from a fixed port - `http://[addr]/` and UDP/161 - so neither could be controlled without root;
both now take the port from an argument or `ARSENAL_SNMP_PORT`, and a local SNMP agent answers one
community while staying silent for another, which is the pair that separates "accepted" from "no agent
answered". The PE analyser is proven against a **synthetic** PE built byte by byte with two known
sections, and the row says so: it proves the parser and the refusal path, not malware analysis.

### network: 3 of 6 green, and the port scanner can finally be limited
`402a462` - `data/scripts/port_scanner_v41_final.py`, `docs/TOOL-MATRIX.md`. `port_scanner_v41_final`
had no way to narrow its port list, so it always walked its common ports: on a host we do not own that
sweeps beyond what we are allowed to touch, and on a control it leaves no closed port to test.
`--ports` now takes the table the scanner already used. Both sides proven - the open port is found and
the closed one is not - and the same pair holds for `tcp_connect_scanner`. `ipv6_range_port_scanner`
finds an open port on `::1`. Three stay `cannot_determine`: the IPv6 HTTP scanner probes port 80,
which an unprivileged process cannot bind; the PE analyser has no sample; the SNMP tester has no agent.

### A DNS control, and two dns_recon verdicts that changed with it
`402a462` - `scripts/dns_control.py`, `data/scripts/dns_axfr_tester.py`,
`data/scripts/subdomain_takeover_dangling_cname_s3_her.py`,
`data/scripts/dns_records_enumerator_a_aaaa_mx_txt_ns.py`, `docs/TOOL-MATRIX.md`. A hand-written
authoritative nameserver on an unprivileged port serves one zone, five record types, AXFR over TCP,
and a CNAME pointing at a bucket nobody owns. `dns_axfr_tester` now takes an optional port and is
**green on both sides**: the transfer that is allowed produces a finding, the one that is refused
produces none. The takeover finder gained `ARSENAL_DNS_SERVER` so the same code can be pointed at that
zone, and the control found a real defect: candidates were filtered on an A record, which discarded
every CNAME-only name - the exact case the tool exists for. Fixed; the dangling verdict is still
unproven, so it stays `cannot_determine`. `dns_records_enumerator` no longer calls a domain that
answered nothing `completed`: it is `not_checked`, because a count of zero and a word that says the
check ran are two different claims.

### dns_recon: 5 of 8 green, three blocked on infrastructure we do not have
`402a462` - `docs/TOOL-MATRIX.md`. `crtsh` returns five hosts for example.com and answers "crt.sh
answered ... with no host under it" for a domain that does not exist, so its silence is a real answer;
`subenum1` returns the same five from two sources and names every source that failed and why;
`asn_ip_range_mapper` maps example.com to one Cloudflare range in four requests; the CIDR calculator is
right on both sides. Three stay `cannot_determine` for reasons that are not the tools' fault: the AXFR
tester has no nameserver that permits a transfer, the archive fetcher's source timed out, and the
takeover finder needs a dangling CNAME, which means owning DNS records. `dns_records_enumerator` reads
real records and reports zero for a nonexistent domain, but calls that `completed` rather than
`not_checked` - recorded, not fixed.

### recon_web closes at 5 of 5: a public host for one check, then gone
`402a462` - `data/scripts/advanced_scanner.py`, `scripts/tunnel_control.py`, `docs/TOOL-MATRIX.md`.
`advanced_scanner` refuses loopback and private targets, which is right - a port scan belongs to the
host's owner - so proving it needs a public hostname we control. The control starts a throwaway HTTP
server, exposes it through an SSH reverse tunnel that needs no account and dies with the process, and
scans it on the single port the URL names: **1 request, 5 findings**. Nothing is published under the
user's name. Three defects fixed on the way: a URL target broke the header fallback with `nonnumeric
port`, `requests_sent` was never filled, and the port sweep could not be narrowed, so a scan of
someone else's host would have swept its neighbours. `ARSENAL_SCAN_PORTS` now limits it.

### recon_web: 4 of 5 green, with the controls the family never had
`402a462` - `engine/controls.py`, `data/scripts/advanced_domain_scanner_v2.py`, `docs/TOOL-MATRIX.md`.
Two new control routes: `/deny-bypassable` refuses a 403 except to a request carrying a header a
misconfigured proxy would trust, and `/api-writable` answers a write method. `bypass_403` now has both
sides - **0 bypasses on `/deny`, 1 on `/deny-bypassable`** over 44 techniques - where before a 403 that
could not be bypassed was the only fixture, proving only that the tool invents nothing. `wprecon` finds
a planted WordPress version and reports nothing on a non-WordPress page that still answers twelve
requests. `rest_api_fuzzer` discovers two endpoints and records their methods. In
`advanced_domain_scanner_v2`, `status` carried the HTTP code, so a 200 read as a finished scan and a
403 as a broken one, and its direct-URL path never counted its requests; `status` is now the verdict
and `http_status` the code. `advanced_scanner` refuses loopback and private targets - correctly - which
leaves it `cannot_determine` until there is a public host we own.

### secrets closes at 4 of 4: the org scanner had a control-shaped defect
`402a462` - `data/scripts/github_secret_scanner_search_org_repos_f.py`,
`scripts/github_control.py`, `tests/test_github_secret_control.py`, `docs/TOOL-MATRIX.md`. The tool
could only be pointed at the live GitHub because `API_BASE` was hard-coded, and our token cannot read
an org, so it had no positive control: it reported nothing and there was no way to tell "nothing
there" from "never looked". `ARSENAL_GITHUB_API` now redirects the same code at a fake GitHub that
serves one repository with a planted key in a commit patch and one without: **planted 1 finding, clean
0**. Second defect: a 404 on an optional path - no `.github/workflows`, no `.env` - counted as a failed
request, so a clean organisation reported sixteen failures and the real ones were buried among them.

### tls_crypto closes at 5 of 5: the TLS analyser had two defects the control found
`402a462` - `data/scripts/tls_ssl_analyzer_cert_chain_cipher_suite.py`, `scripts/tls_control.py`,
`tests/test_tls_control.py`, `docs/TOOL-MATRIX.md`. The analyser probed TLS 1.0 as `SSLv3`, a
placeholder in its version table that was never filtered, so a server offering only TLS 1.0 reported
**no protocols at all** and the weakness was invisible. Its protocol probe also required a trusted
certificate, so an untrusted chain read as "protocol unsupported" and hid whatever sat behind it. The
probe now asks only which versions the server will speak, with trust left to the chain check.
Control: a throwaway CA signs a certificate for 127.0.0.1 and `SSL_CERT_FILE` is set for the analyser
only, so the chain verifies while the protocol stays deliberately weak - a TLS 1.0-only server is
reported `["TLSv1"]` with "TLSv1 is offered", and a TLS 1.2/1.3 server reports neither.

### The tls_crypto family: 4 of 5 green
`402a462` - `docs/TOOL-MATRIX.md`. The hash identifier names MD5, SHA1, bcrypt and Argon2id with the
right Hashcat mode and returns `Unknown` for text that is not a hash; both password scorers separate
`password` (0 and 30) from a random 24-character value (100 and 75); the weak-crypto detector finds
md5/sha1/des in a planted bundle and reports `clean` on a bundle without them. The TLS analyser reads
a real endpoint (example.com: TLSv1.2+1.3, TLS_AES_256_GCM_SHA384) but refuses our self-signed
control with `CERTIFICATE_VERIFY_FAILED`, so its weak-configuration half has no positive control and
it stays `cannot_determine`. One correction: the bcrypt value in my first control was malformed and
the tool refused it - the test was wrong, not the tool.

### The secrets family closes: 3 of 4 green, one blocked on a token
`402a462` - `data/scripts/api_key_leak_v5.py`, `scripts/secrets_fixture_control.py`,
`tests/test_secrets_family_control.py`, `docs/TOOL-MATRIX.md`. The file scanner now runs the engine
detector (provider shapes plus entropy) instead of its own pattern list, which had no GitHub, Stripe,
JWT or PEM entry and a generic `[A-Za-z0-9]{20,}` that matched any long identifier. Two-sided control:
**7 findings on the planted fixture covering all seven shapes, 0 on the clean fixture.** Its
environment scan is behind `--env`; before, a clean directory produced four findings about the
scanning process itself. `hardcoded_keys` finds the crypto key and nothing on the clean fixture;
`leak_monitor_v2` finds the known-breached password and reports 0 for a random one from the same two
answering sources. `github_secret_scanner_search_org_repos_f` reports `not_checked` with the reason -
our token cannot read the org, 9 requests failed - so it is `cannot_determine`, not green.

### One visible line per run
`402a462` - `engine/runtrace.py`, `tests/test_runtrace.py`. Every run writes one line in the same
shape - timestamp, target, program, source, then the count of questions by verdict - so a deployment
can show movement without anyone opening a log. Counts and identifiers only: no header, body or
credential value reaches the line, and the evidence stays in the case file where it was measured.

### Secrets: shape, score, and a redacted value
`402a462` - `engine/secrets.py`, `docs/SECRETS.md`, `tests/test_secrets_extraction.py`. Known provider
shapes plus Shannon entropy for what has none, with a value filter so a variable named "token" assigned
to a call is not reported. Every hit carries path, line, shape, entropy, validation state and a redacted
value; the value never leaves the module. Run over the repo: 42 hits, all fixtures or pattern strings -
no live credential in the working tree.

### headers_cors closes: 5 of 5 green
`c976a60` - `data/scripts/cookie_security_analyzer.py`, `data/scripts/http_methods_tester.py`,
`data/scripts/websecscanner.py`, `engine/controls.py`. Four tools were firing without a pair, so
none of their findings could be re-issued. Each now carries the request line and the status line
that decided it - the Set-Cookie header for the cookie analyzer, the method as sent for the methods
tester, the family payload for the combined scanner - and `websecscanner` gets the family control it
never had. Five of five tools fire on the control with every finding paired.

### The header scanner's findings carry their exchange
`e4718a5` - `data/scripts/http_security_header_scanner.py`. Every one of its seven findings cited a
sentence ("headers present: ..."), so none could be re-issued. Each now carries the request line
(`GET /noheaders HTTP/1.1` + `Host:`) and the status line with the headers that decided it. Seven of
seven findings carry a pair on the control.

### access_control closes: 2 of 2 green
`79688e0` - `engine/controls.py`, `tests/test_access_control_family_control.py`. The control server now
answers `/api` the way Etherscan does for an unverified contract and `/blacklist/<address>` the way
the public blacklist does, and `env_for()` hands a tool the environment that points its sources at
the control. The contract-audit check fires with both facts; the family moves from 1 of 2 to 2 of 2.

### The contract-audit check can be pointed at a control
`e8ab9b1` - `data/scripts/access_control.py`. Both sources it reads were hard-coded, so the check could
only ever talk to the internet and had no control at all. `ARSENAL_ETHERSCAN_URL` and
`ARSENAL_BLACKLIST_URL` override them; unset, behaviour is unchanged.

### graphql and ssrf families close: 2 of 2 each
`c8b6c0c` - `engine/controls.py`, `tests/test_graphql_and_ssrf_family_controls.py`. Two controls were
missing and one was the wrong shape. `graphql_security_scanner_introspection_f` now points at the
same introspection control as `gql_assessor` and fires on it. The cloud-metadata check needed a
control that *looks like a metadata service*: the control server now answers
`/latest/meta-data/` and `/latest/meta-data/iam/security-credentials/` the way a real one does, and
the tool finds three documents there. Both families move to 2 of 2 green.

### The encoding family closes: 2 of 2 green
`a1d542c` - `engine/controls.py`, `tests/test_encoding_family_control.py`. Offline tools take a
value, not a URL, so their control is a fixture whose answer is known: a base64 string for
`multi_decoder_v2` and a two-URL file for `url_extractor`, each with the marker a working tool must
print. Both fire against their fixtures and the family moves from 0 of 2 to 2 of 2 on
`docs/TOOL-MATRIX.md`.

### A request budget per family, in code
`a1d542c` - `engine/controls.py`, `docs/TOOL-MATRIX.md`. `BUDGETS` states what one control run may
cost in requests and `within_budget()` answers it; an unknown count is not within budget. The
redirect probe that cost 138 requests and 77 seconds is now a rule rather than a lesson.

### A bare host is probed, not refused
`cdaf56a` - `data/scripts/xss_reflected.py`. A URL with no query string used to stop the check with
"no query parameters to test", which closed every fresh target as cannot-determine. The parameter
was never the target's to supply: the tool now probes `q, s, search, query, id, name, url`, names
them in the diagnostics as assumed, and reports them under `results.assumed_parameters`. On the real
target this is what moved `https://wolt.com/` from cannot-determine to clean.

### Only `proven` counts as a finding
`cdaf56a` - `engine/proof.py`. `countable()` returns true for `proven` alone; `cannot_prove`,
`blocked_by_policy` and `candidate` are recorded outcomes that may not appear in any count that
leaves the repo.

### The proof stage: detection is a candidate, impact is the finding
`6729741` - `engine/proof.py`, `engine/investigation.py`, `docs/PROOF.md`. A vulnerable attempt is
now recorded as a candidate with its proof state (`candidate`, `proven`, `cannot_prove`,
`blocked_by_policy`) beside the verdict. A finding needs both the detection pair and the
exploitation exchange, plus a rendered proof when the effect is visual. The policy ceiling is
enforced in `policy_check()` before anything runs: read-only, minimum effect, no bulk data, no
persistence, no escalation - and a plan that does not say it is read-only is refused. Five tests in
`tests/test_proof_stage.py`.

### The case file records its own traffic
`45ba51e` - `engine/investigation.py`. Each attempt now carries `requests_sent`, which is the number
that separates "the check ran and found nothing" from "the check was silent".

### The hunt is a loop, not a list
`a4b26a2` - `engine/investigation.py`, `scripts/investigate.py`. A case file per target records
every attempt, its angle and its outcome, and survives across runs so a second pass does not repeat
the first. The verdict is three-valued - `vulnerable`, `clean`, `cannot_determine` - and a question
closes on the first proven answer: a finding with a wire pair, or a finding-free answer from a check
that actually ran. A refusal, a check with no control, findings without a pair, or running out of
angles are all `cannot_determine`, never rounded to clean. Seven tests, including one that drives
the loop end to end against the stored-XSS control.

### A rejected credential is a rejection, not an empty result
`a4b26a2` - `engine/credential_check.py`, `app.py`. A run with credentials now makes one
authenticated request before it spends anything. 401/403 becomes `502 credential_rejected` with the
token page in the detail; an absent credential is attested mode, its own state; a network failure is
`unverified`; and a stored rotation date older than `ARSENAL_HACKERONE_ROTATION_DAYS` (30) reports
rotation due. The probe is injectable so tests never reach the API.

### The stored-XSS control, and the xss family closes
`ada38bc` - `engine/controls.py`, `data/scripts/xss_stored.py`. The control server now serves
`/stored`: a page with a form that stores what it is given and writes it back unencoded on the next
read. `xss_stored` fires against it with a real pair - `GET /stored HTTP/1.1` then
`HTTP/1.1 200 OK` with the `<script>` payload in the bytes - so the family's second tool moves from
unmeasured to green on `docs/TOOL-MATRIX.md`. The tool's evidence also had to be put in the shape a
pair needs: `HTTP 200 OK | ...` is not a status line, `HTTP/1.1 200 OK` followed by the deciding
bytes is.

### Trips: how a tool that does not work on a target gets fixed
`ada38bc` - `docs/TRIPS.md`. Every trip is classified before anything changes: a wrong assumption
in the code (fix the code, it serves every target), a target-specific shape (a per-target profile,
never a fork of the tool), or the target blocking us (nothing in the tool - log it, slow down, or
drop the target). The log's first five rows are tonight's five defects, all cause 1.

### jwt_forge: a missing wordlist is not a token with a strong secret
`0379a46` - `data/scripts/jwt_forge.py`. `brute_force_secret` wrapped the file read in
`except Exception: pass` and returned `None`, which the caller reported as "no weak secret found" -
an answer about the target produced by a missing file. It raises `WordlistUnreadable`, the run
records `brute_force_secret: not_checked`, puts the reason in diagnostics, and the summary says a
check did not run. Tests: `tests/test_jwt_forge_wordlist.py`.

### jwt_tester: the algorithm-confusion branch could never run
`3bc7232` - `data/scripts/jwt_tester.py`. The HS256-with-public-key check called
`public_bytes(encoding=jwt.utils.base64url_decode, format=jwt.utils.base64url_decode)` - a decoder
where the serialisation format belongs - so it raised `TypeError` on every token, and a bare
`except (InvalidSignatureError, DecodeError, Exception): pass` turned that into "No algorithm
confusion detected". A defect was producing the clean negative. It now asks for PEM and
SubjectPublicKeyInfo. Separately, the installed PyJWT refuses to use an asymmetric key as an HMAC
secret, so on this dependency the vector cannot be tested at all: the tool now says so
(`skipped`, with the reason) instead of reporting a negative. Tests:
`tests/test_jwt_algorithm_confusion_branch.py` (a hand-built HS256 token signed with the public key
must never read as clean; an unrelated secret must still be a negative).

### CSRF: the page's own noise is measured before the token is judged
`94aa93e` - `data/scripts/csrf_tester_token_presence_token_validat.py`. Both comparisons (form and
JSON) sent the with-token request against a single without-token request and called any
difference "token validated". On a page carrying a per-response nonce the bodies always differ,
so the tool's silence about CSRF was a fact about page noise, not about the token. It now sends
the no-token request twice first; if two identical requests answer differently the check reports
"could not be evaluated" with the two statuses, and raises nothing. Tests:
`tests/test_csrf_noise_floor.py` (a page that changes every request is not judged; a stable page
with no difference is still reported).

### The header scanner will not report on a page that never loaded
`94aa93e` - `data/scripts/http_security_header_scanner.py`. A 403 block page, a 302 to sign-in and a
5xx all come back with headers that belong to something other than the application, and the tool
read them as the application's - seven confident "missing header" findings about a page nobody
saw. Any status of 300 or above is now `not_checked`, with the status in the diagnostics, and the
request's disabled certificate verification is recorded there too. A 200 still reports every
missing header. Tests: `tests/test_header_scanner_status_guard.py`.

### The OAuth tool runs when called the way every other tool is called
`d483aff` - `data/scripts/oauth_2_0_misconfig_tester_redirect_uri.py`. It takes the endpoint as
`-e/--endpoint`, and `client_id` and `redirect_uri` now default to documented placeholders
(`arsenal-test-client`, `https://arsenal.invalid/callback`) which `-c` and `-r` override; the
report lists them under `results.assumed_inputs`. Before this, a caller passing a bare URL got an
argparse usage error and exit 2, which every measurement read as "broken" - it was never broken,
only never called correctly. A positional URL now fails loudly, naming the value it rejected.

### The redirect_uri finding carries its exchange
`d483aff` - same file. The high finding used to cite the redirect_uri as prose. It now carries the
request line that sent the unregistered value and the status line plus `Location` that accepted it
(`GET .../authorize?...redirect_uri=https%3A%2F%2Fevil.example.com%2Fcallback` then
`HTTP 302 Found | Location: https://evil.example.com/callback`). New tests:
`tests/test_oauth_argument_contract.py` (four tests: the argument contract, the endpoint flag
alone, the pipeline's argv shape, and the pair).

### The stored-XSS finding carries its exchange
`d483aff` - `data/scripts/xss_stored.py`. `verify_payload` returned true or false and threw
the response away, so the one check in this catalogue that proves persistence could only
describe the page in prose. It now returns the answer, and the finding carries the re-read
(`GET <page>`) as the request and the status line plus the bytes that held the marker as the
response. New test: `tests/test_xss_pair.py::test_the_stored_finding_carries_the_re_read_and_the_bytes_that_carried_the_marker`.

### The code read, and a read column next to the measured one
`463ab0c`, `302886c` - `docs/CODE-REVIEW.md`, `docs/TOOL-MATRIX.md`. A code read says "this
should work"; only a control says "this works", so the two verdicts sit side by side and
stay distinct. The read found that `oauth_2_0_misconfig_tester_redirect_uri` was never
broken, only never called correctly.

### The GraphQL introspection finding carries its exchange
`ba7af7a` - `data/scripts/gql_assessor.py`. The finding recorded only a summary of the
schema, with no request and no status, so nothing could be re-issued against it. The tool now
keeps the introspection exchange as it happens - `POST /graphql HTTP/1.1` with its `Host`, and
`HTTP/1.1 200` with the type list - and the finding carries both halves. Verified against the
repository's GraphQL control: one finding, one pair.

### One live table for every tool, grouped by family
`6555079` - `docs/TOOL-MATRIX.md`. Every live tool is assigned to a family and carries one row:
its control, what that control measured, the role it is meant to play and its status. A control
is built per family rather than per tool, because there are 19 families and 72 tools, and every
tool in a family runs against the same control.

Today's counts: **6 green** (fires and proves it with a wire pair), **4 fire without a pair**,
**1 broken** (cannot run at all), **61 unmeasured**. The table is the thing to open rather than
a report: it says, per tool, whether anything has ever seen it work.

Also in this pass, `tests/test_offline_tool_controls.py`: five tools that had never been fired -
password strength (two of them), hash identification, CIDR arithmetic and EVM address checksum -
now run against inputs whose answers are known.

### SQL injection needs a difference bigger than the page's own noise
`679b2e2` - `data/scripts/sql_injection_error_based_time_based_boo.py` and
`engine/container.py`. The boolean test fired whenever a payload's page differed from the
baseline, which on a page that varies per request is always. It now measures the floor first -
two identical requests, the difference between them - and requires the payload to clear it and
to differ from the other payload by the same margin. It also requires the change to be local:
a 77% difference means two different documents, which is a redirect or a block page, not a
database answering. On `coda.io/login?continueTo=` the finding disappears; the measured
numbers were a floor of 0.000, a movement of 0.770, and the payloads landing on different
pages.

The tool's evidence is now the wire too - `GET /sqli?... HTTP/1.1` and `HTTP/1.1 200` with the
error text - which exposed a second defect in the container: `exchange_from_evidence` took the
last request and looked for an answer after it, so a tool that lists further probes after the
answer that matters lost its pair. It now returns the last **complete** exchange. With both
changes the SQL injection finding carries a pair, and the family count is **6 of 11**.

### The pair audit: 10 tools raise a finding, 5 of them can prove it
`81c79bf` - `docs/PAIR-AUDIT.md`. Every tool in the registry that has a control was run
against that control and its findings checked for a pair whose two halves decode to a
request line and a status line. Of 72 live tools, 11 have a control, 10 raise a finding,
**5 carry a wire pair**, 5 raise without one, 1 could not run, and **61 have never been
exercised at all**. The file also records the fix order that follows from the numbers, the
family breakdown of the 61, and how to re-run the sweep.

### The access-control finding carries the answer, not a list of ids
`01dbaab` - `data/scripts/idor_test.py`. The finding kept the request as it went out but
put a comma-separated list of ids where the response belongs, so `attach_pair` refused to
build a pair and the row could never be promoted - the one family where a real finding is
most likely to land was the least judgeable. The response evidence is now the status line
that answered (`HTTP/1.1 200`) with the ids in the body. Against the repository's IDOR
control both findings carry a pair, and the test that asserted the old half-exchange
behaviour now asserts the pair and says why.

Batch 1 count, measured against the controls: of the 11 tools that raise a finding, **5 now
keep a pair** - `ssrf_fetch_probe`, `cors_misconfig_probe`,
`open_redirect_advanced_30_bypass_payload`, `xss_reflected`, `idor_test`. `xss_stored` has no
control in the repository, so it is changed with a test that reads its evidence shape rather
than a live run.

### The reflected-XSS finding carries the wire
`1339986` - `data/scripts/xss_reflected.py`. Its evidence was "parameter q = <payload>" and
a body snippet, so no pair could be built and the row was unjudgeable. It now records the
request line with its `Host` and the status line with the reflected bytes, which is the pair.
Against the repository's reflection control the finding goes from no pair to a pair whose two
halves decode to `GET /reflect?...` and `HTTP/1.1 200` with the payload in the body.

Batch count so far, measured against the controls: of the 11 tools that raise a finding,
**4 now keep a pair** (`ssrf_fetch_probe`, `cors_misconfig_probe`,
`open_redirect_advanced_30_bypass_payload`, `xss_reflected`).

### The open-redirect finding now carries the exchange that proves it
`699ca0c` - `data/scripts/open_redirect_advanced_30_bypass_payload.py`. Its evidence was
a payload string and a sentence ("ended at ..."), so `container.attach_pair` had no request
line and no status line to build a pair from and the row could never be promoted. It now
records the request as it went out (`GET /path HTTP/1.1`, `Host:`) and the answer as it came
back (`HTTP/1.1 302`, `Location:`), which is the pair. Measured against the repository's own
redirect control, the finding goes from no pair to a pair with both halves present.

The same measurement across every tool that has a control: **11 tools raise a finding, and
before this change 2 of them carried a pair** (`ssrf_fetch_probe`, `cors_misconfig_probe`).
This makes it 3. The rest record prose where a wire exchange belongs, which is the work
queued next, one family at a time.

### The SSRF probe stops reading a refusal as a fetch
`785398a` - `data/scripts/ssrf_fetch_probe.py`. Against `docs.superhuman.com/docs?q=` and
`coda.io/login?continueTo=` the probe raised seven high findings, and every one was wrong.
Two things were being read as evidence: a **403 from the CDN** where the control got a 302
(the WAF refusing a request whose query string holds a link-local address is not the server
fetching it), and a **length difference caused by the page echoing the value back**
(`docs.superhuman.com` answers 302 with the value percent-encoded twice in `Location`). The
judge now treats a candidate that is an error status against a served control as a refusal,
and compares bodies only after the injected value is removed in its raw and percent-encoded
forms. Both hosts now report no findings, and six tests hold the shapes: a WAF block page, an
error status against a served control, a redirect that echoes the value twice, two refusals,
a candidate that never completed, and a real fetched body.

### A deployment can hold the HackerOne pair, and a caller's headers still win
`2dad1a0` - `app.py`, `engine/hackerone_api.py`. A scan sent without
`X-HackerOne-Username` and `X-HackerOne-Token` used to run in attested mode no matter what
the deployment knew. It now falls back to `HACKERONE_API_USERNAME` and
`HACKERONE_API_TOKEN` when the request carries neither, so one deployment can verify scope
without every caller holding a token. The headers are checked first and are never
overridden, a half-sent request is still refused as the caller's mistake, and a half-set
deployment pair is refused as a configuration error rather than silently falling back to
attested. Five tests cover the four paths.

### The app can run as a container, not only as a serverless function
`63d2095` - `app.py`, `railway.json`, `docs/DEPLOY-RAILWAY.md`. The port now comes
from `PORT` when the platform sets one, and a local run keeps 5000. `railway.json` gives
the service a start command (`python app.py`) and a health check. The doc records what the
platform must provide, the two ways to satisfy the state store (a volume with
`ARSENAL_STATE_PATH`, or Upstash over REST with `ARSENAL_STATE_URL` and
`ARSENAL_STATE_TOKEN`), the secrets to generate rather than copy, and the four proofs a
deployment must pass - the third being that a run survives a restart, which is the check
Vercel failed.

### A target that is not a GraphQL endpoint is a check that could not run, not a crash
`d785079` - `data/scripts/graphql_security_scanner_introspection_f.py`. Against
`coda.io` and `docs.superhuman.com` the scanner died with a `JSONDecodeError` while reading
the introspection answer, because both answer with HTML. A crashed tool reaches the caller
as nothing at all, which is the same failure as a clean result: the host looks untested and
the reason is lost. The answer reader now treats a body that is not a JSON object as an
error, the existing "no schema, so none of the checks could run" path takes over, and the
run reports `not_checked` with its request count instead of a traceback. Five tests hold
the shapes: HTML, an empty body, a JSON scalar, a transport error, and a real document.

### A wildcard origin with credentials is no longer reported as a finding
`0698c15` - `data/scripts/cors_misconfig_probe.py`. The CORS probe raised a tentative
finding for `Access-Control-Allow-Origin: *` together with
`Access-Control-Allow-Credentials: true`, and summarised it as "the response allows any
origin together with credentials". A browser refuses that combination, so nothing is
readable under it, and on the run that exposed this the captured bytes did not carry
`Access-Control-Allow-Credentials` at all: the summary claimed more than the pair
supported. That shape is now not a finding. The only shape the probe may call credentials
access is a reflected origin plus the header, and a test now holds both shapes still. The
correction is recorded in `data/reviews/cors_misconfig_probe.md`, which is what the
catalogue points at, so an older run carrying that summary is not read as a finding.

### Clean negatives are written down, with the control that proves them
`6b0548f` - `docs/NEGATIVES.md`. Two checks came back clean and are now recorded with
their request lines so no later run spends the same requests: the Coda API token with
permission Read only is enforced (two write classes refused with 403, with the reads that
prove those routes exist both passing), and the doc Import menu has no URL-in/fetch-out
entry (OAuth account pickers and file uploads only). The entry carries the trap that cost
a request: the API doc id drops the `d` from the browser URL, and a 404 on a write is not
a refusal unless a read control on the same path says so.

### The sibling unfurl path is closed by intent, and the bundle is the map
`611ef78` - `docs/SCOPE-CALLS.md`. The GET sibling of the excluded `oembedResolve` path is
recorded as closed by the exclusion's intent rather than its letter, so it is not reopened
by a later run on a technicality. The file also records the technique that found the
endpoint - reading it out of the app's own shipped JavaScript when the gesture that
triggers it cannot be produced in the browser - together with its limit: the bundle proves
which endpoint the client calls, never that the server fetches anything.

### Out-of-scope classes are written down with the quote that excludes them
`3d67dcb` - `docs/SCOPE-CALLS.md`. A class ruled out once is not rediscovered and
submitted later by a different run. Each entry carries the program's own words, the
observation that led to the call and what would change the verdict. First entries are
Superhuman's: a host that resolves without a CDN or WAF in front of it (information
disclosure with no working exploit, and a non-production environment), and the unfurl
fetcher `POST /api/oembedResolve`, which the policy excludes by name. The GET sibling of
that endpoint is recorded as closed too, with the note that testing it would need an
instruction naming it.

### The entry boundary has one definition, and a mapping bug stays visible
`b71f681` - Stage 1 of `docs/PIPELINE-SPEC.md`. `engine/entry.py` decides what a row is
and nothing else: a missing or unrecognised kind becomes `not_result`, a row that is not
a dict becomes a `not_result` with its text kept as a summary, and a kind that was present
but unrecognised is kept under `kind_original` before it is replaced. The container's own
row normaliser now delegates to it, so there is one rule rather than two.

The reason `kind_original` exists: an adapter that invents a kind used to be silently
corrected, and the mistake was invisible. It now survives to the diagnostic a reader
sees.

`docs/DEPLOY.md` also records, for whoever drives the Vercel UI next, that its controls on
this account need a DOM click rather than an accessibility-ref click, that token creation
is gated behind an authenticator code with no email or SMS alternative, and that the
tokens page threw "Something went wrong" once and needed a reload.

### The re-issue is the pair and the first replay, in two requests
`3c09ad7` - a tool that keeps no bytes of its own exchange cannot hand the container a
pair, so the engine makes one: `engine/validation.py` re-issues the recorded request once
and keeps what went out and what came back as the pair, recording that same execution as
replay 1. One extra request per finding, not two.

Three rules come with it. A method outside GET and HEAD is never re-issued on its own: it
records `replay_mode: manual` and waits for confirmation, so the re-issue path cannot
become the way a destructive request goes out twice. A request rebuilt from method, URL
and headers carries `synthetic: true` on the pair, because a reconstruction passed off as
the wire is the same failure as a summary passed off as a response. And a finding the
re-issue does not confirm still carries the exchange, with state `unverified`: "we have
it and it no longer shows the thing" is a different fact from "we have nothing".

`docs/DEPLOY.md` records the manual deploy route for when the Git integration is not
delivering, including what it needs and what it does not fix.

### A finding now carries the exchange that produced it
`12edc87` - every tool payload builds a proof pair before the container splits it, from
the request and the response the tool wrote as evidence. Only real wire is accepted: a
request line (`GET /api/me HTTP/1.1`) and a status line (`HTTP/1.1 200`). The evidence
kinds name a role in the report, not the wire, and most tools put a summary under
`response` - a list of ids, a header count, a location header. No pair is built from a
summary, because a summary is not the answer, and a row is not demoted for a proof its
tool never kept.

Measured on the catalogue as it stands: two tools keep both halves,
`cors_misconfig_probe` and `ssrf_fetch_probe`. The rest of the network families keep at
most one half. Their pair can only come from the engine re-issuing the request, which is
a second request against a target and a decision, not a refactor.

This also corrects the wiring recorded under `ab6d6b3`: the split ran before the findings
were built, so it applied to an empty list and the gate reached nothing. It now runs
after the findings and after a proven callback is folded in, from one call site, before
both destinations read it.

### Pair identity is the class, the method and the endpoint shape
`0a4ec90` - `hash(finding_kind + method + template_url)`. `/api/v1/orders/4711` and
`/api/v1/orders/4712` are one endpoint and one pair, so twenty objects of a collection do
not open twenty pairs. No account and no observed value in the identity: two accounts
proving one IDOR must land on one pair with replays, and including the account would open
a second pair for one finding. Both stay in the pair and in its replays. The class is in
the identity, so an XSS on the endpoint an IDOR was proved on is a separate pair.

### The gate: a recorded exchange that arrives without its pair is demoted
`45a9f6d` - a row whose tool recorded both halves of an exchange is promoted only when
its pair is complete. The rule only tightens: a row with no exchange evidence is judged
exactly as before, so a manifest audit, a hash identifier or a certificate search is not
demoted for lacking something it never had. A demoted row keeps its reason
(`no_pair_for_recorded_exchange`), stays visible as a diagnostic with a sentence, and is
never counted as a finding.

### The counter-marker: a real `idor_test` finding survives the container
`00294a7` - `tests/test_container_marker.py` runs the real `idor_test` against a local
fixture that answers a genuine cross-account object, takes the tool's actual stdout, and
requires the marker to arrive as its own finding: `kind: "finding"`, the class kept in
`finding_kind`, and nothing from the tool's 404 noise promoted beside it. The four tools
the adapter already read are one family, so a wrapper measured only on them could be
fitted to that shape; this one is measured on a tool that puts a non-result in its
findings container.

### The container is wired into the run path, once
`ab6d6b3` - every tool payload now passes through `container.split()` in `_tool_payload`,
so the kind is normalised at the boundary and the rows that cannot be promoted are kept as
labelled diagnostics. Both destinations - the response the panel renders and the run
record - read that one split, so a row cannot be filtered in one and kept in the other.

The adapter sets the container kind in the same change: `make_finding` now emits
`kind: "finding"` and keeps the finding's class in `finding_kind`, and the fingerprint,
the validation reader and the dedupe all read the class from there. Two different things
had shared the word "kind" - the container's answer to "what is this row" and the
finding's answer to "what is it about" - and without the split the boundary would have
overwritten one with the other and zeroed the pipeline the way the earlier adapter did.

### The findings container: a kind on every row, and a pair that can be replayed
`492a926` - `engine/container.py` holds the one definition of what a row is. Every row
carries a `kind` - `finding`, `not_result`, `no_target`, `diagnostic` - normalised at the
wrapper boundary and nowhere else; an absent, unknown or wrong-case kind becomes
`not_result`, and a non-dict row becomes a diagnostic string, so a tool's own error text
can never be counted as a finding. Promotion to Run History is a separate gate applied
after the pair is attached: the kind must be `finding` and the row must carry a
`request_ref` or evidence. A finding that cannot be promoted is kept as a labelled
diagnostic rather than dropped.

The proof pair keeps the raw request and response bytes as received, binds to the run by
`scan_id`, and takes its `pair_id` from the scan and the finding's fingerprint, never from
a row index, so grouping cannot change a finding's identity. A scan id already in use
raises and refuses the run instead of being renamed. A pair leaves `unverified` only when
both halves are present and a replay matches on the asserted field and the status exactly.

### A mention resolves to a class, and an automation verdict is one of three
`330966b` - the keyword reader that called any line with a URL a "provision" is replaced by
`classify_mention()`, which resolves each mention to `provisioned_target`, `exclusion`,
`manual` or `unrelated` with the quote that decided it, and reads the section heading, so
"most vulnerabilities within our sandbox, uat, or staging environments" under an Out of
Scope heading is an exclusion rather than an invitation. `automation_verdict()` answers
`allowed`, `restricted`, `unstated` or `manual`, and never turns a page that says nothing
about automation into a permission. Across the 65 pages: 335 mentions resolve to 317
exclusions, 17 provisions and 1 manual, where the old reader counted 314 lines as
provisions. `docs/PROGRAM-MATRIX.md` carries both tables per program.

### The re-count: a target gate and a policy gate, reported separately
`7281ac9` - `docs/PROGRAM-MATRIX.md` now shows, per program, whether a target is known, how
many submit-enabled assets the structured scope publishes, whether the policy is readable,
what the keyword reader says about automation, and what is still missing. The two gates are
never collapsed: a program can have a target and still be refused. The same file records
what the keyword reader actually fires on, which is the reason not to trust its permission:
`provision_keywords()` lists every line it counts as a provision, and 314 of 334
link-bearing lines qualify, because the pattern includes `https?://`.

### The matrix asks the scope for a target and the policy for permission
`78b8485` - the matrix decided whether a target existed by reading the policy prose, which
is the wrong input: it turned 55 programs into `unknown` while every one of them publishes
submit-enabled assets in the structured scope. The structured scope now answers the target
question (`target_known`, with the asset count, families and samples as evidence) and the
policy stays the gate for whether the program permits a run. `tests/test_program_matrix.py`
holds the controls: assets a program does not accept reports for are not a target, and an
exclusion that says "sandbox" creates nothing.

### The run route applies the policy gate, and the key-leak tool is recorded unmeasured
`a3bd70d` - `/api/run_tool` now applies the same program-rule check the panel applies, so a
direct call cannot start a run the panel would refuse. The panel's promise is that a row
it offers is a row the gate accepts; the other direction was unguarded, which is the one
that matters. A refusal there is `scope_denied` with `policy_blocked` or `policy_unknown`
in the detail.

`data/reviews/api_key_leak_v5.md` now records the tool as **unmeasured**, with the
measurement that produced it: the positive fixture is complete, the negative fixture
fires on a sha256 digest and a hex run id. `data/tools.json` is generated by
`scripts/apply_registry.py` from the tool's own description line, so the status there
cannot be changed without editing the tool script, which belongs to the tool audit.

### The tool panel applies the policy gate, not just the scope gate
`8bd6f8b` - with a stored engagement satisfying the scope, the suggestion panel offered
runs on a program whose policy it had not read. The policy is now read on every row,
independently of where the scope came from: a policy that was fetched and came back empty
refuses, and with no live policy text the only thing that can permit a run is a posture
recorded in the engagement or the program profile, which needs the caller's `allow_attested`
consent and is recorded as attested. `EngagementStore.record()` exposes the fields the
engagement model drops, so the posture is read from the file rather than guessed.

The run route itself still applies the scope gate without the policy posture; that is
recorded here rather than implied fixed.

### History compares a target as a host, keeps the raw string, and cannot overwrite a run
`02fa5d0` - `/api/history/target` compared the query against the stored target as a
literal string, so `https://pct-nsm.vercel.app/` and `pct-nsm.vercel.app` were different
rows: the lookup came back empty and the diff between two runs of one target silently
disappeared. The target is now stored as a bare host with the string the caller sent kept
beside it in `target_raw`, and `runs()` compares hosts on both sides, so
`latest_with_diff` sees both runs. A second run whose id would collide with one already
kept is now appended with a numbered suffix instead of replacing it.

An engagement-based authorization now reports `source: "engagement"` with what the file
says about its own origin in `source_detail`, rather than passing the file's provenance
off as the source. Who may use a stored engagement is stated in `engine/engagements.py`:
every caller, because an engagement is a public scope record, not a private note.

### A stored engagement satisfies a program-scoped run
`0f50096` - with a program selected the site sent `scope_mode: "program"`, and strict
mode demanded HackerOne's scope for that handle, so no stored engagement could ever be
run from the site's own scanner: not `rabbit`, not `self-owned`. Strict mode now accepts
a stored engagement as the program's authorisation record. Nothing is loosened: the
target still has to match a stored asset, a stored out-of-scope entry still refuses, and
a declaration still has to agree with the stored entry. What is still refused is the
caller's own declaration standing in for a scope nobody wrote down, and a program with
no stored scope and no credentials still fails with `program_scope_required`.

### A session now matches a run that names its target as a URL
`bf84811` - the session's host was compared against the run's target string, so a run
that passed a full URL (`https://pct-nsm.vercel.app/`) was refused with `host_mismatch`
and told the session belonged to a different host than it did. The host is now extracted
from the target before the comparison. Every tool that takes a URL as its argument hit
this, which is most of them.

### A rate limit counts the address a proxy saw, not the one a caller wrote
`9de0784` - `client_ip()` took the first value of `X-Forwarded-For`, which is the
value a caller writes, so a caller could pick its own bucket and walk past the
per-address limit on the open routes and the attempt limit on `/admin`. It now
reads the last value, the one the nearest proxy appended, and reads
`X-Vercel-Forwarded-For` when nothing sets `X-Forwarded-For`. On the Vercel
deployment nothing changes: the edge replaces the header, so the single value it
sends is the address it saw.

### A single-tool run sends the headers its program requires
`692f9e3` - `/api/run_tool` passed the HackerOne handle and no program headers, so
a program that requires a user agent or a request header received an identified
pipeline run and an unidentified single-tool run against the same asset. The route
now reads them from the same profile the other run routes use, and a program whose
headers cannot be read fails closed instead of running without them.

### Each tool run gets its own header bootstrap
`949f45d` - the bootstrap that adds a program's headers is a `sitecustomize.py`,
which Python imports by name, and every run wrote it into the one shared sandbox.
A run whose child started after another program's run had rewritten that file
imported the other run's bootstrap and sent none of its own required headers, and a
rewrite caught in progress left a file the child could not import at all. Each run
now writes it into a directory of its own inside the sandbox, which the run
removes when the tool returns.

### A session is stored only once a page proved the account
`9f8ae0e` - `POST /api/sessions` no longer takes a caller's word that a session is
authenticated. It fetches the URL the caller names, once with the session's material
and once without it, and stores the session only when the page tells the two apart: a
page that answers a visitor the same way, a redirect, or a page that refuses the
material is refused as proof. The form asks for that URL, and a caller that asserts its
own `verified` block now stores nothing. This is what was missing on the live
deployment: the key was set and sealing worked, but the form had no way to produce the
proof, so every save was refused.

`data/engagements/self-owned.json` adds the owner's own deployment
(`pct-nsm.vercel.app`) as an engagement, so the whole chain - proof, seal, attach to a
run, run history - can be exercised where nothing belongs to a third party.
`docs/SESSIONS.md` documents the proof, the refusals and where a session may be used.

### The program matrix: 65 programs, 2 testable, and the count reconciled
`9d3984f` - `engine/program_matrix.py` and `docs/PROGRAM-MATRIX.md` put every approved
program against one criterion: a program is testable only when a real, permitted test
target exists - an object the researcher can own and mark, through access the program
permits. **2 testable (superhuman, affirm), 5 conditional with a named blocker, 3 not
testable, 55 unknown.** The count is reconciled rather than averaged: 84 classified, 66
allowed, **65 worked** (66 minus the excluded `fetlife`); the working figure of 72 has no
derivation in the data and is retired. A policy line that only uses the word "sandbox"
in an exclusion is not a provision, and a test asserts that - counting those would have
manufactured fifteen conditional verdicts out of a word.

### Third source pattern: API authorization, 10 leads in 1517 GraphQL files
`cb520df` - `engine/api_authorization.py` finds a GraphQL method that locates an object by
global id (`GlobalID::Locator.locate` or `GitlabSchema.object_from_id`) with no
authorization call anywhere in the same method. The sensitivity check proved the marker
fires on both spellings before any real file was read. 1517 files under `app/graphql`, 10
leads, one inspected and closed (`board_list_resolver` authorizes one layer up, in
`resolve`), one worth a live look (`member_interface#merge_request_interaction`) and not
promoted. `lib/api` was not scanned: the sparse fetch failed with GitLab's own load error,
which is a stop condition, so the REST half is recorded as unexamined rather than clean.

### Why a report will not submit: seven rules, two of them unconfirmed
`f48f30b` - `engine/submission_blocker.py` diagnoses a submission refusal from symptoms,
ranking every rule that fits and naming the evidence that would confirm each. Seven rules:
the three-report trial allowance, a program's signal requirement, how signal is calculated
(**unconfirmed**), ID verification for bounty programs, a program closed to new reports,
rate limits with a daily cooldown (**the limit is documented, the cooldown is
community-reported and labelled unconfirmed**), and the second-account workaround, which
is named as the wrong move every time. It returns `insufficient` rather than a guess, and
`multiple_possible` with a warning when more than one rule fits - which is the case for
eight reports in a row with 27 open and signal 3. No key, no account, no target.

### Class selection and the duplicate check, with their limits stated
`bdeb648` - `engine/class_selection.py` builds the first two pieces of the
duplicate-prevention work. Class selection returns the classes a program's own policy
names, labelled `policy_named_class` and grounded, and drops the ones the same policy
excludes; where a policy names no classes it returns a single entry marked `estimate`
carrying the policy's saturation language as a signal rather than a fact. The duplicate
check answers `duplicate_of_our_own` from our own ledger, or `unknown_from_api` with the
eight API gaps named - **the API cannot say whether another researcher already had this
class closed on this asset**, and `docs/DUPLICATE-PREVENTION.md` says so plainly instead
of implying coverage it does not have.

### Four different things a door can be
`2cc55bc` - `docs/ENTRY.md` now separates what the register had been conflating: a door
that does not exist (no documented access at all), a door that will not open (entry
refused: cloudflare's one-account rule, ui's failing Create Account, urbancompany's 404,
omise's maintenance), a door that opens but holds nothing testable (hyatt's missing
markable object, bumble's mobile-only impact, creditkarma's missing policy sentence),
and a door that opens and answers (**superhuman** and **affirm**, both clean negatives
with stored responses and hashes). Only the fourth produces a result, and the rule is to
say which kind a door is before calling it next.

### Affirm contract ready, Bumble's access documented and its limit named
`c7e01e3` - `data/tests/affirm.json` carries the full ten-field contract for the best
door in the register: the program's own sandbox, self-signup documented field by field,
two accounts, a loan object A creates and marks with `MRK-<hex>` in the applicant's
last name, three stored pairs with hashes, and a 30-request cap at one per second. The
fake SSN range is recorded as fake by design. **One open decision: the sandbox requires
a phone number** and this pipeline does not enter phone numbers; the contract states
what will be typed on a yes and that the door closes on a no. `docs/TEST-CREDENTIAL-PROGRAMS.md`
records bumble's position - the cleanest access in the register, two provided accounts
with a fixed OTP - and why the web surface cannot carry the test its policy points at.

### The environment limit, and the programs that hand over an object with the access
`d3f8553` - `docs/CLASS-LIBRARY.md` now states the constraint that governs the whole
source-review path: stage three needs a target, this environment has none (no Docker
daemon, no privilege to install, no PHP or database server), so code leads close as
`SECURITY_IMPACT_UNPROVEN` until an instance exists. `docs/TEST-CREDENTIAL-PROGRAMS.md`
re-searches the 65 policies for a hosted test environment rather than an account, and
adds **affirm** (a documented sandbox sign-up where the last four digits of the SSN set
the credit score) and **bumble** (two staging credentials with a fixed OTP) - both
hand over objects with the access, and both are stopped only by the phone-number
constraint rather than by policy or supply.

### Second source pattern: policy rules, and a marker that learned how the codebase spells a gate
`aded7d4` - `engine/policy_review.py` finds a `rule { ... }.enable :read_*` whose rule
body references no parent ability, membership condition, `can_<something>` predicate or
`Ability.allowed?`. First run reported 47 leads across 426 policy files and the first
ten were gates written as method names (`can_read_awardable`, `own_todo &
can_read_target`), so the marker was taught `can_*` and `*_allowed` and the count fell
to 30. Those 30 are dominated by public-by-design reads (`read_user` on `~anonymous`,
`read_event` on `visible_to_user`), which the pattern cannot distinguish from mistakes -
the recorded doubt, stated before the run. **0 findings.** Four controls plus two
guards against lying, including that write abilities are out of scope for this pattern.

### Programs built to be tested: the two-account question asked of all 65 policies
`506f1fd` - `docs/TEST-CREDENTIAL-PROGRAMS.md` ranks the programs by whether their
policy provisions, sanctions or expects two separate test accounts, which is what the
isolation test needs and what the last three doors could not get. hyatt is first
because its policy writes the multiple-account case down and gives the naming
convention; airbnb next for a stated test environment; instacart for self-signup with
multiple accounts expected; creditkarma provisioned but waiting on one sentence;
wealthsimple perfect by design and unreachable until the alias delivers. uber and
starbucks say outright that they provide none, and urbancompany's shared account
cannot answer an isolation question.

### First source scan: the marker was blind, then it found one lead and closed it
`6808882` - the nested-resource check first reported zero leads over 983 GitLab
controller files. That zero was wrong: the marker knew `params[:id]` while the
codebase writes `params.permit(:id)[:id]` and `permitted_params[:id]`, and a grep found
85 occurrences the marker could not see. The marker now covers the real forms and a
sensitivity test proves it fires on each. Rescanned: 1918 actions, 1 lead,
`admin/topics/avatars_controller.rb#destroy`, which has a route
(`config/routes/instance_admin.rb:92`) and is closed by
`Admin::ApplicationController`'s admin and step-up enforcement. 0 findings. The four
door states (superhuman `BLOCKED_EMAIL_ALIAS_UNAVAILABLE`, cloudflare
`BLOCKED_PERSONAL_SESSION`, creditkarma `WAITING_FOR_POLICY_VERIFICATION`, gitlab three
stages) are recorded in `docs/RUN_HISTORY.md`.

### Source review: one pattern, four controls, and no result until a route is matched
`e7c4999` - `engine/source_review.py` finds the nested-resource authorization gap: a
global model finder such as `Issue.find(params[:id])` in a child action whose only
authorization covers the parent project. The check is proven by four controls before
any real tree is scanned - it fires on `find(params[:id])` and on
`find_by(id: params[:id])`, and stays silent on `@project.issues.find(params[:id])`
and on load-then-`authorize!`, which is the codebase's own safe idiom. It makes zero
network requests, asserted by a test. Every record is a **lead by construction**: a
static check cannot see authorization in a concern, a parent `before_action` or a
policy scope, so a hit without a route that reaches the action is not a finding and a
count of hits is not a result. `docs/CLASS-LIBRARY.md` gains the class with that
limitation written into it before the first run.

### The class library: six elements, and every class is a lead until exploitation is shown
`dc81512` - `engine/class_library.py` and `docs/CLASS-LIBRARY.md` hold six classes
(subdomain takeover, CORS misconfiguration, exposed file, open redirect, two-account
authorization failure, missing security header), each with its taxonomy mapping,
detection module, proof requirements, remediation and acceptance note. Every one has
class, detection, proof, remediation and acceptance, and every one is missing
demonstrated exploitation - so every one is recorded as a **lead**, not a finding.
Taxonomy mappings carry `mapping_verified: false` with the source they must be
checked against. The Burp capability matrix the build was meant to start from is not
in this workspace; the gap is stated in the doc rather than papered over.

### Program intelligence from the API, with the blind spots named
`c5f29fd` - `engine/program_intel.py` and `docs/PROGRAM-INTELLIGENCE.md` build a
program-intelligence layer from the HackerOne API only: what each program exposes
(pays, triage, signal requirement, remaining trial reports, credentials, scopes,
policy), what it does not (bounty table by severity, response times, resolved and
received counts, accepted and informative classes, disclosed reports), a reach
score from the exposed fields, and the class worth running per program. The gap
list is part of the output: the platform does not say what a program pays for, so
no figure here is invented. It also inventories the 64 source-code assets across 14
allowed programs, with the licence and the runs-the-target question recorded as
unavailable.

### Four doors run, none opened, and each stopped before its first request
`945ce1a` - omise is still under maintenance, superhuman's verification mail never
arrived in either inbox, ui's signup is guarded by reCAPTCHA, and urbancompany has no
web login (its /login answers a 404 and its published account is an app surface).
Cloudflare stayed stopped on his session. No live request was made against any
target, so there is no three-answer table and no claim word for any of them.

### Two of the three blockers stand, and the reasons are recorded
`4240ff3` - there is no action in the browser layer that creates a clean profile,
and none of the four fixed configs can be confirmed free of his sessions, so
`cloudflare`, `ui` and `urbancompany` were not run rather than run on his identity.
`/v1/hackers/me` exposes no alias or forwarding field, so the `@wearehackerone.com`
delivery question cannot be answered from the API; the magic link had not arrived
in either inbox. `omise` stays under maintenance for the next pass.

### Execution started: omise closed by the provider, cloudflare by identity, superhuman awaiting mail
`fbba27b` - controls passed first (11 tests). `omise`'s signup answers "Under
maintenance"; `cloudflare`'s only authorised profile is signed in to his Cloudflare
account, so no research-identity account can be created without operating his
session; `superhuman`'s magic link was requested for the research address and had
not arrived; `ui` and `urbancompany` were not reached. No live request was made and
nothing was worked around.

### The batch approved, five contracts AUTHORIZED, one waiting on the user
`15b13d1` - the user approved the batch in the ranked order. `omise`, `cloudflare`,
`superhuman`, `ui` and `urbancompany` were advanced POLICY_VERIFIED ->
OWNER_APPROVAL -> AUTHORIZED through the governance code with the approval cited;
`creditkarma` keeps its approval and stays POLICY_VERIFIED until the credential
claim, which is the user's to make.

### Two new gates, an invalidation rule, and five more contracts
`2800460` - `engine/test_governance.py` carries POLICY_VERIFIED and OWNER_APPROVAL
between the contract and AUTHORIZED, so a passing policy check is not permission to
run: approving the plan is not authorisation to execute new tests. A stored
fingerprint of the policy text, the account set and the scope is compared before
each run, and any change drops the test back to POLICY_VERIFIED at best. Five more
ten-field contracts are written - omise, urbancompany, cloudflare, superhuman, ui -
and none is AUTHORIZED; Credit Karma sits at POLICY_VERIFIED with the owner's
recorded decision.

### Credit Karma: the permission is one inference away, so it does not start
`488d3ff` - the policy was read for one question and the answer is recorded in
`data/tests/creditkarma.json`. The class is explicit ("Horizontal privilege
escalation", named as a focus and a Critical finding) and the means are explicit
(two sets of credentials, accounts you own, full consumer feature set), but no
sentence says the two provided accounts may be pointed at each other. That
inference belongs to the user, so the contract stays at `TEST_CONTRACT_READY` and
nothing runs. A second blocker: the accounts are unclaimed, and claiming them is a
web action on a profile whose HackerOne session state is unknown.

### The three transition conditions, and the first written test contract
`a4f77b6` - `engine/test_governance.py` now checks at the edge what the lifecycle
claims: REGISTERED to AUTHORIZED only with a complete ten-field contract, TESTED to
VALIDATED only with evidence and both controls passed, ACCEPTED only after
reproducibility and scope are verified. A fixed false positive is counted as a
`detection_improvement`, never as an accepted finding. `data/tests/creditkarma.json`
is the first test contract written under the model: complete, and deliberately not
AUTHORIZED, so nothing runs until it has been read.

### A door is not an authorisation: the test contract and the eight-state lifecycle
`33c2998` - `engine/test_governance.py` requires ten fields before a test starts -
program, authorization source, access method, objective, positive control, negative
control, expected evidence, interpretation, stop condition, acceptance criteria -
and refuses to run while any is empty. The lifecycle runs REGISTERED through
VALIDATED to ACCEPTED, REJECTED or INCONCLUSIVE, with INCONCLUSIVE kept apart from
REJECTED so absence of evidence cannot be counted as a rejection. Every finding
keeps its evidence chain: program and scope, policy version, account identity with
no secrets, test time, redacted request and response, control results and the
decision reason. Counters over tonight's five tests: 0 accepted, 0 rejected, 0
inconclusive, 5 open, rate n/a.

### The Evidence-First Finding Contract and the acceptance pipeline, in code
`ac93c7c` - `engine/evidence_contract.py` refuses a finding unless it carries
evidence with a hash, a control that fired, context, a stored and hashed input, a
confidence derived from the control, scope with authorization for external targets,
and provenance - and it names the field that refused it. A self-claimed confidence
is ignored; tentative is not a finding. `engine/acceptance.py` holds candidate,
validated and accepted with a condition per transition and nothing promoted by
hand, and computes Acceptance Rate = accepted / validated with false positives and
undecided counted separately. Run over last night's records: 9 records, 7 false
positives, 2 undecided, 0 validated, rate n/a.

### The door register: 18 doors, 8 walls, 47 silent
`5a62695` - every allowed program's policy was read from the API and the register
in `docs/ENTRY.md` now says which programs are doors rather than walls. 18 name a
researcher test account (9 say how to create one, 9 only permit it), 8 have a gate
at signup with the gate named (twilio, doordash, rabbit, hubspot, fronthq,
basecamp, gitlab, clear), and 47 say nothing. It also corrects an earlier miscount:
a message said 13 and listed 18; the scan says 18, and `lyst` is the name the first
pattern missed.

### The anti-patterns, as rules the code enforces
`75f5566` - `docs/ANTI-PATTERNS.md` records the cases that produced the rules: the
`/.env` marker any `=` satisfied, the `/.svn` marker page markup satisfied, `x.com`
varying on its own, the reflected origin with nothing behind it, and Hudson Rock's
Cavalier reporting 24,037 "compromised records" for `moe.gov.eg` with zero verified
vulnerabilities. `engine/anti_patterns.py` enforces what documentation cannot: a
target is admitted only from structured scope with automation permitted, an
external dataset can only produce a lead, a record with no impact is informational
and one with no control is a signal, counters count proven items and never matches,
and evidence older than the limit drops a finding back to a lead. It also records
the operational rule: no credential from a leaked or infostealer dataset is ever
touched, tested, stored or used, whatever the scope says.

### The two candidates are closed by registration, not by testing
`e331b62` - `docs/ENTRY.md` records why neither live thread can be tested
authenticated. `tequila.kiwi.com` is Kiwi.com's affiliate portal with a magic-link
login that rejected the research identity the program's policy names, and accounts
there are provisioned for affiliates. `one.airbnb.com` redirects to Google SSO
restricted to the `airbnb.com` workspace, a staff application. Both are
`BLOCKED_BY_REGISTRATION`; the CORS configurations stay recorded as candidates and
are not findings.

### Browser identity for testing, written down
`86479d5` - `docs/TESTING-BROWSER-PROFILE.md` records the rule that testing never
runs as the user's personal identity: before any browser run, ask guidance for
`accounts.google.com` and use only a profile it reports as not signed in. It
carries today's state (his Google session removed from the browser, a separate
profile verified clean on three surfaces) and the hard stops: no account creation,
no signing in to his Google, no working around a prompt, and stop and ask if a
profile is ever reported signed in again.

### Paused on the user's decision
`c019e3b` - the autonomous loop is stopped at the user's instruction and the work
is kept as it stands: 667-host takeover pass with 0 candidates, 2,001 response
records with 0 findings and 2 candidates recorded as candidates, the unproven
classification, the open-redirect passes, and the stopped-program register. New
rules recorded in `docs/ENTRY.md`: no new accounts, no phone, identity document,
SSN or invented company name, `BLOCKED_BY_REGISTRATION` for any program whose test
account would need personal data, `fetlife` out of the list entirely, and no
browser profile until a separate test identity exists. Resume only on his word,
with request caps and a stated rate.

### Open redirect widened to the scoped paths
`f60776a` - the 25 in-scope assets that are URLs with a path were each asked once
per parameter: 19 clean, 6 unproven (service endpoints that do not answer), no
finding. A redirect parameter lives on a path, so the roots were the wrong place
to look.

### Open redirect is a check, and it only reads the header
`d7c951d` - `engine/redirects.py` asks a host to send a link to a host we control
the string of, once per common destination parameter, and reads the status and the
`Location` header without following it. Parsed hosts are compared, so a domain
that merely contains the probe string is not a match. Eight tests prove it against
a redirect that fires and a redirect that stays home. First run over the 30
redirect-shaped hosts in the corpus: 25 clean, 5 unproven, no finding.

### The unproven hosts are explained: 81 dead names, 35 with no HTTPS service
`7f36ae8` - every hostname behind the 325 unproven records was classified by DNS.
81 do not resolve at all and are stale scope entries rather than open questions;
35 resolve but serve nothing on 443; 16 of those were read over plain HTTP and 12
of them do not answer there either, with 4 checked and clean. No finding.

### The response-check pass covers all 667 in-scope hosts
`784c4aa` - 2,001 records over the whole corpus: 543 CORS clean, 569 exposed-file
clean, 553 header records, 9 CORS informational, 2 candidates, no finding. The
candidates are `tequila.kiwi.com` and `one.airbnb.com`, both reflecting any origin
with credentials while serving a body that is the same without one. 325 records
are unproven because the host's root does not answer at all, which is recorded
rather than counted as clean.

### Credentials plus a reflected origin is a candidate until an authenticated path says otherwise
`40db1a5` - the CORS check now compares the body with and without an `Origin`
header before calling a reflected-origin-with-credentials a finding. `https://
tequila.kiwi.com/` reflects any origin with credentials and serves the same public
page either way, so it is recorded as a `candidate`: the configuration is there,
nothing private is readable at that URL, and the authenticated path is what would
settle it. That needs an account on the program, which is the user's decision.
Coverage reaches 468 hosts with no finding.

### Two more false positives, both from a marker a page could satisfy
`0863944` - the exposure check now refuses any body that looks like markup before
a marker counts, and `/.git/HEAD` needs a real git ref line; `community.ui.com`
had matched `svn` in its own HTML. The CORS check now makes two requests with no
`Origin` at all, so a page that varies on its own (`x.com`) cannot produce a
finding from that difference. Both URLs re-read: clean and informational. Coverage
reaches 421 hosts with no finding.

### A reflected origin now has to survive a second question
`0a135b1` - the CORS check reads the same URL again with no `Origin` header. If
the body is identical the record is `informational` with both hashes kept, because
a public page reflecting any origin exposes nothing; if the body changes it is a
finding. `https://t.co/` was the case that made the rule: it reflects any origin
and serves the same public page either way. The pass also walks the corpus
round-robin by program, so a partial pass is not one company's estate: 382 hosts
across 50 programs, no finding.

### The `/.env` marker was too weak, four live false positives, and it is fixed
`93b7472` - the exposure check counted any body containing an `=` as a dotenv
file, so four single-page apps (`app.geneva-staging.com`, and `ads.`, `business.`
and `store.snapchat.com`) came back as exposed when they were serving their app
shell. The marker is now a line that starts `KEY=` with no markup in the body, the
four URLs were re-read and are clean, and two tests hold the case in both
directions. The check also stops after the first refused connection, which takes
the pass from about 7.7s a host to about 2.9s.

### First live CORS, exposure and header pass: 34 hosts, no finding
`4800918` - `docs/RUN_HISTORY.md` records the first run of the three response
checks over 34 in-scope hostnames: no exposed path, no reflected origin, and 18
hosts whose root does not answer at all, recorded as unproven rather than clean.
The run also records the pacing - about 7.7 seconds a host - so the remaining 633
hosts are planned as a scheduled pass rather than squeezed into one.

### CORS, exposure and header checks exist, each with the response that proves it
`bd07cbc` - `engine/exposure.py` adds the three no-account checks that only read a
response. A CORS check fires when the response reflects the caller's `Origin`,
with credentials or without, and says in the record that what an attacker could
read is inferred, not exercised. An exposure check fires only when a path like
`/.git/HEAD` answers 200 *and* the body carries that file's marker, so a soft 404
cannot produce a finding. A header check reports which of six security headers are
absent and claims nothing more, because absence alone is not a vulnerability.
Twelve tests hand each check a response built to contain the flaw.

### Every allowed program's scope is read, and the throttle turns out to be a burst limit
`2826951` - the 19 programs that throttled were re-read one at a time with an
eight-second gap; 18 answered first time and `fetlife` stays parked. Scope now
covers 65 of 66 allowed programs and 667 in-scope hostnames. The 27 new hostnames
produced no candidate: 15 with no CNAME, 5 clean, 7 pointing at first-party vendor
names the check still does not classify.

### The takeover vendor table is grounded in a public reference
`3b5e94a` - `engine/takeover.py` now classifies Azure Front Door (`azurefd.net`)
as infrastructure and GitLab Pages (`gitlab.io`) as not vulnerable, both checked
against EdOverflow/can-i-take-over-xyz rather than recalled. Webflow is left
unclassified on purpose: the reference calls it an edge case and its fingerprint
matches ordinary 404 pages, so it would fire on everything. `siteforce.com`,
`wpenginepowered.com` and the first-party names stay unproven.

### The takeover pass now covers the real host list
`241198d` - `docs/RUN_HISTORY.md` records the run over every in-scope hostname
instead of three samples per program: 640 hosts across 45 programs, 362 with no
CNAME, 228 clean with a reason, 50 pointing at vendor names the classifier does
not know, and no candidate. Scope was read live from the API, and the 19 programs
that throttled were left for a later pass rather than retried through the limit.

### A CDN in the CNAME is clean with a reason, not "unproven"
`dd21985` - the takeover check now tells a claimable service from the
infrastructure that owns a name. A CNAME into Akamai, Cloudflare, Fastly, an AWS
load balancer, Imperva, StackPath, Azure CDN or Google infrastructure, or a CNAME
that stays inside the host's own domain, reads `clean` with the reason recorded
instead of `unproven`. Google-hosted names (`ghs.googlehosted.com`) stay in the
claimable list and are report-only, since claiming one would mean creating a site.
Re-run over the same 117 hosts: 71 with no CNAME, 34 clean with a reason, 12
unproven, still no candidate.

### The first live takeover run is written down
`be05219` - `docs/RUN_HISTORY.md` records the first live run of the host-level
takeover check: 117 hosts across the 66 allowed programs, 72 with no CNAME to
judge, 40 pointing at infrastructure the classifier does not yet know, 5 clean,
and no candidate. The same commit puts the check in the pipeline index. The run
claimed nothing, registered nothing and created nothing.

### Subdomain takeover is checked on the hosts the scope API gives us, and says only what it observed
`ba42fa1` - `engine/takeover.py` resolves each in-scope hostname's CNAME through
`dns.resolver.resolve`, checks whether that target still has an address, and reads
the host's page for a provider's missing-site text. A host is a `candidate` only
when a known claimable service is behind a dangling target, and every record keeps
the DNS answer, the HTTP status and the fingerprint that produced it. The claim
word is `observed` for those answers; that the name can be claimed is explicitly
not claimed, because claiming it would register a service against someone else's
infrastructure. A CNAME to a service the check does not know is `unproven`, and a
host with no CNAME is `no_cname` - not a pass. Eight tests stub the resolver and
the page read, so the check is shown to fire on a control built to be found before
it goes near a live host.

### A finding now carries the word its evidence earns
`a49f705` - every finding gets a verification record: a claim stated as
`observed`, `inferred` or `unproven`, evidence items that each carry a location
and a sha256, an explicit proven/unproven split, and the acceptance test that
would settle what is still open. An `observed` claim with no evidence is refused.
Captures are kept twice: the raw copy stays private and is hashed, the redacted
copy is the one that can leave, and the record cites the raw hash so a masked
artefact stays verifiable. No divergence means no video, and a policy that says
nothing about recordings gets the steps and an offer, not an attachment.

### The two-account authorization check and the marked-data check are classes the pipeline runs
`adc91ef` - `engine/authorization.py` asks one object three times (owner, second
account, anonymous) and calls a divergence only when a 200 carries the owner's
bytes or the marker; an unverified session is refused before anything is sent,
and an owner request that does not show the object leaves the other two answers
`unproven`. `engine/marked_data.py` places a recognisable `arsenal-<hex>` marker
in an account we control and sweeps for it where it should not appear, refusing
when the placement was not proven and refusing a credential-shaped marker. Both
are planned and run through `pipeline.plan(classes=...)` and
`pipeline.run(class_runs=...)`, counted against the same request cap as a tool.

### A tool that names POST in a method list is no longer read as detection-only
`62495fd` - the fuzzer's shape (`methods = ['GET', 'POST', ...]`, then
`requests.request(method, ...)`) never matched the write-call pattern, so a
detection-only run could have sent POST, PUT and DELETE to a production host. A
quoted write-method literal anywhere in a tool's source now marks it as writing,
and the plan refuses it and says which signal it saw. Twenty-five catalogue tools
are refused on that basis; the read-only checks are unaffected.

### Rabbit's policy is a profile, and its constraints are read by the code
`0fdf6ee` - `data/engagements/rabbit.json` with the policy snapshot in
`data/policies/rabbit.md`, verified from rabbitmart.com/security. The identifier
header `X-Bug-Bounty: nsmso` and the 5-requests-per-second cap are enforced by
the gate and the rate the runner pays; the other seven constraints (no heavy
scanners, stop at proof, personal data, marked-data scope, no real orders, no
gained value, one issue per report) are recorded as hard limits with the sentence
each rests on.

## 2026-12-19

### A session is stored only once a request proved it is authenticated
`9f039e3`, `a30b7cc` - a stored session now carries a verification record
(`authenticated`, `url`, `status`, optional marker). A session without one is
refused at use, and the browser lease cannot be released before the session is
sealed (`885fe20`), because a released lease takes the sign-in with it.

### Two accounts from one mailbox, by plus-addressing
`75d82de` - the method the authorization class runs on, written down as a method
rather than a trick: read the program's account line first, plus-address the
second account, sign it in from a browser that saves nothing, and prove each
identity from a page only that account can see. The agoda check that produced it
is recorded with its three answers (200 owner, 404 second account, 401
anonymous) and its identifier header.

### Programs where the run stopped are recorded, not hidden
`ed8a18a`, `22b778f` - twilio is recorded as created, email-verified and unusable
without phone verification; hubspot as a policy reading with nothing created;
doordash as phone-walled. The phone-walled list carries its rule: a program goes
on it when signup cannot complete with email alone, and none starts until the
user decides once.

### CORS is asked with a proof pair and a control that echoes
`e70b3d0`, `3e2fcce`, `159477d` - the CORS probe fires on a control that reflects
the origin, and the job names the tool that runs it.

### SSRF and the pipeline index
`73d1a98`, `d394bbf`, `d7d8318`, `7d23d12` - the SSRF probe with a proof pair,
registered in the catalogue, and `docs/PIPELINE.md` as the index of the three
stages.

### The surface decides which host a run starts on
`50af853`, `1dc5845`, `596d231`, `07d8318` - in-scope hosts are ranked by their
job, archives are asked before homepages, a multi-host surface becomes one run
per host, and host roles match on whole labels so `capital.com` is not read as an
API host.

### Every tool that sends HTTP says how many requests it sent
`387001c`, `44a9917`, `8c0b260` - fifteen tools got request counts, the pipeline
caps a run and says what it counted, and a tool that cannot say what it cost does
not run in a capped plan.

### The plan is visible before anything runs
`9dd4443` - limits, gate and checks are on the page while nothing has been sent.

### A HackerOne report is composed, shown, then sent only when told
`3ff79e7`, `360b182`, `1b8cab1` - compose and dry-run, one send with the exact
title as confirmation, no retry; a refusal says what HackerOne said, and a
researcher token has no separate identifier.

### Validation is the spine
`4b4a3ac`, `20aaf43`, `e6ae417`, `5529dd0`, `d45010e` - proof pairs, controls for
open redirect, SQL error, GraphQL and IDOR, a methods control that advertises and
accepts every method, and the OAuth check firing after the crash that hid it.

### Program profiles carry quotes, not summaries
`76370a3`, `157b9ad` - robinhood, wolt and twilio profiles with the sentence each
claim rests on, and Intigriti as a second program source.

### The default Google account is a revoked grant
`d165f53` - recorded in the run history so a mail or calendar call that omits the
account id does not read as missing mail.

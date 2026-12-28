# API

Every JSON response uses one envelope, so a client parses the same keys for a
success, a refusal and a crash.

```json
{
  "api_version": "1",
  "scan_id": "scan_9f2c1d7a4b8e4f0d9c3a5b7e1f2d4c6a",
  "started_at": "2026-12-15T18:49:38.412Z",
  "finished_at": "2026-12-15T18:49:39.007Z",
  "duration_ms": 595,
  "tool_id": "crtsh",
  "tool_version": "1.0.0",
  "status": "ok",
  "authorization": {
    "program": "example-program",
    "program_name": "Example Program",
    "scope_entry": "*.example.com",
    "scope_entry_type": "wildcard",
    "verification": "verified_hackerone",
    "verified_against": "api.hackerone.com",
    "source": "hackerone_api",
    "scope_stored_at": "2026-12-15T12:00:00.000Z",
    "attested_by": null,
    "rule_attestation": null
  },
  "error": null,
  "result": { "stdout": "{\"subdomains\": [...]}", "exit_code": 0, "parsed": {...} },
  "meta": { "api_version": "1" }
}
```

- `status` is one of `ok`, `error`, `denied`, `timeout`.
- `scan_id`, `started_at` and `finished_at` are on every response, refusals
  included, so a refusal can be quoted and traced.
- `tool_id` and `tool_version` are `null` on routes that run no tool.
- `authorization` names the program, the scope entry the scan ran under, and
  how that entry was checked: `verified_hackerone` against the scope HackerOne
  returned for this request, `verified` against a committed scope file, or
  `attested` for the caller's own declaration. It is `null` when the request
  named no target. `rule_attestation` is separate: it is set when the program's
  rule posture was a last-known permission the caller opted into, and carries the
  sentence the caller accepted. Scope verification and rule attestation are
  different facts and are recorded separately.
- Timestamps are UTC, millisecond precision, trailing `Z`.

## One language for machine fields

Keys, status values, error codes and enum values are English. Arabic stays in
human-facing text (tool descriptions, review bodies, a tool's own stdout).

Severity is a closed enum, lowercase: `unknown`, `info`, `low`, `medium`,
`high`, `critical`. The API rewrites any severity field on the way out, so a
tool that printed `"level": "🔴 خطير"` comes back as `"level": "critical"` and a
`"severity": "High"` from the CVE database comes back as `"high"`. Fields
normalised: `severity`, `level`, `risk`, `risk_level`, `risk_rating`,
`threat_level`, `criticality`, `max_severity`.

## Authentication

Every route that can start a tool needs a per-caller key:

```
X-Arsenal-Key: <key>
Authorization: Bearer <key>      (either header works)
```

Keys are issued with `python scripts/add_key.py --label <name>`, which stores
only the sha256 hash in `config/api_keys.json`. An unknown or revoked key gets
`401`. A key file with no active key gets `503 not_configured` and nothing
runs: a misconfigured deploy is closed, not open.

## Error codes

| code | HTTP | meaning |
| --- | --- | --- |
| `invalid_request` | 400 | bad body, bad argument, missing `program` |
| `invalid_target` | 400 | the target is not a hostname or IP |
| `unauthorized` | 401 | missing or wrong key |
| `scope_denied` | 403 | target not in the stored scope, or not in the declared entry |
| `tool_not_found` | 404 | no such tool or endpoint |
| `tool_file_missing` | 404 | the registry points at a missing script |
| `rate_limited` | 429 | the per-minute ceiling is reached; `Retry-After` is set |
| `quota_exhausted` | 429 | the day's costly operations are spent; `Retry-After` is the UTC reset |
| `concurrency_limited` | 429 | this key already has its ceiling of costly operations running |
| `dependency_missing` | 500 | a Python package is absent; the name is in `detail.package` |
| `package_too_large` | 413 | the package is over this deployment's cap; `detail.cap_bytes`, `detail.body_ceiling_bytes` and `detail.cap_env` say which number to raise |
| `upload_deadline_exceeded` | 408 | the upload did not finish inside `ARSENAL_UPLOAD_DEADLINE_SECONDS`; `detail.bytes_received` says how far it got |
| `tool_failed` | 502 | the tool exited non-zero |
| `tool_timeout` | 504 | the tool exceeded `ARSENAL_TOOL_TIMEOUT` |
| `not_configured` | 503 | no active key in `config/api_keys.json` |
| `internal_error` | 500 | unexpected server fault |

A refusal never repeats the key and never lists the stored scope.

## Routes

Every route the app registers, with the gate in front of it. The table is
generated from `app.py` by `scripts/api_routes.py`: `key` is a per-caller Arsenal
key, `open` is no key with the shared per-address limit, `form` is a public form
that writes a record and nothing else, `admin` is the admin secret, and `none` is
a page that runs nothing. "Spends quota" marks the routes the costly-operation
counter charges. A route added without regenerating this block fails
`tests/test_api_routes_documented.py`.

<!-- routes:begin -->

| route | gate | spends quota |
| --- | --- | --- |
| `GET /` | none |  |
| `GET /refusals` | none |  |
| `GET /sample` | none |  |
| `GET /workbench` | none |  |
| `GET /settings` | none |  |
| `GET /tool/<tool_id>` | none |  |
| `GET /download/<tool_id>` | key | no |
| `GET /api/engagements` | key | no |
| `GET /api/engagements/<program>` | key | no |
| `GET /api/skills` | open |  |
| `POST /api/run_tool/<tool_id>` | key | yes |
| `POST /api/step/reading` | key | no |
| `POST /api/step/record` | key | no |
| `POST /api/step/approve` | key | no |
| `GET /api/steps/doors` | key | no |
| `GET /api/steps` | key | no |
| `GET /api/steps/export` | key | no |
| `POST /api/tool_suggestions` | key | no |
| `POST /api/workflow/recon` | key | yes |
| `POST /api/recon` | key | yes |
| `POST /api/smart_scan` | key | yes |
| `POST /api/simulate/<tool_id>` | key | yes |
| `POST /api/chat/<tool_id>` | open |  |
| `GET /api/whoami` | key | no |
| `GET /api/hackerone/programs` | key | no |
| `GET /api/hackerone/programs/<handle>/scope` | key | no |
| `POST /api/hackerone/check` | key | no |
| `GET /api/intigriti/programs` | key | no |
| `GET /api/intigriti/programs/<program_id>` | key | no |
| `GET /api/intigriti/activities` | key | no |
| `POST /api/intigriti/submission` | key | no |
| `POST /api/intigriti/attestation` | key | no |
| `GET /api/intigriti/attestation` | key | no |
| `GET /api/intigriti/check` | key | no |
| `GET /api/bugcrowd/engagements` | key | no |
| `GET /api/bugcrowd/engagements/<engagement_id>` | key | no |
| `GET /api/bugcrowd/submissions` | key | no |
| `GET /api/bugcrowd/submissions/<submission_id>` | key | no |
| `GET /api/bugcrowd/vrt` | open |  |
| `POST /api/cve/map` | open |  |
| `POST /api/analyze_chains` | open |  |
| `GET / POST / DELETE /api/sessions` | key | no |
| `DELETE /api/sessions/<path:label>` | key | no |
| `POST /api/artefacts` | key | no |
| `POST /api/artefacts/<artefact_id>/identity` | key | no |
| `POST /api/artefacts/<artefact_id>/bind` | key | no |
| `POST /api/artefacts/<artefact_id>/fetch` | key | no |
| `GET /api/artefacts/<artefact_id>/content` | open |  |
| `POST /api/validate/findings` | key | yes |
| `POST /api/validate/run/<run_id>` | key | yes |
| `GET /api/history` | key | no |
| `GET /api/history/target` | key | no |
| `GET /api/history/run/<run_id>` | key | no |
| `GET /api/history/run/<run_id>/export` | key | no |
| `GET /api/health` | open |  |
| `GET /api/tools` | open |  |
| `GET /api/counts` | open |  |
| `GET /request-access` | none |  |
| `POST /api/access/request` | form |  |
| `GET /pilot` | none |  |
| `GET /pilot/<audience>` | none |  |
| `POST /pilot` | form |  |
| `POST /pilot/<audience>` | form |  |
| `GET /api/admin/pilot` | admin |  |
| `GET /api/admin/pilot/<case_id>/answer` | admin |  |
| `GET /api/admin/pilot/telegram-chat-id` | admin |  |
| `POST /api/admin/pilot/<case_id>/notify` | admin |  |
| `POST /api/admin/pilot/<case_id>/claim` | admin |  |
| `DELETE /api/admin/pilot/<case_id>` | admin |  |
| `GET /admin` | none |  |
| `POST /api/admin/artefacts/claim` | admin |  |
| `GET /api/admin/session` | admin |  |
| `GET /api/admin/requests` | admin |  |
| `GET /api/admin/callers` | admin |  |
| `POST /api/admin/requests/<request_id>/approve` | admin |  |
| `POST /api/admin/requests/<request_id>/reject` | admin |  |
| `GET /api/admin/access-notification` | admin |  |
| `POST /api/admin/access-notification/save` | admin |  |
| `POST /api/admin/requests/<request_id>/notify` | admin |  |
| `GET /api/admin/invitations` | admin |  |
| `POST /api/admin/invitations/send` | admin |  |
| `POST /api/admin/invitations/<invitation_id>/resend` | admin |  |
| `POST /api/admin/invitations/<invitation_id>/revoke` | admin |  |
| `GET /invite/<token>` | none |  |
| `POST /invite/<token>` | open |  |
| `GET /unsubscribe/<token>` | none |  |
| `POST /unsubscribe/<token>` | open |  |
| `POST /api/admin/callers/<caller_id>/plan` | admin |  |
| `POST /api/admin/callers/<caller_id>/limits` | admin |  |
| `POST /api/admin/callers/<caller_id>/limits/clear` | admin |  |
| `GET /api/admin/events` | admin |  |
| `POST /api/admin/limits/migrate` | admin |  |
| `POST /api/admin/callers/<caller_id>/reissue` | admin |  |
| `POST /api/admin/callers/<caller_id>/suspend` | admin |  |
| `DELETE /api/admin/requests/<request_id>` | admin |  |
| `DELETE /api/admin/callers/<caller_id>` | admin |  |
| `GET /api/admin/deletions` | admin |  |
| `GET /api/admin/ops` | admin |  |
| `POST /api/admin/ops/assign` | admin |  |
| `POST /api/admin/ops/set` | admin |  |
| `GET /api/admin/history` | admin |  |
| `GET /api/admin/history/run/<run_id>` | admin |  |
| `POST /api/admin/history/claim` | admin |  |
| `GET /api/admin/usage` | admin |  |
| `POST /api/admin/callers/<caller_id>/reactivate` | admin |  |

105 routes, generated from `app.py` by `scripts/api_routes.py`. A route added without
running `python scripts/api_routes.py --write` fails `tests/test_api_routes_documented.py`.

<!-- routes:end -->

## Running a tool

```bash
curl -sS -X POST https://pct-nsm.vercel.app/api/run_tool/crtsh \
  -H "X-Arsenal-Key: $ARSENAL_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"program": "example-program",
       "scope_entry": "*.example.com",
       "args": ["api.example.com"]}'
```

`args` is a list of strings (a single string is split on whitespace). Any
argument that names a network target is checked under `program` before the tool
starts; a path argument must resolve inside the tool sandbox. Arguments are
never passed through a shell.

Optional `hackerone_handle` (a HackerOne username) makes every outbound HTTP
request the tool makes carry `HackerOne: <handle>`, which programs ask for so
your traffic is identifiable as testing. It falls back to the deployment's
`ARSENAL_HACKERONE_HANDLE`, and the response echoes the value in use as
`hackerone_handle` (`null` when none is set). With no handle, no header is sent
and the run is outside that program's stated rules. The tool page shows a
review, not the source, and `/download/<id>` needs the key like any other tool
route.

`program` is required as soon as the arguments name a target. `scope_entry` is
the in-scope entry you are scanning under. It is required only on the attested
path. See Engagements below.

### A package as the input

A tool that reads a file takes the file in the request body instead of a target
argument. The request is multipart, the package is the field `file`, and the
argument that names the file is the placeholder `@package`:

```bash
curl -sS -X POST https://pct-nsm.vercel.app/api/run_tool/apk_surface \
  -H "X-Arsenal-Key: $ARSENAL_KEY" \
  -F 'program=example-program' \
  -F 'args=["--apk","@package","--json"]' \
  -F 'file=@app-release.apk'
```

The route writes the package into the run's own sandbox a chunk at a time and
replaces `@package` with that path, so the tool is given a path inside the
sandbox and never one the caller chose. The type is read from the first bytes,
not from the filename. The result carries `package.sha256`, `package.size` and
`package.filename`, and the kept run record carries the same hash, because a
static report is only about the bytes it read.

Three deployment values bound it, and each refusal names the number that decided:

| variable | default | what it is |
| --- | --- | --- |
| `ARSENAL_PACKAGE_MAX_BYTES` | 134217728 (128 MiB) | the largest package this deployment accepts |
| `ARSENAL_PACKAGE_BODY_BYTES` | 4,400,000 on Vercel, else the cap plus 64 KiB | the largest request body the host delivers; the cap is kept under it |
| `ARSENAL_UPLOAD_DEADLINE_SECONDS` | 300 | how long one upload may take before it is refused as unfinished |

A package over the cap is refused with `package_too_large` while it is being
read, and nothing is left in the sandbox. A cap configured above the host's body
ceiling is clamped down to it, and the refusal carries both numbers so the clamp
is visible rather than silent. An upload that does not finish inside the deadline
is refused with `upload_deadline_exceeded`, which is not the same refusal: the
same package over a faster link arrives.

The report a tool prints is capped too, at `ARSENAL_TOOL_OUTPUT_BYTES` (default
33554432, 32 MiB). The default fits the report a real package produces - a 118 MB
Android build prints about 13 MB of JSON - because a report cut at the cap is
refused by the verdict rather than read as a partial result.

### HackerOne API credentials

Send the two headers below and the server pulls the program's scope from
`api.hackerone.com` during the request and checks the target against it:

```bash
curl -sS -X POST https://pct-nsm.vercel.app/api/run_tool/crtsh \
  -H "X-Arsenal-Key: $ARSENAL_KEY" \
  -H "X-HackerOne-Username: $HACKERONE_API_USERNAME" \
  -H "X-HackerOne-Token: $HACKERONE_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"program": "example-program", "args": ["api.example.com"]}'
```

The credentials are used for that lookup only. They are not stored, not logged,
not put in the run record and never appear in a response body or an error
message. Results are cached in memory for `ARSENAL_HACKERONE_CACHE_SECONDS`
(default 300), keyed by account and program.

Send both headers or neither: one alone is `400`
`hackerone_credentials_incomplete`. Credentials HackerOne rejects are `502`
`upstream_unavailable` with reason `hackerone_credentials_rejected`; an
unreachable API, or a program the account is not a member of, is `502` with
reason `hackerone_unavailable`. HackerOne's API only returns scopes for programs
the account has joined.

### Checking a credential without running a scan

Two cheap routes exist so the panel can prove a credential at save time instead
of letting a bad one look fine until a scan:

`GET /api/whoami` takes the caller key like any tool route and returns
`{"key_label": "<label>", "active": true}`. A key that is unknown or revoked
never reaches it: the gate answers `401` first.

`POST /api/hackerone/check` takes the caller key plus
`X-HackerOne-Username` and `X-HackerOne-Token`, and asks HackerOne's
`GET /v1/hackers/me` who those credentials belong to:

- `200` with `result.ok` true and `result.username`: the token is real, and this
  is the account it belongs to
- `200` with `result.ok` false and `result.reason` `credentials_rejected`:
  HackerOne refused the token
- `502` `upstream_unavailable`: the check could not run. This is not a verdict
  on the credential, and the panel shows it as "could not check"

The token is never stored, logged or echoed. Only the username HackerOne returns
appears in the response.

### Running inside a selected program

Add `"scope_mode": "program"` and `"program": "<handle>"` to a tool, workflow or
smart-scan request, which is what the panel does when a program is selected. The
server then takes the strict path:

- the program's scope is fetched from HackerOne for that request, including the
  program's own scope exclusions
- a target that matches no in-scope asset is refused with `403` and a message
  naming the target, the program and how many in-scope assets were checked
- a target the program lists as out of scope is refused with the asset that
  excludes it named
- if the scope cannot be fetched, the request is refused with `502`. There is no
  fallback to a committed scope file or to an attestation: a selected program
  means that program's fetched scope or nothing
- no credentials at all is refused with `400` and reason
  `program_scope_required`

The response's `authorization` then carries `scope_mode: "program"` and an
`asset` object with `identifier`, `type`, `eligible_for_bounty`,
`eligible_for_submission` and `max_severity`, and the run record carries the
same. Every result is attributable to a program and the asset it matched.

Without `scope_mode`, the paths below are unchanged.

## Engagements: verified_hackerone, verified_intigriti, verified or attested

A scan names a program and, optionally, the in-scope entry it runs under. Four
paths, and the response always says which one it took, on which platform.

**Which platform.** `program_source` is `hackerone` or `intigriti` and it names
the platform the program lives on. Every route that checks a scope reads it:
`/api/run_tool`, `/api/tool_suggestions`, `/api/workflow/recon`, `/api/recon`,
`/api/smart_scan` and the two validate routes. A named source is answered by
that platform or not at all: an Intigriti selection is never satisfied by a
stored HackerOne engagement, and never falls back to a HackerOne lookup. When
the request carries an Intigriti token and names no source, it is refused with
`400` `program_source_required` rather than guessed, because the same handle can
live on both platforms. With no Intigriti token in the request, an unnamed
source is HackerOne: nothing else could verify it.

**verified_hackerone.** The request named `hackerone`, carried HackerOne API
credentials and the target matched the scope HackerOne returned for that program
during the request. `verified_against` is `api.hackerone.com`. This path wins
when credentials are sent, even if a scope file is also committed.

**verified_intigriti.** The request named `intigriti`, carried an Intigriti
personal access token and the target matched the program's domains as Intigriti
returned them during the request. `verified_against` is `api.intigriti.com` and
`source` is `intigriti_api`. The program's rules of engagement decide the gate:
a stated rate, a required header and a zero rate are read as fields, so friendly
prose cannot overrule them. A refused token comes back as `502`
`intigriti_credentials_rejected`, naming Intigriti.

**verified.** If `data/engagements/<handle>.json` is committed for the program,
the target must match one of its entries. A declared `scope_entry` must agree
with the stored scope, or the request is refused (`declaration_mismatch`).

**attested.** Opt-in per request with `"allow_attested": true`. `scope_entry` is
then required and the target must match it. The run is recorded as `attested`
with your key label as `attested_by`. This is a record of what you declared, not
a check against the program's published policy. Without credentials, without a
committed file and without that flag the request is refused with `403`
`hackerone_credentials_required`.

The same flag covers one more case. When a program profile recorded a permission
and the live policy has changed or could not be read, the last reading may no
longer hold, so the run needs the same opt-in. Without it the request is refused
with `403` `program_rule_forbidden` and the sentence saying why; with it the run
proceeds, `rule_attestation` carries that sentence, and the run record says the
run stood on a last-known permission. A last-known prohibition or validation
requirement needs no opt-in: refusing, or requiring validation, is the safe
direction.

Commit a scope file like this (the sync script reads a HackerOne token from your
shell, or write the JSON by hand):

```bash
python scripts/sync_scope.py example-program     # writes the file
git add data/engagements/example-program.json && git commit
```

```json
{
  "program": "example-program",
  "program_name": "Example Program",
  "program_url": "https://hackerone.com/example-program",
  "source": "manual",
  "stored_at": "2026-12-15T12:00:00.000Z",
  "rate_limit_per_minute": 4,
  "assets": [
    {"type": "exact", "value": "api.example.com"},
    {"type": "wildcard", "value": "*.example.com"},
    {"type": "cidr", "value": "198.51.100.0/24"}
  ],
  "out_of_scope": [{"type": "exact", "value": "blog.example.com"}]
}
```

Entries are `exact` (`api.example.com`, that host only), `wildcard`
(`*.example.com`, at least one extra label, apex excluded) or `cidr`
(`198.51.100.0/24`). A parent domain entry does not authorise its subdomains.
`out_of_scope` always wins.

`GET /api/engagements` lists the committed programs. `GET
/api/engagements/<program>` returns one file. Nothing writes to the scope
directory over HTTP: a change is a commit.

## Health

`GET /api/health` reports whether any key is active, the active key labels, how
many engagements are stored, the rate limit and the tool timeout. It reports
labels and counts only: no key, no hash, no scope values.

### Programs the account can work on

`GET /api/hackerone/programs` takes the caller key plus
`X-HackerOne-Username` and `X-HackerOne-Token`, and returns the programs that
account is a member of, from `GET /v1/hackers/programs`:

```json
{"programs": [{"handle": "acme", "name": "Acme", "state": "public_mode",
               "offers_bounties": true}],
 "count": 1,
 "response_keys": ["data", "links"],
 "attribute_keys": ["handle", "name", "offers_bounties", "state"]}
```

Only fields HackerOne actually returned appear on each program. `response_keys`
and `attribute_keys` name what the response contained, so a mapping that does
not match reality can be corrected from the response instead of a guess.

`GET /api/hackerone/programs/<handle>/scope` returns that program's own fields,
its structured scope, its scope exclusions and its policy:

- `assets`: `asset_identifier`, `asset_type`, `eligible_for_bounty`,
  `eligible_for_submission`, `max_severity`, `instruction`, and the CVSS
  requirement fields, each present only when HackerOne sent it
- `policy`: the program's rules as written, as text. Nothing parses it
- `exclusions`: the out-of-scope assets, when the program has any
- `asset_keys`, `exclusion_keys`, `response_keys`: what the response contained
- `details_available`: false when HackerOne would not serve the program's own
  record (name, state, policy) while its scope did load. The scope is what a
  scan is checked against, so this is a note, not a failure

There is no rate-limit field in the hacker API. Where a program sets a limit it
is prose inside `policy` or an asset's `instruction`, and it is shown as written.

`brief` is the pre-scan card for that same policy: the reading aid the panel
shows above the run controls. It never decides anything and never fills a gap:

- `status`: `ok`, `profile_only` or `unavailable` with `reason`
  `policy_unavailable` (the call failed) or `no_policy_text` (the program
  published none). A `profile_only` card is a program whose live policy could
  not be read but whose profile exists: its fields come from the policy as it was
  published on the date in `profile.fetched_at`, and the card says so. An
  unavailable card carries no `items` at all, so nothing in it can read as
  clearance
- `items`: four lines, in this order. `automated_scanning` is `forbidden`,
  `allowed`, `needs_validation` or `not_stated`; `request_rate`, `testing_window`
  and `required_identification` are `stated` or `not_stated`
- every item carries `quotes`: each entry has the `phrase` that matched (null on
  a profile field) and the sentence around it, quoted from the policy, with
  `source` saying where and `section` naming the part of the policy it came from
- `finding_classes`, `other_requirements`: further quoted sentences, and
  `requirement_overflow` says whether the policy holds more than the card shows
- `gate`: what this app will do with a run, as the app's own verdict. `status`
  `blocked` carries the rule `reason`, the matched `phrase` and the `quote` the
  run would be refused with. `decided_by` is `profile` or `rules`, and
  `overridden` lists the keyword matches a profile set aside. A profile decision
  carries `posture_current` and `posture_note` too, so a refusal that quotes a
  policy as it no longer stands says so in the refusal itself
- `gate.attestation_note`, `gate.attested`: a last-known permission the caller
  has to opt into. The note is the sentence shown on the card and used as the
  refusal, and `attested` says whether this verdict is standing on it
- `profile`: the program profile behind the card, when there is one: `handle`,
  `name`, `url`, `fetched_at`, `notes`. `profile_stale` is set when the live
  policy no longer contains the sentence the profile was built from
- `posture_current`, `posture_note`: whether the `automated_scanning` line is a
  reading of the live policy. It is `false`, with the sentence and the date, when
  the policy has changed since the profile was read or could not be read at all.
  The posture then stands as the last one read: a changed policy does not turn a
  prohibition into a permission, and the rest of the profile's fields stop
  applying, so they come from the generic reading again
- `fixed_payouts`, `eligibility_exceptions`, `asset_families`,
  `cross_asset_rules`, `payout_model`: the parts of a profile a keyword reading
  has no place for. Each entry carries its own `quote` and `section`
- `truncated`, `asset_instruction_count`, `disclaimer`

A policy that is silent on a point gives `not_stated`, which is a statement
about the text and never a permission. The patterns are in
`config/program_brief.json`; the ones that decide a run are in
`config/program_rules.json`.

A program profile (`config/program_profiles.json`, `engine/program_profiles.py`)
is one program read properly, with a quote per field, for the programs whose
policy a single set of patterns misreads. It wins over the patterns wherever it
speaks, and every quote in it is checked against the policy text saved in
`data/policies/<handle>.md`, so a profile cannot drift into a claim the program
never published.

Two things a profile may not do with a sentence, because both turn a policy into
its opposite. It may not record a permission for a sentence under a heading that
means prohibited, disqualified, forbidden or out of scope, or under a section
whose opening sentence declares its list prohibited. And it may not record a
permission for automated testing from a sentence that permits something else: a
permission is read for what it permits, so "non-automated testing is allowed",
"not automated", "manual testing only" and a negated permission do not permit
automated testing, and a profile that records one as a permission is read as a
prohibition. `section_problems` reports both mistakes.

Both routes answer `502` `upstream_unavailable` with reason
`hackerone_credentials_rejected` for a refused token and `hackerone_unavailable`
for a program the account cannot see. Neither echoes the token.

### Programs on Intigriti

Intigriti is the second program source. It answers the same question HackerOne
does, and it answers the rules part as data rather than prose: the maximum
requests per second, the user agent and request header a program requires, and
whether it offers safe harbour are fields on the program record.

The routes take the caller key plus `X-Intigriti-Token` (or
`ARSENAL_INTIGRITI_PAT` on the deployment) and, optionally,
`X-Intigriti-Username` (or `ARSENAL_INTIGRITI_USERNAME`). The username is needed
because a program writes its required header with a `<username>` placeholder
(`X-Bug-Bounty: Intigriti-<username>`); without it the header cannot be formed
and a run is refused rather than sent with the literal placeholder in it.

`GET /api/intigriti/programs` returns the programs the token can see, from
`GET /v1/programs`. Enum ids come back beside their values (`status_id` with
`status`), so a mapping that turns out wrong can be corrected from the response.

`GET /api/intigriti/programs/<program_id>` returns one program in four blocks:

- `program`: handle, name, status, type, confidentiality, bounties, link
- `scope`: `counts` (matchable / unmatchable / total), `matchable` labels, and
  every entry as published with its type and tier. Every domain in a program's
  list is in scope; what varies is whether a hostname scan can match it, and the
  ones it cannot are counted by type rather than dropped
- `rules`: the rules-of-engagement version, its description, `safe_harbour`, the
  requests-per-second rate, the user agent and the request header
- `enforcement`: the gate and the rate a scan would run under, read by the same
  functions the pipeline uses, plus the headers a run would send and any it
  cannot form

`GET /api/intigriti/activities` returns scope and rules changes with both the
`from_version_id` and `to_version_id`, so a caller can re-fetch what changed.

`GET /api/intigriti/check` answers whether the token is real and which of the
two documented authentication schemes the API accepted.

`POST /api/recon` accepts `program_source: "intigriti"` with `program_id`, and
then uses that program's scope for the authorisation check, its rules for the
gate, its rate for the pipeline's spacing, and its headers on every request the
run makes: the recon chain's page fetch and route checks carry them too, and the
report's `identification` block lists them by name. Nothing about the HackerOne
path changes when the field is absent and no Intigriti token is sent.

Both sources answer `502` `upstream_unavailable`, with reason
`intigriti_credentials_rejected` for a refused token and `intigriti_forbidden`
for a token that is understood but not allowed. Neither echoes the token.

#### The attestations a run stands on

Before an Intigriti run starts, the gate asks two attestations: the code of
conduct once per operator, and a program once per operator per version of its
policy, its automation rules and its scope. `POST /api/intigriti/attestation`
records one. The record names the operator as this deployment can verify them,
the holder of the key that made the request, and its version is a digest of the
material it was taken over, stored with the record so the digest can be
recomputed after the source is gone.

`GET /api/intigriti/attestation?program=<handle>` reads back three facts about
the caller's own attestation for one program, and nothing else:

```json
{ "ran": true, "version": "9f2c1d7a...", "since": "2026-12-28T15:12:00.000Z" }
```

`ran` is true when a run has been recorded that stood on this attestation,
`version` is the version it was attested at, and `since` is when it was made. A
program this key never attested answers `{"ran": false, "version": null,
"since": null}`, which is the same answer as an attestation no run has used.

The answer carries no operator identity, no findings, no targets and no counts.
There is no parameter for the operator: the scope is the key's own label, which
is the operator an attestation is recorded under, so one key cannot ask about
another's. Every call leaves one usage entry, of kind `query`, which
`GET /api/admin/usage` reads back with the label, the program and the outcome;
a refusal leaves the entry the key gate already writes for a refused call.

## Access requests and the access layer

Two things are separate on purpose: a request is not an approval, and a request
never runs anything.

`POST /api/access/request` is public and takes no key. It accepts `name`,
`email` and `use_case`, records a pending request, and answers
`{"received": true}`. The same answer comes back whether or not that address
already asked, so the form cannot be used to find out who has applied. It is
limited to five posts per address per ten minutes and five pending requests per
address; over that it answers `429` `rate_limited`. Validation failures are
`400` `invalid_request` with a reason (`name_required`, `invalid_email`,
`use_case_too_short`, ...). This route never touches the tool runner.

The admin routes take `X-Arsenal-Admin` and nothing else. With
`ARSENAL_ADMIN_SECRET` unset or shorter than 32 characters they all answer `503`
`not_configured`; a wrong secret answers `401` `unauthorized`, and attempts are
counted per address. Every admin response is `Cache-Control: no-store`.

| route | what it does |
| --- | --- |
| `GET /api/admin/session` | the plans this build knows, and which store is in use |
| `GET /api/sessions` | the sessions this deployment holds: label, program, host and proof, never the material |
| `POST /api/sessions` | save one: the server fetches the verification URL with the material and once without it before anything is sealed (see docs/SESSIONS.md) |
| `DELETE /api/sessions?label=` | delete one by its label as listed; a query parameter, because a label may contain spaces |
| `GET /api/admin/requests` | pending first, newest first, with counts |
| `GET /api/admin/callers` | label, plan, the three numbers, what is left of today's quota, expiry, status, created, last used, origin. Never a hash |
| `POST /api/admin/callers/<id>/limits` | the three integers, a reason and an end date: a temporary exception |
| `POST /api/admin/callers/<id>/limits/clear` | drops the exception |
| `GET /api/admin/events` | what changed about a key, from what to what, and why |
| `POST /api/admin/limits/migrate` | converts a null ceiling to an explicit number, and records it |
| `POST /api/admin/requests/<id>/approve` | `{"label", "plan"}`: creates the caller, returns the key once |
| `POST /api/admin/requests/<id>/reject` | `{"note"}`: closes a request without issuing anything |
| `POST /api/admin/callers/<id>/plan` | `{"plan"}`: moves a caller between plans |
| `POST /api/admin/callers/<id>/suspend` | refuses that caller's next request |
| `POST /api/admin/callers/<id>/reactivate` | undoes a suspension |
| `DELETE /api/admin/requests/<id>` | removes a request, whatever its status; a deletion record stays |
| `DELETE /api/admin/callers/<id>` | revokes that caller's key and removes the caller, in one save |
| `GET /api/admin/deletions` | when, who, and the kind of object deleted. Never a name, an address or an id |

The approval response is the only place a plaintext key exists:

```json
{"caller": {"id": "cal_...", "label": "ada", "plan": "free", "status": "active",
            "created_at": "2026-12-16T20:00:00.000Z", "last_used_at": null,
            "origin": "state"},
 "key": "<shown once, never stored>",
 "key_shown_once": true,
 "note": "Only the hash is stored. Copy this key now: it cannot be shown again."}
```

A suspended caller presenting a valid key gets `403` `unauthorized` with reason
`caller_suspended` on its next request, and an expired one gets
`caller_expired`; no deploy is involved. A program's own limit is applied after
the key's and still wins.

## What a key may spend

Every plan in `config/plans.json` declares three positive integers, and a file
that declares a null is refused when it is read: null is not "no limit" and not
a hidden default, so the catalogue falls back to the free numbers and says so in
`load_error`.

| plan | per minute | costly operations a day | at a time |
| --- | --- | --- | --- |
| free | 10 | 100 | 1 |
| pro | 60 | 1000 | 3 |
| team | 120 | 5000 | 5 |

- The per-minute ceiling counts every authenticated request, cheap or costly, in
  two buckets at the same number: the key, and the caller behind it. A second
  key that names the same `account` does not add a window.
- The daily quota counts costly operations only: a route that runs a tool or a
  scan. A sign-in check (`/api/whoami`), a settings read, a history read or a
  platform lookup spends none of it.
- A costly operation spends the quota when it starts, even if it then fails. A
  request refused before it starts spends nothing.
- The concurrency ceiling is enforced by refusing, not queueing: the second
  invocation over the ceiling gets `429 concurrency_limited` and is never run in
  parallel with the first. The slot comes back on success, on failure, on
  timeout, and by lease expiry if the process holding it never returns.
- The quota day is the UTC calendar day. A refusal names the latest moment the
  caller may come back - the window opening, the quota reset, or whichever is
  later - in `retry_after_seconds`, `retry_at` and the `Retry-After` header, and
  lists every blocking cause with its own time in `detail.blocking`.

`GET /api/whoami` answers with the numbers in force for the presented key
(`plan`, `rate_limit_per_minute`, `daily_quota`, `max_concurrency`,
`limits_source`), what is left of today's quota (`quota.limit`, `used`,
`remaining`, `resets_at`, `resets_in_seconds`) and the key's expiry. It is the
same answer the admin view shows for that caller.

An exception is temporary and explicit: `POST /api/admin/callers/<id>/limits`
takes the three integers, a `reason` of at least ten characters and an
`expires_at` date no more than ninety days out. A null in any field is refused.
`POST /api/admin/callers/<id>/limits/clear` drops it. Both are written to the
event list, which `GET /api/admin/events` reads newest first, and
`POST /api/admin/limits/migrate` converts any key still carrying a null ceiling
to an explicit number, recording what it changed and why.

`GET /api/health` reports `access.state_store` (`file` or `redis`) and the plan
list, and no caller, hash or email.

The whole model, including what happens when the store is unreadable, is in
`docs/ACCESS.md`.

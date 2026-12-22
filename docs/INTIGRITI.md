# Intigriti

The second program source. HackerOne publishes a program's rules as prose in a
`policy` field, which is why `engine/program_profiles.py` exists: somebody reads
the policy once and records what it says, with a quote per field. Intigriti
publishes the same facts as fields, so for an Intigriti program the profile is
built from the record instead of read from a document.

Nothing downstream branches on the source. The gate
(`program_profiles.automation_verdict`), the run planner (`engine/pipeline.py`),
the program card and the header bootstrap all read the same profile shape and the
same rate field.

## Endpoints used

Base URL `https://api.intigriti.com/external/researcher`, version `v1` in the
path. The researcher API is in beta; the paths below are the ones in its
published OpenAPI definitions and each was checked against the live API (all
five answer `401` without a token, so the paths exist).

| Call | Used for |
| --- | --- |
| `GET /v1/programs?limit&offset&following` | the programs the account can see |
| `GET /v1/programs/{programId}` | one program: domains, rules of engagement, links |
| `GET /v1/programs/{programId}/domains/{versionId}` | one domains version, for following an activity |
| `GET /v1/programs/{programId}/rules-of-engagements/{versionId}` | one rules version |
| `GET /v1/programs/activities?createdSince&following&limit&offset` | scope and rules changes, with both version ids |

`programId` is a guid. The single-program call already carries the current
domains version and rules version, so a scan costs one lookup, not three.

## Authentication, which the docs disagree about

Two pages of the documentation describe two different schemes:

- Authentication: `Authorization: Bearer <PAT>`
- Configuration: the PAT is the username **and** the password for HTTP basic auth

The OpenAPI document names `bearerAuth`. Only the API knows which one it
accepts, and a wrong guess is a 401 either way, so the client tries the
documented schemes in order and keeps the one that answered:

1. `Bearer <PAT>`
2. `Basic base64(PAT:PAT)`
3. `Basic base64(PAT:)`

The chosen scheme is remembered per token (keyed by a hash of it) for the life
of the process, so a request is not sent three times after the first success. A
401 under every scheme is reported as a rejected token, with both documented
schemes named in the message. A 403 is reported as its own thing: it means the
token was understood but the request is not allowed, which is also what Intigriti
answers when a program's terms have changed since you last accepted them.

The PAT is never logged, never returned, never written to a file, and never
included in an error message. The cache key is `sha256(PAT)[:16]`.

## The profile shape

`engine/intigriti_profile.py` builds a dict that is the same shape
`config/program_profiles.json` holds:

```json
{
  "handle": "acme",
  "name": "Acme Corporation",
  "source": {"retrieved_via": "intigriti_researcher_api", "program_id": "...",
             "rules_version_id": "...", "domains_version_id": "...", "snapshot": null},
  "automation": {"state": "allowed", "section": "Testing requirements",
                 "quote": "Automated tooling is allowed at a maximum of 5 requests per second.",
                 "field": "rulesOfEngagement.content.testingRequirements.automatedTooling"},
  "request_rate": {"state": "stated", "per_second": 5, "per_minute": 300,
                   "quote": "Automated tooling: a maximum of 5 requests per second."},
  "identification": [
    {"kind": "user_agent", "value": "Mozilla/5.0 Intigriti-Researcher/nour"},
    {"kind": "request_header", "value": "X-Bug-Bounty: Intigriti-nour"}
  ],
  "safe_harbour": {"state": "stated", "value": true},
  "required_headers": {"headers": {"X-Bug-Bounty": "Intigriti-nour"}, "problems": []},
  "intigriti": {"automated_tooling_per_second": 5, "rules_description": "...", ...}
}
```

`snapshot` is null on purpose: there is no policy document to check a quote
against, so `program_profiles.quote_problems` returns nothing for these profiles
instead of claiming a check it did not make.

### What each rules-of-engagement field becomes

| Field | Becomes | Why |
| --- | --- | --- |
| `automatedTooling: 5` | `automation.state = allowed`, rate 5/s | the program states a rate, so running at that rate is permitted |
| `automatedTooling: 0` | `automation.state = forbidden` | zero requests per second is not a permission to run anything |
| `automatedTooling: null` | `automation.state = not_stated` | the program page renders this as "Not applicable", not as a prohibition (1Password's program leaves it empty and sets its limit in prose). The gate then falls back to the keyword rules over the rules-of-engagement text, exactly as a HackerOne program with no profile does |
| `userAgent` | `identification`, and a header on every request | the program made it a condition of testing |
| `requestHeader` (`Name: value`) | `required_headers`, sent on every request | same |
| `safeHarbour: false` | recorded, shown, not a refusal | no safe harbour is not a ban on testing; it is a risk the run record names |
| `intigritiMe` | recorded only | it asks for the `@intigriti.me` alias when registering accounts, which is not something a scanner can do |

A `requestHeader` can also arrive as the bare header name with no value at all:
Coca-Cola's VDP publishes `UA-Intigriti` and nothing else. That is sent with the
researcher's Intigriti username as its value, because every documented form of
the same requirement is `Name: <username>`, and refusing it made the program
permanently unrunnable. The panel and the run say what was sent, name and value
(`UA-Intigriti: noursms`).

Two cases are still refused rather than guessed at. A bare name when the
deployment has no Intigriti username, because there is no value to give it. And a
value that still contains `<username>` when there is no username to fill it,
because sending the literal placeholder is worse than not running. A part that
names no header at all (spaces in the name, empty) is refused with the value
quoted, as before.

## How the rate and the headers are enforced

**Rate.** `engine/pipeline.plan` resolves the per-host rate in this order: the
rate the caller set, then the rate the program published *as a number*
(`program_profiles.stated_rate_per_second`, which reads `request_rate.per_second`
and never parses prose), then this app's default of 4 per minute. The plan
carries `rate.source` (`caller`, `profile` or `default`) and says in its sentence
which one applied, so a default is never presented as the program's own limit.
A program's `5 requests per second` becomes 300 per minute, which is the spacing
the run pays before each request.

**Headers.** `engine/program_headers.py` patches `http.client` in the tool's own
process, the same way `engine/hackerone_header.py` does for the `HackerOne:`
header, so `requests`, `urllib` and bare `http.client` all carry them. A
required header replaces whatever the tool would have sent (a tool's default
`Python-urllib/3.x` is not a reason to break a program's condition), except
`Host`, `Content-Length`, `Transfer-Encoding` and `Authorization`, which are
refused rather than rewritten. `runner.prepare_header_bootstrap` writes the
bootstrap, and the HackerOne handle still installs from it when both apply.

**Refusals.** The gate refuses the whole pipeline when the program forbids
automated tooling (`program_forbidden`) or when a required header cannot be
formed (`program_header_unreadable`). Both come out of `pipeline.plan` before a
request is sent.

## Two sources, one program

`engine/program_sources.py` puts both behind one interface and states the
precedence:

- **Intigriti wins for the rules** when a program is on both platforms, because
  its rate, headers and safe harbour are fields the program maintains itself,
  while HackerOne's are a sentence somebody read.
- **Scope comes from one source only and is never merged.** Two scopes unioned
  authorise more than either program published, and widening an authorisation is
  the one thing a scope check must never do.
- The loser's summary travels in `also_on`, so a disagreement between the two
  platforms is visible instead of hidden by the pick.

A HackerOne program with no Intigriti counterpart resolves exactly as it did
before this module existed: same scope lookup, same profile lookup, no rate
field, no headers.

## What a scan does with it

A scan names its platform: `program_source: "intigriti"` on every route that
checks a scope, and the panel's selection writes it. The selection carries the
handle, the program's guid and the platform, so the scan route does not have to
guess which platform a handle belongs to.

- The **scope** comes from Intigriti or the run is refused. A stored HackerOne
  engagement for the same handle is not consulted for an Intigriti selection,
  and a HackerOne lookup is not made: two platforms with one handle are two
  programs.
- The **gate** reads the profile built from the rules of engagement, so a zero
  rate refuses the run even when the rules description reads friendly.
- The **rate** reaches the pipeline's spacing and the recon chain's route delay.
- The **required header** goes on every request the run makes to the program's
  hosts: the recon chain's page fetch, its route checks, and every tool run.
  The recon report's `identification` block lists the headers by name.
- The **record** says `verified_intigriti`, `source: intigriti_api`,
  `verified_against: api.intigriti.com`, and a refused token is
  `intigriti_credentials_rejected`, named as Intigriti.

The panel's program picker and the program field are one selection: picking an
Intigriti program writes the handle and the platform the way picking a HackerOne
program does.

## Not done, and why

- **No real program has been fetched.** The API answers 401 without a token, so
  every test runs against fixtures shaped from the published OpenAPI definitions
  and the live paths were checked for existence only. The first real call needs a
  PAT and the researcher's Intigriti username.
- **`engine/program_sources.py` is not on the request path.** It resolves one
  program across both platforms and reports which answered, and it is still the
  place the precedence rule is stated and tested, but the routes resolve a single
  named source rather than trying both. Trying both is exactly the guess the
  named-source rule forbids.
- **Domain types are read from their names, not their ids.** The API sends
  `{"id": 2, "value": "Wildcard"}`; the docs never list the numbering, so the
  value is what is read. A type this build does not recognise is counted as
  unmatchable rather than assumed to be a host.
- **Out-of-scope assets are not structured.** Intigriti lists them in the
  rules-of-engagement text, so `out_of_scope` stays empty and the text is carried
  for the keyword rules to read.
- **Tiers are displayed, not gated on.** A tier is a priority, not an
  eligibility flag.

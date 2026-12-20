# The pipeline spec, as delivered

Received from the coordinating agent on 2026-12-20, in final form: the author's own
typos removed and four corrections applied (identity_context as an enum, severity capped
by rank rather than `min()` on strings, a matching manual replay is `verified_by:
"manual"` and not submittable without human sign-off, and the report card's severity
comes from `compute_severity(pair)` rather than a hardcoded value).

## 1. Four sites that currently pass on two absences

Found by grepping every `.get(x) == .get(y)` / `!=` comparison in `engine/*.py` and
`app.py`. All four compare a possibly-absent value with a possibly-absent value, and
`None == None` is a pass. Each one turns an unknown into a positive result.

| site | what it does now | what it must do instead |
| --- | --- | --- |
| `engine/container.py:273` `if replay.get("status") != response.get("status")` | two absent statuses pass the replay gate | absent on either side is not a match; the status must be present on both |
| `engine/container.py:278` `return replay.get(field) == assertion.get("observed")` | two absent values match | `assertion.observed` must be present, and the replay must carry the field's value; a field that cannot be re-extracted is an unknown with reason `assertion_not_reextractable`, never a negative |
| `engine/history.py:406` `if row.get("run_id") == entry.get("run_id")` in `RunHistory.replace` | an entry with no id replaces the first stored run that also has none | an entry that cannot be identified is a new entry: generate the id at write time and append |
| `app.py:966` `existing.get("message") == record.get("message")` in the diagnostic dedupe | distinct diagnostics with no message collapse into one | key on `(check, message, tool_id)`, and an absent message is distinct from another absent message |

The rule behind all four: **an absent value on either side is never a match, and a
comparison that cannot be evaluated is recorded as an unknown with a reason, never as a
negative.**

## 2. Four structural placements

The order of execution depends on these. Each line says what breaks if it moves.

1. **The kind is decided at the boundary** (Stage 1), and nothing else is decided there.
   If evidence were required at the boundary, every row would be demoted before a pair
   could be attached to it.
2. **The promotion gate comes after the pair** (Stage 4), never at the boundary. If it ran
   first, it would judge rows that have not yet been given the proof the gate asks for.
3. **`identity_context` is an enum, never an identifier** (Stage 3). If a user_id or a
   session id went into the fingerprint, one IDOR would split into one pair per victim and
   the two-account acceptance test could never pass.
4. **Severity is capped by rank, server-side** (Stage 8). If it were ordered as strings, or
   taken from the tool, `min("critical", "low")` would return `"critical"` and a broken
   tool could set its own severity.

**Status: not ported.** Nothing in this file is implemented yet beyond what
`engine/container.py` already does, except the four absence-comparison sites in section 1,
which are fixed. This file exists so the spec lives in the repository rather than in a
transcript, and so the port is written against one text.

## Stage 1 - entry boundary (`engine/entry.py`)

```
VALID_KINDS = {"finding", "not_result", "no_target", "diagnostic"}

normalize_row(row):
  non-dict      -> {"kind": "not_result", "summary": repr(row)[:500]}
  kind not in VALID_KINDS ->
      if kind is not None: row["kind_original"] = kind
      row["kind"] = "not_result"
  return row
```

No evidence condition here.

## Stage 2 - build_pair (`engine/validation.py`)

```
pair = {
  pair_id: f"pp_{scan_id}_{fingerprint}",
  scan_id, captured_at,
  finding: {id, fingerprint},        # a reference, NOT the row itself
  tool: {tool_id, tool_version},
  request:  {raw: b64(exact bytes), method, url},
  response: {raw: b64(exact bytes), status, headers},
  assertion: {
    field,                       # mandatory
    observed,
    vuln_class,                  # mandatory
    identity_context,            # mandatory for idor / auth
  },
  replays: [], state: "unverified",
}
```

If `request.raw` is a rebuild rather than what went out, the pair carries `synthetic:
true`. A row that does not declare `assertion.field` or `vuln_class` does not get a pair.

**`row` does not go inside the pair.** The pair records a reference (the finding's id and
fingerprint) and the tool block, nothing more. Carrying the whole finding would duplicate
the run record and put a copy of the report inside the thing the report is generated
from, which is circular the moment anything reads the pair to build the report. Settled
2026-12-20; do not re-open it.

## Stage 3 - fingerprint on essence

```
canon       = vuln_class | identity_context | method | template_url | assertion.field
fingerprint = sha256(canon)[:16]
```

`identity_context` is an ENUM, in its final form:

```
IDENTITY_CONTEXTS = {"self", "other_users_data", "admin_data", "unauthenticated"}
```

Never a user_id, never a session id. No observed value, no timestamp, no row index in the
canon. `template_url` maps numeric, uuid, long-hex and long-token segments to `{id}`.

A value outside the enum resolves to `None` and the row gets no pair - and the rejection
is **visible**: a diagnostic with reason `identity_context_not_a_class` and the value the
tool actually wrote. A tool putting a user_id in that field is corrected, not silently
deleted. A silent drop here is the same loss this pipeline exists to remove.

Acceptance: two runs of one finding give the same `pair_id` and the second adds a replay;
two different vulnerabilities on the same template give different `pair_id`s.

## Stage 4 - promotion gate (after the pair, never at the boundary)

```
promotable = row.kind == "finding"
             AND (row.request_ref OR row.evidence)
             AND (NOT exchange_recorded OR (request.raw AND response.raw))
```

`exchange_recorded` means the tool itself kept both halves of the exchange as wire. Read
literally as `request.raw AND response.raw`, this stage would demote every static family
- a manifest audit, a hash identifier, a certificate search - and silently delete half the
catalogue from the run record, which is the same class of loss as a zero.

So: **when the tool recorded an exchange, the pair must be complete to promote; a row
whose tool never records an exchange promotes on its evidence as before, and is never
demoted for not having something it never had.** This is what shipped at `45a9f6d`.

Otherwise `state = "demoted"`, kept as a diagnostic with a reason, never shown as a
finding and never dropped.

Promotion governs the run record. Submission is governed by Stage 11, which is the
stricter gate and the only place `request.raw` and `response.raw` are both required.

## Stage 5 - scan_id uniqueness

A collision raises and refuses the run. No auto-mangling. A regression test injects two
runs with one id and expects the refusal.

## Stage 6 - replay with the method gate

```
READ_ONLY = {"GET", "HEAD"}
method not in READ_ONLY -> replay_mode = "manual", do not send, wait for explicit confirmation
```

An automatic replay rebuilds from `request.raw`, not from a reformatted copy.

## Stage 7 - leaving `unverified`, defined not judged

```
complete   = bool(request.raw) and bool(response.raw)
replays_ok = bool(replays) and all(
    r.status == response.status and r.asserted == assertion.observed for r in replays
)
```

Both sides must be present: two absences never match, and a field that cannot be
re-extracted is an unknown with a reason (`assertion_not_reextractable`), never a
negative. A matching manual replay gives `verified` with `verified_by: "manual"` and is
NOT submittable without a human sign-off. The sign-off is a **record, not a boolean**: who
signed and when, keyed by `pair_id`, so the report carries the chain of responsibility.

## Stage 8 - server-side severity (`engine/impact.py`)

```
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
```

`SEVERITY_RULES` on `(vuln_class, identity_context)`:

| class | context | severity |
| --- | --- | --- |
| idor | other_users_data | high |
| idor | admin_data | critical |
| auth_bypass | any | critical |
| xss_stored | other_users | high |
| xss_reflected | self | low |
| info_disclosure | internal | medium |
| info_disclosure | public | info |

`unauthenticated` is an enum member in its own right: it appears in the rules where it
applies, and a class with no rule for it falls through to the cap like any other.

No rule: the tool's suggestion capped at rank 1 **by rank**. Never `min()` on the strings.
An unrecognised or absent suggestion returns `info` **without raising**: a broken tool must
not stop the scan.

## Stage 9 - impact gate

`impact_statement(pair)` generated from the assertion in one sentence, per
`(vuln_class, identity_context)`. No statement means the human review list: not
submission, not a rejection.

## Stage 10 - policy gate before submission

The class is in `program_profile.fixed_payout_categories`; the class is not in
`ineligible_classes`; the asset is in the structured scope by identifier, not a lookalike
domain; the rate limit is respected from the run record. The permitting quote is stored
with the pair.

## Stage 11 - submittable list

```
state == verified
AND severity computed
AND impact_statement non-empty
AND policy_pass
AND (verified_by != "manual" OR a signature record exists for this pair_id)
```

Anything failing one condition stays in diagnostics or `human_review`.

## Stage 12 - report card, generated not stored

Title; severity is `pair["severity"]`, set by `compute_severity` and never written into
the card by hand; CWE from `vuln_class`; asset from the structured
scope; program; impact; steps generated from `request.raw` at display time and never
stored; request and response excerpts capped at 2000 bytes with the full pair attached;
policy quote; evidence block (pair_id, scan_id, tool@version, captured_at, replay count,
replay_mode).

## Order of work

1. `normalize_row`
2. `build_pair` + fingerprint
3. promote
4. `scan_id` uniqueness
5. replay + method gate + `check_verified`
6. `compute_severity` + impact
7. policy gate
8. submittable + report card
9. the three markers as acceptance

Stages 1 to 5 land before the affirm run writes the first real pair: the fingerprint part
changes what is hashed, and no real pair exists yet to migrate.

## Acceptance

- The three markers pass.
- Two findings on one template produce one pair with a replay.
- A separate XSS on that template produces its own pair.
- A tool claiming critical with no rule is capped at low.
- A tool claiming low with no rule stays low.
- An unknown or absent severity returns `info` and raises nothing.
- `other_users_data` and `admin_data` on one template produce two pairs.
- Two accounts in the same class produce one pair.
- An `identity_context` that is not a class yields no pair and a diagnostic carrying the
  value the tool wrote.
- A test fails if any report card carries a literal severity, so the next edit cannot swap
  one hardcoded string for another.
- The four absence-comparison sites no longer pass on two absences
  (`engine/container.py:273`, `engine/container.py:278`, `engine/history.py:406`,
  `app.py:966`).

# Hunting

Read this before any hunt work. It is the distillation of what the hunt has cost,
and it exists so the next agent does not pay for the same lessons again. Every rule
here was learned by breaking it.

## 1. The standing rules, in his words

- The hunt is the fuel and the funder.
- Depth over breadth: a host understood beats twenty hosts looked at.
- When a stage blocks, the answer is a tool that generalises, not a workaround and
  not a guess.
- A tool is built when it will be needed again, or when the question is worth the
  tool on its own. "I am stuck" alone is not a reason.
- When unsure what code does, ask the analyser rather than guessing at it.

## 2. Permission

A program's written answer grants what it says and nothing near it. Two worked
cases from the same day: an answer that permitted testing under the program's
general rules while explicitly declining to confirm per-host exclusions, and an
answer that named no route to a test account at all. Read the sentence, not the
mood of the ticket.

- A written answer that says "no significant traffic" is a **rate instruction**,
  not a courtesy.
- His authorisation covers us. It never covers the target: the target's own rules
  are a second gate, and both have to open.
- Stop and report on: personal data, another user's data, a sign that a host is
  internal infrastructure that should not be public.

Traffic identifies itself before it is sent. A program's rules say how its requests
must be marked, and that rule sits beside the scope rather than in a note: a header
naming the program and the hunter's handle, a phrase that has to appear in a test
account's username, or a line putting automated traffic out of scope. A script that
bypasses the runner bypasses those headers with it, so the identification rule is
read before the first request and the header is proven on the wire, not assumed from
the code.

The header travels only inside the scope. A redirect is a request to whatever host the
Location names, so a tool that follows one carries the header outside the program's
estate and reaches a host the program never offered. Discovery sources - certificate
transparency, DNS - are a named allowlist and are contacted with no program header at
all; anything not on the list is not contacted for discovery.

## 3. Rate

The **estate-wide** rate is computed before the first request and written into the
plan: how many hosts, how many requests that implies, over what window, and what a
human browsing the same estate would look like. If the implied rate is above that,
split the run across windows rather than compressing it.

What it cost to learn: 73 requests across 75 hosts in six minutes, 155 recorded
requests in one day on one program's estate, and a temporary block on the user's own
account eight minutes after the last request. Per-host discipline was kept and the
estate was not, and the estate is the unit the target measures.

A ceiling is not a rate. A run given twelve a minute actually sent about seven and a
half, because the interval is a floor on the gap between hosts and a host that never
answers spends its timeout on top of it. So a redo estimate names three things or it
is a wish: the interval, the timeout, and the share of hosts that never answer.

A counter incremented beside a list cannot be reconciled with the list once anything
rewrites it. The count of requests and the requests themselves have to be the same
records, or the difference becomes a question nobody can answer later.

## 4. Trace states

- Absence of evidence is not evidence of absence. A 401, 403 or 404 is a status,
  never a conclusion.
- Not observed is not the same as observed-not-executed. Say which.
- Every number is computed from a file or it is not written.
- A check that compares a thing to itself has not run.
- A count without a named population is invalid.

## 5. Stages

Scope from the program to inventory to bundles to maps to hypotheses to any request
that could change state. The reverse-engineering skills in `skills/re/` are loaded
rather than remembered: each names its tool, its command and the proving step that
has to pass before what it produced is a finding. Each stage is gated on the previous stage's numbers being
checkable by something other than our own reading: a control, a canary, a test that
fails when the check is removed.

## 6. Tools and their declared limits

Full versions live in the registry entry and its review, under `data/reviews/`.

- `surface_map` - read-only; GET/HEAD/OPTIONS only and a state-changing method is
  never sent; no values recorded; the first rate-limit signal stops the host.
- `passive_enum` - passive sources only; one root request per resolving host; no
  flag can add a path; estate-wide rate computed first. **This tool's run preceded a
  temporary block on the user's own account**; its cost is in its description.
- `binding_map` - zero network requests; AOT-style bundles only; returns
  "not recovered" rather than a shorter list that looks complete.

## 7. Reporting

Three numbers, what died and why, what was not covered and why. A program is closed
with an entry that separates **finished** from **left**. No zero-result reports to
him; the record carries them.

## 8. Failure modes actually hit

- A catch-all answering every path, read as a difference.
- A redirect to an identity provider, read as an open door.
- An HTML fallback page, counted as a source map.
- A tautological hash check, read as a pass.
- A dead field, read as a measurement.
- A classifier's own error, read as a finding.
- A summary of a file, read as the file. A per-category breakdown that does not sum
  to the rows it claims to describe is a finding about the summary.
- A request count kept beside the rows instead of in them, so the two disagree and
  neither can be repaired afterwards.
- A transport failure placed on the wrong side of the request line: a handshake that
  never completed carries no header and breaks no rule, and saying so is not the same
  as saying nothing was sent.

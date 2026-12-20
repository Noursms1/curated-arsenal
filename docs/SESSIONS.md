# Test-account sessions: the material, and what has to prove it

A session is the material that lets a tool act as an account the researcher owns.
Almost everything worth reporting sits behind a login, and almost every way of
getting that wrong is expensive: the material leaks, it is used on the wrong host,
or a run is marked authenticated when it was not.

The rules come before the feature.

## Nothing is stored until the page proves the account

`POST /api/sessions` does not accept a claim. It fetches.

The caller gives a `verify` block naming a URL on the session's own host, and
optionally a marker: a piece of text that page contains only when signed in.

    {"verify": {"url": "https://app.example.com/account", "marker": "Signed in as"}}

The server then makes two requests, both to that URL, both with the session's
material applied only to the second one:

| request | what it shows |
| --- | --- |
| without the material | what a visitor sees |
| with the material | what the account sees |

The session is stored only if the two differ in the way the proof requires:

- the request with the material must answer below 400;
- a redirect is not an answer, because following one lands on a login page that
  answers 200 to everybody, so a 3xx is refused;
- when a marker is given, the page with the material must contain it, and the
  page without it must not. A page that says the same thing to a visitor proves
  nothing about who is signed in;
- when no marker is given, the page without the material must refuse (400 or
  above). A page that answers an anonymous visitor is refused as proof.

The result is recorded as `verified`: the URL, the status with the material, the
status without it, and the marker. That record is what a later reader repeats.

A caller that sends its own `verified` block and no `verify` URL stores nothing.
The proof is something the server observed, not something the caller asserts.

## What the proof may reach

The verification URL must be on the session's own host. The proof cannot be
pointed at a different site to borrow its credibility, and it cannot reach
anywhere the session itself could not be used.

## Storage

The material is sealed with `ARSENAL_SESSION_KEY` before it is written, and the
key is checked at the point of use: a deployment without a 32-byte key stores
nothing and says so with `503 no_session_key`, rather than writing material in
the clear. Sessions live in the deployment's state store under their own key, so
they survive the request that created them and a run in a later invocation can
open them.

What comes back out is the label, the program, the host, the ownership flag and
the proof. Never the cookies or headers: not in the API response, not in a
finding, not in a report, not in the history document, not in an export.

## Where a session may be used

A session belongs to one program and one host. A run names a session, and the
session is attached only after the scope gate has passed and the program's rules
have been read:

- another program is refused, and another host of the same program is refused;
- a program whose policy forbids automated testing keeps the session unused, and
  the run records the rule that refused it;
- a tool that does not declare it can take session headers, or whose script
  never reads them, runs without the session and the run says so rather than
  looking authenticated.

## The owned host

`data/engagements/self-owned.json` is an engagement for the owner's own
deployment, `pct-nsm.vercel.app`. It exists so the whole chain can be exercised
where nothing belongs to a third party: the proof, the seal, the attach to a
run, and the run history entry. It is not a program, it pays nothing, and no
finding from it is ever submitted anywhere.

A stored engagement is also what a program-scoped run is checked against: the
engagement file is the authorisation record for its program, so strict mode accepts
it. A target still has to match a stored asset, a stored out-of-scope entry still
refuses, and a program with no stored scope and no credentials is still refused.

Its one proof surface is `/api/whoami`, which answers 401 to a request without
the key and 200 with it. That is a real control: a page that answered both the
same way would be refused as proof, and the test for that case is in
`tests/test_session_verification.py`.

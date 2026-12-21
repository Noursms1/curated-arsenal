# Nuclei Template Scan

Runs nuclei's own templates against a host and reports what matched, with the request and the response nuclei recorded for each match. Limits, declared: it runs whatever templates it is given and cannot say what those templates cover; it sends one plain request per target to learn whether the host answers at all, and counts that request, not the ones nuclei sends; a match is the template author's claim, reported as tentative until a person reads the exchange; interactsh is off, so a blind template cannot be proven from here.

- **Group:** `web_scanning`
- **Verified:** run through `engine.runner` against a local HTTP target and a local template with nuclei 3.11.1; a closed port is `not_checked`
- **Checked:** 2026-12-21, `tests/test_nuclei_scan.py`, nuclei 3.11.1 on the review host
- **Example:** `python nuclei_scan.py https://example.com --severity high,critical --templates /sandbox/templates`
- **Merge state:** canonical

## Where it came from

`Noursms1/ptc-webapp`, `engine/nuclei_scanner.py`, 137 lines, with eight tests that
were green in that repository's CI. It was a working wrapper and it was not a tool
this catalogue could run: it shelled out on its own, outside the runner, with no
policy gate in front of it, and it reported a run that reached nothing as a run
that found nothing. Both of those are fixed here rather than carried forward, and
the eight tests are ported into `tests/test_nuclei_scan.py` where they run in this
suite.

## What it was checked against

A page on `127.0.0.1` serving one marker string, and two local templates: one that
matches that marker and one that looks for a string the page does not serve. Through
`engine.runner`, with nuclei 3.11.1:

- the matching template returns one finding, severity medium, confidence tentative,
  with the request nuclei sent and the response it matched on as its evidence, and
  `engine.container` attaches a pair to that row - so a template match arrives in
  this catalogue as an exchange, not as a sentence;
- the non-matching template returns no findings, one request counted by the tool,
  one request reported by nuclei, zero errors, and the run is `completed`;
- a closed port answers nothing, the tool never starts nuclei, and the run is
  `not_checked` with the connection error as its reason.

## Declared limits

It runs whatever template set it is given, and it cannot say what that set covers: a
template that did not run, or a set that loaded nothing, is not a host without the
issue. It counts the one plain request it sends per target, not the ones nuclei
sends - those are nuclei's own counters, reported beside it when the run lasted long
enough for it to print them. `-no-interactsh` is always on, so a blind template has
nothing to call back to and cannot be proven from here. A run is bounded by the
runner's wall clock: the tool's own default is 45s, under the runner's 60s default,
and its `--timeout` is capped at 240s, under the runner's 300s maximum, so the tool
stops its child and reports rather than being killed with nuclei still running.

## Where it can mislead

A match is the template author's claim. A template that fires on a reflected string
has found a reflected string; whether that is a vulnerability depends on what the
reflected value controls, which no template knows. The severity on a finding is the
template's own level, mapped to this catalogue's four, with nuclei's `unknown` sent
to `info` because a level nobody stated must not read as a level somebody claimed.

`-silent` is deliberately absent from the command. It suppresses nuclei's own
"Templates loaded" and "Scan completed" lines along with the noise, and those lines
are how the tool can tell a run that scanned from a run that loaded nothing. The
stderr is parsed for them and a run that never printed a completion line is reported
as `not_checked`.

Without `--templates` the tool uses `~/nuclei-templates` when it exists, and refuses
with a named reason when it does not: left to itself nuclei downloads a template
corpus from the internet on first use, and a scan that silently fetches its own
corpus is a scan whose scope nobody agreed to. The deployment needs the binary on
the runner's PATH - `/usr/local/bin`, `/usr/bin` or `/bin` - because the runner
gives a child a fixed PATH and nothing else.

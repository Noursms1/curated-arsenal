# The night's state

Written for the morning read of 2026-12-21. Every count in it is that night's, from
`cases/*.json` as they stood then. Every number here is counted from the case files in `cases/`
and the tool reports in `docs/BENCHMARK.md`, not from memory.

## Is there a proven candidate?

**No.** Nothing this night reached the three things a claim needs - a pair, an exploitation
exchange, and rendered proof. Two candidates were raised by a tool and both were **rejected
by the evidence** before they were reported as anything:

| candidate | what the tool said | what the evidence said |
| --- | --- | --- |
| `developer.playcanvas.com`, SQL injection in `q` | boolean-based injection, 13 requests | baseline, a trailing quote, `' AND 1=1` and `' AND 1=0` all return the same 54746-byte page, same sha256. The parameter is ignored. |
| `kit.snapchat.com`, SQL injection in `q` | boolean-based injection, 39 requests | the same four probes return the same 27537-byte page, same sha256. The parameter is ignored. |

Both were the same tool defect, found and fixed: the payload answers come back through the
replay transport, which caps a body at `replay.BODY_LIMIT` (20000 bytes), while the baseline
was uncapped. A page larger than the cap differed from itself on every payload. The baseline
is capped the same way now (`ff5b69f`), both hosts re-answer clean through the loop, and the
tool's own positive control still fires.

## What was asked, and what answered

Counted from `cases/*.json` at 06:05 EET: **34 case files, 77 questions answered - 58 clean,
19 cannot_determine, 0 vulnerable standing.**

| program | clean | cannot_determine | note |
| --- | --- | --- | --- |
| superhuman | 10 | 6 | carried over from earlier in the night |
| epicgames | 13 | 4 | nine hosts; `www.epicgames.com`, `www.unrealengine.com`, `www.artstation.com` answer 403 to a plain GET |
| snapchat | 10 | 3 | four hosts; open redirect has no parameter to ask on any of them |
| airbnb | 7 | 4 | three reachable hosts; `open.airbnb.com` and `support-api.airbnb.com` do not answer at all |
| rockstargames | 6 | 0 | three hosts, reflected and injection clean |
| discourse | 3 | 0 | earlier in the night |
| wolt | 3 | 2 | earlier in the night, before the loop was fixed |
| xiaomi | 6 | 0 | three hosts, reflected and injection clean; its policy asks for manual reproduction of anything a tool reports, which the loop already enforces |

The questions asked on each host are reflected input, stored input, injection and open
redirect, plus the manufactured-parameter angles where the bare host carries no parameter.
Which surface a clean was obtained on is recorded per attempt - a clean on a manufactured
parameter says nothing about a parameter the application reads.

## What is still unknown

- **Injection on every host whose bare URL carries no query parameter.** The manufactured
  angle answers the question the tool can ask; it does not answer whether an application
  parameter is injectable. That needs a parameter the application actually uses.
- **Everything behind a session.** No program in tonight's rotation provided credentials, and
  the user's hard stops rule out creating accounts. That is a coverage limit, not a result.
- **`open.airbnb.com`, `support-api.airbnb.com`, `support.rockstargames.com`** do not answer
  from here (connection error or read timeout) - cannot_determine, never clean.
- **Boolean SQL injection generally**: the tool's boolean branch is fixed for the body-cap
  case, but one fixed case is not a measured rate. It has two negatives in the benchmark, not
  a per-capability rate.

## Tools: what changed and what it cost

- Two false-positive classes were found on live targets and fixed: a redirect tool matching
  its own payload as a substring (all three redirect tools), and the SQL-injection baseline
  body cap. Both are documented in `docs/ANTI-PATTERNS.md` as one class: **a tool matching
  its own input instead of reading what the answer did with it.**
- The benchmark now reports **16 true positives, 0 misses, 14 true negatives, 0 false
  positives**, 1 run failure, 4 cannot_determine. Zero errors in 14 samples is not a zero
  error rate: the 95% upper bound is about 20%.
- A tentative detection is recorded as a lead, never a verdict (`a23b9fb`).

## The order for the next pass

In `docs/HUNT-LOG.md`, with the three terms in each row. Top of the money table after this
night's work: epicgames, airbnb, snapchat, rockstargames, xiaomi - four of the first five now
have coverage on their reachable hosts. `xiaomi` has 43 assets and now has three hosts answered (six questions, all clean); the rest of its scope is the next pass.

## Blackbox: the impact layer

Set at 08:02 EET: every lead, from any angle, goes through Blackbox's impact analysis before it
can be called a finding or dropped. An angle produces a lead, Blackbox establishes what it
reaches, a manual check confirms it, and only then is it a finding - or a lead rejected for
lack of impact, which is a different verdict from clean.

Blackbox is also the fallback when the loop stalls or an answer is ambiguous: a specific
question about a named file or symbol, take the answer, fix, verify, resume.

Source in scope among the programs worked: **gitlab 6, coinbase 4, discourse 1, automattic 1**.
First run on `coinbase/cb-mpc-go`: Blackbox raised **2 SEC-SECRET leads, both rejected on
manual check** - a GitHub Actions expression and an error string containing the word "secret".
The arsenal's own scanner found 0 on the same clone. Two leads, two rejections, one repository;
that is not a rate.


# Why a report will not submit

Seven rules explain most refusals. Two of them are community-reported rather than
published, and the table says which, because a researcher acting on this will act on it
in the order the table gives.

| rule | status | what confirms it | what to do |
| --- | --- | --- | --- |
| **trial report allowance** - a researcher with no signal gets three trial reports before submissions are gated on signal | documented | the program's own submission prompt, and how many of your reports are unresolved | spend the allowance on programs with no signal requirement |
| **signal requirement** - a program can require a minimum signal, and can start enforcing it without you changing anything | documented | the program page's requirement, and your signal value | read the requirement before writing anything |
| **signal calculation** - signal follows recent resolutions (duplicates, informative, self-closed), over a trailing window rather than a lifetime total | **unconfirmed** | the platform's own signal explanation, read directly; the window is not exposed by the API | do not try to raise signal by filing more - only resolutions move it |
| **ID verification** - required to submit to bounty programs, generally not for VDPs | documented | the submission prompt naming verification, and the program's bounty status | if verification is the blocker, that is an identity document and this pipeline never handles one |
| **program not accepting** - a program can stop accepting new reports while staying open for critical ones | documented | `submission_state` in the API | check it before writing; a closed program is not a personal refusal |
| **rate limit and cooldown** - submission is rate limited; a cooldown after a daily limit is reported by hunters | rate limit **documented**, daily cooldown **unconfirmed** | the exact wording of the refusal, which usually names the limit | stop for the day rather than retrying |
| **second account** - working around a limit with another account | documented as prohibited | nothing needed | never. A limit that binds one account binds the person behind it |

## How the diagnosis behaves

`engine/submission_blocker.py::diagnose(symptoms)` returns every rule that fits, ranked by
how much of the rule the symptoms satisfy, with documented rules ahead of unconfirmed ones
at equal fit. It returns `insufficient` rather than a guess when nothing fits, and
`multiple_possible` with a warning when more than one does.

The rule it will not break: **a symptom that fits more than one rule is not a diagnosis.**
The refusal wording is usually what identifies the rule, which is why the "nothing fits"
answer asks for the exact text.

## The case that prompted it

Eight reports in a row, 27 open, signal 3. Several rules fit at once: the trial allowance
is spent, the signal is low, and a run of duplicate or informative closures would explain
the signal on its own. The diagnosis returns all three with the evidence that separates
them, because telling that researcher "you hit the trial limit" when the real cause was
duplicate closures would send them to do the same thing again.

## No key, no account, no target

The table is knowledge and the diagnosis is arithmetic over the symptoms given. It works
with no API key, which matters because a blocked researcher is exactly the person who
cannot authenticate their way to the answer.

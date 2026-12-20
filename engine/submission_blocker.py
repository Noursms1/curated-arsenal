"""Why can't this report be submitted: a rules table and a diagnosis that names its doubt.

A hunter who cannot submit has usually hit one of a small number of platform rules. This
module holds the rules, separates the documented ones from the community-reported ones,
and turns a symptom into a ranked list of likely causes with the evidence that would
confirm each.

THE LABELLING RULE, and it is the point of the module: every rule carries
`status: "documented"` or `status: "unconfirmed"`. A rule the platform publishes is a
fact about the platform; a rule hunters report but the docs do not state is a hypothesis
and must be read as one. Nothing here collapses the two, and no diagnosis is ever a
single confident answer when the symptom fits more than one rule.

No account, no key, no target: the table is knowledge and the diagnosis is arithmetic
over the symptoms given. `REQUESTS = 0`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

REQUESTS = 0

RULES: List[Dict[str, Any]] = [
    {
        "id": "trial_report_allowance",
        "rule": "A researcher with no signal gets a small trial allowance - three reports - before the platform starts gating submissions on signal.",
        "status": "documented",
        "applies_when": ["trial_reports_used", "signal_low"],
        "confirm_with": "the program page's own submission prompt, and the count of reports submitted that were not yet resolved",
        "next_step": "submit to programs that do not carry a signal requirement first; the allowance refills as reports resolve, not as they are filed",
    },
    {
        "id": "signal_requirement",
        "rule": "Some programs require a minimum signal before they accept reports from a researcher, and a program can start enforcing it without the researcher changing anything.",
        "status": "documented",
        "applies_when": ["signal_low", "program_requires_signal"],
        "confirm_with": "the program's page showing a signal requirement, and the researcher's signal value",
        "next_step": "read the program's requirement before writing anything; a program with a requirement is not the place to spend the trial allowance",
    },
    {
        "id": "signal_calculation",
        "rule": "Signal is derived from how recent reports were resolved - duplicates, informative closures and self-closures pull it down - over a trailing window rather than a lifetime total.",
        "status": "unconfirmed",
        "applies_when": ["signal_low", "recent_duplicates_or_informative"],
        "confirm_with": "the platform's own signal explanation page, read directly; the window length is not stated in the API",
        "next_step": "do not try to raise signal by filing more reports; the only inputs are resolutions, so a burst of unresolved reports changes nothing",
        "note": "the mechanism is widely described by hunters; the exact window and weights are not published in a form this pipeline has verified",
    },
    {
        "id": "id_verification",
        "rule": "Identity verification is required to submit to bounty-paying programs, while VDPs generally do not require it.",
        "status": "documented",
        "applies_when": ["id_unverified", "program_pays_bounty"],
        "confirm_with": "the submission prompt naming verification, and the program's bounty status",
        "next_step": "if verification is the blocker, that is the owner's decision - it is an identity document and this pipeline never handles one",
    },
    {
        "id": "program_not_accepting",
        "rule": "A program can stop accepting new reports while remaining open for critical ones, so a submission can be refused for a reason that has nothing to do with the researcher.",
        "status": "documented",
        "applies_when": ["program_closed_to_submissions"],
        "confirm_with": "the program's own submission state, which the API exposes as submission_state",
        "next_step": "check submission_state before writing; a closed program is not a personal refusal",
    },
    {
        "id": "rate_limit_cooldown",
        "rule": "Submission is rate limited, and hunters report a cooldown after hitting a daily limit.",
        "status": "unconfirmed",
        "applies_when": ["submitted_many_today"],
        "confirm_with": "the exact wording of the refusal, which usually names the limit; the daily-cooldown behaviour is not in the published docs",
        "next_step": "stop for the day rather than retrying; a cooldown that is reported but undocumented is still a cooldown",
        "note": "the rate limit itself is documented; the daily-limit cooldown and its length are community-reported and are labelled unconfirmed on purpose",
    },
    {
        "id": "second_account_evasion",
        "rule": "Working around a submission limit with another account is a terms violation and makes the position worse, not better.",
        "status": "documented",
        "applies_when": ["considering_another_account"],
        "confirm_with": "nothing - this one needs no confirmation",
        "next_step": "never. A limit that binds one account binds the person behind it",
    },
]


def rule_by_id(rule_id: str) -> Optional[Dict[str, Any]]:
    for r in RULES:
        if r["id"] == rule_id:
            return r
    return None


def diagnose(symptoms: Dict[str, Any]) -> Dict[str, Any]:
    """Rank the rules that fit the symptoms given, with what would confirm each.

    Symptoms are booleans by name, for example:
      {"signal_low": True, "trial_reports_used": True, "program_pays_bounty": True}
    An empty or unrecognised symptom set returns `insufficient`, never a guess.
    """
    given = {k for k, v in symptoms.items() if v}
    scored: List[Dict[str, Any]] = []
    for r in RULES:
        need = set(r["applies_when"])
        hit = need & given
        if not hit:
            continue
        scored.append({
            "rule_id": r["id"],
            "status": r["status"],
            "rule": r["rule"],
            "fits_because": sorted(hit),
            "missing_to_fit": sorted(need - given),
            "confirm_with": r["confirm_with"],
            "next_step": r["next_step"],
            "note": r.get("note"),
            "score": len(hit) / len(need),
        })
    scored.sort(key=lambda x: (-x["score"], x["status"] != "documented", x["rule_id"]))
    if not scored:
        return {
            "causes": [],
            "verdict": "insufficient",
            "next_step": "no rule fits the symptoms given. Record the exact refusal text and the program, because the wording is what identifies the rule.",
        }
    return {
        "causes": scored,
        "verdict": "multiple_possible" if len(scored) > 1 else "one_possible",
        "warning": "a symptom that fits more than one rule is not a diagnosis. Confirm with the evidence named for the leading candidate before acting on it.",
        "never": "never work around a limit with a second account: it is a terms violation, it does not fix the underlying gate, and it makes the position worse",
    }

"""The verification record: what a finding rests on, in words a reader can check.

A report makes sentences. Some of those sentences rest on a capture - a request,
its response, a screenshot, a video frame at a timestamp - and some rest on a
judgement about what the capture means. A reader who cannot tell which is which
is being asked to trust the writer, and a triager who catches one judgement
dressed as an observation discounts the whole report.

So every finding carries three things here:

* **the claim**, stated as one of `observed`, `inferred` or `unproven`. The word
  goes into the report as written. A divergence in status codes is observed; the
  business impact of reading another account's trip is inferred until something
  in the run observed the consequence.
* **the evidence**, each item with its location and its sha256, so a sentence can
  be traced to bytes that were actually captured.
* **what would settle it**, where something is still unproven: the acceptance
  test, in the form of the request that would have to answer differently.

Two artefacts, never one. The raw capture is kept private and hashed; the
redacted copy is what can leave the sandbox. Masking the only copy would make the
claim unverifiable at the moment it was masked, and letting the raw copy out
would put somebody else's data in a report. The record cites the raw hash and
names which copy a reader is looking at.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional

CLAIMS = ("observed", "inferred", "unproven")

# What a policy can say about attaching a recording, and what we do when it says
# nothing. Silence is not consent to publish somebody's screen.
CONSENT_ALLOWED = "allowed"
CONSENT_OFFER = "offer_only"
CONSENT_FORBIDDEN = "forbidden"

_CONSENT_ALLOW = re.compile(
    r"(video|screenshot|screen recording)[^.\n]{0,80}(welcom|encourag|accept|allowed|attach|fine)"
    r"|(welcom|encourag|accept|allowed)[^.\n]{0,40}(video|screenshot|screen recording)",
    re.I,
)
_CONSENT_FORBID = re.compile(
    r"(no|not|never|prohibit|forbid)[^.\n]{0,40}(video|screenshot|recording)", re.I
)

# Patterns that must never leave the sandbox in a redacted copy. Each is a
# masker with a name, so a masked artefact can say what it masked.
MASKERS = (
    ("email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    # Card before phone: a 16-digit number is a card, and the looser phone
    # pattern would otherwise swallow it and lose the name of what was masked.
    ("card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("token", re.compile(r"\b(?:sk|pk|ghp|xox[bap])[_-][A-Za-z0-9_-]{10,}\b")),
    ("phone", re.compile(r"\+?\d[\d\s().-]{7,}\d")),
)


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def mask(text: str, keep: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Mask the patterns that must not leave, and say which ones fired.

    `keep` is for values the run itself chose (a marker), which are not personal
    data and must survive so the evidence still reads.
    """
    kept = [value for value in (keep or []) if value]
    working = text
    fired: Dict[str, int] = {}
    for value in kept:
        working = working.replace(value, "\x00KEEP%d\x00" % kept.index(value))
    for name, pattern in MASKERS:
        working, count = pattern.subn("[%s-masked]" % name, working)
        if count:
            fired[name] = count
    for index, value in enumerate(kept):
        working = working.replace("\x00KEEP%d\x00" % index, value)
    return {"text": working, "masked": fired}


def redact_file(raw_path: str, redacted_path: str, keep: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Write a masked copy and leave the raw file exactly as it was.

    The record carries the raw file's hash as taken here, at verification time,
    and names it that way. It carries no preservation verdict: no hash of this
    file was recorded before redaction, by capture or by intake, in a place this
    function cannot reach, so a comparison written here would compare the file
    with itself. The verdict was removed rather than repaired for that reason,
    and because a boolean has to answer true in the case nobody knows, which is
    the case that matters.
    """
    with open(raw_path, "r", encoding="utf-8", errors="replace") as handle:
        original = handle.read()
    masked = mask(original, keep)
    with open(redacted_path, "w", encoding="utf-8") as handle:
        handle.write(masked["text"])
    return {
        "raw": {
            "location": raw_path,
            "sha256_at_verification": sha256_of(raw_path),
            "leaves_sandbox": False,
        },
        "redacted": {
            "location": redacted_path,
            "sha256": sha256_of(redacted_path),
            "leaves_sandbox": True,
            "masked": masked["masked"],
        },
    }


def consent_from_policy(policy_text: str) -> Dict[str, Any]:
    """Whether a recording may be attached, read from the program's own words."""
    text = policy_text or ""
    forbid = _CONSENT_FORBID.search(text)
    if forbid:
        return {"state": CONSENT_FORBIDDEN, "quote": forbid.group(0)[:200]}
    allow = _CONSENT_ALLOW.search(text)
    if allow:
        return {"state": CONSENT_ALLOWED, "quote": allow.group(0)[:200]}
    return {
        "state": CONSENT_OFFER,
        "quote": None,
        "note": "the policy does not mention recordings, so the report carries the steps and offers the video if triage asks",
    }


def timeline(steps: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The step list the report renders, one entry per action taken."""
    out: List[Dict[str, Any]] = []
    for index, step in enumerate(steps or [], start=1):
        out.append(
            {
                "index": index,
                "action": step.get("action") or "GET",
                "url": step.get("url"),
                "status": step.get("status"),
                "effect": step.get("effect") or "",
                "at": step.get("at"),
                "evidence": step.get("evidence") or [],
            }
        )
    return out


def record(
    statement: str,
    claim: str,
    evidence: Optional[Iterable[Dict[str, Any]]] = None,
    *,
    proven: Optional[Iterable[str]] = None,
    unproven: Optional[Iterable[str]] = None,
    acceptance_test: Optional[str] = None,
) -> Dict[str, Any]:
    """One finding's verification record, with the claim word the report must use."""
    if claim not in CLAIMS:
        raise ValueError(
            "claim must be one of %s; %r would let a judgement read as an observation"
            % (", ".join(CLAIMS), claim)
        )
    items = list(evidence or [])
    if claim == "observed" and not items:
        raise ValueError(
            "an observed claim needs at least one evidence item: a sentence that rests "
            "on a capture has to name the capture"
        )
    for item in items:
        if not item.get("location") or not item.get("sha256"):
            raise ValueError("every evidence item needs a location and a sha256")
    return {
        "statement": statement,
        "claim": claim,
        "evidence": items,
        "proven": list(proven or []),
        "unproven": list(unproven or []),
        "acceptance_test": acceptance_test,
    }


def from_authorization(result: Dict[str, Any]) -> Dict[str, Any]:
    """A verification record for the two-account authorization class.

    The three statuses are the proof. Impact is not observed by the class, so it
    is not claimed: the record says what would have to be shown to claim it.
    """
    state = result.get("state")
    probes = result.get("probes") or []
    statuses = ", ".join("%s=%s" % (p.get("probe"), p.get("status")) for p in probes)
    if state == "diverged":
        finding = (result.get("findings") or [{}])[0]
        return record(
            statement=(
                "Account %s read an object owned by another account: %s"
                % (finding.get("probe"), statuses)
            ),
            claim="observed",
            evidence=[
                {"kind": "response", "location": "run:%s" % p.get("probe"), "sha256": _hash_text(p.get("body") or "")}
                for p in probes
            ],
            proven=[
                "the owner's own request answered %s" % (probes[0].get("status") if probes else "?"),
                "the second account's request answered %s with the object's content"
                % (probes[1].get("status") if len(probes) > 1 else "?"),
            ],
            unproven=[
                "what the other account could do with what it read, beyond reading it",
                "whether the same object is reachable by a third account",
            ],
            acceptance_test=(
                "a request as the second account that returns the owner's bytes, repeated "
                "after the owner's object is changed, would show the read is live rather than cached"
            ),
        )
    if state == "clean":
        # A 200 for the second account is not a finding when the marker is absent:
        # the sentence has to say which of the two facts it rests on.
        return record(
            statement=(
                "The object is scoped to its owner: the owner's response carries the "
                "marker and the second account's does not (%s)" % statuses
            ),
            claim="observed",
            evidence=[
                {"kind": "response", "location": "run:%s" % p.get("probe"), "sha256": _hash_text(p.get("body") or "")}
                for p in probes
            ],
            proven=["the owner sees the object", "the second account does not"],
            unproven=["whether another endpoint exposes the same object"],
            acceptance_test="the same three requests against a second object id",
        )
    return record(
        statement="The object's scoping was not established: %s" % (result.get("reason") or state),
        claim="unproven",
        evidence=[],
        proven=[],
        unproven=["everything: the owner's own request did not show the object"],
        acceptance_test="an owner request that answers 200 with the object before the other two are read",
    )


def _hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def capture_plan(steps: List[Dict[str, Any]], policy_text: str, diverged: bool) -> Dict[str, Any]:
    """What would be captured, and whether a recording may leave at all.

    No divergence, no video: an empty recording of a clean run is a file that
    looks like proof and proves nothing.
    """
    consent = consent_from_policy(policy_text)
    plan: Dict[str, Any] = {
        "steps": timeline(steps),
        "consent": consent,
        "raw": {"keep": True, "leaves_sandbox": False},
        "redacted": {"leaves_sandbox": True},
        "video": None,
    }
    if not diverged:
        plan["video"] = {"state": "not_recorded", "reason": "the run found no divergence to show"}
        return plan
    plan["video"] = {
        "state": "recorded" if consent["state"] != CONSENT_FORBIDDEN else "withheld",
        "attached": consent["state"] == CONSENT_ALLOWED,
        "reason": consent.get("note") or consent.get("quote"),
    }
    return plan


def render(records: Iterable[Dict[str, Any]]) -> str:
    """The verification block a report carries, in plain text."""
    lines: List[str] = []
    for item in records or []:
        lines.append("CLAIM (%s): %s" % (item["claim"], item["statement"]))
        for evidence in item.get("evidence") or []:
            lines.append("  evidence %s at %s sha256=%s" % (evidence.get("kind"), evidence.get("location"), evidence.get("sha256")))
        for proven in item.get("proven") or []:
            lines.append("  proven: %s" % proven)
        for unproven in item.get("unproven") or []:
            lines.append("  unproven: %s" % unproven)
        if item.get("acceptance_test"):
            lines.append("  would be settled by: %s" % item["acceptance_test"])
        lines.append("")
    return "\n".join(lines).strip() + "\n"

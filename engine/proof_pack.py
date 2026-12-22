# -*- coding: utf-8 -*-
"""The proof pack: one customer's claims, and what their evidence is worth.

A customer sends three things: an APK they are authorised to test, the
scope or policy file that authorises it, and the evidence they collected. This
module turns those into one pack. It does not touch the target, it does not send
a request to anybody, and it does not run an exploit: every fact in the pack is
either computed here from the bytes the customer sent, or quoted from the
customer with the fact that it is theirs on its face.

Three verdicts, and no others, each about the evidence rather than the app:

    supported          the evidence carries the claim
    unsupported        the evidence contradicts the claim, or does not carry it
    cannot_determine   the check could not establish either way, and the pack
                       names why and what would settle it

A verdict here is never a statement that the app is safe, that a vulnerability
is confirmed, or that a report will be accepted or paid. Those are claims about
the app and about other people's decisions, and this pack has evidence for
neither. `validate()` refuses pack text that drifts into them.

The defect this module exists to prevent is one level up from the one the rest
of the catalogue prevents. A tool that reports a finding it did not observe
wastes a customer's trust. A pack that treats a customer's log as a fact
certifies it, and the reader reads the pack as verification. So provenance is
per item, in the structure, and not a caveat in a footer:

    derived    Arsenal computed it from the artefact it was given
    supplied   the customer gave it and Arsenal did not verify it

Two consequences are computed rather than written down. `rests_on` says whether
a verdict holds on Arsenal's own reading or only with the customer's evidence
admitted, and `without_supplied` is the same verdict recomputed with every
supplied item withdrawn. A verdict that depends on the customer's own evidence
therefore says so in the field a reader sees first, not in a sentence they may
skip.

The verdict is computed, never declared. `claim()` refuses a `verdict` key, and
`judge()` derives the word from the state of each evidence role the claim
requires. A caller that could type the answer would be the defect this module is
for.

What it does not do: it does not decide whether a finding is worth submitting
(`engine/proof.py` and `engine/acceptance.py` own that), it does not read an APK
(`apk_surface`, `android_manifest_audit` and `apk_deeplink_map` do), and it does
not decide what a program permits (`engine/program_rules.py` quotes the policy
and this module records the quote or the silence).
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

from engine import ai_assistance
from engine import verdict as run_verdict

SUPPORTED = "supported"
UNSUPPORTED = "unsupported"
CANNOT_DETERMINE = "cannot_determine"

VERDICTS = (SUPPORTED, UNSUPPORTED, CANNOT_DETERMINE)

# What each verdict rests on, in the words the pack prints.
MEANING = {
    SUPPORTED: "the evidence in this pack carries the claim",
    UNSUPPORTED: "the evidence contradicts the claim, or does not carry it",
    CANNOT_DETERMINE: "the check could not establish either way, and the pack names why",
}

# The sentences the pack is not allowed to imply. They are about the app, about
# another party's decision, or about a promise this product cannot make.
NOT_SAID = (
    "that the app is free of vulnerabilities",
    "that a vulnerability is confirmed",
    "that a report will be accepted or paid",
    "that the customer is authorised, beyond what their own policy file says",
)

# --------------------------------------------------------------------------
# Provenance
# --------------------------------------------------------------------------

DERIVED = "derived"
SUPPLIED = "supplied"
PROVENANCES = (DERIVED, SUPPLIED)

# Who can produce the evidence a role needs. A fact about the artefact can only
# come from Arsenal: a customer's screenshot of a manifest is not the manifest.
# A fact about a running device can come from either, because Arsenal has no
# device in this deployment and the customer's own observation is the only one
# that exists.
ARSENAL = "arsenal"
EITHER = "either"
WHO = (ARSENAL, EITHER)

# What an evidence item does to the claim it is filed under.
CARRIES = "carries"
CONTRADICTS = "contradicts"
INSUFFICIENT = "insufficient"
CONTEXT = "context"
BEARINGS = (CARRIES, CONTRADICTS, INSUFFICIENT, CONTEXT)

# What a role came out as.
CARRIED = "carried"
CONTRADICTED = "contradicted"
INSUFFICIENT_STATE = "insufficient"
UNAVAILABLE = "unavailable"
ABSENT = "absent"
ROLE_STATES = (CARRIED, CONTRADICTED, INSUFFICIENT_STATE, UNAVAILABLE, ABSENT)

# Text that turns a verdict into an assurance about the app, or into a promise
# about somebody else's decision. Checked against what the pack says, never
# against the words that say what it does not say.
ASSURANCE_WORDS = (
    "secure", "safe", "certified", "guarantee", "guaranteed", "confirmed vulnerability",
    "no vulnerabilities", "vulnerability-free", "bounty", "will be paid", "will be accepted",
    "fully patched", "risk-free", "passes", "cleared for",
)
_NEGATIONS = ("not ", "never ", "no ", "does not ", "cannot ", "isn't ", "is not ")


class PackError(ValueError):
    """A pack this build cannot produce, with the reason it names."""


def _text(value: Any) -> Optional[str]:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


# --------------------------------------------------------------------------
# The records a pack is made of
# --------------------------------------------------------------------------

def evidence_item(
    *,
    id: str,
    role: str,
    kind: str,
    provenance: str,
    source: str,
    shows: str,
    bearing: str = CARRIES,
    excerpt: Optional[str] = None,
    locator: Optional[str] = None,
    sha256: Optional[str] = None,
    run: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """One item of evidence, with where it came from and what it is worth.

    `provenance` is the whole point: `derived` means Arsenal computed this from
    the artefact, `supplied` means the customer sent it and Arsenal did not
    verify it. An item with no provenance is refused rather than defaulted,
    because a default here would silently turn a customer's log into Arsenal's
    own reading.

    `run` is the run record's verdict block for the tool that produced a derived
    item. It is how the existing run verdict reaches this layer: an item whose
    run is `not-checked` examined nothing, so it cannot carry a claim.
    """
    if provenance not in PROVENANCES:
        raise PackError(
            "evidence %s has no usable provenance (%r); it has to say whether Arsenal "
            "derived it or the customer supplied it" % (id, provenance))
    if bearing not in BEARINGS:
        raise PackError("evidence %s has an unknown bearing (%r)" % (id, bearing))
    if not _text(shows):
        raise PackError("evidence %s does not say what it shows" % id)
    if provenance == DERIVED and not _text(source):
        raise PackError("evidence %s is derived and names no source" % id)
    return {
        "id": id,
        "role": role,
        "kind": kind,
        "provenance": provenance,
        "source": _text(source),
        "shows": shows.strip(),
        "bearing": bearing,
        "excerpt": excerpt,
        "locator": locator,
        "sha256": sha256,
        "run": run,
    }


def claim(*, id: str, statement: str, roles: Sequence[Dict[str, Any]],
          claim_class: Optional[str] = None,
          stages: Optional[Sequence[str]] = None,
          steps: Optional[Sequence[Dict[str, Any]]] = None,
          notes: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """A claim the customer makes, and the roles its evidence has to fill.

    A claim that arrives with a verdict is refused. The verdict is what this
    module is for, and a caller that can type it has already answered the
    question the pack exists to answer from the evidence.

    Each role is `{"role": name, "who": "arsenal"|"either", "needs": sentence}`.
    Each step is `{"does": sentence, "using": [evidence id, ...]}`: a
    reproduction step that cites no evidence is a step somebody remembered, not
    one this pack can stand behind, so it is refused.
    """
    payload = dict(roles if isinstance(roles, dict) else {})
    if "verdict" in payload:
        raise PackError("a claim cannot carry its own verdict")
    if not _text(statement):
        raise PackError("claim %s states nothing" % id)
    if not roles:
        raise PackError("claim %s names no evidence role, so nothing could carry it" % id)
    for role in roles:
        if role.get("who") not in WHO:
            raise PackError("claim %s has a role with no owner (%r)" % (id, role.get("who")))
        if not _text(role.get("needs")):
            raise PackError("claim %s has a role that does not say what it needs" % id)
    for step in steps or []:
        if not (step.get("using") or []):
            raise PackError(
                "claim %s has a reproduction step that cites no evidence: %r"
                % (id, step.get("does")))
    return {
        "id": id,
        "statement": statement.strip(),
        "class": claim_class,
        "stages": list(stages or []),
        "roles": [dict(role) for role in roles],
        "steps": [dict(step) for step in (steps or [])],
        "notes": list(notes or []),
    }


def _run_problem(item: Dict[str, Any]) -> Optional[str]:
    """Why a derived item is not evidence after all, or None.

    The run verdict is the existing layer and it is not re-decided here: a run
    that recorded that it examined nothing produced no evidence, however much
    output it printed.
    """
    if item.get("provenance") != DERIVED:
        return None
    block = item.get("run") or {}
    if block.get("verdict") == run_verdict.NOT_CHECKED:
        return ("the run that produced it is not-checked (%s), so it examined nothing "
                "this pack can stand on" % (block.get("reason") or "no reason recorded"))
    return None


def _role_state(role: Dict[str, Any], items: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """What one required role came out as, from the items filed under it."""
    filed = [item for item in items if item.get("role") == role.get("role")]
    settles = role.get("settles")
    if role.get("who") == ARSENAL:
        usable = [item for item in filed if item.get("provenance") == DERIVED]
        if not usable:
            supplied = [item["id"] for item in filed]
            return {
                "role": role.get("role"),
                "state": ABSENT,
                "settles": settles,
                "items": [],
                "reason": role.get("why") or ("only Arsenal can produce this, and no Arsenal check did"
                           + ("; the customer's items cannot stand in for it (%s)"
                              % ", ".join(supplied) if supplied else "")),
            }
    else:
        usable = list(filed)
        if not usable:
            return {
                "role": role.get("role"),
                "state": ABSENT,
                "settles": settles,
                "items": [],
                "reason": role.get("why") or ("nothing was supplied for this, and Arsenal "
                                              "cannot produce it"),
            }

    problems = [(item, _run_problem(item)) for item in usable]
    examined = [item for item, problem in problems if not problem]
    if not examined:
        first, problem = problems[0]
        return {
            "role": role.get("role"),
            "state": UNAVAILABLE,
            "settles": settles,
            "items": [first["id"]],
            "reason": problem,
        }
    ids = [item["id"] for item in examined]
    for item in examined:
        if item.get("bearing") == CONTRADICTS:
            return {"role": role.get("role"), "state": CONTRADICTED, "items": ids,
                    "settles": settles, "reason": item["shows"], "by": item["id"]}
    for item in examined:
        if item.get("bearing") == INSUFFICIENT:
            return {"role": role.get("role"), "state": INSUFFICIENT_STATE, "items": ids,
                    "settles": settles, "reason": item["shows"], "by": item["id"]}
    for item in examined:
        if item.get("bearing") == CARRIES:
            return {"role": role.get("role"), "state": CARRIED, "items": ids,
                    "settles": settles, "reason": item["shows"], "by": item["id"]}
    return {
        "role": role.get("role"),
        "state": ABSENT,
        "items": ids,
        "reason": "the evidence filed under this role is context only: it says nothing "
                  "either way",
    }


def judge(a_claim: Dict[str, Any], evidence: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """The verdict for one claim, computed from the state of its roles.

    The order is the argument, and it is the difference between the two words
    that look alike:

    * a role whose evidence contradicts the claim decides it: the evidence is
      there, and it says the claim is not so;
    * then a role the pack could not fill, or could not fill from Arsenal's own
      reading, is `cannot_determine`: nothing here says the claim is false, and
      nothing here carries it either;
    * then a role whose evidence was examined and does not establish what the
      role needs is `unsupported`: the evidence exists and it fails to carry;
    * everything carried is `supported`.
    """
    items = list(evidence or [])
    roles = [_role_state(role, items) for role in a_claim.get("roles") or []]

    contradicted = [role for role in roles if role["state"] == CONTRADICTED]
    unfilled = [role for role in roles if role["state"] in (UNAVAILABLE, ABSENT)]
    insufficient = [role for role in roles if role["state"] == INSUFFICIENT_STATE]

    if contradicted:
        first = contradicted[0]
        word = UNSUPPORTED
        reason = ("the evidence contradicts the claim: %s (%s, evidence %s)"
                  % (first["reason"], first["role"], first.get("by")))
    elif unfilled:
        first = unfilled[0]
        word = CANNOT_DETERMINE
        reason = ("the check could not establish either way: %s (%s)"
                  % (first["reason"], first["role"]))
    elif insufficient:
        first = insufficient[0]
        word = UNSUPPORTED
        reason = ("the evidence does not carry the claim: %s (%s, evidence %s)"
                  % (first["reason"], first["role"], first.get("by")))
    else:
        word = SUPPORTED
        reason = "every role the claim needs is carried by evidence in this pack"

    without = [item for item in items if item.get("provenance") == DERIVED]
    without_supplied = _verdict_only(a_claim, without)

    return {
        "id": a_claim.get("id"),
        "statement": a_claim.get("statement"),
        "class": a_claim.get("class"),
        "verdict": word,
        "reason": reason,
        "roles": roles,
        "evidence": [item["id"] for item in items
                     if item.get("role") in {role.get("role") for role in a_claim.get("roles") or []}],
        "supporting": sorted({role.get("by") for role in roles if role.get("by")}),
        "rests_on": DERIVED if without_supplied == word else SUPPLIED,
        "without_supplied": without_supplied,
        "steps": list(a_claim.get("steps") or []),
        "notes": list(a_claim.get("notes") or []),
        "gaps": [_gap_of(role) for role in unfilled],
    }


def _verdict_only(a_claim: Dict[str, Any], evidence: Sequence[Dict[str, Any]]) -> str:
    """The verdict alone, for the sensitivity line. No recursion, no gaps."""
    roles = [_role_state(role, list(evidence)) for role in a_claim.get("roles") or []]
    if any(role["state"] == CONTRADICTED for role in roles):
        return UNSUPPORTED
    if any(role["state"] in (UNAVAILABLE, ABSENT) for role in roles):
        return CANNOT_DETERMINE
    if any(role["state"] == INSUFFICIENT_STATE for role in roles):
        return UNSUPPORTED
    return SUPPORTED


def _gap_of(role: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "needs": role["role"],
        "why_missing": role["reason"],
        "settles": role.get("settles"),
        "state": role["state"],
    }


# --------------------------------------------------------------------------
# The pack
# --------------------------------------------------------------------------

def pack(
    *,
    case: Dict[str, Any],
    artefact: Dict[str, Any],
    surface: Optional[Dict[str, Any]] = None,
    policy: Optional[Dict[str, Any]] = None,
    claims: Sequence[Dict[str, Any]],
    evidence: Sequence[Dict[str, Any]],
    runs: Sequence[Dict[str, Any]],
    detections: Optional[Sequence[Dict[str, Any]]] = None,
    redaction: Optional[Dict[str, Any]] = None,
    ai: Optional[Dict[str, Any]] = None,
    gaps: Optional[Sequence[Dict[str, Any]]] = None,
    generated_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble the pack. Every verdict in it is computed here from the evidence.

    The caller supplies records, never verdicts: the claims, the evidence with
    its provenance, the tool runs with the verdict `engine.verdict` gave them,
    the policy quotes, the redaction log and the AI disclosure. A pack that
    arrives with a finding verdict already written is refused.
    """
    findings = []
    for a_claim in claims:
        if "verdict" in a_claim:
            raise PackError("claim %s arrived with its verdict already written"
                            % a_claim.get("id"))
        finding = judge(a_claim, evidence)
        finding["policy"] = _policy_for(a_claim, policy)
        findings.append(finding)

    pack_gaps = list(gaps or [])
    for finding in findings:
        for gap in finding["gaps"]:
            pack_gaps.append(dict(gap, finding=finding["id"], owner=ARSENAL))

    counts = {word: 0 for word in VERDICTS}
    for finding in findings:
        counts[finding["verdict"]] = counts.get(finding["verdict"], 0) + 1

    built = {
        "format": "proof-pack/1",
        "case": dict(case),
        "surface": dict(surface or {}),
        "evidence": [dict(item) for item in evidence],
        "generated_at": generated_at,
        "vocabulary": {
            "verdicts": list(VERDICTS),
            "meaning": dict(MEANING),
            "provenance": {
                DERIVED: "computed by Arsenal from the artefact it was given",
                SUPPLIED: "given by the customer, and not independently verified by Arsenal",
            },
            "not_said": list(NOT_SAID),
        },
        "artefact": dict(artefact),
        "policy": dict(policy or {}),
        "findings": findings,
        "detections": [dict(item) for item in (detections or [])],
        "counts": counts,
        "runs": [dict(run) for run in runs],
        "redaction": redaction or {"items": []},
        "ai": ai if ai is not None else {"used": False},
        "gaps": pack_gaps,
    }
    problems = validate(built)
    if problems:
        raise PackError("the pack this build would produce is not one it can stand behind: %s"
                        % "; ".join(problems))
    return built


def _policy_for(a_claim: Dict[str, Any], policy: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The policy sections a claim's stage rests on, quoted or recorded silent."""
    wanted = set(a_claim.get("stages") or [])
    sections = []
    for section in (policy or {}).get("sections") or []:
        if wanted and section.get("stage") not in wanted:
            continue
        sections.append({
            "stage": section.get("stage"),
            "state": section.get("state"),
            "quote": section.get("quote"),
            "provenance": section.get("provenance"),
        })
    return sections


# --------------------------------------------------------------------------
# Guards
# --------------------------------------------------------------------------

def _assurance(text: str) -> Optional[str]:
    """The assurance word in this sentence, unless the sentence denies it."""
    lowered = (text or "").lower()
    for word in ASSURANCE_WORDS:
        start = lowered.find(word)
        while start != -1:
            window = lowered[max(0, start - 24):start]
            if not any(negation in window for negation in _NEGATIONS):
                return word
            start = lowered.find(word, start + 1)
    return None


def validate(a_pack: Dict[str, Any]) -> List[str]:
    """What this pack cannot say, in the names a refusal can print.

    Three questions, and each one is a defect this product exists to prevent: a
    verdict word outside the three, a finding whose verdict is not the one its
    evidence gives it, and a sentence a customer could quote as assurance about
    the app or as a promise about somebody else's decision.
    """
    problems: List[str] = []
    if not isinstance(a_pack, dict):
        return ["pack"]
    if a_pack.get("format") != "proof-pack/1":
        problems.append("format")
    for finding in a_pack.get("findings") or []:
        word = finding.get("verdict")
        if word not in VERDICTS:
            problems.append("verdict:%s:%s" % (finding.get("id"), word))
        if finding.get("rests_on") not in PROVENANCES:
            problems.append("rests_on:%s" % finding.get("id"))
        for field in ("statement", "reason"):
            hit = _assurance(str(finding.get(field) or ""))
            if hit:
                problems.append("assurance:%s:%s:%s" % (finding.get("id"), field, hit))
        for step in finding.get("steps") or []:
            hit = _assurance(str(step.get("does") or ""))
            if hit:
                problems.append("assurance:%s:step:%s" % (finding.get("id"), hit))
    for item in a_pack.get("redaction", {}).get("items") or []:
        for removal in item.get("removals") or []:
            if not _text(removal.get("why")):
                problems.append("redaction:%s:%s" % (item.get("name"), removal.get("rule")))
            if removal.get("value"):
                problems.append("redaction_value_kept:%s:%s"
                                % (item.get("name"), removal.get("rule")))
    ai = a_pack.get("ai")
    if not isinstance(ai, dict):
        problems.append("ai")
    elif not isinstance(ai.get("used"), bool):
        problems.append("ai.used")
    elif ai.get("used"):
        for field in ("when", "how", "validated_by"):
            if not _text(ai.get(field)):
                problems.append("ai.%s" % field)
        attestation = ai.get("attestation")
        if attestation is not None:
            for field in ai_assistance.ATTESTATION_FIELDS:
                if attestation.get(field) is not True:
                    problems.append("ai.attestation.%s" % field)
    return problems


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

_MARK = {
    DERIVED: "derived by Arsenal",
    SUPPLIED: "supplied by the customer, not verified by Arsenal",
}

_VERDICT_LINE = {
    SUPPORTED: "**supported**",
    UNSUPPORTED: "**unsupported**",
    CANNOT_DETERMINE: "**cannot_determine**",
}


def _cell(text: Any) -> str:
    return str("" if text is None else text).replace("|", "\\|").replace("\n", " ")


def render(a_pack: Dict[str, Any]) -> str:
    """The pack as a reader reads it: every item marked with where it came from."""
    lines: List[str] = []
    add = lines.append

    case = a_pack.get("case") or {}
    add("# Proof pack: %s" % case.get("title", "unnamed case"))
    add("")
    add("Case `%s`. Produced by Curated Arsenal from the files the customer sent. "
        "Nothing in this pack was sent to, installed on, or run against the target."
        % case.get("id", "unset"))
    add("")
    for note in case.get("notes") or []:
        add("> %s" % note)
    if case.get("notes"):
        add("")

    add("## What the verdicts mean")
    add("")
    add("Three words, and they are about the evidence, not about the app.")
    add("")
    add("| verdict | what it rests on |")
    add("| --- | --- |")
    for word in VERDICTS:
        add("| `%s` | %s |" % (word, MEANING[word]))
    add("")
    add("This pack does not say %s." % "; ".join(NOT_SAID) + ".")
    add("")
    add("Every item carries where it came from: **derived by Arsenal** from the "
        "artefact, or **supplied by the customer** and not independently verified. "
        "A verdict that only holds with the customer's evidence admitted says so, "
        "and the pack also prints what the verdict would be with the customer's "
        "items withdrawn.")
    add("")

    counts = a_pack.get("counts") or {}
    add("## The three verdicts")
    add("")
    add("| # | claim | verdict | rests on | with the customer's items withdrawn |")
    add("| --- | --- | --- | --- | --- |")
    for index, finding in enumerate(a_pack.get("findings") or [], start=1):
        add("| %d | %s | %s | %s | %s |"
            % (index, _cell(finding.get("statement")),
               _VERDICT_LINE.get(finding.get("verdict"), finding.get("verdict")),
               finding.get("rests_on"),
               "`%s`" % finding.get("without_supplied")))
    add("")

    artefact = a_pack.get("artefact") or {}
    add("## Hashes and the artefact")
    add("")
    add("| field | value | where it came from |")
    add("| --- | --- | --- |")
    add("| file | %s | supplied by the customer |" % _cell(artefact.get("name")))
    add("| sha256 | `%s` | derived by Arsenal from the bytes it received |"
        % _cell(artefact.get("sha256")))
    add("| bytes | %s | derived by Arsenal |" % _cell(artefact.get("bytes")))
    add("| package | %s | derived by Arsenal from the manifest |"
        % _cell(artefact.get("package")))
    add("| signature | %s | derived by Arsenal |" % _cell(artefact.get("signature_note")))
    add("| build identity | %s | %s |"
        % (_cell(artefact.get("identity_note")),
           "supplied by the customer" if artefact.get("identity_supplied") else "derived by Arsenal"))
    add("")
    if artefact.get("members"):
        add("Members, hashed from the container:")
        add("")
        add("| member | bytes | sha256 |")
        add("| --- | --- | --- |")
        for member in artefact["members"]:
            add("| `%s` | %s | `%s` |"
                % (_cell(member.get("name")), _cell(member.get("size")),
                   _cell(member.get("sha256"))))
        add("")
    if artefact.get("dex_integrity"):
        add("Each DEX checks itself: " + "; ".join(
            "`%s` checksum %s, signature %s"
            % (name, "matches" if body.get("checksum_matches") else "does not match",
               "matches" if body.get("signature_matches") else "does not match")
            for name, body in artefact["dex_integrity"].items()) + ".")
        add("")

    surface = a_pack.get("surface") or {}
    if surface.get("components"):
        add("## Manifest and intent surface")
        add("")
        add("Read from the manifest by Arsenal. `effective` is what the platform does, "
            "which is not always what the attribute says.")
        add("")
        add("| kind | component | declared exported | effective exported | basis | permission | filters |")
        add("| --- | --- | --- | --- | --- | --- | --- |")
        for row in surface["components"]:
            add("| %s | `%s` | %s | %s | %s | %s | %s |"
                % (_cell(row.get("kind")), _cell(row.get("name")),
                   _cell(row.get("declared")), _cell(row.get("effective")),
                   _cell(row.get("basis")), _cell(row.get("permission") or "none"),
                   _cell(row.get("filters"))))
        add("")
    if surface.get("deep_links"):
        add("Deep links, as declared:")
        add("")
        for link in surface["deep_links"]:
            add("- `%s` to `%s` (%s)" % (link.get("uri"), link.get("component"),
                                         link.get("reachable")))
        add("")
    if surface.get("note"):
        add(surface["note"])
        add("")

    if a_pack.get("detections"):
        add("## What Arsenal's own readers reported")
        add("")
        add("A detection is a check that fired. It is not a verdict about the app and not a "
            "finding: the three verdicts below are what the evidence for each claim is worth, "
            "and a detection carries no claim on its own.")
        add("")
        add("| reader | detection | severity | what it saw |")
        add("| --- | --- | --- | --- |")
        for row in a_pack["detections"]:
            add("| `%s` | %s | %s | %s |"
                % (_cell(row.get("tool")), _cell(row.get("title")),
                   _cell(row.get("severity")), _cell(row.get("detail"))))
        add("")

    policy = a_pack.get("policy") or {}
    add("## The policy, quoted or its silence recorded")
    add("")
    document = policy.get("document") or {}
    add("The document is the customer's: `%s`, sha256 `%s`, supplied and not verified "
        "against the program by Arsenal." % (_cell(document.get("name")),
                                             _cell(document.get("sha256"))))
    add("")
    for section in policy.get("sections") or []:
        if section.get("state") == "quoted":
            add("- **%s**: quoted, \"%s\"" % (section.get("stage"), section.get("quote")))
        else:
            add("- **%s**: the document does not address this. Silence is recorded, "
                "and silence is not permission." % section.get("stage"))
    add("")

    for index, finding in enumerate(a_pack.get("findings") or [], start=1):
        add("## Finding %d: %s" % (index, finding.get("statement")))
        add("")
        add("**Verdict: %s.** %s" % (finding.get("verdict"), finding.get("reason")))
        add("")
        if finding.get("verdict") == SUPPORTED and finding.get("rests_on") == SUPPLIED:
            add("> This verdict rests on evidence the customer supplied. Arsenal did not "
                "verify those items independently. With them withdrawn the verdict is "
                "`%s`." % finding.get("without_supplied"))
            add("")
        elif finding.get("verdict") == SUPPORTED:
            add("This verdict holds on Arsenal's own reading of the artefact: with every "
                "customer-supplied item withdrawn it is still `%s`." % finding.get("without_supplied"))
            add("")
        else:
            add("With every customer-supplied item withdrawn the verdict is `%s`."
                % finding.get("without_supplied"))
            add("")
        if finding.get("policy"):
            for section in finding["policy"]:
                if section.get("state") == "quoted":
                    add("Policy, quoted: \"%s\"" % section.get("quote"))
                else:
                    add("Policy: silent on %s. Recorded as silence, not as permission."
                        % section.get("stage"))
            add("")
        add("| role | what the claim needed | came out | carried by |")
        add("| --- | --- | --- | --- |")
        for role in finding.get("roles") or []:
            add("| `%s` | %s | %s | %s |"
                % (_cell(role.get("role")), _cell(role.get("reason")),
                   _cell(role.get("state")), _cell(role.get("by") or "")))
        add("")
        add("| evidence | shows | where it came from |")
        add("| --- | --- | --- |")
        for item_id in finding.get("evidence") or []:
            item = _item(a_pack, item_id)
            add("| `%s` %s | %s | %s |"
                % (item_id, _cell(item.get("kind")), _cell(item.get("shows")),
                   _MARK.get(item.get("provenance"), item.get("provenance"))))
        add("")
        for item_id in finding.get("evidence") or []:
            item = _item(a_pack, item_id)
            if item.get("excerpt"):
                add("`%s` says: %s" % (item_id, item["excerpt"]))
                add("")
        if finding.get("steps"):
            add("Reproduction, from the evidence above:")
            add("")
            for number, step in enumerate(finding["steps"], start=1):
                add("%d. %s (evidence %s)"
                    % (number, step.get("does"), ", ".join(step.get("using") or [])))
            add("")
        if finding.get("gaps"):
            add("Gaps, named:")
            add("")
            for gap in finding["gaps"]:
                add("- `%s`: %s" % (gap.get("needs"), gap.get("why_missing")))
            add("")

    add("## Gaps")
    add("")
    if a_pack.get("gaps"):
        add("| what is needed | finding | why it is missing | who can settle it | what would settle it |")
        add("| --- | --- | --- | --- | --- |")
        for gap in a_pack["gaps"]:
            add("| %s | %s | %s | %s | %s |"
                % (_cell(gap.get("needs")), _cell(gap.get("finding") or "the pack"),
                   _cell(gap.get("why_missing")),
                   _cell(gap.get("owner") or "arsenal"), _cell(gap.get("settles") or "")))
    else:
        add("None: every role the claims needed was filled.")
    add("")

    add("## Redaction log")
    add("")
    redaction = a_pack.get("redaction") or {}
    add("Each file was redacted before it was kept. The hash of what the customer sent and "
        "the hash of what this pack keeps are both recorded, so the redaction can be "
        "checked without the removed values.")
    add("")
    for item in redaction.get("items") or []:
        add("**%s**" % item.get("name"))
        add("")
        add("| | value |")
        add("| --- | --- |")
        add("| sha256 as supplied | `%s` |" % _cell(item.get("sha256_supplied")))
        add("| sha256 as kept | `%s` |" % _cell(item.get("sha256_kept")))
        add("")
        if item.get("removals"):
            add("| line | what was removed | rule | why | replaced with |")
            add("| --- | --- | --- | --- | --- |")
            for removal in item["removals"]:
                add("| %s | %s | `%s` | %s | `%s` |"
                    % (_cell(removal.get("line")), _cell(removal.get("class")),
                       _cell(removal.get("rule")), _cell(removal.get("why")),
                       _cell(removal.get("replacement"))))
        else:
            add("Nothing was removed from this file.")
        add("")

    add("## AI disclosure")
    add("")
    ai = a_pack.get("ai") or {}
    if not ai.get("used"):
        add("Recorded: no AI was used in producing this pack, and the record says so.")
    else:
        add("Recorded: AI was used in producing this pack. The record below says when, how, "
            "and what validated it.")
        attestation = ai.get("attestation")
        if isinstance(attestation, dict) and attestation.get("by"):
            add("")
            add("The researcher attestation is recorded: %s states that the work was "
                "directly discovered, tested and understood."
                % attestation.get("by"))
        else:
            add("")
            add("The researcher attestation is not recorded. It is the customer's to make and "
                "Arsenal cannot make it for them, so it is listed in the gaps rather than "
                "signed here.")
    if ai.get("used"):
        add("")
        add("| | |")
        add("| --- | --- |")
        add("| when | %s |" % _cell(ai.get("when")))
        add("| how | %s |" % _cell(ai.get("how")))
        add("| validated by | %s |" % _cell(ai.get("validated_by")))
        attestation = ai.get("attestation")
        add("| researcher attestation | %s |"
            % (_cell(", ".join("%s: %s" % (name, (attestation or {}).get(name))
                               for name in ai_assistance.ATTESTATION_FIELDS))
               if attestation else "not recorded"))
    add("")

    add("## The runs behind this pack")
    add("")
    add("| tool | verdict | reason | requests sent | files examined |")
    add("| --- | --- | --- | --- | --- |")
    for run in a_pack.get("runs") or []:
        add("| `%s` | `%s` | %s | %s | %s |"
            % (_cell(run.get("tool")), _cell(run.get("verdict")),
               _cell(run.get("reason")), _cell(run.get("requests_sent")),
               _cell(run.get("files_examined"))))
    add("")
    add("Produced %s." % (a_pack.get("generated_at") or "at a time this build did not record"))
    add("")
    return "\n".join(lines)


def _item(a_pack: Dict[str, Any], item_id: str) -> Dict[str, Any]:
    for item in a_pack.get("evidence") or []:
        if item.get("id") == item_id:
            return item
    return {"id": item_id, "kind": "", "shows": "", "provenance": ""}


def tally(findings: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """How many of each verdict, for a caller that only has the findings."""
    counts = {word: 0 for word in VERDICTS}
    for finding in findings or []:
        word = finding.get("verdict")
        if word in counts:
            counts[word] += 1
    return counts

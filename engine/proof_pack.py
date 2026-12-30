# -*- coding: utf-8 -*-
"""The proof pack: one customer's claims, and what the evidence for them is worth.

A customer sends an APK they are authorised to test, the scope or policy file
that authorises it, and the evidence they collected. This module turns those into
one pack. It does not touch the target, it does not send a request to anybody and
it does not run an exploit: every fact in the pack is either computed here from
the bytes the customer sent, observed in a run Arsenal made itself, quoted from
the policy document, or recorded as the customer's and unverified.

Every item carries one tag, and the tag is the whole product:

    recomputed_from_supplied_apk   Arsenal computed it from the APK it holds
    observed_in_local_run          Arsenal observed it by running the app itself
    quoted_from_policy_snapshot    quoted from the policy document it was given
    quoted_from_build_source       quoted from the build's own source at the commit
                                   the signed build records
    client_supplied_unverified     the customer gave it; Arsenal did not verify it
    derived                        computed from other items; takes the weakest
                                   tag of its own inputs, never a tag of its own
    missing                        the check did not run, or nothing was supplied
    contradicted                   the evidence says the opposite

Three of those are strong, and a claim is `supported` only when every link in its
critical chain is one of them. The mapping is fixed here rather than left to a
reviewer:

    contradicted anywhere in a critical chain   -> unsupported
    missing or client_supplied_unverified       -> cannot_determine, never supported
    every critical link strong                  -> supported

Three distinctions the code holds on purpose, because they are where this product
is either honest or worthless:

* A hash detects any difference from the bytes that arrived at receipt. It does
  not by itself establish chain of custody, and it does not prove a screenshot is
  genuine or that a log line happened.
* An APK check proves a property of the delivered copy with that hash. It does
  not prove the copy is the published official build.
* An item derived from the artefact and an item the customer supplied are never
  the same kind of thing, whatever they both assert.

So a supplied item is not upgraded by being hashed, quoted or repeated, and
`render()` refuses to print `supported` while any critical link is
`client_supplied_unverified` or `missing`. The refusal lives in the renderer, not
in a reviewer's habit: a pack that a caller assembled by hand cannot be printed as
supported when its own links say otherwise.

The verdict is computed, never declared: `claim()` refuses a `verdict` key, and
`judge()` derives the word from the tags in the chain. What the pack does not say
is as fixed as what it does: it does not say the app is free of vulnerabilities,
that a vulnerability is confirmed, or that a report will be accepted or paid, and
`validate()` refuses pack text that drifts into any of them.

Two trees, and one path between them. A tool verdict (`found`,
`no_finding_in_checked_scope`, `not-checked`) says what happened in a run; a pack
verdict says whether the evidence supports a claim. A run's `found` reaches a
claim only through a link tagged `recomputed_from_supplied_apk` or
`observed_in_local_run`, which is the tag that says the run's finding is this
item. A claim whose only carrier of a run verdict is a link tagged anything else
is refused as `cannot_determine`, and the refusal names the link that is missing,
so a `found` cannot become a `supported` without the chain being walked.

The pack also carries the coverage of the class library against the taxonomy a
report is filed under: the denominator, the classes that map, the ones the
taxonomy does not describe, the taxonomy version, the date it was read and the
refusal code a finding in an undescribed class gets. That section is inside the
pack rather than in a README beside it, so the limit of the mapping is legible
without leaving the document.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, Iterable, List, Optional, Sequence

from engine import ai_assistance
from engine import verdict as run_verdict

SUPPORTED = "supported"
UNSUPPORTED = "unsupported"
CANNOT_DETERMINE = "cannot_determine"
VERDICTS = (SUPPORTED, UNSUPPORTED, CANNOT_DETERMINE)

MEANING = {
    SUPPORTED: "every critical link is Arsenal's own reading, run or quote",
    UNSUPPORTED: "the evidence contradicts the claim",
    CANNOT_DETERMINE: ("a critical link is the customer's unverified evidence, is missing, "
                       "or was checked and is inconclusive, and the pack names which"),
}

NOT_SAID = (
    "that the app is free of vulnerabilities",
    "that a vulnerability is confirmed",
    "that a report will be accepted or paid",
    "that the customer is authorised, beyond what their own policy file says",
)

# --------------------------------------------------------------------------
# The tags
# --------------------------------------------------------------------------

RECOMPUTED = "recomputed_from_supplied_apk"
OBSERVED = "observed_in_local_run"
QUOTED = "quoted_from_policy_snapshot"
CLIENT = "client_supplied_unverified"
DERIVED = "derived"
MISSING = "missing"
CONTRADICTED = "contradicted"
# The build's own source, as the case holds it at the commit the signed build
# records. It is a quote from a document, not a recomputation from the delivered
# container, so it is weaker than a quote from a policy the pack also hashes.
QUOTED_SOURCE = "quoted_from_build_source"

TAGS = (RECOMPUTED, OBSERVED, QUOTED, QUOTED_SOURCE, CLIENT, DERIVED, MISSING,
        CONTRADICTED)

# The three that carry a claim on their own.
STRONG = (RECOMPUTED, OBSERVED, QUOTED)

# The two tags a run's verdict may reach a claim through. They are the tags that
# say Arsenal itself read or ran the thing, so they are what makes a chain a chain
# rather than a declaration: a run verdict carried by any other tag has not been
# walked, and `judge()` refuses to call that claim supported.
RUN_CARRYING = (RECOMPUTED, OBSERVED)

# The code a finding gets when the taxonomy the report is filed under does not
# describe its class. A refusal, not a push into the nearest heading.
VRT_UNMAPPED = "vrt_class_unmapped"

# Weakest first. `derived` is not in this order because it never survives
# resolution: a derived link is replaced by the weakest tag among its inputs, so a
# derived item is exactly as good as the weakest thing it was computed from.
_WEAKEST_FIRST = (CONTRADICTED, MISSING, CLIENT, QUOTED_SOURCE, QUOTED,
                  OBSERVED, RECOMPUTED)

TAG_MEANING = {
    RECOMPUTED: "computed by Arsenal from the APK it holds",
    OBSERVED: "observed by Arsenal in a run it made itself",
    QUOTED: "quoted from the policy document Arsenal was given",
    QUOTED_SOURCE: "quoted from the build's own source at the commit the signed build records",
    CLIENT: "supplied by the customer, not verified by Arsenal",
    DERIVED: "computed from other items, and no stronger than the weakest of them",
    MISSING: "the check did not run, or nothing was supplied",
    CONTRADICTED: "the evidence says the opposite",
}

# Text that turns a verdict into an assurance about the app, or into a promise
# about somebody else's decision.
ASSURANCE_WORDS = (
    "secure", "safe", "certified", "guarantee", "guaranteed", "confirmed vulnerability",
    "no vulnerabilities", "vulnerability-free", "bounty", "will be paid", "will be accepted",
    "fully patched", "risk-free", "cleared for",
)
_NEGATIONS = ("not ", "never ", "no ", "does not ", "cannot ", "isn't ", "is not ")


class PackError(ValueError):
    """A pack this build cannot produce, or will not print, with the reason named."""


def _text(value: Any) -> Optional[str]:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


# --------------------------------------------------------------------------
# Links and claims
# --------------------------------------------------------------------------

def link(
    *,
    id: str,
    kind: str,
    tag: str,
    shows: str,
    source: Optional[str] = None,
    inputs: Sequence[str] = (),
    locator: Optional[str] = None,
    excerpt: Optional[str] = None,
    sha256: Optional[str] = None,
    run: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """One item of evidence, with what it is and where it came from.

    `derived` is a declaration that this item was computed from `inputs`, and it
    is refused without them: a derived item with nothing behind it is a tag
    nobody can resolve, and resolving it to itself would let a caller launder a
    supplied value into a computed one.

    `run` carries the run record's own verdict block for a tool that produced the
    item, so `not-checked` from `engine/verdict.py` reaches this layer: a run that
    recorded that it examined nothing produced no evidence, whatever it printed.
    """
    if tag not in TAGS:
        raise PackError("link %s has no tag this build knows (%r)" % (id, tag))
    if tag == DERIVED and not inputs:
        raise PackError("link %s is derived and names no input to derive from" % id)
    if not _text(shows):
        raise PackError("link %s does not say what it shows" % id)
    if tag in (RECOMPUTED, OBSERVED) and not _text(source):
        raise PackError("link %s is %s and names no source" % (id, tag))
    return {
        "id": id,
        "kind": kind,
        "tag": tag,
        "shows": shows.strip(),
        "source": _text(source),
        "inputs": list(inputs or []),
        "locator": locator,
        "excerpt": excerpt,
        "sha256": sha256,
        "run": run,
    }


# What a run has to record before it can carry a claim about what another
# application can do. The claim rests on Android's own rule plus proof that a
# genuinely unrelated application reached the component; a run whose caller was
# never recorded carries the rule and none of the proof. Nine facts, and a run
# that is missing any one of them is a missing loop rather than a supported claim.
# Each field says whether null is a value it can legitimately carry. Only
# `permission` can: a component with no android:permission is recorded as null, and
# that is a fact. Everywhere else - a certificate digest, a UID, a version, a hash -
# null means nobody read it, and a field nobody read is a gap, not an absence. A
# record that lets the two look alike is lying by omission, and the pack would name
# a derived comparison while hiding the two digests a reader needs.
CALLER_REQUIREMENTS = (
    ("1 the harness package and the UID it ran as",
     (("probe.caller.harness_package", False), ("probe.caller.harness_uid", False))),
    ("2 a separate application, signed with a different certificate",
     (("probe.caller.harness_certificate_sha256", False),
      ("probe.caller.target_certificate_sha256", False),
      ("probe.caller.certificates_differ", False),
      ("probe.caller.uids_differ", False))),
    # Item 3 carries the caller's identity as Android states it, not as the caller
    # states it. `probe.calling` is ActivityManager's record of who started the
    # activity, taken from `dumpsys activity activities` at the moment of receipt;
    # a UID the harness wrote about itself cannot stand in for it, which is why
    # `probe.caller.harness_self_reported_uid` is kept beside it rather than inside.
    ("3 not a shell, not root, not instrumentation, not the target's UID, "
     "as the system reports the caller",
     (("probe.caller.harness_uid", False), ("probe.caller.target_uid", False),
      ("probe.caller.harness_uid_is_application", False),
      ("probe.caller_chains.dumpsys.uid", False),
      ("probe.caller_chains.dumpsys.package", False))),
    ("4 the raw intent that was sent", (("probe.intent", False),)),
    ("5 the component it addressed", (("probe.component", False),)),
    ("6 the component's exported state, its enabled state, and whether "
     "android:permission guards it",
     (("probe.exported", False), ("probe.enabled", False), ("probe.permission", True))),
    ("7 the Android version and the API level",
     (("probe.device.api", False), ("probe.device.release", False))),
    ("8 the hash of the build that ran", (("apk.sha256", False),)),
    ("9 the raw result", (("probe.response", False),)),
)


def _recorded(record: Any, path: str, nullable: bool = False) -> bool:
    """Whether the record holds a value for this field.

    An absent key is not recorded. A key holding null is recorded only where null is
    a value the field can carry: `permission` null is "no android:permission guards
    it", while a null certificate digest is nobody having read the certificate. Where
    null is not a value, it is a gap, because a reader who takes it for a fact would
    be told the component has no permission when the truth is that nobody looked.
    """
    node = record
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return nullable or node is not None


def record_kind_problem(record: Dict[str, Any]) -> Optional[str]:
    """Why this record cannot be the pack's evidence, or None when it can.

    A dry run proves the capture can see; it is not evidence and never enters the pack.
    A counted run keeps every attempt before it, with its reason, so the run that is
    judged is the first that passed rather than the one that looks best afterwards. A
    record written before this rule carries no `kind`; the pack says so rather than
    pretending the rule was met.
    """
    kind = (record or {}).get("kind")
    if kind is None:
        return ("the record does not say what it is: a capture is a dry run, the counted "
                "run, or legacy_unclassified for one written before this field existed")
    if kind == "legacy_unclassified":
        # Known and accepted: the record predates the field and says so, which is not
        # the same as a record that says nothing.
        return None
    if kind != "evidence":
        return ("this record is a %s, not evidence: a dry run proves the capture can "
                "see and is never counted" % kind)
    attempts = (record or {}).get("attempts") or []
    if not attempts:
        return ("the record carries no attempts, so nothing shows what ran before the "
                "counted one")
    for index, attempt in enumerate(attempts, 1):
        if not attempt.get("kind"):
            return ("attempt %d does not say whether it was a dry run or the counted run"
                    % index)
        if attempt.get("outcome") != "pass" and not attempt.get("reason"):
            return ("attempt %d (%s) did not pass and does not say why"
                    % (index, attempt.get("kind")))
    if not any(attempt.get("kind") == "evidence" and attempt.get("outcome") == "pass"
               for attempt in attempts):
        return "no attempt in the record is a counted run that passed"
    return None


def caller_gaps(record: Dict[str, Any]) -> List[str]:
    """Which of the nine this run does not record, named the way a reader needs them."""
    gaps = []
    chains = ((record or {}).get("probe") or {}).get("caller_chains") or {}
    if chains.get("disagree"):
        gaps.append("the two chains name different callers: %s" % chains["disagree"]["why"])
    caller = ((record or {}).get("probe") or {}).get("caller") or {}
    if caller.get("harness_uid_agrees") is False:
        gaps.append("the UID the harness reported about itself (%s) is not the UID "
                    "PackageManager gives it (%s), so the run contradicts itself about "
                    "who called" % (caller.get("harness_self_reported_uid"),
                                    caller.get("harness_uid")))
    for label, fields in CALLER_REQUIREMENTS:
        missing = [path for path, nullable in fields
                   if not _recorded(record, path, nullable)]
        if missing:
            gaps.append("%s (missing %s)" % (label, ", ".join(missing)))
    return gaps


def claim(*, id: str, statement: str, chain: Sequence[str],
          claim_class: Optional[str] = None,
          context: Sequence[str] = (),
          would_change: Optional[str] = None,
          steps: Optional[Sequence[Dict[str, Any]]] = None,
          notes: Optional[Sequence[str]] = None,
          requires: Optional[str] = None,
          **extra: Any) -> Dict[str, Any]:
    """A claim the customer makes, and the critical chain it has to stand on.

    `chain` is the ordered list of link ids the claim needs, and it is critical by
    definition. `context` is evidence shown beside the claim that does not decide
    it. A claim that arrives with a verdict is refused, because the verdict is
    what this module is for.

    `would_change` is the missing link in the customer's own terms: what evidence
    would move this verdict. It is a request, not a finding, and a claim without
    one is refused, because a pack that says "unsupported" and stops has not told
    the customer what to send next.
    """
    if "verdict" in extra:
        raise PackError("claim %s carries its own verdict, and a verdict is computed here"
                        % id)
    if extra:
        raise PackError("claim %s carries fields this build does not know: %s"
                        % (id, ", ".join(sorted(extra))))
    if not _text(statement):
        raise PackError("claim %s states nothing" % id)
    if not chain:
        raise PackError("claim %s names no critical link, so nothing could carry it" % id)
    if not _text(would_change):
        raise PackError("claim %s does not say what evidence would change its verdict" % id)
    if requires is not None and requires != "unrelated_caller":
        raise PackError("claim %s asks for %r, and this build only knows the requirement "
                        "\"unrelated_caller\"" % (id, requires))
    for step in steps or []:
        if not (step.get("using") or []):
            raise PackError("claim %s has a reproduction step that cites no link: %r"
                            % (id, step.get("does")))
    return {
        "id": id,
        "statement": statement.strip(),
        "class": claim_class,
        "chain": list(chain),
        "context": list(context or []),
        "would_change": would_change.strip(),
        "steps": [dict(step) for step in (steps or [])],
        "notes": list(notes or []),
        "requires": requires,
    }


def _by_id(links: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {item["id"]: item for item in links or []}


def resolve(link_id: str, links: Dict[str, Dict[str, Any]], seen: Optional[set] = None) -> str:
    """The tag a link really has, with `derived` resolved to its weakest input."""
    seen = set() if seen is None else seen
    if link_id in seen:
        raise PackError("link %s is derived from itself, directly or through a loop" % link_id)
    seen.add(link_id)
    item = links.get(link_id)
    if item is None:
        return MISSING
    tag = item.get("tag")
    if tag != DERIVED:
        return tag
    tags = [resolve(inner, links, seen) for inner in item.get("inputs") or []]
    if not tags:
        raise PackError("link %s is derived and resolves to nothing" % link_id)
    return weakest(tags)


def weakest(tags: Iterable[str]) -> str:
    """The weakest tag in a set, by the order the mapping is written in."""
    tags = [tag for tag in tags if tag]
    if not tags:
        return MISSING
    for candidate in _WEAKEST_FIRST:
        if candidate in tags:
            return candidate
    return MISSING


def verdict_for_tag(tag: str) -> str:
    """The verdict a claim's weakest link gives it. One mapping, in one place.

    `contradicted` is the only route to `unsupported`: it is the one tag that says
    the evidence says the opposite, so nothing weaker may be reported as if it
    did. `missing` and `client_supplied_unverified` are `cannot_determine`, and so
    is evidence that was checked and could not settle the question - a run the
    verdict layer recorded as `not-checked` reaches this layer as `missing`, with
    the run's own reason, and that is the inconclusive case rather than a
    contradiction. Every strong tag gives `supported`.

    This function exists so the mapping cannot drift into the two places that
    compute a verdict (`judge` and `expected_verdict`): a future edit that wants a
    weak claim promoted has to change this one table, and the tests walk the
    sample through it.
    """
    if tag == CONTRADICTED:
        return UNSUPPORTED
    if tag in STRONG:
        return SUPPORTED
    return CANNOT_DETERMINE


# The reasons `engine/verdict.py` gives a run that examined something and could not
# settle the question. They are the inconclusive case, and the pack says so in
# those words: a reader who meets `missing` must not read it as "nobody looked".
INCONCLUSIVE_REASONS = ("run_partial", "diagnostics", "truncated", "tentative_only",
                        "error_reported")


def _run_problem(item: Dict[str, Any]) -> Optional[str]:
    """Why the run behind this item cannot carry a claim, or None.

    Two tool verdicts rule a link out. `not-checked` means the run examined
    nothing, so it produced no evidence whatever it printed.
    `no_finding_in_checked_scope` means the run examined its scope and found
    nothing there, which is the opposite of the finding a claim needs. `found` is
    the only tool verdict a claim can stand on, and even that one has to arrive
    through a link tagged the way this module tags its own reading or its own run.
    """
    block = item.get("run") or {}
    word = block.get("verdict")
    if word == run_verdict.NOT_CHECKED:
        reason = block.get("reason") or "no reason recorded"
        if reason in INCONCLUSIVE_REASONS:
            return ("the run examined the question and could not settle it (%s), so this "
                    "link is inconclusive rather than absent" % reason)
        return ("the run that produced it is not-checked (%s), so it examined nothing"
                % reason)
    if word == run_verdict.NO_FINDING_IN_CHECKED_SCOPE:
        limits = block.get("limits") or {}
        return ("the run that produced it reported no finding in the scope it checked "
                "(%s, %s, at %s), so it cannot carry a claim about one"
                % (limits.get("surface") or "no surface recorded",
                   limits.get("check_class") or "no class of check recorded",
                   limits.get("at") or "no time recorded"))
    return None


def _unwalked_run(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The first link that carries a run verdict without the tag that walks it.

    A tool verdict says what happened in a run; a pack verdict says whether the
    evidence supports a claim. The only path from the first to the second is a
    link tagged `recomputed_from_supplied_apk` or `observed_in_local_run`, which is
    the tag asserting that the run's finding is this item. A chain that carries a
    run verdict on a link tagged anything else has taken the tool's `found` and
    used it as the claim's `supported` without walking the chain, and this is
    where that is caught rather than argued about in review.
    """
    for item in finding.get("chain") or []:
        if item.get("run_verdict") and item.get("tag") not in RUN_CARRYING:
            return item
    return None


def _unwalked_sentence(item: Dict[str, Any]) -> str:
    return ("the claim cannot be determined: the run verdict on %s (%s) is not carried by "
            "a link tagged %s or %s, so the tool's word is not evidence in this pack. The "
            "missing link is %s tagged %s or %s, carrying what the run found"
            % (item.get("id"), _TAG_SHORT.get(item.get("tag"), item.get("tag")),
               RECOMPUTED, OBSERVED, item.get("id"), RECOMPUTED, OBSERVED))


def judge(a_claim: Dict[str, Any], links: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """The verdict for one claim, computed from the tags in its critical chain.

    The order is the argument, and it is fixed: a contradiction anywhere decides
    the claim whatever else is present; then a missing link or the customer's own
    unverified evidence decides it the other way, and never as supported; only a
    chain of strong tags reaches supported.
    """
    index = _by_id(links)
    chain = []
    for link_id in a_claim.get("chain") or []:
        item = index.get(link_id) or {"id": link_id, "tag": MISSING, "shows": "no such link"}
        tag = resolve(link_id, index)
        problem = _run_problem(item)
        if problem and tag in STRONG:
            tag = MISSING
        chain.append({
            "id": link_id,
            "kind": item.get("kind"),
            "tag": tag,
            "declared": item.get("tag"),
            "shows": item.get("shows"),
            "problem": problem,
            # The tool verdict this link carries, when it carries one: the pack
            # shows which links a run's word arrived on, so a reader can see the
            # path from a run to a claim rather than take it on trust.
            "run_verdict": (item.get("run") or {}).get("verdict")
                           if isinstance(item.get("run"), dict) else None,
            "caller_gaps": (item.get("run") or {}).get("caller_gaps")
                           if isinstance(item.get("run"), dict) else None,
        })
    tag = weakest(item["tag"] for item in chain)
    word = verdict_for_tag(tag)
    if word == UNSUPPORTED:
        first = next(item for item in chain if item["tag"] == CONTRADICTED)
        reason = "the evidence contradicts the claim: %s (%s)" % (first["shows"], first["id"])
    elif word == CANNOT_DETERMINE:
        same = [item for item in chain if item["tag"] == tag]
        first = same[0] if same else next(item for item in chain
                                          if item["tag"] not in STRONG)
        if first.get("problem"):
            reason = ("the claim cannot be determined: %s is missing because %s"
                      % (first["id"], first["problem"]))
        else:
            reason = ("the claim cannot be determined: %s is %s (%s)"
                      % (first["id"], _TAG_SHORT.get(first["tag"], first["tag"]),
                         first["shows"]))
    else:
        reason = "every critical link is Arsenal's own reading, run or quote"

    # The second tree: a tool verdict is not a pack verdict. A chain that reaches
    # supported while a run verdict rides on a link tagged anything but Arsenal's
    # own reading or run has converted `found` into `supported` without walking
    # the chain, and that is refused here rather than printed.
    if word == SUPPORTED:
        stray = _unwalked_run({"chain": chain})
        if stray:
            word = CANNOT_DETERMINE
            reason = _unwalked_sentence(stray)

    # A claim about what another application can do is a claim about a caller, and a
    # run whose caller was never recorded cannot carry it. The verdict drops here, on
    # the record's own contents, and the sentence names the field that is missing so
    # the customer knows what to send rather than only that something is absent.
    if word == SUPPORTED and a_claim.get("requires") == "unrelated_caller":
        gaps = []
        for item in chain:
            gaps.extend(item.get("caller_gaps") or [])
        if gaps:
            word = CANNOT_DETERMINE
            reason = ("the claim cannot be determined: the run it rests on does not record "
                      "%s, and a claim about what another application can do rests on a "
                      "caller whose identity, signature and result were observed rather "
                      "than assumed" % "; ".join(gaps))

    return {
        "id": a_claim.get("id"),
        "statement": a_claim.get("statement"),
        "class": a_claim.get("class"),
        "verdict": word,
        "tag": tag,
        "reason": reason,
        "chain": chain,
        "context": list(a_claim.get("context") or []),
        "would_change": a_claim.get("would_change"),
        "requires": a_claim.get("requires"),
        "steps": list(a_claim.get("steps") or []),
        "notes": list(a_claim.get("notes") or []),
    }


def expected_verdict(finding: Dict[str, Any]) -> str:
    """The verdict the tags in a finding's own chain support. Never trusts the word."""
    tags = [item.get("tag") for item in finding.get("chain") or []]
    word = verdict_for_tag(weakest(tags))
    if word == SUPPORTED:
        # The same rule `judge()` applies, read from the chain the finding carries:
        # a run verdict on a link that is not Arsenal's own reading or run is not
        # a walked chain, so it cannot be supported here either.
        if _unwalked_run(finding):
            return CANNOT_DETERMINE
        # And the caller rule, read the same way: a claim that needs an unrelated
        # caller cannot stand while the run it rests on leaves one of the nine out.
        if finding.get("requires") == "unrelated_caller":
            for item in finding.get("chain") or []:
                if item.get("caller_gaps"):
                    return CANNOT_DETERMINE
    return word


# --------------------------------------------------------------------------
# Coverage: how much of the class library the taxonomy can file
# --------------------------------------------------------------------------

def vrt_coverage(root: Optional[str] = None) -> Dict[str, Any]:
    """How many of the library's classes the taxonomy can file, and which it cannot.

    Computed from the rows rather than written down: the denominator is the class
    library, the rows are `config/bugcrowd_vrt_map.json`, and every mapped id is
    resolved against the vendored taxonomy, so an id that has drifted out of the
    taxonomy counts as a refusal here instead of as a mapping. The refusal code is
    the one a finding in an undescribed class gets, and the date is when the map
    was last read against the taxonomy, recorded in the map itself.
    """
    from engine import bugcrowd_vrt, class_library

    base = root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(base, "config", "bugcrowd_vrt_map.json")
    with open(path, "r", encoding="utf-8") as handle:
        mapping = json.load(handle)
    rows = mapping.get("classes") or {}
    library = [entry["id"] for entry in class_library.CLASSES]

    mapped: List[str] = []
    needs_variant: List[str] = []
    unmapped: List[Dict[str, Any]] = []
    for class_id in library:
        row = rows.get(class_id) or {}
        state = row.get("state")
        found = (bugcrowd_vrt.resolve(row.get("vrt_id"))
                 if row.get("vrt_id") else {"found": False})
        if state in ("mapped", "needs_variant") and found.get("found"):
            mapped.append(class_id)
            if state == "needs_variant" or (found.get("entry") or {}).get("children"):
                needs_variant.append(class_id)
            continue
        if not row:
            why = "the class map has no row for this class"
        elif row.get("vrt_id") and not found.get("found"):
            why = ("the class map names %r and the taxonomy this build carries does not "
                   "have it" % row.get("vrt_id"))
        else:
            why = row.get("why")
        unmapped.append({
            "class": class_id,
            "refusal_code": VRT_UNMAPPED,
            "why": why,
            "candidates": list(row.get("candidates") or []),
        })

    counts = bugcrowd_vrt.counts()
    taxonomy = {
        "name": "Bugcrowd Vulnerability Rating Taxonomy",
        "version": str(mapping.get("taxonomy_version") or ""),
        "release_date": counts.get("release_date"),
        "source": "config/bugcrowd_vrt_map.json, checked against the vendored taxonomy",
        "sha256": counts.get("sha256"),
    }
    coverage = {
        "library_classes": len(library),
        "mapped": len(mapped),
        "needs_variant": len(needs_variant),
        "unmapped": unmapped,
        "taxonomy": taxonomy,
        "read_at": mapping.get("read_at"),
        "refusal_code": VRT_UNMAPPED,
    }
    coverage["sentence"] = (
        "%d of the library's %d classes map to an entry in %s %s, and %d of those need a "
        "variant chosen before a priority exists. %d %s refused: %s, each with `%s` rather "
        "than the nearest heading. The mapping was read against the taxonomy on %s."
        % (coverage["mapped"], coverage["library_classes"], taxonomy["name"],
           taxonomy["version"], coverage["needs_variant"], len(unmapped),
           "is" if len(unmapped) == 1 else "are",
           ", ".join("`%s`" % row["class"] for row in unmapped) or "none",
           VRT_UNMAPPED, coverage["read_at"] or "a date the map does not record"))
    return coverage


# --------------------------------------------------------------------------
# Intake: the files the customer sent, and whether they are still those files
# --------------------------------------------------------------------------

def digest(path: str) -> str:
    with open(path, "rb") as handle:
        body = handle.read()
    return hashlib.sha256(body).hexdigest()


def intake_record(files: Sequence[Dict[str, str]], *, received_at: str) -> Dict[str, Any]:
    """What was received, hashed once, at intake.

    Every later read of a supplied file is checked against this record. A file
    whose bytes are not the bytes that were hashed at intake is not a file this
    pack can quote, and it is recorded as `contradicted` rather than as unverified:
    the pack is not looking at what the customer sent.
    """
    items = []
    for entry in files:
        path = entry["path"]
        items.append({
            "name": entry.get("name") or path.rsplit("/", 1)[-1],
            "sha256": digest(path),
            "bytes": os.path.getsize(path),
        })
    return {"received_at": received_at, "files": items}


def intake_problem(name: str, path: str, intake: Dict[str, Any]) -> Optional[str]:
    """Why this file is not the file that was hashed at intake, or None."""
    for entry in (intake or {}).get("files") or []:
        if entry.get("name") == name:
            try:
                now = digest(path)
            except OSError:
                return "the file that was hashed at intake is no longer there"
            if now != entry.get("sha256"):
                return ("the file is not the one hashed at intake: intake recorded %s, the "
                        "file on disk hashes to %s" % (entry.get("sha256"), now))
            return None
    return "the file is not in the intake record, so nothing here says what it is"


# --------------------------------------------------------------------------
# The pack
# --------------------------------------------------------------------------

def pack(
    *,
    case: Dict[str, Any],
    artefact: Dict[str, Any],
    policy: Dict[str, Any],
    claims: Sequence[Dict[str, Any]],
    links: Sequence[Dict[str, Any]],
    runs: Sequence[Dict[str, Any]],
    intake: Optional[Dict[str, Any]] = None,
    local_run: Optional[Dict[str, Any]] = None,
    surface: Optional[Dict[str, Any]] = None,
    detections: Optional[Sequence[Dict[str, Any]]] = None,
    redaction: Optional[Dict[str, Any]] = None,
    ai: Optional[Dict[str, Any]] = None,
    time: Optional[Dict[str, Any]] = None,
    gaps: Optional[Sequence[Dict[str, Any]]] = None,
    coverage: Optional[Dict[str, Any]] = None,
    generated_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble the pack. Every verdict in it is computed from the tags."""
    findings = []
    for a_claim in claims:
        if "verdict" in a_claim:
            raise PackError("claim %s arrived with its verdict already written"
                            % a_claim.get("id"))
        findings.append(judge(a_claim, links))

    counts = {word: 0 for word in VERDICTS}
    for finding in findings:
        counts[finding["verdict"]] += 1

    built = {
        "format": "proof-pack/2",
        "case": dict(case),
        "generated_at": generated_at,
        "vocabulary": {
            "verdicts": list(VERDICTS),
            "meaning": dict(MEANING),
            "tags": {tag: TAG_MEANING[tag] for tag in TAGS},
            "strong": list(STRONG),
            "not_said": list(NOT_SAID),
        },
        "artefact": dict(artefact),
        "surface": dict(surface or {}),
        "policy": dict(policy or {}),
        "coverage": dict(coverage or {}),
        "findings": findings,
        "counts": counts,
        "links": [dict(item) for item in links],
        "runs": [dict(run) for run in runs],
        "intake": intake or {"files": []},
        "local_run": dict(local_run or {}),
        "detections": [dict(item) for item in (detections or [])],
        "redaction": redaction or {"items": []},
        "ai": ai if ai is not None else {"used": False},
        "time": time or {"phases": []},
        "gaps": list(gaps or []),
    }
    problems = validate(built)
    if problems:
        raise PackError("the pack this build would produce is not one it can stand behind: %s"
                        % "; ".join(problems))
    return built


def _assurance(text: str) -> Optional[str]:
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
    """What this pack cannot say, in the names a refusal can print."""
    problems: List[str] = []
    if not isinstance(a_pack, dict):
        return ["pack"]
    if a_pack.get("format") != "proof-pack/2":
        problems.append("format")
    for finding in a_pack.get("findings") or []:
        word = finding.get("verdict")
        if word not in VERDICTS:
            problems.append("verdict:%s:%s" % (finding.get("id"), word))
            continue
        expected = expected_verdict(finding)
        if word != expected:
            problems.append("verdict_not_computed:%s:%s:%s"
                            % (finding.get("id"), word, expected))
        if word == SUPPORTED and any(
                item.get("tag") not in STRONG for item in finding.get("chain") or []):
            problems.append("supported_on_weak_link:%s" % finding.get("id"))
        for field in ("statement", "reason", "would_change"):
            hit = _assurance(str(finding.get(field) or ""))
            if hit:
                problems.append("assurance:%s:%s:%s" % (finding.get("id"), field, hit))
        for step in finding.get("steps") or []:
            hit = _assurance(str(step.get("does") or ""))
            if hit:
                problems.append("assurance:%s:step:%s" % (finding.get("id"), hit))
        if word == SUPPORTED:
            stray = _unwalked_run(finding)
            if stray:
                problems.append("run_verdict_without_a_link:%s:%s"
                                % (finding.get("id"), stray.get("id")))

    coverage = a_pack.get("coverage")
    if not isinstance(coverage, dict) or not coverage:
        problems.append("coverage")
    else:
        total = coverage.get("library_classes")
        mapped = coverage.get("mapped")
        unmapped = coverage.get("unmapped")
        if not isinstance(total, int) or not isinstance(mapped, int) \
                or not isinstance(unmapped, list):
            problems.append("coverage.counts")
        elif mapped + len(unmapped) != total:
            problems.append("coverage.arithmetic:%d:%d:%d"
                            % (mapped, len(unmapped), total))
        if not _text(coverage.get("read_at")):
            problems.append("coverage.read_at")
        if not _text((coverage.get("taxonomy") or {}).get("version")):
            problems.append("coverage.taxonomy")
        for row in unmapped if isinstance(unmapped, list) else []:
            if not _text(row.get("refusal_code")):
                problems.append("coverage.refusal_code:%s" % row.get("class"))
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
    for phase in (a_pack.get("time") or {}).get("phases") or []:
        if phase.get("seconds") is None and not _text(phase.get("why")):
            problems.append("time:%s:unmeasured_without_reason" % phase.get("phase"))
    return problems


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

_TAG_SHORT = {
    RECOMPUTED: "recomputed from the APK",
    OBSERVED: "observed in a local run",
    QUOTED: "quoted from the policy",
    CLIENT: "client-supplied, unverified",
    DERIVED: "derived",
    MISSING: "missing",
    CONTRADICTED: "contradicted",
}


def _sentence(text: Any) -> str:
    """A sentence with its capital and its full stop, for prose the pack prints."""
    body = str(text or "").strip()
    if not body:
        return ""
    body = body[:1].upper() + body[1:]
    return body if body.endswith((".", "!", "?")) else body + "."


def _cell(text: Any) -> str:
    return str("" if text is None else text).replace("|", "\\|").replace("\n", " ")


def render(a_pack: Dict[str, Any],
           perspective: Optional[Dict[str, Any]] = None) -> str:
    """The pack as a reader reads it, with the tag on every item.

    `perspective` is the argument layer: when one is passed, its section is written
    from this pack's own facts and placed with the vocabulary, before the verdicts.
    It changes no verdict and no cell - the section says in its own first paragraph
    that it decides no verdict, and `render(pack)` without it produces the document
    this build produced before the layer existed, byte for byte.

    This function refuses to print `supported` for a finding whose own chain
    carries a tag that cannot support it. The refusal is here rather than in a
    reviewer's habit: a pack assembled by hand, or by a caller that wrote its own
    verdict, does not reach a reader as supported.
    """
    for finding in a_pack.get("findings") or []:
        if finding.get("verdict") != SUPPORTED:
            continue
        weak = [item for item in finding.get("chain") or []
                if item.get("tag") not in STRONG]
        if weak:
            raise PackError(
                "refusing to render %s as supported: critical link %s is %s"
                % (finding.get("id"), weak[0].get("id"), weak[0].get("tag")))
        stray = _unwalked_run(finding)
        if stray:
            raise PackError(
                "refusing to render %s as supported: the run verdict on %s is not carried "
                "by a link tagged %s or %s, so the path from the tool's word to this claim "
                "was never walked"
                % (finding.get("id"), stray.get("id"), RECOMPUTED, OBSERVED))
        if expected_verdict(finding) != SUPPORTED:
            raise PackError("refusing to render %s as supported: its own tags do not "
                            "support that verdict" % finding.get("id"))

    lines: List[str] = []
    add = lines.append
    case = a_pack.get("case") or {}

    add("# Proof pack: %s" % case.get("title", "unnamed case"))
    add("")
    add("Case `%s`, produced by Curated Arsenal from the files the customer sent. "
        "Nothing in this pack was sent to, installed on, or run against the customer's "
        "target." % case.get("id", "unset"))
    add("")
    for note in case.get("notes") or []:
        add("> %s" % note)
    if case.get("notes"):
        add("")
    add("Three claims about one build. One is contradicted by the evidence: what the "
        "activity returns is a constant in the build, not a credential issued to a "
        "session. Two cannot be determined from it, and the pack names the loop each one "
        "is missing: the caller's identity was never recorded, and the screenshot is not "
        "bound to this build. A pack that answered all three the same way would be worth "
        "nothing to the person who sent the build.")
    add("")

    add("## What the words mean")
    add("")
    add("Three verdicts, about the evidence and never about the app.")
    add("")
    add("| verdict | what it rests on |")
    add("| --- | --- |")
    for word in VERDICTS:
        add("| `%s` | %s |" % (word, MEANING[word]))
    add("")
    add("Every item carries one tag, and a claim is only as strong as the weakest tag "
        "in its critical chain.")
    add("")
    add("| tag | what it is |")
    add("| --- | --- |")
    for tag in TAGS:
        add("| `%s` | %s%s |"
            % (tag, TAG_MEANING[tag],
               " (never a final tag: it resolves to its weakest input)" if tag == DERIVED else ""))
    add("")
    add("This pack does not say %s." % "; ".join(NOT_SAID))
    add("")

    if perspective is not None:
        from engine import perspective as perspective_module

        lines.extend(perspective_module.argument(a_pack, perspective))

    counts = a_pack.get("counts") or {}
    add("## The verdicts")
    add("")
    add("| # | claim | verdict | weakest link |")
    add("| --- | --- | --- | --- |")
    for index, finding in enumerate(a_pack.get("findings") or [], start=1):
        add("| %d | %s | **%s** | `%s` |"
            % (index, _cell(finding.get("statement")), finding.get("verdict"),
               finding.get("tag")))
    add("")

    coverage = a_pack.get("coverage") or {}
    if coverage:
        _render_coverage(add, coverage)

    artefact = a_pack.get("artefact") or {}
    add("## The artefact")
    add("")
    add("| field | value | tag |")
    add("| --- | --- | --- |")
    add("| file | %s | `%s` |" % (_cell(artefact.get("name")), artefact.get("tag", CLIENT)))
    add("| sha256 | `%s` | `%s` |"
        % (_cell(artefact.get("sha256")), RECOMPUTED))
    add("| bytes | %s | `%s` |" % (_cell(artefact.get("bytes")), RECOMPUTED))
    add("| package | %s | `%s` |" % (_cell(artefact.get("package")), RECOMPUTED))
    add("| signature | %s | `%s` |" % (_cell(artefact.get("signature_note")), RECOMPUTED))
    add("| build identity | %s | `%s` |"
        % (_cell(artefact.get("identity_note")), CLIENT))
    add("")
    add(artefact.get("no_modification")
        or "Nothing in this pipeline modifies or re-signs a build.")
    add("")
    add("The hash detects any difference from the bytes that arrived at Arsenal. It does "
        "not by itself establish chain of custody, it does not prove the file is the "
        "vendor's published build, and it does not make anything else in this pack true.")
    add("")
    if artefact.get("members"):
        add("| member | bytes | sha256 |")
        add("| --- | --- | --- |")
        for member in artefact["members"]:
            add("| `%s` | %s | `%s` |"
                % (_cell(member.get("name")), _cell(member.get("size")),
                   _cell(member.get("sha256"))))
        add("")

    surface = a_pack.get("surface") or {}
    if surface.get("components"):
        add("## Manifest and intent surface")
        add("")
        add("Read by Arsenal from the manifest of the delivered copy. `effective` is "
            "what the platform does, which is not always what the attribute says.")
        add("")
        add("| kind | component | declared exported | effective exported | basis | permission |")
        add("| --- | --- | --- | --- | --- | --- |")
        for row in surface["components"]:
            add("| %s | `%s` | %s | %s | %s | %s |"
                % (_cell(row.get("kind")), _cell(row.get("name")),
                   _cell(row.get("declared")), _cell(row.get("effective")),
                   _cell(row.get("basis")), _cell(row.get("permission") or "none")))
        add("")
    if surface.get("deep_links"):
        add("The deep links the manifest declares, and the component each one reaches:")
        add("")
        add("| link | component | reachable by another app |")
        add("| --- | --- | --- |")
        for link in surface["deep_links"]:
            add("| `%s` | `%s` | %s |"
                % (_cell(link.get("uri")), _cell(link.get("component")),
                   _cell(link.get("reachable"))))
        add("")
    if surface.get("counts"):
        add(surface["counts"])
        add("")
    if surface.get("note"):
        add(surface["note"])
        add("")

    if a_pack.get("detections"):
        add("## What Arsenal's own readers reported")
        add("")
        add("A detection is a check that fired. It is not a verdict about the app and it "
            "carries no claim on its own.")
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
    add("The document is the customer's: `%s`, sha256 `%s`, `%s`."
        % (_cell(document.get("name")), _cell(document.get("sha256")), CLIENT))
    add("")
    for section in policy.get("sections") or []:
        if section.get("state") == "quoted":
            add("- **%s**: quoted, \"%s\" (`%s`)" % (section.get("stage"),
                                                     section.get("quote"), QUOTED))
        else:
            add("- **%s**: the document does not address this. Silence is recorded, and "
                "silence is not permission (`%s`)." % (section.get("stage"), MISSING))
    add("")

    for index, finding in enumerate(a_pack.get("findings") or [], start=1):
        _render_finding(add, index, finding, a_pack)

    add("## Gaps")
    add("")
    if a_pack.get("gaps"):
        add("| what is needed | finding | why it is missing | who can settle it |")
        add("| --- | --- | --- | --- |")
        for gap in a_pack["gaps"]:
            add("| %s | %s | %s | %s |"
                % (_cell(gap.get("needs")), _cell(gap.get("finding") or "the pack"),
                   _cell(gap.get("why_missing")), _cell(gap.get("owner") or "arsenal")))
    else:
        add("None: every critical link was filled.")
    add("")

    add("## Redaction log")
    add("")
    add("Each supplied file was redacted before this pack kept it. The hash of what was "
        "received at intake and the hash of what this pack keeps are both recorded, so "
        "the redaction can be checked without the removed values.")
    add("")
    for item in (a_pack.get("redaction") or {}).get("items") or []:
        add("**%s**" % item.get("name"))
        add("")
        add("| | value |")
        add("| --- | --- |")
        add("| sha256 at intake | `%s` |" % _cell(item.get("sha256_supplied")))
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
        if item.get("note"):
            add(item["note"])
            add("")
        if item.get("kept"):
            add("Considered and kept:")
            add("")
            add("| line | what was kept | why |")
            add("| --- | --- | --- |")
            for entry in item["kept"]:
                add("| %s | %s | %s |"
                    % (_cell(entry.get("line")), _cell(entry.get("class")),
                       _cell(entry.get("why"))))
            add("")

    add("## AI disclosure")
    add("")
    ai = a_pack.get("ai") or {}
    if not ai.get("used"):
        add("Recorded: no AI was used in producing this pack, and the record says so.")
    else:
        add("Recorded: AI was used in producing this pack. The record below says when, "
            "how, and what validated it.")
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
        if not attestation:
            add("The researcher attestation is the customer's to make and Arsenal cannot "
                "make it for them, so it is listed in the gaps rather than signed here.")
    add("")

    add("## Time this pack took")
    add("")
    time = a_pack.get("time") or {}
    add("Measured, so a price can be set from cost rather than guessed. This pack sets "
        "no price.")
    add("")
    add("| phase | seconds | measured |")
    add("| --- | --- | --- |")
    for phase in time.get("phases") or []:
        seconds = phase.get("seconds")
        add("| %s | %s | %s |"
            % (_cell(phase.get("phase")),
               "not measured" if seconds is None else "%.3f" % seconds,
               _cell(phase.get("why") or "yes")))
    add("")
    unmeasured = [phase.get("phase") for phase in time.get("phases") or []
                  if phase.get("seconds") is None]
    add("Total of the phases that were measured: %.3f seconds.%s"
        % (time.get("total_seconds", 0.0),
           (" Not in that number: %s (recorded as unmeasured above)."
            % " and ".join(unmeasured)) if unmeasured else ""))
    add("")

    add("## The runs behind this pack")
    add("")
    add("A tool verdict says what happened in one run. It is not a verdict about the app, "
        "and it is not what decides a claim: the claim's chain does that, above.")
    add("")
    add("| tool | verdict | reason | requests sent | files examined |")
    add("| --- | --- | --- | --- | --- |")
    for run in a_pack.get("runs") or []:
        add("| `%s` | %s | %s | %s | %s |"
            % (_cell(run.get("tool")), _run_verdict_cell(run), _cell(run.get("reason")),
               _cell(run.get("requests_sent")), _cell(run.get("files_examined"))))
    add("")
    run = (a_pack.get("local_run") or {})
    if run:
        add("The local run is `%s` at commit `%s`, against a build hashing to `%s`."
            % (_cell(run.get("url")), _cell(run.get("commit")), _cell(run.get("apk_sha256"))))
        add("")
    add("Produced %s." % (a_pack.get("generated_at") or "at a time this build did not record"))
    add("")
    return "\n".join(lines)


def _run_verdict_cell(run: Dict[str, Any]) -> str:
    """A run's verdict as the table may print it: the middle word never alone.

    The verdict that says no finding was made is about the scope it was made in, so
    the cell carries the surface, the class of check and the time with it. A
    table that printed the word alone would be the place where a scoped answer
    became a sentence about the target.
    """
    limits = run.get("limits") or {}
    word = run.get("verdict")
    if word == run_verdict.NO_FINDING_IN_CHECKED_SCOPE and limits:
        return ("`%s` (surface %s; %s; at %s)"
                % (word, _cell(limits.get("surface")), _cell(limits.get("check_class")),
                   _cell(limits.get("at"))))
    return "`%s`" % _cell(word)


def _render_coverage(add, coverage: Dict[str, Any]) -> None:
    """The mapping's limits, inside the document rather than beside it."""
    taxonomy = coverage.get("taxonomy") or {}
    unmapped = coverage.get("unmapped") or []
    add("## Coverage: the classes this build can file, and the ones it refuses")
    add("")
    add("A finding is filed under an entry in the taxonomy the receiving platform uses. "
        "The class library is what this build can describe, and this is the mapping "
        "between them, computed from the class map and checked against the vendored "
        "taxonomy rather than remembered.")
    add("")
    add(_sentence(coverage.get("sentence")))
    add("")
    add("| | |")
    add("| --- | --- |")
    add("| library classes | %s |" % _cell(coverage.get("library_classes")))
    add("| mapped to an entry | %s |" % _cell(coverage.get("mapped")))
    add("| of those, needing a variant chosen first | %s |"
        % _cell(coverage.get("needs_variant")))
    add("| refused, the taxonomy does not describe them | %s |" % _cell(len(unmapped)))
    add("| taxonomy | %s %s, released %s |"
        % (_cell(taxonomy.get("name")), _cell(taxonomy.get("version")),
           _cell(str(taxonomy.get("release_date") or "")[:10])))
    add("| taxonomy file sha256 | `%s` |" % _cell(taxonomy.get("sha256")))
    add("| mapping read against the taxonomy | %s |" % _cell(coverage.get("read_at")))
    add("")
    if unmapped:
        add("These classes are refused rather than pushed into the nearest heading, "
            "because a forced category is a report a triager reclassifies. A finding in "
            "one of them gets the refusal code beside it, and the pack still describes it.")
        add("")
        for row in unmapped:
            add("- `%s`: `%s`. %s%s"
                % (_cell(row.get("class")), _cell(row.get("refusal_code")),
                   _sentence(row.get("why")),
                   (" Candidates a person can choose from: %s."
                    % ", ".join("`%s`" % _cell(item) for item in row.get("candidates") or []))
                   if row.get("candidates") else ""))
        add("")


def _render_finding(add, index: int, finding: Dict[str, Any], a_pack: Dict[str, Any]) -> None:
    """One finding. An unsupported one gets the three boxes it exists to show."""
    verdict = finding.get("verdict")
    if verdict == UNSUPPORTED:
        add("## Finding %d: this finding is not supported by the evidence you sent"
            % index)
    elif verdict == CANNOT_DETERMINE:
        add("## Finding %d: this finding cannot be determined from the evidence you sent"
            % index)
    else:
        add("## Finding %d: supported by the evidence" % index)
    add("")

    if verdict == UNSUPPORTED:
        add("### The claim")
        add("")
        add(finding.get("statement"))
        add("")
        add("### What the evidence actually establishes")
        add("")
        for item in finding.get("chain") or []:
            if item.get("tag") in STRONG:
                add("- `%s` (%s): %s" % (item["id"], _TAG_SHORT.get(item["tag"]),
                                         item.get("shows")))
        for item in finding.get("chain") or []:
            if item.get("tag") == CLIENT:
                add("- `%s` (the customer's own evidence, unverified): %s"
                    % (item["id"], item.get("shows")))
        for item in finding.get("chain") or []:
            if item.get("tag") == CONTRADICTED:
                add("- `%s` (contradicted): %s" % (item["id"], item.get("shows")))
        add("")
        add("### The missing link that would change the verdict")
        add("")
        add(_sentence(finding.get("would_change")))
        add("")
    else:
        add(finding.get("statement"))
        add("")
        add("**%s.** %s" % (verdict.capitalize() + verdict[len("supported"):]
                            if verdict == SUPPORTED else verdict,
                            _sentence(finding.get("reason"))))
        add("")
        add("| link | tag | what it shows |")
        add("| --- | --- | --- |")
        for item in finding.get("chain") or []:
            shown = _cell(item.get("shows"))
            if item.get("problem"):
                # The tag says `missing`; the reason says whether anything was
                # looked at. A reader meets both here, in the same cell, so an
                # inconclusive link cannot read as one nobody examined.
                shown = "%s %s" % (_sentence(item.get("shows")), _sentence(item["problem"]))
            add("| `%s` | `%s` | %s |" % (item["id"], item["tag"], shown))
        add("")
        add("What evidence would change this verdict: %s" % _sentence(finding.get("would_change")))
        add("")

    for item in finding.get("chain") or []:
        source = _link(a_pack, item["id"])
        if source.get("excerpt"):
            add("`%s` says: %s" % (item["id"], source["excerpt"]))
            add("")

    if finding.get("context"):
        add("Shown beside the claim, and not part of what decides it:")
        add("")
        add("| item | tag | what it shows |")
        add("| --- | --- | --- |")
        for link_id in finding["context"]:
            item = _link(a_pack, link_id)
            add("| `%s` | `%s` | %s |"
                % (link_id, item.get("tag"), _cell(item.get("shows"))))
        add("")

    if finding.get("steps"):
        add("Reproduction, from the links above:")
        add("")
        for number, step in enumerate(finding["steps"], start=1):
            add("%d. %s (link %s)"
                % (number, step.get("does"), ", ".join(step.get("using") or [])))
        add("")
    for note in finding.get("notes") or []:
        add(note)
        add("")


def _link(a_pack: Dict[str, Any], link_id: str) -> Dict[str, Any]:
    for item in a_pack.get("links") or []:
        if item.get("id") == link_id:
            return item
    return {"id": link_id, "tag": MISSING, "shows": "no such link"}


def tally(findings: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts = {word: 0 for word in VERDICTS}
    for finding in findings or []:
        word = finding.get("verdict")
        if word in counts:
            counts[word] += 1
    return counts

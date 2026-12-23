# -*- coding: utf-8 -*-
"""What one run's result is worth, in one of three words, decided from the run.

The defect this exists to stop: a tool that checked nothing prints an empty
finding list, the empty list reads as "the target is clean", and the work is
billed as if something had been examined. Silence is not a result until the run
shows it looked.

    found                        a finding that carries what produced it: the
                                 request and response, or the evidence a static
                                 check recorded.
    no_finding_in_checked_scope  the run counted what it examined, found
                                 nothing, and records the surface it examined,
                                 the class of check and the time it ran.
    not-checked                  everything else. Never billable, and never
                                 presented as a result in any scope.

The middle word used to be `clean-checked`, and the old word was itself the
defect: a reader takes "clean" as a property of the target, while the run only
ever read one surface, in one class of check, at one time. The word that
replaced it carries its own limits, and the block a run leaves with carries them
too: `limits.surface`, `limits.check_class` and `limits.at`. A run that cannot
name all three cannot claim the verdict, and `quote()` refuses to print the word
without them, so it cannot be repeated anywhere as "clean".

Two things decide it, and neither is the tool's word about itself:

  * the finding list, read through the same container gate the record uses, so a
    claim with nothing behind it is not a finding here either;
  * the evidence that it looked, in one of two modes, and in both of them a
    number the tool does not type itself:

        requests   `requests_sent`, the count `data/scripts/_contract.py` keeps
                   at `http.client` when a tool calls `count_requests()`. It is
                   the one traffic number in this catalogue that a tool does not
                   type, and it is what a tool that reaches a target stands on.

        reads      `files_examined` and `bytes_examined`, the counts the same
                   module keeps at `open()` when a tool calls `count_reads()`.
                   A tool that reads a file sends nothing, so its traffic count
                   is zero however much it examined; the reading is its evidence
                   and it has to be measured where the reading happens.

The producer is checked in the tool's source, not taken on trust: a tool whose
script never calls the counter its numbers would come from cannot report
`no_finding_in_checked_scope`, because the numbers would be a claim. That is the whole contract,
two modes with one field each and one producer each, and it is the same for
every tool. A tool that does not count is not-checked, which is the honest
answer for it until it does.

What this module does not do: it does not decide whether a finding is a real
vulnerability (engine.proof and engine.acceptance own that), and it does not
price anything. It answers one question, "did this run do work that can be
billed", and it answers it from the run.
"""
from __future__ import annotations

import ast
import os
from typing import Any, Dict, Iterable, List, Optional, Tuple

from engine import container

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FOUND = "found"
NO_FINDING_IN_CHECKED_SCOPE = "no_finding_in_checked_scope"
NOT_CHECKED = "not-checked"

VERDICTS = (FOUND, NO_FINDING_IN_CHECKED_SCOPE, NOT_CHECKED)

# The two that are work. A run that examined nothing is not work, however long
# it took and however much output it printed.
BILLABLE = (FOUND, NO_FINDING_IN_CHECKED_SCOPE)

# The two classes of check, named in the limits of the verdict above: a run that
# sent traffic and a run that read files are different examinations, and the
# verdict is about the one it made.
CHECK_CLASS_TRAFFIC = "network traffic"
CHECK_CLASS_READS = "file reads"

# The three limits the middle verdict cannot be stated without, in the order a
# sentence says them.
LIMIT_FIELDS = ("surface", "check_class", "at")

# The one number that can prove a run looked, and the call that has to be in the
# tool's source for it to mean anything. `_contract.count_requests()` counts at
# http.client, so redirects and retries are counted and a number typed into a
# payload is not.
EVIDENCE_FIELD = "requests_sent"
EVIDENCE_PRODUCERS = ("count_requests", "add_requests_sent")

# The second mode, for a tool that reads a file and sends nothing. Both numbers
# are required: a file count with no bytes is a list of names, and a byte count
# with no file is a number from nowhere.
READ_EVIDENCE_FIELDS = ("files_examined", "bytes_examined")
READ_EVIDENCE_PRODUCERS = ("count_reads",)

# Why a run got the verdict it got. A closed set: a reason a reader cannot look
# up is a sentence nobody can act on.
REASONS = (
    "found_with_pair",
    "no_finding_in_checked_scope",
    "scope_not_recorded",
    "no_payload",
    "finding_without_pair",
    "tentative_only",
    "not_checked_status",
    "error_reported",
    "run_failed",
    "run_partial",
    "truncated",
    "diagnostics",
    "nothing_to_scan",
    "no_count",
    "reads_incomplete",
    "evidence_zero",
    "producer_missing",
    # The proof stage's own reasons, added by engine/mobile_proof.py: the four
    # classes a finding is refused in, and the two ways a finding reaches the
    # verdict without an answer. They are here rather than in that module because
    # a reason a reader cannot look up is a sentence nobody can act on, and this
    # is the list they look it up in.
    "environment_modified",
    "requires_victim_install",
    "access_without_boundary",
    "human_decision_missing",
    "proof_bounds_undeclared",
    "proof_incomplete",
    "policy_unrecorded",
    "check_broken",
    "undecided",
)


class VerdictMissing(ValueError):
    """A run record arrived with no verdict, or with one this build cannot read."""


class UnscopedVerdict(ValueError):
    """The middle verdict was claimed or quoted without the scope it is about."""


# --------------------------------------------------------------------------
# Is the count real?
# --------------------------------------------------------------------------
_COUNTERS: Dict[Tuple[str, float, Tuple[str, ...]], bool] = {}


def _dotted(node: ast.AST) -> Optional[str]:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def keeps_the_count_in_source(text: str,
                             producers: Tuple[str, ...] = EVIDENCE_PRODUCERS) -> bool:
    """Whether this source calls the counter that makes `requests_sent` real.

    Read from the syntax tree, so a comment that mentions the count is not a
    count and a differently spaced call still resolves. This is the predicate
    for a caller that holds the text rather than a path: `engine.tally` counts
    how many live tools keep the counter from the registry, and at a commit it
    reads the source out of git instead of off disk. One predicate, two
    readers, so a number about the counter and a verdict about a run cannot
    disagree.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func) or ""
            if name.split(".")[-1] in producers:
                return True
    return False


def keeps_the_count(script_path: Optional[str],
                    producers: Tuple[str, ...] = EVIDENCE_PRODUCERS) -> bool:
    """Whether this script calls the counter that makes its evidence real.

    Read from the syntax tree, so a comment that mentions the count is not a
    count and a differently spaced call still resolves. Cached per file mtime and
    per producer set: the traffic counter and the read counter are different
    producers, and a tool that keeps one does not keep the other.
    """
    if not script_path or not os.path.isfile(script_path):
        return False
    try:
        key = (script_path, os.path.getmtime(script_path), tuple(producers))
        if key in _COUNTERS:
            return _COUNTERS[key]
        with open(script_path, "r", encoding="utf-8-sig", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return False
    found = keeps_the_count_in_source(text, producers)
    _COUNTERS[key] = found
    return found


def script_for(tool: Optional[Dict[str, Any]]) -> Optional[str]:
    """The file a registry record points at, or None when it points nowhere."""
    path = str((tool or {}).get("file_path") or "")
    if not path:
        return None
    return os.path.join(BASE_DIR, path)


# --------------------------------------------------------------------------
# The decision
# --------------------------------------------------------------------------
def _result(verdict: str, reason: str, sentence: str,
            evidence: Optional[Dict[str, Any]] = None,
            limits: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    block = {
        "verdict": verdict,
        "billable": verdict in BILLABLE,
        "reason": reason,
        "sentence": sentence,
        "evidence": evidence,
    }
    if limits is not None:
        block["limits"] = limits
    return block


def _surface_of(payload: Dict[str, Any], given: Optional[str]) -> Optional[str]:
    """What this run examined, from the run's own record before a caller's word.

    The caller's target comes first because it is the surface the run was
    authorised against; after it, the payload and then the tool's own output, so
    a run recorded without a target can still name what it read.
    """
    if isinstance(given, str) and given.strip():
        return given.strip()
    for source in _sources(payload):
        for field in ("target", "surface"):
            value = source.get(field)
            if isinstance(value, str) and value.strip():
                return value.strip()
    asset = payload.get("asset")
    if isinstance(asset, dict):
        value = asset.get("value")
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _at_of(payload: Dict[str, Any], given: Optional[str]) -> Optional[str]:
    """When this run checked, from the run's own timestamps."""
    if isinstance(given, str) and given.strip():
        return given.strip()
    for field in ("finished_at", "started_at", "checked_at"):
        value = payload.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _checked(payload: Dict[str, Any], surface: Optional[str], at: Optional[str],
             check_class: str, counted: str,
             evidence: Dict[str, Any]) -> Dict[str, Any]:
    """The verdict that carries its own limits, or the refusal to claim it.

    A run that cannot name the surface it examined and the time it ran cannot
    say there was no finding in the checked scope: the scope is the whole subject
    of the word, and a word about a scope that is not stated is the word this
    vocabulary was renamed to get rid of.
    """
    where = _surface_of(payload, surface)
    when = _at_of(payload, at)
    missing = [name for name, value in (("surface", where), ("time", when)) if not value]
    if missing:
        return _result(
            NOT_CHECKED, "scope_not_recorded",
            "Not checked: %s, and the run recorded no %s, so its silence has no scope."
            % (counted, " and no ".join(missing)))
    limits = {"surface": where, "check_class": check_class, "at": when}
    return _result(
        NO_FINDING_IN_CHECKED_SCOPE, "no_finding_in_checked_scope",
        "No finding in the checked scope: %s to %s in the %s class of check, at %s, and "
        "nothing was found there." % (counted, where, check_class, when),
        evidence, limits)


def _sources(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = [payload]
    parsed = payload.get("parsed")
    if isinstance(parsed, dict):
        out.append(parsed)
    return out


def _number(payload: Dict[str, Any], field: str) -> Optional[int]:
    for source in _sources(payload):
        value = source.get(field)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value == int(value):
            return int(value)
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
    return None


def _tentative(finding: Dict[str, Any]) -> bool:
    return str(finding.get("confidence") or "").strip().lower() == "tentative"


def decide(payload: Any, *, script_path: Optional[str] = None,
           surface: Optional[str] = None,
           at: Optional[str] = None) -> Dict[str, Any]:
    """The verdict for one run, from the run's own payload.

    The order is the argument: a finding that carries its evidence is a result
    whatever else the run did; then every way a run can fail to examine anything
    is named before the middle verdict is considered; and that verdict needs the
    count, from a tool that keeps it, plus the scope it was made in.
    """
    if not isinstance(payload, dict):
        return _result(NOT_CHECKED, "no_payload",
                       "Not checked: there is no result to read, so nothing was examined.")

    findings = [item for item in payload.get("findings") or [] if isinstance(item, dict)]
    promotable = [item for item in findings if container.is_promotable(item)]
    solid = [item for item in promotable if not _tentative(item)]
    if solid:
        count = len(solid)
        return _result(
            FOUND, "found_with_pair",
            "Found: %d finding%s, each carrying what produced it."
            % (count, "" if count == 1 else "s"))
    if promotable:
        return _result(
            NOT_CHECKED, "tentative_only",
            "Not checked: %d tentative detection%s, which %s a lead and not a result."
            % (len(promotable), "" if len(promotable) == 1 else "s",
               "is" if len(promotable) == 1 else "are"))
    if findings:
        return _result(
            NOT_CHECKED, "finding_without_pair",
            "Not checked: %d finding%s without the request and response that produced %s, "
            "so nothing can be re-issued."
            % (len(findings), "" if len(findings) == 1 else "s",
               "it" if len(findings) == 1 else "them"))

    status = str(payload.get("status") or "").strip().lower()
    if status in ("not_checked", "denied"):
        return _result(NOT_CHECKED, "not_checked_status",
                       "Not checked: the run reported that it could not run the check.")
    if status in ("error", "failed", "timeout") or payload.get("timed_out") \
            or payload.get("missing_dependency"):
        return _result(NOT_CHECKED, "run_failed",
                       "Not checked: the run did not finish, so its silence says nothing "
                       "about the target.")
    if payload.get("error") or (isinstance(payload.get("parsed"), dict)
                                and payload["parsed"].get("error")):
        return _result(NOT_CHECKED, "error_reported",
                       "Not checked: the tool reported an error, and an error is not a "
                       "finding-free answer.")
    if payload.get("stdout_truncated") or payload.get("stderr_truncated"):
        return _result(NOT_CHECKED, "truncated",
                       "Not checked: the output was cut, so what the tool saw is not all "
                       "that it said.")
    if status == "partial":
        return _result(NOT_CHECKED, "run_partial",
                       "Not checked: part of the run did not finish, so its silence is "
                       "not a result in any scope.")
    diagnostics = [item for item in payload.get("diagnostics") or [] if item]
    if diagnostics:
        return _result(
            NOT_CHECKED, "diagnostics",
            "Not checked: %d check%s could not complete, so the empty finding list is not "
            "a result in any scope." % (len(diagnostics),
                                        "" if len(diagnostics) == 1 else "s"))

    # Which evidence a run can stand on is decided by what the tool keeps, not by
    # which number happens to be in the payload. A file reader that also carries a
    # zero traffic count - because a module it imports installs that counter - is
    # still a reader, and its reading is the evidence.
    sent = _number(payload, EVIDENCE_FIELD)
    keeps_traffic = keeps_the_count(script_path)
    keeps_reads = keeps_the_count(script_path, READ_EVIDENCE_PRODUCERS)

    if keeps_traffic and sent is None:
        return _result(
            NOT_CHECKED, "no_count",
            "Not checked: the run counted nothing it examined, so its silence has no "
            "scope.")
    if keeps_traffic and sent >= 1:
        return _checked(payload, surface, at, CHECK_CLASS_TRAFFIC,
                        "the run sent %d %s" % (sent, EVIDENCE_FIELD),
                        {"field": EVIDENCE_FIELD, "value": sent})
    if keeps_traffic and not keeps_reads:
        return _result(
            NOT_CHECKED, "evidence_zero",
            "Not checked: the run counted %d %s, so the empty finding list says nothing "
            "about the surface it was made on." % (sent, EVIDENCE_FIELD),
            {"field": EVIDENCE_FIELD, "value": sent})

    files = _number(payload, READ_EVIDENCE_FIELDS[0])
    read_bytes = _number(payload, READ_EVIDENCE_FIELDS[1])
    if keeps_reads:
        if files is None or read_bytes is None:
            missing = (READ_EVIDENCE_FIELDS[0] if files is None
                       else READ_EVIDENCE_FIELDS[1])
            return _result(
                NOT_CHECKED, "reads_incomplete",
                "Not checked: the run reported one half of a reading and not %s, and half "
                "a count is not evidence." % missing)
        if files < 1 or read_bytes < 1:
            return _result(
                NOT_CHECKED, "evidence_zero",
                "Not checked: the run counted %d file(s) and %d byte(s), so the empty "
                "finding list says nothing about what was read." % (files, read_bytes),
                {"field": READ_EVIDENCE_FIELDS[1], "value": read_bytes, "files": files})
        return _checked(payload, surface, at, CHECK_CLASS_READS,
                        "the run read %d file(s), %d bytes" % (files, read_bytes),
                        {"field": READ_EVIDENCE_FIELDS[1], "value": read_bytes,
                         "files": files})

    if sent is not None:
        return _result(
            NOT_CHECKED, "producer_missing",
            "Not checked: the tool prints a count it does not keep, so its own output "
            "cannot show what it examined.")
    if files is not None or read_bytes is not None:
        return _result(
            NOT_CHECKED, "producer_missing",
            "Not checked: the tool prints how much it read and keeps no read counter, so "
            "its own output cannot show what it examined.")
    return _result(
        NOT_CHECKED, "no_count",
        "Not checked: the run counted nothing it examined, so its silence has no scope.")


def attach(payload: Dict[str, Any], *, tool: Optional[Dict[str, Any]] = None,
           script_path: Optional[str] = None,
           surface: Optional[str] = None,
           at: Optional[str] = None) -> Dict[str, Any]:
    """Put the verdict on a run payload. Every payload leaves with one."""
    if isinstance(payload, dict):
        payload["verdict"] = decide(
            payload, script_path=script_path or script_for(tool),
            surface=surface, at=at)
    return payload


def not_checked(reason: str, sentence: str) -> Dict[str, Any]:
    """A verdict for a run that never produced a payload, with the reason it names."""
    return _result(NOT_CHECKED, reason if reason in REASONS else "undecided", sentence)


def require(value: Any) -> str:
    """The verdict a record may be written with, or a refusal.

    Called where runs are recorded. A record with no verdict, or with a word this
    build does not know, is a defect in the caller rather than a run that failed:
    it is refused here, before anything is written, so no durable record can say
    a run happened without saying what it was worth.

    A record that carries the whole block is also checked for the limits the
    middle verdict is about: written without the surface, the class of check and
    the time, that word is a claim about a scope the record does not name.
    """
    block = value if isinstance(value, dict) else None
    if block is not None:
        value = block.get("verdict")
    text = str(value or "").strip()
    if text not in VERDICTS:
        raise VerdictMissing(
            "a run record needs a verdict, one of %s, not %r"
            % (", ".join(VERDICTS), value))
    if text == NO_FINDING_IN_CHECKED_SCOPE and block is not None:
        limits = block.get("limits") or {}
        missing = [field for field in LIMIT_FIELDS
                   if not str(limits.get(field) or "").strip()]
        if missing:
            raise UnscopedVerdict(
                "a run recorded as %s must carry %s in `limits`; this one carries %r"
                % (NO_FINDING_IN_CHECKED_SCOPE, " and ".join(missing), limits))
    return text


def quote(block: Any) -> str:
    """The verdict as it may be repeated, with its limits when it has any.

    The middle verdict is about a scope, so the word alone is not quotable: a
    line that says only `no_finding_in_checked_scope` reads as a property of the
    target, which is what the previous name did and why it moved.
    """
    if not isinstance(block, dict):
        block = {"verdict": block}
    word = str(block.get("verdict") or "").strip()
    if word != NO_FINDING_IN_CHECKED_SCOPE:
        return word
    limits = block.get("limits") or {}
    missing = [field for field in LIMIT_FIELDS
               if not str(limits.get(field) or "").strip()]
    if missing:
        raise UnscopedVerdict(
            "%s cannot be quoted without %s: the word is about a scope, and without it "
            "it reads as a property of the target" % (word, " and ".join(missing)))
    return ("%s (surface: %s; class of check: %s; at: %s)"
            % (word, limits["surface"], limits["check_class"], limits["at"]))


def tally(items: Iterable[Any]) -> Dict[str, Any]:
    """The verdicts of one order's runs, counted, and the sentence that adds them.

    `billable` is a count of runs, not of findings: an order of ten runs where
    four examined something is four billable runs and six that are not, and the
    two numbers are never added together.
    """
    counts = {verdict: 0 for verdict in VERDICTS}
    total = 0
    for item in items or []:
        if isinstance(item, dict):
            item = item.get("verdict")
        text = str(item or "").strip()
        if text not in counts:
            continue
        counts[text] += 1
        total += 1
    billable = counts[FOUND] + counts[NO_FINDING_IN_CHECKED_SCOPE]
    return {
        "counts": counts,
        "billable": billable,
        "not_billable": counts[NOT_CHECKED],
        "total": total,
        "sentence": ("%d of %d run(s) can be billed: %d found something and %d reported no "
                     "finding in the scope they checked. %d examined nothing and cannot "
                     "be billed." % (billable, total, counts[FOUND],
                                     counts[NO_FINDING_IN_CHECKED_SCOPE],
                                     counts[NOT_CHECKED])),
    }

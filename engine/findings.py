# -*- coding: utf-8 -*-
"""Findings: what a run found, in the shape a report needs.

A tool's stdout is evidence, not a result. A researcher submitting to a program
needs the finding: what it is, where, how sure, what proves it, why it matters,
and what to do about it. This module is the one place that shape is defined, so
every tool's output lands in the same record and two tools that found the same
thing produce one finding with both sources.

The dict produced here is JSON-serializable on purpose: it goes into the run
record, the run history and the exported report without conversion.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: rank for rank, name in enumerate(reversed(SEVERITIES))}
CONFIDENCES = ("certain", "firm", "tentative")

_SEVERITY_WORDS = {
    "critical": "critical",
    "crit": "critical",
    "severe": "critical",
    "high": "high",
    "important": "high",
    "medium": "medium",
    "moderate": "medium",
    "med": "medium",
    "low": "low",
    "minor": "low",
    "info": "info",
    "informational": "info",
    "information": "info",
    "none": "info",
    "note": "info",
}

_CONFIDENCE_WORDS = {
    "certain": "certain",
    "confirmed": "certain",
    "verified": "certain",
    "high": "firm",
    "firm": "firm",
    "likely": "firm",
    "medium": "firm",
    "tentative": "tentative",
    "possible": "tentative",
    "low": "tentative",
    "unconfirmed": "tentative",
}

# Fields a tool may use for each part of a finding. Tools were written over
# months by different hands, so the adapter reads the common spellings rather
# than forcing every script to be rewritten at once.
_TITLE_KEYS = ("title", "name", "issue", "finding", "type", "check", "rule")
_SEVERITY_KEYS = ("severity", "risk", "level", "criticality", "rating")
_CONFIDENCE_KEYS = ("confidence", "certainty", "verified")
# The human sentence first: a bare "detail" is often the machine key the finding
# deduped on, which reads as noise in the evidence block.
_DETAIL_KEYS = ("description", "details", "message", "evidence", "output",
                "value", "path", "url", "host", "line", "detail")
_WHY_KEYS = ("why_it_matters", "why", "impact", "risk_detail")
_FIX_KEYS = ("remediation", "fix", "recommendation", "solution", "advice")

MAX_EXCERPT = 1500

# A tool that could not reach a source often puts that failure in its findings
# list, as a string or as a bare object. That is a diagnostic, not a finding: a
# run that reports a finding for its own network error is a false positive of
# the worst kind, because the reader cannot tell it from a real one.
# A check that could not assess its own target is a diagnostic even when it
# carries a severity: "POST requests failed; cannot assess token validation" is
# the tool saying it has no answer, not a vulnerability it found. Narrower than
# FAILURE_MARKERS on purpose - "error message detected" is a real SQL-injection
# finding and this must not swallow it.
NOT_ASSESSED_MARKERS = (
    "cannot assess",
    "could not assess",
    "could not be assessed",
    "unable to assess",
    "could not be tested",
    "not tested",
    "unable to test",
    "requests failed",
    "request failed",
)


FAILURE_MARKERS = (
    "error:",
    "error ",
    "failed",
    "failure",
    "exception",
    "traceback",
    "timed out",
    "timeout",
    "refused",
    "denied",
    "unreachable",
    "no such host",
    "name or service not known",
    "max retries exceeded",
    "connection",
    "unknown",
    "no schema",
    "not found",
    "gave no",
    "could not",
    "unable to",
)


def looks_like_failure(text: Any) -> bool:
    """Whether a line reads like a check that did not complete."""
    lowered = str(text or "").strip().lower()
    if not lowered:
        return False
    return any(marker in lowered for marker in FAILURE_MARKERS)


def looks_not_assessed(text: Any) -> bool:
    """Whether a line says the check could not reach an answer at all."""
    lowered = str(text or "").strip().lower()
    if not lowered:
        return False
    return any(marker in lowered for marker in NOT_ASSESSED_MARKERS)


def diagnostics_from_tool_output(parsed: Any) -> List[Dict[str, str]]:
    """The failures a tool reported inside its own output.

    Kept out of the findings, and out of the count, so the run says "the check
    did not complete" instead of reporting a finding it did not find.
    """
    if not isinstance(parsed, dict):
        return []
    found: List[Dict[str, str]] = []
    # A tool that reports its own diagnostics at the top level is telling us
    # exactly what this list is for. Read it, and do not make the tool smuggle
    # its failures into the findings array for the filter to lift back out.
    top_level = parsed.get("diagnostics")
    if isinstance(top_level, list):
        for entry in top_level:
            if isinstance(entry, str):
                if entry.strip():
                    found.append({"kind": "diagnostics", "message": entry.strip()})
                continue
            if not isinstance(entry, dict):
                continue
            message = str(entry.get("message") or entry.get("detail") or "").strip()
            if not message:
                continue
            record = {"kind": "diagnostics", "message": message}
            if entry.get("check"):
                record["check"] = str(entry["check"])
            found.append(record)
    for key in ("findings", "vulnerabilities", "issues", "alerts", "observations"):
        value = parsed.get(key)
        if not isinstance(value, list):
            continue
        for entry in value:
            if isinstance(entry, str):
                if looks_like_failure(entry):
                    found.append({"kind": key, "message": entry.strip()})
                continue
            if not isinstance(entry, dict):
                continue
            title = _first(entry, _TITLE_KEYS) or _first(entry, _DETAIL_KEYS)
            has_severity = bool(_first(entry, _SEVERITY_KEYS))
            if not has_severity and looks_like_failure(title):
                found.append({"kind": key, "message": title})
    return found


def normalise_severity(value: Any, default: str = "info") -> str:
    """One of SEVERITIES. An unrecognised word is not silently promoted."""
    text = str(value or "").strip().lower()
    if not text:
        return default
    for word, severity in _SEVERITY_WORDS.items():
        if text == word:
            return severity
    for word, severity in _SEVERITY_WORDS.items():
        if word in text:
            return severity
    return default


def normalise_confidence(value: Any, default: str = "firm") -> str:
    text = str(value or "").strip().lower()
    if not text:
        return default
    for word, confidence in _CONFIDENCE_WORDS.items():
        if text == word:
            return confidence
    return default


def fingerprint(kind: str, target: str, detail: str = "") -> str:
    """The dedupe key: tool-agnostic, so two tools reporting the same thing meet."""
    parts = [str(kind or "finding").strip().lower(),
             str(target or "").strip().lower(),
             str(detail or "").strip().lower()]
    return ":".join(part for part in parts if part)


def finding_id(fp: str) -> str:
    return "f_" + hashlib.sha1(fp.encode("utf-8")).hexdigest()[:12]


def evidence(kind: str, label: str, excerpt: Any) -> Dict[str, str]:
    """One piece of proof: the request, the response, the path, the payload, the line."""
    if not isinstance(excerpt, str):
        excerpt = json.dumps(excerpt, ensure_ascii=False, sort_keys=True, default=str)
    return {"kind": str(kind), "label": str(label), "excerpt": excerpt[:MAX_EXCERPT]}


def make_finding(*, title: str, target: str, asset: Optional[Dict[str, Any]] = None,
                 tool: Optional[Dict[str, Any]] = None, severity: Any = "info",
                 confidence: Any = "firm", checked: str = "",
                 why_it_matters: str = "", remediation: str = "",
                 evidence_items: Optional[Iterable[Dict[str, str]]] = None,
                 kind: str = "", detail: str = "",
                 first_seen: str = "", last_seen: str = "") -> Dict[str, Any]:
    """Build one finding. `kind` + `detail` decide dedupe; both default from title."""
    fp = fingerprint(kind or title, target, detail)
    tool = dict(tool or {})
    source = {
        "tool_id": tool.get("id") or tool.get("tool_id"),
        "tool_version": tool.get("version") or tool.get("tool_version"),
        "reported_at": last_seen or first_seen or "",
    }
    items = list(evidence_items or [])
    finding = {
        "id": finding_id(fp),
        "fingerprint": fp,
        # Two different things share the word "kind" here. The container kind says
        # what a row is - a finding, a not-result, a diagnostic - and the class says
        # what the finding is about. Both are kept, under names that cannot be
        # confused: `kind` belongs to the container, `finding_kind` to the finding,
        # and the fingerprint is built from the class.
        "kind": "finding",
        "finding_kind": str(kind or title).strip().lower().replace(" ", "_"),
        "title": str(title).strip(),
        "severity": normalise_severity(severity),
        "confidence": normalise_confidence(confidence),
        "target": str(target).strip(),
        "asset": dict(asset or {}),
        "tool": {"id": source["tool_id"], "version": source["tool_version"]},
        "sources": [source],
        "checked": str(checked or ""),
        "why_it_matters": str(why_it_matters or ""),
        "remediation": str(remediation or ""),
        "evidence": items,
        "first_seen": first_seen or last_seen or "",
        "last_seen": last_seen or first_seen or "",
    }
    finding["report"] = report_fields(finding)
    finding["report_block"] = report_block(finding)
    return finding


def _merge_into(base: Dict[str, Any], other: Dict[str, Any]) -> Dict[str, Any]:
    """Fold `other` into `base`: one finding, every source and every proof kept."""
    if SEVERITY_RANK.get(other["severity"], 0) > SEVERITY_RANK.get(base["severity"], 0):
        base["severity"] = other["severity"]
    if CONFIDENCES.index(other["confidence"]) < CONFIDENCES.index(base["confidence"]):
        base["confidence"] = other["confidence"]
    for field in ("checked", "why_it_matters", "remediation"):
        if len(other.get(field) or "") > len(base.get(field) or ""):
            base[field] = other[field]
    for source in other.get("sources", []):
        if source not in base["sources"]:
            base["sources"].append(source)
    seen = {(item["kind"], item["label"], item["excerpt"]) for item in base["evidence"]}
    for item in other.get("evidence", []):
        key = (item["kind"], item["label"], item["excerpt"])
        if key not in seen:
            base["evidence"].append(item)
            seen.add(key)
    for field, pick in (("first_seen", min), ("last_seen", max)):
        values = [value for value in (base.get(field), other.get(field)) if value]
        if values:
            base[field] = pick(values)
    base["report"] = report_fields(base)
    base["report_block"] = report_block(base)
    return base


def dedupe(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Same fingerprint on the same target is one finding with both sources."""
    merged: Dict[tuple, Dict[str, Any]] = {}
    for finding in findings:
        if not finding:
            continue
        key = (finding.get("fingerprint") or fingerprint(finding.get("title", ""),
                                                         finding.get("target", "")),
               str(finding.get("target") or "").lower())
        if key in merged:
            _merge_into(merged[key], finding)
        else:
            merged[key] = dict(finding)
            merged[key]["sources"] = [dict(item) for item in finding.get("sources", [])]
            merged[key]["evidence"] = [dict(item) for item in finding.get("evidence", [])]
    return list(merged.values())


def sort_findings(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Worst first, then by title, so a card list reads in the order that matters."""
    return sorted(
        findings,
        key=lambda item: (-SEVERITY_RANK.get(item.get("severity", "info"), 0),
                          str(item.get("title") or "").lower()),
    )


def _steps(finding: Dict[str, Any]) -> str:
    lines = []
    target = finding.get("target") or ""
    checked = finding.get("checked") or ""
    if checked:
        lines.append("1. %s on `%s`." % (checked.rstrip("."), target))
    else:
        lines.append("1. Request `%s`." % target)
    for index, item in enumerate(finding.get("evidence", []), start=2):
        label = item.get("label") or item.get("kind") or "evidence"
        if item.get("kind") in ("request", "response", "payload", "path", "line"):
            lines.append("%d. Observe the %s (`%s`)." % (index, item.get("kind"), label))
    return "\n".join(lines)


def report_fields(finding: Dict[str, Any]) -> Dict[str, str]:
    """The HackerOne report fields, filled from the finding itself."""
    summary_bits = []
    if finding.get("checked"):
        summary_bits.append(finding["checked"].rstrip(".") + ".")
    if finding.get("why_it_matters"):
        summary_bits.append(finding["why_it_matters"].rstrip(".") + ".")
    if finding.get("confidence"):
        summary_bits.append("Confidence: %s." % finding["confidence"])
    return {
        "title": finding.get("title") or "",
        "summary": " ".join(summary_bits),
        "steps_to_reproduce": _steps(finding),
        "impact": (finding.get("why_it_matters") or "").strip(),
        "remediation": (finding.get("remediation") or "").strip(),
    }


def _validation_phrase(validation: Dict[str, Any]) -> str:
    state = validation.get("state")
    detail = str(validation.get("detail") or "").strip()
    reason = validation.get("reason")
    if state == "validated":
        return "validated%s" % (" - " + detail.rstrip(".") if detail else "")
    if state == "not_validated":
        return "not validated%s" % (" - " + detail.rstrip(".") if detail else "")
    label = "could not be validated"
    if reason:
        label += " (%s)" % reason
    return label + (" - " + detail.rstrip(".") if detail else "")


def report_block(finding: Dict[str, Any]) -> str:
    """Markdown for a submission: copy-paste, no editing."""
    fields = finding.get("report") or report_fields(finding)
    asset = finding.get("asset") or {}
    lines = [
        "## %s" % (fields.get("title") or finding.get("title") or "Finding"),
        "",
        "- Severity: %s" % finding.get("severity", "info"),
        "- Confidence: %s" % finding.get("confidence", ""),
        "- Target: %s" % finding.get("target", ""),
    ]
    if asset.get("program"):
        lines.append("- Program: %s" % asset["program"])
    if asset.get("value"):
        lines.append("- Scope asset: %s (%s)" % (asset["value"], asset.get("type") or "asset"))
    tools = [source.get("tool_id") for source in finding.get("sources", []) if source.get("tool_id")]
    if tools:
        lines.append("- Found by: %s" % ", ".join(dict.fromkeys(tools)))
    validation = finding.get("validation") or {}
    state = validation.get("state")
    if state:
        lines.append("- Validation: %s" % _validation_phrase(validation))
    if state and state != "validated":
        # A reader must not mistake a candidate for something to send.
        lines += ["", "**Not submittable: this finding was not validated.**"]
    lines += [
        "",
        "### Summary",
        "",
        fields.get("summary") or "",
        "",
        "### Steps to reproduce",
        "",
        fields.get("steps_to_reproduce") or "",
        "",
        "### Impact",
        "",
        fields.get("impact") or "",
        "",
        "### Remediation",
        "",
        fields.get("remediation") or "",
    ]
    if finding.get("evidence"):
        lines += ["", "### Evidence", ""]
        for item in finding["evidence"]:
            lines += ["**%s** (%s)" % (item.get("label") or "", item.get("kind") or ""),
                      "", "```", item.get("excerpt") or "", "```", ""]
    return "\n".join(lines).rstrip() + "\n"


def _first(mapping: Dict[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def adopt(entry: Dict[str, Any], tool: Dict[str, Any], target: str,
          asset: Optional[Dict[str, Any]] = None, seen_at: str = "") -> Dict[str, Any]:
    """Take a finding another adapter already built, and fill only what is missing.

    The recon adapter builds the dict shape itself so it does not have to import
    this module. A pre-built finding is adopted as it stands: its fingerprint,
    its kinds and its evidence are the emitter's decisions, and nothing here
    renames them.
    """
    finding = dict(entry)
    fp = finding.get("fingerprint") or fingerprint(
        finding.get("finding_kind") or finding.get("kind") or finding.get("title") or "finding",
        finding.get("target") or target,
        finding.get("detail") or "",
    )
    finding["fingerprint"] = fp
    finding["id"] = finding.get("id") or finding_id(fp)
    finding["title"] = str(finding.get("title") or "").strip()
    finding["severity"] = normalise_severity(finding.get("severity"))
    finding["confidence"] = normalise_confidence(finding.get("confidence"))
    finding["target"] = str(finding.get("target") or target).strip()
    if not finding.get("asset") and asset:
        finding["asset"] = dict(asset)
    finding.setdefault("asset", {})
    finding["tool"] = finding.get("tool") or dict(tool)
    sources = [dict(item) for item in finding.get("sources") or []]
    if not sources:
        sources = [{"tool_id": tool.get("id"), "tool_version": tool.get("version"),
                    "reported_at": seen_at}]
    finding["sources"] = sources
    finding["evidence"] = [dict(item) for item in finding.get("evidence") or []]
    for field in ("checked", "why_it_matters", "remediation"):
        finding[field] = str(finding.get(field) or "")
    finding["first_seen"] = finding.get("first_seen") or seen_at
    finding["last_seen"] = finding.get("last_seen") or seen_at
    finding["report"] = finding.get("report") or report_fields(finding)
    finding["report_block"] = report_block(finding)
    return finding


# What a proven out-of-band callback is worth, in one place. A tool names the
# kind it was looking for; anything else is a callback that came back and
# nothing more, and it is not labelled as the vulnerability the tool hoped for.
CALLBACK_KINDS = {
    "blind_ssrf": {
        "severity": "high",
        "title": "Blind SSRF: the target fetched an address we control",
    },
    "blind_xss": {
        "severity": "high",
        "title": "Blind XSS: the payload ran where it could reach our callback host",
    },
}
CALLBACK_GENERIC = {
    "kind": "blind_callback",
    "severity": "medium",
    "title": "Out-of-band callback from the target to a host we control",
}


def callback_kind(name: Any) -> Dict[str, Any]:
    """The kind a proven callback is recorded as, and what it is worth."""
    key = str(name or "").strip().lower()
    if key in CALLBACK_KINDS:
        return dict(CALLBACK_KINDS[key], kind=key)
    return dict(CALLBACK_GENERIC)


def from_callback(callback: Dict[str, Any], tool: Dict[str, Any], target: str,
                  asset: Optional[Dict[str, Any]] = None, seen_at: str = "") -> Optional[Dict[str, Any]]:
    """One finding for a callback that came back, or nothing at all.

    Only a proven callback becomes a finding. A callback that was sent and never
    came back is a sentence in the result, not a weakness: nothing a tool merely
    attempted may read as a finding.
    """
    if not isinstance(callback, dict) or not callback.get("proven"):
        return None
    interaction = callback.get("interaction") or {}
    host = str(callback.get("host") or "")
    payloads = [str(item) for item in (callback.get("payloads") or []) if item]
    wanted = callback_kind(callback.get("kind"))
    evidence: List[Dict[str, Any]] = []
    if payloads:
        evidence.append(
            {
                "kind": "payload",
                "label": "the payload that carried the callback host",
                "excerpt": payloads[0][:MAX_EXCERPT],
            }
        )
    evidence.append(
        {
            "kind": "callback",
            "label": "out-of-band callback from %s" % (interaction.get("remote_address") or "the target"),
            "excerpt": (
                "%s %s reached %s"
                % (
                    (interaction.get("protocol") or "request").upper(),
                    str(interaction.get("request_line") or "").strip()[:300],
                    host,
                )
            ).strip()[:MAX_EXCERPT],
        }
    )
    entry = {
        "kind": wanted["kind"],
        "title": wanted["title"],
        "severity": wanted["severity"],
        "confidence": "certain",
        "detail": host,
        "evidence": evidence,
    }
    return adopt(entry, tool, target, asset, seen_at)


def from_tool_output(tool: Dict[str, Any], target: str,
                     parsed: Any, asset: Optional[Dict[str, Any]] = None,
                     checked: str = "", seen_at: str = "") -> List[Dict[str, Any]]:
    """Turn a tool's parsed stdout into findings. Nothing found means no findings.

    A tool that reports nothing produces an empty list, not an empty log line.
    """
    if not isinstance(parsed, dict):
        return []
    tool_ref = {"id": tool.get("id"), "version": tool.get("version") or tool.get("tool_version")}
    asset = dict(asset or {})
    checked = checked or str(parsed.get("checked") or parsed.get("check") or "").strip()
    entries: List[Dict[str, Any]] = []
    for key in ("findings", "vulnerabilities", "issues", "alerts", "observations"):
        value = parsed.get(key)
        if isinstance(value, list):
            entries.extend(item for item in value if isinstance(item, dict))
    found: List[Dict[str, Any]] = []
    for entry in entries:
        if looks_not_assessed(_first(entry, _TITLE_KEYS) or _first(entry, _DETAIL_KEYS)):
            continue
        if entry.get("fingerprint") or entry.get("report") or entry.get("sources"):
            found.append(adopt(entry, tool_ref, target, asset, seen_at))
            continue
        # A failure the tool reported about itself is a diagnostic, never a
        # finding: no severity plus failure wording means the check did not run.
        if not _first(entry, _SEVERITY_KEYS):
            probe = _first(entry, _TITLE_KEYS) or _first(entry, _DETAIL_KEYS)
            if looks_like_failure(probe):
                continue
        state = str(entry.get("status") or "").strip().lower()
        if state in ("safe", "ok", "pass", "passed", "clean", "not_checked", "error"):
            continue
        title = _first(entry, _TITLE_KEYS)
        if not title:
            continue
        detail = _first(entry, _DETAIL_KEYS)
        kind = str(entry.get("kind") or entry.get("rule_id") or entry.get("check") or title)
        item_evidence = []
        if detail:
            item_evidence.append(evidence("output", title, detail))
        else:
            item_evidence.append(evidence("output", title, entry))
        for index, raw in enumerate(entry.get("evidence") or []):
            if isinstance(raw, dict) and raw.get("excerpt"):
                item_evidence.append(evidence(raw.get("kind") or "output",
                                              raw.get("label") or "evidence",
                                              raw["excerpt"]))
            elif isinstance(raw, str):
                item_evidence.append(evidence("output", "evidence %d" % (index + 1), raw))
        found.append(make_finding(
            title=title,
            target=str(entry.get("target") or entry.get("host") or target),
            asset=asset,
            tool=tool_ref,
            severity=_first(entry, _SEVERITY_KEYS) or parsed.get("severity") or "info",
            confidence=_first(entry, _CONFIDENCE_KEYS) or "firm",
            checked=checked or title,
            why_it_matters=_first(entry, _WHY_KEYS),
            remediation=_first(entry, _FIX_KEYS),
            evidence_items=item_evidence,
            kind=kind,
            detail=detail,
            last_seen=seen_at,
        ))
    return sort_findings(dedupe(found))

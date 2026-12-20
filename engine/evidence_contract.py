"""The Evidence-First Finding Contract.

A finding is refused unless it carries all seven of these, and the refusal says
which one is missing:

- **evidence** - something that can be re-examined: each item has a location and a
  sha256 of the bytes.
- **control** - proof the detection fires when it should: `fired` must be true and
  a reference to the test that carries it must be present.
- **context** - the situation the problem appeared in: asset, method, path, and
  whether a session was involved.
- **reproducibility** - the exact input stored, not described. A stored request and
  response, or a stored file with its hash. "It could be regenerated" is not
  reproducibility.
- **confidence** - derived from the control, never self-assessed. A control that
  fired gives `firm`; no control gives `tentative`, and tentative is not a finding.
- **scope** - a valid authorization and a valid scope when the target is external.
- **provenance** - the build that produced it and where the result came from.

The arsenal proves exploitability within the authorization. A code-inference
product proves that an inference from source is sound. They do not share a
definition of "proven", so this module never accepts a caller's word for it: it
computes confidence from the control and refuses the rest.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

REQUIRED = ("evidence", "control", "context", "reproducibility", "confidence",
            "scope", "provenance")

CONFIDENCE_FIRM = "firm"
CONFIDENCE_TENTATIVE = "tentative"


def _evidence_ok(items: Any) -> (bool, str):
    items = list(items or [])
    if not items:
        return False, "no evidence item"
    for item in items:
        if not isinstance(item, dict):
            return False, "an evidence item is not a record"
        if not (item.get("location") or item.get("path") or item.get("url")):
            return False, "an evidence item has no location"
        digest = item.get("sha256") or ""
        if len(digest) != 64:
            return False, "an evidence item has no sha256 of its bytes"
    return True, ""


def _control_ok(control: Any) -> (bool, str):
    if not isinstance(control, dict):
        return False, "no control record"
    if control.get("fired") is not True:
        return False, "the control did not fire"
    if not (control.get("ref") or control.get("test") or control.get("path")):
        return False, "the control names no test"
    return True, ""


def _context_ok(context: Any) -> (bool, str):
    if not isinstance(context, dict) or not context:
        return False, "no context record"
    if not (context.get("asset") or context.get("target")):
        return False, "context does not name the asset"
    return True, ""


def _reproducibility_ok(repro: Any) -> (bool, str):
    if not isinstance(repro, dict):
        return False, "no stored input"
    stored = repro.get("stored_request") or repro.get("stored_file")
    if not stored:
        return False, "the exact input was not stored"
    digest = repro.get("sha256") or (stored.get("sha256") if isinstance(stored, dict) else "")
    if not digest or len(str(digest)) != 64:
        return False, "the stored input has no hash"
    return True, ""


def _scope_ok(scope: Any, external: bool) -> (bool, str):
    if not external:
        return True, ""
    if not isinstance(scope, dict):
        return False, "no scope record for an external target"
    if not (scope.get("authorization") or scope.get("program")):
        return False, "no authorization recorded"
    if scope.get("in_scope") is not True:
        return False, "the target is not recorded as in scope"
    return True, ""


def _provenance_ok(provenance: Any) -> (bool, str):
    if not isinstance(provenance, dict):
        return False, "no provenance record"
    if not (provenance.get("build") or provenance.get("tool_version")):
        return False, "no build recorded"
    if not (provenance.get("source") or provenance.get("origin")):
        return False, "no source recorded"
    return True, ""


def confidence(control: Any) -> Dict[str, Any]:
    """Confidence comes from the control, never from the record's own claim."""
    ok, why = _control_ok(control)
    return {"confidence": CONFIDENCE_FIRM if ok else CONFIDENCE_TENTATIVE,
            "reason": "a control fired" if ok else why,
            "is_finding_grade": ok}


def validate(record: Dict[str, Any], *, external: bool = True) -> Dict[str, Any]:
    """The gate. Returns ok, or the first thing that refuses it, named."""
    record = dict(record or {})
    missing: List[str] = []
    reasons: Dict[str, str] = {}

    checks = {
        "evidence": lambda: _evidence_ok(record.get("evidence")),
        "control": lambda: _control_ok(record.get("control")),
        "context": lambda: _context_ok(record.get("context")),
        "reproducibility": lambda: _reproducibility_ok(record.get("reproducibility")),
        "scope": lambda: _scope_ok(record.get("scope"), external),
        "provenance": lambda: _provenance_ok(record.get("provenance")),
    }
    for name, check in checks.items():
        ok, why = check()
        if not ok:
            missing.append(name)
            reasons[name] = why

    derived = confidence(record.get("control"))
    if derived["confidence"] == CONFIDENCE_TENTATIVE:
        missing.append("confidence")
        reasons["confidence"] = derived["reason"]

    return {
        "ok": not missing,
        "missing": missing,
        "reasons": reasons,
        "confidence": derived["confidence"],
        "refused_because": (None if not missing else
                            "%s: %s" % (missing[0], reasons.get(missing[0], ""))),
    }

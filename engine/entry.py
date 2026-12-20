# -*- coding: utf-8 -*-
"""The entry boundary: what a row is, decided once, before anything reads it.

Every tool writes its own JSON, so the first thing a run does is decide what each row
*is* - a finding, a not-result, a no-target, a diagnostic. That decision belongs here
and nowhere else, and it decides nothing but the kind: no evidence is required at the
boundary, because at the boundary the proof has not been attached yet.

Two rules this module exists to keep:

  * **the default is never the permissive one.** A row with no kind, or a kind this
    build does not know, is a `not_result`. A missing field must not read as a finding.
  * **a mapping bug stays visible.** When a kind is present but unrecognised, the
    original is kept under `kind_original` before the kind is replaced. Silently
    normalising it away is how an adapter's mistake becomes invisible.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List

VALID_KINDS = ("finding", "not_result", "no_target", "diagnostic")
DEFAULT_KIND = "not_result"


def normalize_row(row: Any) -> Dict[str, Any]:
    """One row, with its kind decided and nothing else changed."""
    if not isinstance(row, dict):
        # Not a row at all. It is kept as a diagnostic sentence rather than dropped:
        # a tool that printed a string where a row belongs still said something.
        return {"kind": "not_result", "summary": repr(row)[:500]}
    out = dict(row)
    kind = out.get("kind")
    if isinstance(kind, str) and kind.strip() in VALID_KINDS:
        out["kind"] = kind.strip()
        return out
    if kind is not None:
        out["kind_original"] = kind
    out["kind"] = DEFAULT_KIND
    return out


def normalize_rows(rows: Any) -> List[Dict[str, Any]]:
    """Every row of a container, decided at the boundary."""
    if not rows:
        return []
    return [normalize_row(row) for row in rows]

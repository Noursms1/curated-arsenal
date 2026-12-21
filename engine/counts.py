# -*- coding: utf-8 -*-
"""Counts that name their population, their window, and how complete they are.

A number without a population is not a count, it is a shape that reads like one.
"0 findings" is a measured silence only if it says what was searched, over what
window, and whether the search was complete or a sample; otherwise it reads as a
clean target when it may mean nothing ran at all. The ADR makes that a rule, so
this module makes it a shape the code has to produce.

A count that cannot name its population is not emitted. When the population is
genuinely unknown, it is emitted with the population named as unknown, so a
reader sees the gap instead of reading the number as a total.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Optional

COMPLETE = "complete"
SAMPLED = "sampled"
UNKNOWN_POPULATION = "unknown"


class CountError(ValueError):
    """A count that cannot say what it counted."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def counter(name: str, value: int, *, population: Optional[str],
            window: Optional[str] = None, complete: bool = True,
            sampled_from: Optional[int] = None,
            note: Optional[str] = None) -> Dict[str, Any]:
    """One count, with the three things that make it readable.

    `population` is what was counted; `window` is the period or scope it was
    counted over; `complete` says whether every member of the population was
    examined or only a sample of `sampled_from`.
    """
    if not name:
        raise CountError("count_name_required", "A count has to say what it counts.")
    if not population:
        # Not "0 findings": a number with no population reads as a total and is
        # not one. Naming the population unknown keeps the gap visible.
        population = UNKNOWN_POPULATION
    if not complete and sampled_from is None:
        raise CountError(
            "sample_size_required",
            "A sampled count has to say how many members the sample was drawn from.",
        )
    out = {
        "name": name,
        "value": int(value),
        "population": population,
        "window": window,
        "completeness": COMPLETE if complete else SAMPLED,
    }
    if not complete:
        out["sampled_from"] = int(sampled_from)
    if note:
        out["note"] = note
    return out


def is_named(block: Any) -> bool:
    """Whether a block is a count that can be read as one."""
    return (
        isinstance(block, dict)
        and bool(block.get("population"))
        and block.get("population") != UNKNOWN_POPULATION
        and "value" in block
    )


def require_named(block: Any, *, where: str) -> Dict[str, Any]:
    """Refuse to pass a count off as a total when it cannot name its population."""
    if not isinstance(block, dict) or "value" not in block:
        raise CountError("not_a_count", "%s is not a count." % where)
    if not block.get("population") or block.get("population") == UNKNOWN_POPULATION:
        raise CountError(
            "population_unknown",
            "%s cannot be read as a total: its population is %r."
            % (where, block.get("population")),
        )
    return block


def total_of(blocks: Iterable[Dict[str, Any]], *, name: str) -> Dict[str, Any]:
    """Add counts up only when they count the same population over one window.

    Counts of different populations are not summed: adding "findings in this run"
    to "findings in the last seven days" produces a number that describes neither.
    """
    items = list(blocks)
    if not items:
        return counter(name, 0, population=UNKNOWN_POPULATION,
                       note="nothing to add: no counts were supplied")
    populations = {item.get("population") for item in items}
    windows = {item.get("window") for item in items}
    if len(populations) > 1 or len(windows) > 1:
        return counter(
            name, sum(int(item.get("value") or 0) for item in items),
            population=UNKNOWN_POPULATION, window=None,
            note="the counts cover different populations or windows and were not added",
        )
    sampled = [item for item in items if item.get("completeness") == SAMPLED]
    return counter(
        name,
        sum(int(item.get("value") or 0) for item in items),
        population=populations.pop(),
        window=windows.pop(),
        complete=not sampled,
        sampled_from=(sum(int(item.get("sampled_from") or 0) for item in sampled)
                      if sampled else None),
    )

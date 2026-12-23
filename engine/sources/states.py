# -*- coding: utf-8 -*-
"""The three ways a source can fail to answer, kept apart from an answer.

A recon step that prints "0 subdomains" without saying whether any provider was
asked is the defect this module exists to prevent. Every source in
engine.sources returns a SourceOutcome, and its state is one of four values:

    answered        the provider answered, and the answer held something
    empty           the provider answered, and there was nothing for this target
    blocked         the provider answered with a refusal: a 401/403/429, a WAF or
                    challenge page, or a body of the wrong shape for the endpoint
    could_not_ask   the question never reached a provider that could answer it:
                    DNS failure, connection error, TLS error, a timeout, a 5xx,
                    or a credential this deployment does not hold

Only "empty" is a fact about the target. A step whose sources did not all
answer is not empty either: engine.sources.endpoints records that case as
`cannot_determine` and names the sources that did not answer. "blocked" and "could_not_ask" are
facts about us or about the provider, and a step assembled from them says so
instead of reporting a clean zero.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

ANSWERED = "answered"
EMPTY = "empty"
BLOCKED = "blocked"
COULD_NOT_ASK = "could_not_ask"

STATES = (ANSWERED, EMPTY, BLOCKED, COULD_NOT_ASK)

# The states that mean a provider actually replied about this target.
ANSWERED_STATES = (ANSWERED, EMPTY)

STATE_WORDS = {
    ANSWERED: "answered",
    EMPTY: "answered, nothing there",
    BLOCKED: "blocked",
    COULD_NOT_ASK: "could not ask",
}


@dataclass
class SourceOutcome:
    """What one source did, in one record, whatever step it belongs to.

    items is the payload the source produced. It is not serialised: the report
    puts the merged payload on the step and keeps this record for the ledger.
    """

    id: str
    label: str
    step: str
    state: str
    detail: str = ""
    count: int = 0
    duration_ms: int = 0
    url: str = ""
    items: List[Any] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.state not in STATES:
            raise ValueError("unknown source state: %r" % (self.state,))
        if self.state == ANSWERED and not self.count:
            # An answered source with nothing in it is empty, not answered.
            # Set it here so no caller can report success for an empty result.
            self.state = EMPTY

    @property
    def answered(self) -> bool:
        return self.state in ANSWERED_STATES

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "step": self.step,
            "state": self.state,
            "detail": self.detail,
            "count": self.count,
            "duration_ms": self.duration_ms,
            "url": self.url,
        }


def rollup(outcomes: Iterable[SourceOutcome]) -> str:
    """The state of a step, from the states of the sources behind it.

    A step is only "empty" when a provider answered and had nothing to give.
    One source refusing does not make a step empty, and no source answering at
    all makes it "could_not_ask" rather than a clean zero.
    """
    states = [outcome.state for outcome in outcomes]
    if not states:
        return COULD_NOT_ASK
    if ANSWERED in states:
        return ANSWERED
    if EMPTY in states:
        return EMPTY
    if BLOCKED in states:
        return BLOCKED
    return COULD_NOT_ASK


def is_partial(outcomes: Iterable[SourceOutcome]) -> bool:
    """True when some source answered and another did not.

    The step still carries a result, and the result is incomplete. The report
    says so rather than presenting a partial answer as the whole picture.
    """
    states = [outcome.state for outcome in outcomes]
    return any(state in ANSWERED_STATES for state in states) and any(
        state not in ANSWERED_STATES for state in states
    )


def _names(outcomes: Iterable[SourceOutcome], states: Iterable[str]) -> List[str]:
    wanted = set(states)
    return [outcome.label for outcome in outcomes if outcome.state in wanted]


def sentence(step: str, outcomes: List[SourceOutcome], what: str = "") -> str:
    """One line a person can read, saying what actually happened.

    `what` is the thing that was looked for, e.g. "subdomains" or "endpoints".
    """
    if not outcomes:
        return "No source was configured for %s, so nothing was checked." % step
    answered = _names(outcomes, ANSWERED_STATES)
    blocked = _names(outcomes, (BLOCKED,))
    unreachable = _names(outcomes, (COULD_NOT_ASK,))
    found = _names(outcomes, (ANSWERED,))
    if found and not blocked and not unreachable:
        return "%s answered: %s." % (", ".join(found), what or "results below")
    if found:
        parts = ["%s answered" % ", ".join(found)]
        if blocked:
            parts.append("%s refused to answer" % ", ".join(blocked))
        if unreachable:
            parts.append("%s could not be reached" % ", ".join(unreachable))
        return (
            "%s. The %s below are incomplete: what the other sources hold was "
            "never seen." % ("; ".join(parts), what or "results")
        )
    if answered:
        return "%s answered and had nothing for this target." % ", ".join(answered)
    if blocked and unreachable:
        return (
            "%s refused to answer and %s could not be reached. Nothing was "
            "checked, and that is not the same as nothing being there."
            % (", ".join(blocked), ", ".join(unreachable))
        )
    if blocked:
        return (
            "%s refused to answer. Nothing was checked, and that is not the same "
            "as nothing being there." % ", ".join(blocked)
        )
    return (
        "%s could not be reached. Nothing was checked, and that is not the same "
        "as nothing being there." % ", ".join(unreachable)
    )

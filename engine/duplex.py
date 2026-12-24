"""The one exchange a run may hold open with its child: one JSON line each way.

A child that finds a host the run was not pointed at cannot ask about it in
argv or in env - both are readable by every process on the box for the life of
the run - and it cannot ask at the end either, because a decision taken after
the request is a decision taken too late. So the question travels on the pipe
the job already arrived on: the child writes one line, the parent reads it,
decides, and writes one line back, before the request.

Three properties, and each one is a test:

- **Narrow.** A channel is opened for one stated purpose, and a caller that
  cannot say what the exchange is for cannot open one. It carries a declaration
  (a host and the seed that produced it) and an answer, and nothing else.
- **Bounded.** The cap on how many declarations are answered lives in the
  authoriser (engine.recon_authority), and its refusal says the cap was reached
  rather than stopping the exchange silently.
- **One line each way, on pipes already open.** No second connection, no
  polling, no sleep between the question and the answer.

Two ends, one protocol: `DeclarationChannel` is the parent's, `Declarer` is the
child's. Neither decides anything: the parent asks its authoriser, the child
takes the answer it is given.
"""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from . import refusal

DECLARATION_KEY = "declare"


class DuplexError(Exception):
    """A channel opened without a purpose, or an answer that is not one."""


def _refused(host: Any, reason: str, sentence: str) -> Dict[str, Any]:
    """A refusal in the shape every party's refusal takes."""
    return {
        "host": host,
        "allowed": False,
        "party": refusal.APP_GUARD,
        "party_label": refusal.PARTY_LABELS[refusal.APP_GUARD],
        "reason": reason,
        "sentence": sentence,
    }


class DeclarationChannel:
    """The parent's end: a declaration in, one answer line out, and a record.

    `answer` is the authoriser's entry point (engine.recon_authority.Authority's
    `answer_line`): it takes the decoded declaration and returns the decision.
    The channel adds nothing to the decision and caches nothing: two
    declarations of the same host are two calls.
    """

    def __init__(self, answer: Callable[[Any], Dict[str, Any]], purpose: str):
        if not callable(answer):
            raise DuplexError("a declaration channel needs an answer function")
        stated = str(purpose or "").strip()
        if not stated:
            raise DuplexError(
                "a declaration channel is opened for a stated purpose: a caller that "
                "cannot say what the exchange is for cannot open one"
            )
        self.answer = answer
        self.purpose = stated
        self.declarations = 0
        self.allowed = 0
        self.refused = 0
        self.decision_ms: List[float] = []

    def handle(self, line: str) -> Optional[str]:
        """The answer line for a declaration, or None when the line is not one.

        A line that is not JSON, or is JSON without the declaration key, is the
        child's ordinary output and is returned as None: the runner keeps it.
        """
        body = (line or "").strip()
        if not body:
            return None
        try:
            payload = json.loads(body)
        except ValueError:
            return None
        if not isinstance(payload, dict) or DECLARATION_KEY not in payload:
            return None
        started = time.monotonic()
        try:
            decision = self.answer(payload[DECLARATION_KEY])
        except Exception as exc:  # noqa: BLE001 - a failed answer is a refusal, not a crash
            decision = _refused(
                None, "authority_failed",
                "%s could not decide a declaration (%s), so no request was made"
                % (refusal.PARTY_LABELS[refusal.APP_GUARD], type(exc).__name__),
            )
        self.decision_ms.append((time.monotonic() - started) * 1000.0)
        self.declarations += 1
        if isinstance(decision, dict) and decision.get("allowed"):
            self.allowed += 1
        else:
            self.refused += 1
        return _line(decision)

    def summary(self) -> Dict[str, Any]:
        """What the exchange was, for the run record."""
        times = self.decision_ms
        if not times:
            return {
                "purpose": self.purpose,
                "declarations": 0,
                "allowed": 0,
                "refused": 0,
                "decision_ms_total": None,
                "decision_ms_max": None,
                "decision_ms_unknown_reason": "no_declarations",
            }
        return {
            "purpose": self.purpose,
            "declarations": self.declarations,
            "allowed": self.allowed,
            "refused": self.refused,
            "decision_ms_total": round(sum(times), 3),
            "decision_ms_max": round(max(times), 3),
            "decision_ms_mean": round(sum(times) / len(times), 3),
            "decision_ms_unknown_reason": None,
        }


def _line(decision: Any) -> str:
    """One answer as one line. A decision that cannot be written is a refusal."""
    try:
        return json.dumps(decision, sort_keys=True) + "\n"
    except (TypeError, ValueError):
        return json.dumps(
            _refused(None, "answer_not_writable",
                     "the answer to a declaration could not be written, so no request "
                     "was made"), sort_keys=True) + "\n"


class Declarer:
    """The child's end: ask before a request, and keep no answer.

    The answer is used for the request in hand and dropped. Nothing here is
    remembered per host: a host fetched twice is declared twice, because a child
    that keeps a yes is a child holding a standing grant.
    """

    def __init__(self, out: Any = None, inp: Any = None):
        self.out = out if out is not None else sys.stdout
        self.inp = inp if inp is not None else sys.stdin
        self.declarations = 0
        self.allowed = 0
        self.refused = 0
        self.round_trip_ms: List[float] = []

    def declare(self, host: str, seed: str = "") -> Dict[str, Any]:
        """Ask about one host and return the answer, or a refusal with no answer."""
        started = time.monotonic()
        self.out.write(json.dumps({DECLARATION_KEY: {"host": host, "seed": seed}},
                                  sort_keys=True))
        self.out.write("\n")
        self.out.flush()
        line = self.inp.readline()
        self.round_trip_ms.append((time.monotonic() - started) * 1000.0)
        self.declarations += 1
        decision = self._read(line, host)
        if decision.get("allowed"):
            self.allowed += 1
        else:
            self.refused += 1
        return decision

    def _read(self, line: str, host: str) -> Dict[str, Any]:
        body = (line or "").strip()
        if not body:
            # The parent closed the channel. Silence is not a yes.
            return _refused(
                host, "not_answered",
                "%s refused %r: the declaration was not answered, so no request was made"
                % (refusal.PARTY_LABELS[refusal.APP_GUARD], host),
            )
        try:
            decision = json.loads(body)
        except ValueError:
            return _refused(
                host, "answer_unreadable",
                "%s refused %r: the answer to the declaration was not readable, so no "
                "request was made" % (refusal.PARTY_LABELS[refusal.APP_GUARD], host),
            )
        if not isinstance(decision, dict) or "allowed" not in decision:
            return _refused(
                host, "answer_malformed",
                "%s refused %r: the answer to the declaration was not an answer, so no "
                "request was made" % (refusal.PARTY_LABELS[refusal.APP_GUARD], host),
            )
        return decision

    def summary(self) -> Dict[str, Any]:
        """The round trip the child measured, from before the question to after the answer."""
        times = self.round_trip_ms
        if not times:
            return {
                "declarations": 0,
                "allowed": 0,
                "refused": 0,
                "round_trip_ms_total": None,
                "round_trip_ms_mean": None,
                "round_trip_ms_max": None,
                "round_trip_unknown_reason": "no_declarations",
            }
        return {
            "declarations": self.declarations,
            "allowed": self.allowed,
            "refused": self.refused,
            "round_trip_ms_total": round(sum(times), 3),
            "round_trip_ms_mean": round(sum(times) / len(times), 3),
            "round_trip_ms_max": round(max(times), 3),
            "round_trip_unknown_reason": None,
        }

# -*- coding: utf-8 -*-
"""Compare a baseline response with the ones a payload produced.

A boolean-blind injection and a user-enumeration difference are the same shape
of problem: two requests, two answers, and the only question that matters is
whether the answers differ in a way the baseline does not explain. Noticing that
by eye is how it gets missed, so this module says it in numbers.

Six signals, each recorded on its own rather than folded into one score:

  status         the status changed, or it did not
  length         how far the body length moved, in bytes and as a ratio
  similarity     how much of the body text is shared with the baseline
  headers        which response headers appeared, vanished or changed
  timing         the difference in elapsed time, and whether it is far outside
                 the baseline's own spread
  marker         whether a payload's own marker came back in the body

A verdict is a sentence plus the signals behind it, because "different" alone
is not something a person can check. Every comparison here is one baseline
against one mutated response; the run-level helpers fold a set of comparisons
into one statement and never average away a single strong signal.
"""
from __future__ import annotations

import difflib
import re
from typing import Any, Dict, Iterable, List, Optional

# How far a body has to move before the move is worth a sentence. A page with a
# timestamp in it changes length on every request, so a small drift is noise.
LENGTH_NOISE_BYTES = 8
LENGTH_NOISE_RATIO = 0.02
# Timing: a payload that makes the target wait is a real signal, but a single
# slow response is not. The ratio has to clear this and the absolute gap has to
# clear the floor.
TIMING_RATIO = 1.5
TIMING_FLOOR_MS = 300
SIMILARITY_CHANGED = 0.98
VOLATILE_HEADERS = ("date", "set-cookie", "age", "expires", "last-modified", "etag",
                    "x-request-id", "x-amz-cf-id", "cf-ray", "x-vercel-id", "server-timing")
DIGITS = re.compile(r"\d+")


def _length(response: Dict[str, Any]) -> int:
    value = response.get("length")
    if isinstance(value, int):
        return value
    return len(str(response.get("body") or ""))


def _normalise(text: str) -> str:
    """Body text with the parts that change on every request taken out.

    A nonce, a timestamp and a request id are not evidence of anything, and
    leaving them in makes every comparison look different.
    """
    flat = re.sub(r"\s+", " ", str(text or "")).strip()
    flat = DIGITS.sub("0", flat)
    return flat


def similarity(left: str, right: str) -> float:
    """How much of the two bodies is shared, 0 to 1, on normalised text."""
    a = _normalise(left)
    b = _normalise(right)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return round(difflib.SequenceMatcher(None, a, b).ratio(), 4)


def _headers(left: Dict[str, str], right: Dict[str, str]) -> Dict[str, Any]:
    skip = set(VOLATILE_HEADERS)
    a = {k: v for k, v in (left or {}).items() if k.lower() not in skip}
    b = {k: v for k, v in (right or {}).items() if k.lower() not in skip}
    appeared = sorted(set(b) - set(a))
    vanished = sorted(set(a) - set(b))
    changed = sorted(k for k in set(a) & set(b) if a[k] != b[k])
    return {"appeared": appeared, "vanished": vanished, "changed": changed}


def compare(
    baseline: Dict[str, Any],
    mutated: Dict[str, Any],
    *,
    marker: Optional[str] = None,
    label: str = "",
) -> Dict[str, Any]:
    """One baseline against one mutated response, with every signal recorded."""
    base_status = baseline.get("status")
    mut_status = mutated.get("status")
    base_len = _length(baseline)
    mut_len = _length(mutated)
    delta = mut_len - base_len
    ratio = (float(mut_len) / base_len) if base_len else (1.0 if not mut_len else float("inf"))
    body_similarity = similarity(baseline.get("body") or "", mutated.get("body") or "")
    header_diff = _headers(baseline.get("headers") or {}, mutated.get("headers") or {})
    base_ms = int(baseline.get("elapsed_ms") or 0)
    mut_ms = int(mutated.get("elapsed_ms") or 0)
    timing_ratio = (float(mut_ms) / base_ms) if base_ms > 0 else 0.0
    timing_signal = bool(base_ms and mut_ms >= TIMING_FLOOR_MS and timing_ratio >= TIMING_RATIO)
    found_marker = bool(marker) and marker in str(mutated.get("body") or "")

    signals: List[str] = []
    if base_status != mut_status:
        signals.append("status %s -> %s" % (base_status, mut_status))
    length_moved = (
        abs(delta) > max(LENGTH_NOISE_BYTES, int(base_len * LENGTH_NOISE_RATIO))
    )
    if length_moved:
        signals.append("body %+d bytes (%.2fx)" % (delta, ratio if ratio != float("inf") else 0.0))
    if body_similarity < SIMILARITY_CHANGED and not length_moved:
        signals.append("body text changed (%.3f shared)" % body_similarity)
    if header_diff["appeared"] or header_diff["vanished"] or header_diff["changed"]:
        parts = []
        if header_diff["appeared"]:
            parts.append("+" + ",".join(header_diff["appeared"][:3]))
        if header_diff["vanished"]:
            parts.append("-" + ",".join(header_diff["vanished"][:3]))
        if header_diff["changed"]:
            parts.append("~" + ",".join(header_diff["changed"][:3]))
        signals.append("headers %s" % " ".join(parts))
    if timing_signal:
        signals.append("timing %dms -> %dms (%.1fx)" % (base_ms, mut_ms, timing_ratio))
    if found_marker:
        signals.append("the payload's marker came back in the body")

    changed = bool(signals)
    if not changed:
        sentence = "no difference the baseline does not explain"
    elif found_marker:
        sentence = "the payload reached the response: %s" % "; ".join(signals)
    else:
        sentence = "the response changed: %s" % "; ".join(signals)
    if label:
        sentence = "%s: %s" % (label, sentence)
    return {
        "label": label,
        "marker": marker,
        "changed": changed,
        "marker_returned": found_marker,
        "sentence": sentence,
        "signals": signals,
        "status": {"baseline": base_status, "mutated": mut_status},
        "length": {"baseline": base_len, "mutated": mut_len, "delta": delta},
        "similarity": body_similarity,
        "headers": header_diff,
        "timing": {
            "baseline_ms": base_ms,
            "mutated_ms": mut_ms,
            "ratio": round(timing_ratio, 3),
            "outside_baseline": timing_signal,
        },
    }


def run(
    baseline: Dict[str, Any],
    attempts: Iterable[Dict[str, Any]],
    *,
    baseline_spread_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Compare a whole payload run against its baseline, in one statement.

    A set is not averaged into a score: one marker in the body or one status
    change is a result on its own, and the summary names how many payloads
    moved something rather than how much the set moved on average.
    """
    comparisons: List[Dict[str, Any]] = []
    for attempt in attempts or []:
        response = attempt.get("response") or {}
        payload = str(attempt.get("payload") or "")
        comparisons.append(
            compare(baseline, response, marker=payload if payload.isalnum() else None,
                    label=payload)
        )
    moved = [item for item in comparisons if item["changed"]]
    proven = [item for item in comparisons if item["marker_returned"]]
    if not comparisons:
        sentence = "no payload was sent, so there is nothing to compare"
    elif proven:
        sentence = "%d of %d payload(s) came back in the response: %s" % (
            len(proven), len(comparisons), "; ".join(item["label"] for item in proven[:4])
        )
    elif moved:
        sentence = "%d of %d payload(s) changed the response without coming back in it: %s" % (
            len(moved), len(comparisons), "; ".join(item["label"] for item in moved[:4])
        )
    else:
        sentence = "none of the %d payload(s) changed the response" % len(comparisons)
    spread = baseline_spread_ms
    if spread is None:
        spread = int((baseline.get("elapsed_ms") or 0) * 0.25)
    return {
        "state": "compared",
        "sentence": sentence + ".",
        "baseline": {
            "status": baseline.get("status"),
            "length": _length(baseline),
            "elapsed_ms": baseline.get("elapsed_ms"),
        },
        "counts": {
            "payloads": len(comparisons),
            "changed": len(moved),
            "marker_returned": len(proven),
        },
        "baseline_spread_ms": spread,
        "comparisons": comparisons,
    }


def verdict(comparison: Dict[str, Any]) -> Dict[str, Any]:
    """The comparer's answer in the shape a finding or a diagnostic wants."""
    if comparison.get("marker_returned"):
        return {
            "state": "proven",
            "severity": "high",
            "sentence": comparison["sentence"],
            "evidence": comparison["signals"],
        }
    if comparison.get("changed"):
        return {
            "state": "differs",
            "severity": "info",
            "sentence": comparison["sentence"],
            "evidence": comparison["signals"],
        }
    return {
        "state": "same",
        "severity": None,
        "sentence": comparison["sentence"],
        "evidence": [],
    }

# -*- coding: utf-8 -*-
"""The stop condition Bugcrowd's terms require, made something the runner can trip.

The sentence is short and it is not a permission:

    Actions which affect the integrity or availability of program targets are
    prohibited and strictly enforced. If you notice performance degradation on
    the target systems, you must immediately suspend all use of automated tools.

"Notice" is the part a checklist cannot do. A checkbox that says the researcher
will notice is a promise in prose, and a promise in prose is exactly what a run
of twenty tools does not keep at three in the morning. So the run watches what it
already measures, and stops itself.

What it watches, and only this:

  * a check that hit its own wall clock - the runner's timeout, which is the
    clearest evidence that the host stopped answering at the speed it was;
  * a check that failed at the connection: a refused, reset or unresolvable
    connection, read from the runner's error code and the child's stderr;
  * a check whose own report names 429, 500, 502, 503 or 504 in its diagnostics -
    the tool said the target answered that way, and the run believes the tool's
    own words rather than parsing traffic it does not see.

Two of those in a row on the same host suspends every remaining automated check.
It is a heuristic and it is documented as one: a false stop costs a partial run,
and a missed stop costs the program's availability. That asymmetry is the whole
reason the sentence exists, so the threshold is deliberately low and the record
says which signal tripped it.

What it cannot do, stated plainly: it does not measure the target's latency
against a baseline, because a baseline from a different network at a different
time is not a measurement of this target. It does not see a slow but successful
response as strain, because a slow page is also what a slow link looks like. And
it only runs where a plan runs through `engine.pipeline.run`; a tool run by hand
is outside it, which the run record says rather than implies.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

SUSPENDED = "suspended"
RUNNING = "running"

# What a connection-level failure looks like in a child's stderr or the runner's
# own error code. Kept narrow: a tool that prints "connection refused" about a
# host it probed on purpose is still a host that refused a connection, and a run
# that keeps hammering it is the behaviour the sentence forbids.
_CONNECTION_RE = re.compile(
    r"(connection\s+(refused|reset|aborted|closed)|timed?\s*out|timeout|"
    r"temporary failure in name resolution|name or service not known|"
    r"no route to host|network is unreachable|econnrefused|econnreset|etimedout)",
    re.IGNORECASE,
)
_STATUS_RE = re.compile(r"\b(429|500|502|503|504)\b")


def _strain_of(outcome: Dict[str, Any]) -> Optional[str]:
    """Which signal, if any, this check produced."""
    result = (outcome or {}).get("result") or {}
    if result.get("timed_out") is True:
        return "timeout"
    if str(result.get("status") or "").lower() in ("error", "failed"):
        text = " ".join([
            str(result.get("error_code") or ""),
            str(result.get("message") or ""),
            str(result.get("stderr") or "")[:2000],
        ])
        if _CONNECTION_RE.search(text):
            return "connection"
        # An error with no connection shape is the tool's own fault, not the
        # target's: it does not count toward the stop.
        return None
    stdout = str(result.get("stdout") or "")
    if stdout:
        # The tool's own diagnostics are the only place a status line reaches
        # this layer, and a diagnostic that names a 5xx or a 429 is the target
        # saying it is not well.
        match = _STATUS_RE.search(stdout[:20000])
        if match and '"diagnostics"' in stdout:
            return "status_%s" % match.group(1)
    return None


class AvailabilityWatch:
    """Counts strain per host, and trips when a host has had enough of it."""

    def __init__(self, *, threshold: int = 2, config: Optional[Dict[str, Any]] = None):
        self.threshold = max(1, int(threshold))
        if config:
            self.config = config
        else:
            # The sentence a trip is recorded under is the platform's own, and it
            # lives in config: a watch built by hand still quotes its source.
            from engine import bugcrowd_conduct
            self.config = {"runtime": (bugcrowd_conduct.load().get("runtime") or {})}
        self.consecutive: Dict[str, int] = {}
        self.signals: List[Dict[str, Any]] = []
        self.trip: Optional[Dict[str, Any]] = None
        self.checks_seen = 0
        self.requests_at_trip: Optional[int] = None

    def note(self, host: str, outcome: Dict[str, Any],
             requests_so_far: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """Record one finished check. Returns the trip record when it trips."""
        self.checks_seen += 1
        key = str(host or "")
        signal = _strain_of(outcome)
        if signal is None:
            self.consecutive[key] = 0
            return self.trip
        self.consecutive[key] = int(self.consecutive.get(key) or 0) + 1
        self.signals.append({
            "host": key,
            "signal": signal,
            "check": ((outcome or {}).get("check") or {}).get("check_id"),
            "tool": ((outcome or {}).get("check") or {}).get("tool_id"),
        })
        if self.consecutive[key] >= self.threshold and self.trip is None:
            self.requests_at_trip = requests_so_far
            self.trip = {
                "state": SUSPENDED,
                "host": key,
                "signal": signal,
                "consecutive": self.consecutive[key],
                "threshold": self.threshold,
                "checks_seen": self.checks_seen,
                "requests_at_trip": requests_so_far,
                "signals": list(self.signals),
                "sentence": (
                    "%s showed %d consecutive signs of strain (%s), so every remaining automated "
                    "check in this run is suspended" % (key or "the target", self.consecutive[key], signal)
                ),
                "quote": ((self.config.get("runtime") or {}).get("stop_conditions") or [{}])[0].get("quote"),
            }
        return self.trip

    @property
    def tripped(self) -> bool:
        return self.trip is not None

    def state(self) -> Dict[str, Any]:
        """What the run record keeps, whether or not it tripped."""
        if self.trip:
            return dict(self.trip)
        return {
            "state": RUNNING,
            "checks_seen": self.checks_seen,
            "threshold": self.threshold,
            "signals": list(self.signals),
            "sentence": ("%d check(s) ran with no consecutive sign of strain" % self.checks_seen),
        }


def threshold_for(config: Optional[Dict[str, Any]] = None) -> int:
    """How many consecutive signals end a run: the second one, by default.

    One timeout is a check that was slow. Two in a row on the same host is a host
    that is not well, and the sentence says the response to that is to stop.
    """
    config = config or {}
    for condition in (config.get("runtime") or {}).get("stop_conditions") or []:
        if condition.get("id") != "degradation":
            continue
        trigger = str(condition.get("trigger") or "")
        if "two" in trigger.lower():
            return 2
    return 2

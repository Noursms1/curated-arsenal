"""The marked-data class: put a recognisable value in, then look for it elsewhere.

A value we chose, placed in an account we control, is a tracer. If it turns up
in a view we should not be able to see - another identity's page, a public page,
an export, a search index, an error body - that is a finding that needs no
interpretation of a status code.

Two rules keep it honest:

* the marker is never a secret and never a real credential. It is a value whose
  only meaning is "this came from our account": `arsenal-<hex>`. A marker that
  looked like a key would put a fake credential in front of a vendor.
* a sweep that finds nothing proves nothing unless the placement was recorded.
  The class refuses to sweep when the placement is not proven - the marker was
  posted and read back from the account that owns it - because a marker that was
  never stored is silent everywhere and looks exactly like a product that keeps
  it private.

The doubt this class exists to settle: "we looked and did not find it" is only a
result when we first saw it where it belongs.
"""

from __future__ import annotations

import re
import secrets
from typing import Any, Callable, Dict, List, Optional

CLASS_ID = "marked_data_echo"

Fetch = Callable[[str, Optional[Dict[str, str]]], Dict[str, Any]]

_MARKER = re.compile(r"^arsenal-[0-9a-f]{8,32}$")


def make_marker() -> str:
    """A recognisable value that is not a secret and cannot be mistaken for one."""
    return "arsenal-" + secrets.token_hex(6)


def plan(
    marker: str,
    placement: Dict[str, Any],
    sweeps: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """What would be swept, and whether the marker is known to have landed.

    `placement` is the request that put the marker in the account we own:
    `{"url", "headers", "status", "body"}`. It is evidence, not a plan: a caller
    that has not placed the marker yet has nothing to sweep for.
    """
    planned: Dict[str, Any] = {
        "class": CLASS_ID,
        "marker": marker,
        "placement": placement or {},
        "sweeps": sweeps or [],
        "state": "ready",
        "reason": None,
    }
    if not marker or not _MARKER.match(str(marker)):
        planned.update(
            state="refused",
            reason=(
                "the marker %r is not of the form arsenal-<hex>: a marker has to be "
                "recognisable and must never look like a credential" % (marker,)
            ),
        )
        return planned
    if not placement or int(placement.get("status") or 0) not in (200, 201, 202, 204):
        planned.update(
            state="refused",
            reason="the marker was not recorded as placed, so finding it nowhere would prove nothing",
        )
        return planned
    if marker not in str(placement.get("body") or ""):
        planned.update(
            state="refused",
            reason=(
                "the placement response does not carry the marker back, so the account "
                "may not have stored it and every later silence would be meaningless"
            ),
        )
        return planned
    if not planned["sweeps"]:
        planned.update(state="refused", reason="no sweep targets were named")
        return planned
    for sweep in planned["sweeps"]:
        if not sweep.get("url"):
            planned.update(state="refused", reason="a sweep target has no url")
            return planned
    return planned


def run(
    planned: Dict[str, Any],
    fetch: Fetch,
    sessions: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Sweep each named place for the marker, and say where it should not be.

    `sessions` is accepted for the same call shape the authorization class uses;
    a sweep target carries its own headers, so nothing here needs it.
    """
    result: Dict[str, Any] = {
        "class": CLASS_ID,
        "state": planned.get("state"),
        "marker": planned.get("marker"),
        "sweeps": [],
        "findings": [],
        "diagnostics": [],
        "requests_sent": 0,
    }
    if planned.get("state") != "ready":
        result["reason"] = planned.get("reason")
        return result

    marker = planned["marker"]
    for sweep in planned["sweeps"]:
        answer = fetch(sweep["url"], sweep.get("headers") or {})
        body = answer.get("body") or ""
        result["requests_sent"] += 1
        hit = marker in body
        result["sweeps"].append(
            {
                "name": sweep.get("name") or "unnamed",
                "url": sweep["url"],
                "status": int(answer.get("status") or 0),
                "bytes": int(answer.get("bytes") or len(body)),
                "found": hit,
                "expected": sweep.get("expected", "absent"),
            }
        )
        if hit:
            result["findings"].append(
                {
                    "title": "A marker placed in one account appears in %s"
                    % (sweep.get("name") or sweep["url"]),
                    "class": CLASS_ID,
                    "url": sweep["url"],
                    "marker": marker,
                    "status": int(answer.get("status") or 0),
                    "evidence": body[:1500],
                }
            )

    result["state"] = "diverged" if result["findings"] else "clean"
    return result

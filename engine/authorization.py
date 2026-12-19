"""The two-account authorization class: whose object is this?

The check that finds authorization bugs is not a scan. It is one object, asked
for three times: by the account that owns it, by a second account that does not,
and by nobody. The three answers are the whole result. On agoda the answers were
200 / 404 / 401 and the check was a clean negative; the shape is the same whether
the answer is clean or not.

Two things this class refuses to do, because both turn a silence into a lie:

* it will not read an unproven session as an identity. A session carries the
  verification record written when a page only that account can see was fetched
  (see `engine.sessions`). Without it the check refuses: cookies coming back is
  not proof, and a 401 for the wrong reason looks exactly like a 401 for the
  right one.
* it will not call a divergence a finding until the owner's own request has
  shown the object exists and carries the marker being looked for. If the owner
  cannot see it, nothing the other two accounts answer means anything.

The doubt this class exists to settle: a 403 or 404 for a second account proves
the object is scoped only if the same object answers 200 for its owner in the
same pass. Anything less is a control that was never run.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

CLASS_ID = "authorization_two_account"

# What each probe should answer when the object is scoped correctly. A 302 to a
# sign-in page is the anonymous answer on most products, so it is expected too;
# what is never expected is content.
EXPECTED = {
    "owner": (200, 201),
    "other": (401, 403, 404, 302),
    "anonymous": (401, 403, 404, 302),
}

Fetch = Callable[[str, Optional[Dict[str, str]]], Dict[str, Any]]


def _probe(name: str, url: str, headers: Optional[Dict[str, str]], fetch: Fetch) -> Dict[str, Any]:
    answer = fetch(url, headers)
    return {
        "probe": name,
        "url": url,
        "status": int(answer.get("status") or 0),
        "bytes": int(answer.get("bytes") or len(answer.get("body") or "")),
        "body": (answer.get("body") or "")[:4000],
    }


def plan(
    object_url: str,
    owner: Dict[str, Any],
    other: Dict[str, Any],
    *,
    marker: Optional[str] = None,
    anonymous: bool = True,
) -> Dict[str, Any]:
    """What this class would ask, and whether it may ask it at all.

    `owner` and `other` are session records: `{"label", "headers", "verified"}`.
    The verification record is what makes them identities rather than cookie jars.
    """
    planned: Dict[str, Any] = {
        "class": CLASS_ID,
        "object_url": object_url,
        "marker": marker,
        "probes": ["owner", "other"] + (["anonymous"] if anonymous else []),
        "state": "ready",
        "reason": None,
        "sessions": {},
    }
    if not object_url:
        planned.update(state="refused", reason="no object url to ask for")
        return planned
    for role, session in (("owner", owner), ("other", other)):
        label = (session or {}).get("label") or role
        verified = (session or {}).get("verified")
        if not isinstance(verified, dict) or verified.get("authenticated") is not True:
            planned.update(
                state="refused",
                reason=(
                    "the %s session (%s) is not verified: fetch a page only that account "
                    "can see and record what it answered before this check can read its "
                    "403 or 404 as scoping" % (role, label)
                ),
            )
            return planned
        planned["sessions"][role] = {
            "label": label,
            "verified_url": verified.get("url"),
            "verified_status": verified.get("status"),
            "marker": verified.get("marker"),
        }
    if not marker:
        planned["state"] = "ready"
        planned["marker"] = None
        planned["marker_note"] = (
            "no marker given: the class reads a divergence only from a status that "
            "answers with the owner's bytes, so a 200 carrying a sign-in page is not "
            "read as a finding"
        )
    return planned


def run(
    planned: Dict[str, Any],
    fetch: Fetch,
    sessions: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Ask the object three times and say what the three answers mean.

    The cookie headers travel here rather than in the plan: a plan is recorded and
    read by people, and session material does not belong in a document that says
    what a run would do.
    """
    result: Dict[str, Any] = {
        "class": CLASS_ID,
        "state": planned.get("state"),
        "object_url": planned.get("object_url"),
        "probes": [],
        "findings": [],
        "diagnostics": [],
        "requests_sent": 0,
    }
    if planned.get("state") != "ready":
        result["reason"] = planned.get("reason")
        return result

    url = planned["object_url"]
    marker = planned.get("marker")
    supplied = sessions or {}
    headers = {
        "owner": (supplied.get("owner") or {}).get("headers") or {},
        "other": (supplied.get("other") or {}).get("headers") or {},
        "anonymous": {},
    }

    for probe in planned.get("probes") or []:
        result["probes"].append(_probe(probe, url, headers.get(probe), fetch))
        result["requests_sent"] += 1

    owner = result["probes"][0]
    other = result["probes"][1] if len(result["probes"]) > 1 else None
    anonymous = result["probes"][2] if len(result["probes"]) > 2 else None

    if owner["status"] not in EXPECTED["owner"]:
        result["state"] = "unproven"
        result["reason"] = (
            "the owner's own request answered %s, so the object was not shown to exist "
            "and nothing the other accounts answer can be read as scoping" % owner["status"]
        )
        return result
    if marker and marker not in owner["body"]:
        result["state"] = "unproven"
        result["reason"] = (
            "the owner's response does not carry the marker %r, so a later response "
            "carrying it would not be the same object" % marker
        )
        return result

    owner_bytes = owner["bytes"]

    def diverged(probe: Dict[str, Any]) -> bool:
        if probe["status"] not in EXPECTED["owner"]:
            return False
        if marker:
            return marker in probe["body"]
        # No marker: a content-length match is the weakest honest signal, and it
        # is recorded as such rather than presented as proof.
        return probe["bytes"] == owner_bytes and owner_bytes > 0

    for probe, name in ((other, "other"), (anonymous, "anonymous")):
        if probe is None:
            continue
        if diverged(probe):
            result["findings"].append(
                {
                    "title": (
                        "The %s account reads an object owned by another account"
                        % ("second" if name == "other" else "anonymous")
                    ),
                    "class": CLASS_ID,
                    "probe": name,
                    "url": probe["url"],
                    "status": probe["status"],
                    "bytes": probe["bytes"],
                    "proof": {
                        "owner": {"status": owner["status"], "bytes": owner["bytes"]},
                        name: {"status": probe["status"], "bytes": probe["bytes"]},
                    },
                    "confidence": "marker" if marker else "content_length_only",
                    "evidence": probe["body"][:1500],
                }
            )

    result["state"] = "diverged" if result["findings"] else "clean"
    return result

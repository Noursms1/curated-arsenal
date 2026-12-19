# -*- coding: utf-8 -*-
"""Callbacks any check can ask for, and the proof that one came back.

Before this, a callback belonged to one tool: ssrf_v7 emitted a block and the
runner polled it. The rest of the catalogue had no way to say "this input made
the target call out", which is the only way to prove blind injection at all.

Now the engine offers the host, any check can put it in its input, and the
engine settles it: proven when the interaction arrived, unproven with a reason
when it did not, and never a finding when it was not sent. The run carries the
host and its status, so a reader sees which callbacks were claimed and what
became of them.

Nothing here claims an interaction happened. `offer` hands out a host and
payload URLs; only `settle` decides, and only from what the service reports.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Iterable, List, Optional

from engine import oast

# The capabilities whose proof is a callback rather than a response.
BLIND_CAPABILITIES = ("ssrf", "xss", "xxe", "command_injection", "ssti")

REASONS = {
    "nothing_came_back": "the payload was sent and nothing called back",
    "no_interaction": "the callback service was polled and held no interaction for this host",
    "callback_service_unavailable": "the callback service could not be polled",
    "not_sent": "the check never sent the payload",
    "no_host": "this deployment has no callback host to hand out",
}


def available() -> bool:
    """Whether this deployment can hand out a callback host at all."""
    try:
        return bool(oast.callback_host())
    except Exception:  # noqa: BLE001 - a callback service that is down is not a crash
        return False


def offer(count: int = 1, *, label: str = "", session: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One host and `count` payload URLs a check can put in its input.

    Each URL carries its own token, so two checks on the same host cannot claim
    each other's interaction.
    """
    try:
        host = oast.callback_host(session)
    except Exception:  # noqa: BLE001
        host = None
    if not host:
        return {"available": False, "host": None, "payloads": [], "label": label,
                "reason": "no_host", "sentence": REASONS["no_host"]}
    tokens = []
    for index in range(max(1, int(count))):
        token = "%s%s%d" % (label or "cb", oast._token(6), index)
        tokens.append({"label": token, "url": "http://%s/%s" % (host, token)})
    return {
        "available": True,
        "host": host,
        "label": label,
        "payloads": tokens,
        "reason": None,
        "sentence": "%s is ready for %d payload(s)" % (host, len(tokens)),
    }


def settle(
    offer_result: Dict[str, Any],
    *,
    sent: bool = True,
    attempts: int = 2,
    delay: float = 1.0,
    poller: Any = None,
    session: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Did anything call the host back? Proven, unproven with a reason, or not sent.

    A poll failure is unproven-with-a-reason, never a clean negative: a service
    that did not answer says nothing about the target.
    """
    host = (offer_result or {}).get("host")
    payloads = list((offer_result or {}).get("payloads") or [])
    if not host:
        return {
            "state": "unproven",
            "reason": "no_host",
            "sentence": REASONS["no_host"],
            "host": None,
            "interactions": [],
            "payloads": payloads,
        }
    if not sent:
        return {
            "state": "unproven",
            "reason": "not_sent",
            "sentence": REASONS["not_sent"],
            "host": host,
            "interactions": [],
            "payloads": payloads,
        }
    poll = poller or oast.poll
    try:
        found = poll(session, attempts=attempts, delay=delay) or []
    except Exception as exc:  # noqa: BLE001 - the reason travels, the run does not fail
        return {
            "state": "unproven",
            "reason": "callback_service_unavailable",
            "sentence": "%s: %s" % (REASONS["callback_service_unavailable"], str(exc)[:160]),
            "host": host,
            "interactions": [],
            "payloads": payloads,
        }
    labels = {item.get("label") for item in payloads if item.get("label")}
    matched = [
        item for item in found
        if str(item.get("host") or "") == host
        or any(label and label in str(item.get("request_line") or "") for label in labels)
        or any(label and label in str(item.get("full_id") or "") for label in labels)
    ]
    if matched:
        first = matched[0]
        return {
            "state": "proven",
            "reason": None,
            "sentence": "a request nobody else could have made reached %s: %s"
                        % (host, first.get("request_line") or first.get("protocol") or "an interaction"),
            "host": host,
            "interactions": matched[:5],
            "payloads": payloads,
        }
    return {
        "state": "unproven",
        "reason": "nothing_came_back" if found else "no_interaction",
        "sentence": REASONS["nothing_came_back"] if found else REASONS["no_interaction"],
        "host": host,
        "interactions": [],
        "payloads": payloads,
    }


def summarise(items: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """The run's callbacks, in one block the report and the page can both read."""
    settled = [item for item in items or [] if isinstance(item, dict)]
    proven = [item for item in settled if item.get("state") == "proven"]
    unproven = [item for item in settled if item.get("state") != "proven"]
    hosts = []
    for item in settled:
        host = item.get("host")
        if host and host not in hosts:
            hosts.append(host)
    if not settled:
        sentence = "No check in this run asked for a callback."
    elif proven:
        sentence = "%d of %d callback(s) came back." % (len(proven), len(settled))
    else:
        sentence = "%d callback(s) were sent and none came back." % len(settled)
    return {
        "state": "used" if settled else "unused",
        "sentence": sentence,
        "hosts": hosts,
        "counts": {"offered": len(settled), "proven": len(proven), "unproven": len(unproven)},
        "items": settled,
    }


def from_tool_results(results: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Every callback a tool reported, in the run-level shape.

    The tool says what it sent; the runner already asked whether it came back.
    This only translates, so one run reads the same whatever produced it.
    """
    items: List[Dict[str, Any]] = []
    for result in results or []:
        block = (result or {}).get("callback")
        if not isinstance(block, dict):
            continue
        proven = bool(block.get("proven"))
        items.append(
            {
                "state": "proven" if proven else "unproven",
                "host": block.get("host"),
                "reason": None if proven else (block.get("reason") or "nothing_came_back"),
                "sentence": block.get("sentence")
                or ("a callback came back" if proven else "the callback was sent and nothing came back"),
                "interactions": block.get("interactions") or [],
                "tool_id": block.get("tool_id") or (result or {}).get("tool_id"),
                "payloads": block.get("payloads") or [],
            }
        )
    return items

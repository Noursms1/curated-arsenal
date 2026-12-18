# -*- coding: utf-8 -*-
"""Which network an address lives in, from sources that answer without a key.

The chain used to start with iptoasn and bgpview. From a cloud egress iptoasn
answers 403 and api.bgpview.io does not resolve at all, and a refused API was
being reported as "this address has no ASN". Three sources that were each
verified from this environment replace them:

    hackertarget    plain CSV: "ip","asn","prefix","org, country". Small and fast.
    ripestat        RIPE NCC's data API, JSON, no key. The most stable of the three.
    ipinfo          JSON, no key at this volume. Gives the org string, not the prefix.

iptoasn is deliberately not in the chain: it serves a multi-megabyte
full-table dump per lookup, which a serverless request cannot afford, and it
refuses this egress anyway.
"""
from __future__ import annotations

import ipaddress
import json
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from engine.sources import http, states
from engine.sources.states import SourceOutcome

STEP = "asn"

DEFAULT_SOURCES = ("hackertarget", "ripestat", "ipinfo")
LABELS = {
    "hackertarget": "HackerTarget AS lookup",
    "ripestat": "RIPEstat",
    "ipinfo": "ipinfo.io",
}

HACKERTARGET_URL = "https://api.hackertarget.com/aslookup/"
RIPESTAT_URL = "https://stat.ripe.net/data/prefix-overview/data.json"
IPINFO_URL = "https://ipinfo.io/%s/json"

MAX_IPS = 6


class _Unavailable(Exception):
    def __init__(self, state: str, detail: str, url: str = ""):
        super().__init__(detail)
        self.state = state if state in states.STATES else states.COULD_NOT_ASK
        self.detail = detail
        self.url = url


def _record(ip: str, asn: Any, prefix: Any, holder: Any, source: str) -> Optional[Dict[str, Any]]:
    text = str(asn or "").strip()
    digits = "".join(ch for ch in text if ch.isdigit())
    if not digits:
        return None
    return {
        "ip": ip,
        "asn": int(digits),
        "prefix": (str(prefix).strip() or None) if prefix else None,
        "holder": (str(holder).strip() or None) if holder else None,
        "source": source,
    }


def _hackertarget(ip: str, timeout: float) -> Optional[Dict[str, Any]]:
    answer = http.fetch(
        HACKERTARGET_URL, params={"q": ip}, timeout=timeout, expect="text", retries=0
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    body = answer.body.strip()
    low = body[:120].lower()
    if not body or low.startswith("error") or "api count exceeded" in low:
        raise _Unavailable(states.BLOCKED, "the endpoint answered with an error line", answer.url)
    fields = [part.strip().strip('"') for part in body.split(",")]
    if len(fields) < 3:
        raise _Unavailable(states.BLOCKED, "a body that is not ip,asn,prefix,org", answer.url)
    return _record(ip, fields[1], fields[2], fields[3] if len(fields) > 3 else None, "api.hackertarget.com")


def _ripestat(ip: str, timeout: float) -> Optional[Dict[str, Any]]:
    answer = http.fetch(
        RIPESTAT_URL, params={"resource": ip}, timeout=timeout, expect="json", retries=0
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    payload = answer.json()
    data = (payload or {}).get("data") or {}
    asns = data.get("asns") or []
    if not asns:
        raise _Unavailable(
            states.EMPTY, "RIPEstat holds no announced prefix for this address", answer.url
        )
    first = asns[0] if isinstance(asns[0], dict) else {}
    return _record(ip, first.get("asn"), data.get("resource"), first.get("holder"), "stat.ripe.net")


def _ipinfo(ip: str, timeout: float) -> Optional[Dict[str, Any]]:
    answer = http.fetch(
        IPINFO_URL % ip, timeout=timeout, expect="json", retries=0
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    payload = answer.json() or {}
    org = str(payload.get("org") or "")
    asn = ""
    holder = org
    if org.upper().startswith("AS"):
        asn, _, holder = org.partition(" ")
    if not asn:
        raise _Unavailable(states.EMPTY, "no ASN in the record for this address", answer.url)
    return _record(ip, asn, None, holder, "ipinfo.io")


SOURCES = {"hackertarget": _hackertarget, "ripestat": _ripestat, "ipinfo": _ipinfo}
URLS = {
    "hackertarget": HACKERTARGET_URL + "?q={ip}",
    "ripestat": RIPESTAT_URL + "?resource={ip}",
    "ipinfo": IPINFO_URL.replace("%s", "{ip}"),
}


def _usable(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return not (address.is_private or address.is_loopback or address.is_link_local)


def lookup(
    addresses: Iterable[str],
    *,
    timeout: float = 10,
    sources: Optional[Sequence[str]] = None,
    max_ips: int = MAX_IPS,
) -> Dict[str, Any]:
    """ASN, prefix and holder for each address, from the first source that answers.

    One source refusing for one address does not stop the next source or the
    next address, and a source that never answered is in the ledger with its
    reason instead of being counted as "no ASN".
    """
    wanted = [name for name in (sources or DEFAULT_SOURCES) if name in SOURCES]
    seen: List[str] = []
    for value in addresses:
        text = str(value or "").strip()
        if text and text not in seen and _usable(text):
            seen.append(text)
    skipped = sorted({str(a) for a in addresses if str(a or "").strip() and str(a).strip() not in seen})
    seen = seen[:max_ips]

    started = time.monotonic()
    outcomes: List[SourceOutcome] = []
    records: Dict[str, Dict[str, Any]] = {}

    if not seen:
        return {
            "addresses": [],
            "records": [],
            "outcomes": [],
            "state": states.COULD_NOT_ASK,
            "sentence": "No routable address was found to look up, so no network was checked.",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "skipped_addresses": skipped,
        }

    for name in wanted:
        if len(records) >= len(seen):
            break  # every address already has an answer
        began = time.monotonic()
        produced = 0
        failure: Optional[_Unavailable] = None
        notes: List[str] = []
        for ip in seen:
            if ip in records:
                continue
            try:
                record = SOURCES[name](ip, timeout)
            except _Unavailable as exc:
                failure = exc
                notes.append("%s: %s" % (ip, exc.detail))
                continue
            if record:
                records[ip] = record
                produced += 1
        elapsed = int((time.monotonic() - began) * 1000)
        if produced:
            state = states.ANSWERED
            detail = "%d of %d addresses" % (produced, len(seen))
        elif failure is not None:
            state = failure.state
            detail = "; ".join(notes[:3]) or failure.detail
        else:
            state = states.EMPTY
            detail = "answered, no record for these addresses"
        outcomes.append(
            SourceOutcome(
                id=name,
                label=LABELS[name],
                step=STEP,
                state=state,
                detail=detail,
                count=produced,
                url=URLS[name].format(ip=seen[0]),
                duration_ms=elapsed,
            )
        )

    ordered = [records[ip] for ip in seen if ip in records]
    step_state = states.rollup(outcomes)
    if not ordered and step_state == states.ANSWERED:
        step_state = states.EMPTY
    return {
        "addresses": seen,
        "records": ordered,
        "outcomes": outcomes,
        "state": step_state,
        "partial": states.is_partial(outcomes),
        "sentence": states.sentence(
            STEP, outcomes, "%d network record(s)" % len(ordered) if ordered else "no network record"
        ),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "skipped_addresses": skipped,
    }

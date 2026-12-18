# -*- coding: utf-8 -*-
"""A, AAAA, CNAME, MX, TXT and NS for the apex and for the hosts recon found.

Each record type carries its own state, because the types fail differently. A
host with no MX record is a fact about the host; a host whose MX query timed
out is not. The step keeps those apart instead of showing an empty list for
both.

dnspython is imported lazily. If it is missing from a deployment the step says
so as could_not_ask, rather than reporting every host as having no records.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from engine.sources import cdn, states

STEP = "dns"
RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")

PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8")

try:  # pragma: no cover - exercised by the import guard test
    import dns.exception
    import dns.resolver

    DNS_AVAILABLE = True
    DNS_IMPORT_ERROR = ""
except Exception as exc:  # noqa: BLE001 - reported, never raised upward
    DNS_AVAILABLE = False
    DNS_IMPORT_ERROR = "%s: %s" % (type(exc).__name__, exc)

_RESOLVER = None


def _resolver():
    """One resolver, configured from the system, with a sane lifetime."""
    global _RESOLVER
    if _RESOLVER is None:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = 4.0
        resolver.lifetime = 6.0
        _RESOLVER = resolver
    return _RESOLVER


def _fallback_resolver():
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_RESOLVERS)
    resolver.timeout = 4.0
    resolver.lifetime = 6.0
    return resolver


def _format(record_type: str, rdata: Any) -> str:
    text = rdata.to_text() if hasattr(rdata, "to_text") else str(rdata)
    text = text.strip().strip('"')
    if record_type == "TXT" and len(text) > 300:
        return text[:297] + "..."
    return text


def query(host: str, record_type: str, resolver=None) -> Dict[str, Any]:
    """One record type for one host, as {state, values, detail}."""
    if not DNS_AVAILABLE:
        return {
            "state": states.COULD_NOT_ASK,
            "values": [],
            "detail": "dnspython is not installed: %s" % DNS_IMPORT_ERROR,
        }
    active = resolver or _resolver()
    try:
        answer = active.resolve(host, record_type, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return {"state": states.EMPTY, "values": [], "detail": "the name does not exist"}
    except dns.resolver.NoAnswer:
        return {"state": states.EMPTY, "values": [], "detail": "no %s record" % record_type}
    except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout, dns.exception.Timeout) as exc:
        return {
            "state": states.COULD_NOT_ASK,
            "values": [],
            "detail": "%s: %s" % (type(exc).__name__, str(exc)[:120]),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "state": states.COULD_NOT_ASK,
            "values": [],
            "detail": "%s: %s" % (type(exc).__name__, str(exc)[:120]),
        }
    if answer.rrset is None:
        return {"state": states.EMPTY, "values": [], "detail": "no %s record" % record_type}
    values = [_format(record_type, rdata) for rdata in answer]
    return {
        "state": states.ANSWERED if values else states.EMPTY,
        "values": values,
        "detail": "%d record(s)" % len(values) if values else "no %s record" % record_type,
    }


def resolve_host(host: str, *, record_types: Sequence[str] = RECORD_TYPES, resolver=None) -> Dict[str, Any]:
    """Every requested record type for one host."""
    started = time.monotonic()
    records: Dict[str, Dict[str, Any]] = {}
    for record_type in record_types:
        records[record_type] = query(host, record_type, resolver=resolver)

    addresses: List[str] = []
    for record_type in ("A", "AAAA"):
        addresses.extend(records.get(record_type, {}).get("values") or [])
    cnames = list(records.get("CNAME", {}).get("values") or [])
    nameservers = list(records.get("NS", {}).get("values") or [])

    edge = cdn.merge(cdn.from_cname(cnames), cdn.from_nameservers(nameservers))

    answered = [name for name, rec in records.items() if rec["state"] == states.ANSWERED]
    unreachable = [name for name, rec in records.items() if rec["state"] == states.COULD_NOT_ASK]
    if answered:
        state = states.ANSWERED
    elif unreachable and len(unreachable) == len(records):
        state = states.COULD_NOT_ASK
    else:
        state = states.EMPTY

    return {
        "host": host,
        "state": state,
        "records": records,
        "addresses": addresses,
        "cnames": cnames,
        "nameservers": nameservers,
        "edge": edge,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def resolve(
    hosts: Iterable[str],
    *,
    workers: int = 8,
    record_types: Sequence[str] = RECORD_TYPES,
) -> Dict[str, Any]:
    """Resolve every host, in parallel, and roll the step up honestly."""
    wanted: List[str] = []
    for host in hosts:
        text = str(host or "").strip().lower().rstrip(".")
        if text and text not in wanted:
            wanted.append(text)
    started = time.monotonic()
    if not wanted:
        return {
            "hosts": [],
            "count": 0,
            "outcomes": [],
            "state": states.COULD_NOT_ASK,
            "sentence": "No host was handed to the DNS step, so no record was asked for.",
            "duration_ms": 0,
        }
    if not DNS_AVAILABLE:
        return {
            "hosts": [],
            "count": 0,
            "outcomes": [],
            "state": states.COULD_NOT_ASK,
            "sentence": (
                "dnspython is not installed in this deployment, so no DNS record was "
                "asked for. This is not a host with no records."
            ),
            "duration_ms": int((time.monotonic() - started) * 1000),
        }

    resolver = _resolver()
    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(wanted)))) as pool:
        futures = {pool.submit(resolve_host, host, record_types=record_types, resolver=resolver): host for host in wanted}
        for future in as_completed(futures):
            host = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:  # noqa: BLE001 - one host must not break the step
                results.append(
                    {
                        "host": host,
                        "state": states.COULD_NOT_ASK,
                        "records": {},
                        "addresses": [],
                        "cnames": [],
                        "nameservers": [],
                        "edge": [],
                        "detail": "%s: %s" % (type(exc).__name__, str(exc)[:140]),
                        "duration_ms": 0,
                    }
                )
    order = {host: index for index, host in enumerate(wanted)}
    results.sort(key=lambda item: order.get(item["host"], 999))

    # If every host failed the same way, the resolver itself is the problem.
    # Ask once more through a public resolver before reporting that.
    if results and all(item["state"] == states.COULD_NOT_ASK for item in results):
        fallback = _fallback_resolver()
        retried = [resolve_host(item["host"], record_types=record_types, resolver=fallback) for item in results]
        if any(item["state"] != states.COULD_NOT_ASK for item in retried):
            results = retried
            for item in results:
                item["detail"] = "resolved through 1.1.1.1 after the system resolver failed"

    answered = [item for item in results if item["state"] == states.ANSWERED]
    unreachable = [item for item in results if item["state"] == states.COULD_NOT_ASK]
    if answered:
        state = states.ANSWERED
    elif unreachable:
        state = states.COULD_NOT_ASK
    else:
        state = states.EMPTY

    if state == states.COULD_NOT_ASK:
        sentence = (
            "No host resolved: the resolver could not be reached for %d of %d hosts. "
            "Nothing about the zone was checked." % (len(unreachable), len(results))
        )
    elif state == states.EMPTY:
        sentence = "The resolver answered for every host and none had a record."
    else:
        sentence = "%d of %d hosts resolved" % (len(answered), len(results))
        if unreachable:
            sentence += "; %d could not be asked" % len(unreachable)

    return {
        "hosts": results,
        "count": len(answered),
        "outcomes": [],
        "state": state,
        "partial": bool(answered) and bool(unreachable),
        "sentence": sentence,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }

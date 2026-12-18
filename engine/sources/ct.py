# -*- coding: utf-8 -*-
"""Subdomain discovery from sources that answer from a cloud egress.

Two certificate-transparency sources are required, not one: crt.sh is
intermittent from a serverless egress (it answers a WAF interstitial on one
call and 502 nginx on the next), so a chain built on it alone reports "no
subdomains" for every target it cannot see. Every source here is asked
regardless of what the others said, each reports its own state, and one
refusal never zeroes the step.

The sources, and why each is here:

    crt             certificate transparency, crt.sh JSON. The reference source.
    certspotter     certificate transparency, no key, answers when crt.sh will not.
    hackertarget    host search, plain CSV of host,ip. The one that found hosts
                    for api.slack.com where the JSON APIs returned nothing.
    rapiddns        certificate-derived host index, HTML table, paged.
    urlscan         observed hosts from submitted scans. Its `domain:` filter is
                    loose, so results are filtered to the apex before use.
    wayback         URLs archived for the apex, hosts taken from them. This is a
                    URL source rather than a certificate source; it is kept
                    because archived hosts are often the only record of a
                    subdomain that has since lost its certificate.
"""
from __future__ import annotations

import html
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from engine.sources import http, states
from engine.sources.states import SourceOutcome

STEP = "subdomains"

# Order is the order they are reported in, and the order of preference when two
# sources disagree about a host. The two certificate-transparency sources lead.
DEFAULT_SOURCES = ("crt", "certspotter", "hackertarget", "rapiddns", "urlscan", "wayback")

LABELS = {
    "crt": "crt.sh",
    "certspotter": "Cert Spotter",
    "hackertarget": "HackerTarget",
    "rapiddns": "RapidDNS",
    "urlscan": "urlscan.io",
    "wayback": "Wayback CDX",
}

HOST_RE = re.compile(
    r"^(?=.{4,253}$)(?!-)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
    r"(?:\.(?!-)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)+$"
)

CRTSH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/"
RAPIDDNS_URL = "https://rapiddns.io/subdomain/%s"
URLSCAN_URL = "https://urlscan.io/api/v1/search/"
WAYBACK_URL = "https://web.archive.org/cdx/search/cdx"

RAPIDDNS_ROW_RE = re.compile(r"<td>\s*([A-Za-z0-9.*_-]+\.[A-Za-z0-9.-]+)\s*</td>")
WAYBACK_HOST_RE = re.compile(r"^(?:[a-z0-9_-]+\.)+[a-z0-9-]+\.[a-z]{2,}$")


def apex_of(target: str) -> str:
    """The registered domain to enumerate: the last two labels, or three for a
    two-part public suffix like co.uk.

    A target of api.slack.com enumerates slack.com: certificates are issued to
    hosts under the apex, not under one host, so asking for the host returns
    nothing and looks like an empty answer.
    """
    host = (target or "").strip().lower().rstrip(".")
    if "://" in host:
        from urllib.parse import urlsplit

        host = (urlsplit(host).hostname or "").lower()
    host = host.split("/")[0].split(":")[0]
    if not host or "." not in host:
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    two_part_suffixes = ("co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go")
    if labels[-2] in two_part_suffixes and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def clean_hosts(raw: Iterable[Any], apex: str, include_apex: bool = False) -> Set[str]:
    """Hosts that belong to the apex, lowercased, wildcards and noise dropped."""
    out: Set[str] = set()
    for item in raw:
        if item is None:
            continue
        for piece in str(item).replace(",", "\n").splitlines():
            name = piece.strip().strip("'\"").lower().rstrip(".")
            if not name:
                continue
            if name.startswith("*."):
                name = name[2:]
            if "*" in name or " " in name or "@" in name:
                continue
            if name == apex:
                if include_apex:
                    out.add(name)
                continue
            if not name.endswith("." + apex):
                continue
            if not HOST_RE.match(name):
                continue
            out.add(name)
    return out


# --------------------------------------------------------------------------
# one function per source: (hosts, ips, detail) or a raised failure
# --------------------------------------------------------------------------
def _crt(apex: str, timeout: float) -> Tuple[Set[str], Dict[str, Set[str]], str]:
    answer = http.fetch(
        CRTSH_URL,
        params={"q": "%." + apex, "output": "json"},
        timeout=timeout,
        expect="json",
        retries=1,
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    data = answer.json()
    if not isinstance(data, list):
        raise _Unavailable(
            states.BLOCKED, "a JSON body that is not a certificate list", answer.url
        )
    raw: List[str] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        raw.append(str(entry.get("name_value") or ""))
        raw.append(str(entry.get("common_name") or ""))
    hosts = clean_hosts(raw, apex)
    return hosts, {}, "%d certificate rows" % len(data)


def _certspotter(apex: str, timeout: float) -> Tuple[Set[str], Dict[str, Set[str]], str]:
    answer = http.fetch(
        CERTSPOTTER_URL,
        params={
            "domain": apex,
            "include_subdomains": "true",
            "expand": "dns_names",
        },
        timeout=timeout,
        expect="json",
        retries=1,
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    data = answer.json()
    if not isinstance(data, list):
        raise _Unavailable(
            states.BLOCKED, "a JSON body that is not an issuance list", answer.url
        )
    raw: List[str] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for name in entry.get("dns_names") or []:
            raw.append(name)
        raw.append(str(entry.get("common_name") or ""))
    hosts = clean_hosts(raw, apex)
    return hosts, {}, "%d issuances" % len(data)


def _hackertarget(apex: str, timeout: float) -> Tuple[Set[str], Dict[str, Set[str]], str]:
    answer = http.fetch(
        HACKERTARGET_URL,
        params={"q": apex},
        timeout=timeout,
        expect="text",
        retries=0,
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    body = answer.body.strip()
    if "error" in body[:80].lower() or "api count exceeded" in body[:120].lower():
        raise _Unavailable(states.BLOCKED, "the endpoint answered with an error line", answer.url)
    hosts: Set[str] = set()
    ips: Dict[str, Set[str]] = {}
    rows = 0
    for line in body.splitlines():
        if "," not in line:
            continue
        name, _, address = line.partition(",")
        rows += 1
        kept = clean_hosts([name], apex)
        for host in kept:
            hosts.add(host)
            address = address.strip()
            if address:
                ips.setdefault(host, set()).add(address)
    return hosts, ips, "%d host,ip rows" % rows


def _rapiddns(apex: str, timeout: float) -> Tuple[Set[str], Dict[str, Set[str]], str]:
    answer = http.fetch(
        RAPIDDNS_URL % apex,
        params={"full": "1"},
        timeout=timeout,
        expect="html",
        retries=0,
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    names = [html.unescape(m) for m in RAPIDDNS_ROW_RE.findall(answer.body)]
    hosts = clean_hosts(names, apex)
    return hosts, {}, "%d table rows (first page)" % len(names)


def _urlscan(apex: str, timeout: float) -> Tuple[Set[str], Dict[str, Set[str]], str]:
    answer = http.fetch(
        URLSCAN_URL,
        params={"q": "domain:" + apex, "size": "200"},
        timeout=timeout,
        expect="json",
        retries=0,
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    data = answer.json()
    if not isinstance(data, dict):
        raise _Unavailable(states.BLOCKED, "a JSON body that is not a search result", answer.url)
    raw: List[str] = []
    for result in data.get("results") or []:
        if not isinstance(result, dict):
            continue
        page = result.get("page") or {}
        if isinstance(page, dict):
            raw.append(str(page.get("domain") or ""))
            raw.append(str(page.get("url") or ""))
        task = result.get("task") or {}
        if isinstance(task, dict):
            raw.append(str(task.get("url") or ""))
    # urlscan's domain filter is loose and returns unrelated sites; only hosts
    # under the apex survive clean_hosts, so the count here is what matched.
    hosts = clean_hosts(raw, apex)
    total = len(data.get("results") or [])
    return hosts, {}, "%d scans, %d under the apex" % (total, len(hosts))


def _wayback(apex: str, timeout: float) -> Tuple[Set[str], Dict[str, Set[str]], str]:
    answer = http.fetch(
        WAYBACK_URL,
        params={
            "url": "*." + apex,
            "output": "json",
            "fl": "original",
            "collapse": "urlkey",
            "limit": "2000",
        },
        timeout=max(timeout, 14),
        expect="json",
        retries=0,
    )
    if not answer.ok:
        raise _Unavailable(answer.state, answer.detail, answer.url)
    try:
        rows = answer.json()
    except ValueError:
        raise _Unavailable(states.BLOCKED, "a body that is not JSON", answer.url)
    if not isinstance(rows, list) or not rows:
        return set(), {}, "no archived URLs"
    raw: List[str] = []
    for row in rows[1:]:  # the first row is the header
        if isinstance(row, list) and row:
            value = str(row[0])
            for piece in value.split("/")[:3]:
                if piece and "." in piece and WAYBACK_HOST_RE.match(piece.lower()):
                    raw.append(piece)
    hosts = clean_hosts(raw, apex)
    return hosts, {}, "%d archived URLs" % (len(rows) - 1)


class _Unavailable(Exception):
    """A source that did not produce an answer, with the reason to report."""

    def __init__(self, state: str, detail: str, url: str = ""):
        super().__init__(detail)
        self.state = state if state in states.STATES else states.COULD_NOT_ASK
        self.detail = detail
        self.url = url


SOURCES = {
    "crt": _crt,
    "certspotter": _certspotter,
    "hackertarget": _hackertarget,
    "rapiddns": _rapiddns,
    "urlscan": _urlscan,
    "wayback": _wayback,
}

URLS = {
    "crt": CRTSH_URL + "?q=%25.{apex}&output=json",
    "certspotter": CERTSPOTTER_URL + "?domain={apex}&include_subdomains=true",
    "hackertarget": HACKERTARGET_URL + "?q={apex}",
    "rapiddns": RAPIDDNS_URL.replace("%s", "{apex}") + "?full=1",
    "urlscan": URLSCAN_URL + "?q=domain:{apex}",
    "wayback": WAYBACK_URL + "?url=*.{apex}",
}


def discover(
    target: str,
    *,
    timeout: float = 15,
    sources: Optional[Sequence[str]] = None,
    workers: int = 6,
) -> Dict[str, Any]:
    """Ask every subdomain source about the target's apex, in parallel.

    Returns the merged hosts with the sources that named each one, plus one
    outcome per source. A source that refused or could not be reached is in
    the ledger with its reason; it never silently contributes zero.
    """
    apex = apex_of(target)
    wanted = [name for name in (sources or DEFAULT_SOURCES) if name in SOURCES]
    started = time.monotonic()
    outcomes: List[SourceOutcome] = []
    host_sources: Dict[str, Set[str]] = {}
    host_ips: Dict[str, Set[str]] = {}

    if not apex or "." not in apex:
        return {
            "apex": apex,
            "hosts": [],
            "count": 0,
            "outcomes": [],
            "state": states.COULD_NOT_ASK,
            "sentence": "This target has no registrable domain to enumerate.",
            "duration_ms": int((time.monotonic() - started) * 1000),
        }

    results: Dict[str, Any] = {}
    began_at = {name: time.monotonic() for name in wanted}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(wanted) or 1))) as pool:
        futures = {pool.submit(SOURCES[name], apex, timeout): name for name in wanted}
        for future in as_completed(futures):
            name = futures[future]
            began = began_at[name]
            try:
                hosts, ips, note = future.result()
            except _Unavailable as exc:
                outcomes.append(
                    SourceOutcome(
                        id=name,
                        label=LABELS[name],
                        step=STEP,
                        state=exc.state,
                        detail=exc.detail,
                        url=exc.url or URLS[name].format(apex=apex),
                        duration_ms=int((time.monotonic() - began) * 1000),
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 - one source must not break the step
                outcomes.append(
                    SourceOutcome(
                        id=name,
                        label=LABELS[name],
                        step=STEP,
                        state=states.COULD_NOT_ASK,
                        detail="%s: %s" % (type(exc).__name__, str(exc)[:140]),
                        url=URLS[name].format(apex=apex),
                        duration_ms=int((time.monotonic() - began) * 1000),
                    )
                )
                continue
            results[name] = (hosts, ips)
            outcomes.append(
                SourceOutcome(
                    id=name,
                    label=LABELS[name],
                    step=STEP,
                    state=states.ANSWERED if hosts else states.EMPTY,
                    detail=note if hosts else (note + "; no host under " + apex),
                    count=len(hosts),
                    url=URLS[name].format(apex=apex),
                    duration_ms=int((time.monotonic() - began) * 1000),
                    items=sorted(hosts),
                )
            )
            for host in hosts:
                host_sources.setdefault(host, set()).add(name)
            for host, addresses in ips.items():
                host_ips.setdefault(host, set()).update(addresses)

    order = {name: index for index, name in enumerate(wanted)}
    outcomes.sort(key=lambda item: order.get(item.id, 99))
    hosts = [
        {
            "host": host,
            "sources": sorted(host_sources[host], key=lambda n: order.get(n, 99)),
            "ips": sorted(host_ips.get(host, set())),
        }
        for host in sorted(host_sources)
    ]
    state = states.rollup(outcomes)
    return {
        "apex": apex,
        "hosts": hosts,
        "count": len(hosts),
        "outcomes": outcomes,
        "state": state,
        "partial": states.is_partial(outcomes),
        "sentence": states.sentence(STEP, outcomes, "%d hosts" % len(hosts) if hosts else "no hosts"),
        "duration_ms": int((time.monotonic() - started) * 1000),
    }

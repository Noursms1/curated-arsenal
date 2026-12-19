# -*- coding: utf-8 -*-
"""Paths an archive already recorded for a host, when the site serves nothing to read.

An API host often answers JSON at its root and links to nothing: there is no page
to read, so engine.sources.endpoints has nothing to extract and the map has no
endpoint to route a check at. The Wayback Machine's CDX index holds URLs that were
once requested from the host, which is the one source of real paths that neither
guesses nor sends a request to the target.

Nothing here is treated as live. An archived URL is a string an archive recorded,
so every entry is marked referenced and unchecked, and the run's own route check
decides whether it answers today. A URL the archive has but the site no longer
serves is not a finding; it is a path worth one look, and the plan says which.

The archives are asked only when endpoint extraction came back with nothing, so a
site that serves its own links is never slowed down by this. They are asked as
peers rather than in a chain: one service being down is a fact about that
service, not about the target, and the four below fail on different days.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from . import cache, states

STEP = "endpoints"
SOURCE_ID = "wayback_cdx"
SOURCE_LABEL = "Wayback Machine index"
CDX_ENDPOINT = "https://web.archive.org/cdx/search/cdx"
URLSCAN_ENDPOINT = "https://urlscan.io/api/v1/search/?q=domain%%3A%s&size=%d"
URLSCAN_RESULT = "https://urlscan.io/api/v1/result/%s/"
# A search returns the pages a scan was pointed at, not the requests it made. The
# requests to this host are in the scan's own result, so the first few scans are
# opened for them - bounded, because each result is a large document.
URLSCAN_SCAN_LOOKUPS = 5
OTX_ENDPOINT = ("https://otx.alienvault.com/api/v1/indicators/hostname/%s/url_list"
                "?limit=%d&page=1")
CC_COLLINFO = "https://index.commoncrawl.org/collinfo.json"
CC_INDEX_TEMPLATE = "https://index.commoncrawl.org/%s-index?url=%s/*&output=json&limit=%d"
MAX_URLS = 200
USER_AGENT = "curated-arsenal/1.0 (+recon; reads the public CDX index)"


def query_url(host: str, limit: int = MAX_URLS) -> str:
    """The CDX query for every archived URL under this host."""
    return (
        "%s?url=%s/*&output=json&fl=original&collapse=urlkey&limit=%d"
        % (CDX_ENDPOINT, host, max(1, int(limit)))
    )


def parse_cdx(body: str) -> List[str]:
    """The URLs in a CDX JSON answer, in the order the archive returned them.

    The first row is the column header, not a record. A body that is not JSON, or
    is JSON of another shape, yields no URLs rather than an exception: an archive
    that answers oddly is a source that told us nothing.
    """
    text = (body or "").strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    if not isinstance(payload, list):
        return []
    urls: List[str] = []
    for index, row in enumerate(payload):
        if not isinstance(row, list) or not row:
            continue
        value = str(row[0] or "").strip()
        if not value:
            continue
        if index == 0 and value.lower() == "original":
            continue
        urls.append(value)
    return urls


def parse_cc_jsonl(body: str) -> List[str]:
    """The URLs in a Common Crawl index answer: one JSON object per line."""
    urls: List[str] = []
    for line in (body or "").splitlines():
        text = line.strip()
        if not text.startswith("{"):
            continue
        try:
            row = json.loads(text)
        except ValueError:
            continue
        if isinstance(row, dict):
            value = str(row.get("url") or "").strip()
            if value:
                urls.append(value)
    return urls


def parse_urlscan(body: str) -> List[str]:
    """The page URLs in a urlscan.io search answer.

    urlscan records the URL a scan was pointed at, so it holds live paths rather
    than historical ones. A scan of the apex contributes its own page URL, which
    is not a surface, so only distinct paths survive downstream.
    """
    try:
        payload = json.loads((body or "").strip() or "{}")
    except ValueError:
        return []
    if not isinstance(payload, dict):
        return []
    urls: List[str] = []
    for row in payload.get("results") or []:
        if not isinstance(row, dict):
            continue
        page = row.get("page") if isinstance(row.get("page"), dict) else {}
        value = str(page.get("url") or row.get("url") or "").strip()
        if value:
            urls.append(value)
    return urls


def parse_urlscan_scans(body: str) -> List[str]:
    """The scan ids in a urlscan.io search answer, for looking up their requests."""
    try:
        payload = json.loads((body or "").strip() or "{}")
    except ValueError:
        return []
    if not isinstance(payload, dict):
        return []
    ids: List[str] = []
    for row in payload.get("results") or []:
        if not isinstance(row, dict):
            continue
        uuid = str(row.get("_id") or row.get("uuid") or "").strip()
        if uuid:
            ids.append(uuid)
    return ids


def parse_urlscan_requests(body: str, host: str) -> List[str]:
    """The URLs a recorded scan requested from this host."""
    host = (host or "").strip().lower()
    try:
        payload = json.loads((body or "").strip() or "{}")
    except ValueError:
        return []
    data = payload.get("data") if isinstance(payload, dict) else None
    rows = (data or {}).get("requests") if isinstance(data, dict) else None
    urls: List[str] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        request = row.get("request") or {}
        request = request.get("request") if isinstance(request, dict) else {}
        value = str((request or {}).get("url") or "").strip()
        if not value:
            continue
        if host and (urlsplit(value).hostname or "").lower() != host:
            continue
        urls.append(value)
    return urls


def parse_otx(body: str) -> List[str]:
    """The URLs in an AlienVault OTX hostname url_list answer."""
    try:
        payload = json.loads((body or "").strip() or "{}")
    except ValueError:
        return []
    if not isinstance(payload, dict):
        return []
    urls: List[str] = []
    for row in payload.get("url_list") or []:
        value = str(row.get("url") if isinstance(row, dict) else row or "").strip()
        if value:
            urls.append(value)
    return urls


def newest_cc_index(body: str) -> Optional[str]:
    """The id of the most recent Common Crawl index, from its collection list."""
    try:
        payload = json.loads(body or "[]")
    except ValueError:
        return None
    if not isinstance(payload, list):
        return None
    for row in payload:
        if isinstance(row, dict) and str(row.get("id") or "").startswith("CC-MAIN-"):
            return str(row["id"])
    return None


def _fetch(url: str, timeout: float) -> Tuple[str, Optional[str]]:
    """The body, or ("" , why not). Kept small so a test can replace it."""
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        return "", "the HTTP client is not available"
    try:
        response = requests.get(
            url,
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001 - the reason is reported, not raised
        return "", "the archive could not be reached (%s)" % type(exc).__name__
    if getattr(response, "status_code", 0) >= 400:
        return "", "the archive answered %d" % response.status_code
    return getattr(response, "text", "") or "", None


def _wayback(host: str, timeout: float, limit: int, fetch: Any) -> Dict[str, Any]:
    body, problem = fetch(query_url(host, limit), timeout)
    if problem:
        return {"id": SOURCE_ID, "state": states.COULD_NOT_ASK, "count": 0, "urls": [],
                "detail": problem}
    urls = parse_cdx(body)
    return {
        "id": SOURCE_ID,
        "state": states.ANSWERED if urls else states.EMPTY,
        "count": len(urls),
        "urls": urls,
        "detail": "" if urls else "the index holds no URL for this host",
    }


def _common_crawl(host: str, timeout: float, limit: int, fetch: Any) -> Dict[str, Any]:
    listing, problem = fetch(CC_COLLINFO, timeout)
    if problem:
        return {"id": "commoncrawl", "state": states.COULD_NOT_ASK, "count": 0, "urls": [],
                "detail": problem}
    index = newest_cc_index(listing)
    if not index:
        return {"id": "commoncrawl", "state": states.COULD_NOT_ASK, "count": 0, "urls": [],
                "detail": "the index list named no collection"}
    body, problem = fetch(CC_INDEX_TEMPLATE % (index, host, max(1, int(limit))), timeout)
    if problem:
        return {"id": "commoncrawl", "state": states.COULD_NOT_ASK, "count": 0, "urls": [],
                "detail": "%s: %s" % (index, problem)}
    urls = parse_cc_jsonl(body)
    return {
        "id": "commoncrawl",
        "state": states.ANSWERED if urls else states.EMPTY,
        "count": len(urls),
        "urls": urls,
        "detail": "" if urls else "%s holds no URL for this host" % index,
    }


def _urlscan(host: str, timeout: float, limit: int, fetch: Any) -> Dict[str, Any]:
    body, problem = fetch(URLSCAN_ENDPOINT % (host, max(1, int(limit))), timeout)
    if problem:
        return {"id": "urlscan", "state": states.COULD_NOT_ASK, "count": 0, "urls": [],
                "detail": problem}
    urls = [value for value in parse_urlscan(body)
            if (urlsplit(value).hostname or "").lower() == host]
    detail = ""
    if not urls:
        # The search lists the pages a scan was pointed at, which for an API host
        # is usually somewhere else. The paths on this host are in the scans' own
        # request lists, so the first few are opened for them.
        for uuid in parse_urlscan_scans(body)[:URLSCAN_SCAN_LOOKUPS]:
            record, missed = fetch(URLSCAN_RESULT % uuid, timeout)
            if missed:
                detail = detail or "a scan result could not be read: %s" % missed
                continue
            urls.extend(parse_urlscan_requests(record, host))
            if len(urls) >= max(1, int(limit)):
                break
    urls = list(dict.fromkeys(urls))
    if not urls:
        return {"id": "urlscan", "state": states.EMPTY, "count": 0, "urls": [],
                "detail": detail or "no recorded scan requested a path on this host"}
    return {"id": "urlscan", "state": states.ANSWERED, "count": len(urls), "urls": urls,
            "detail": detail}


def _otx(host: str, timeout: float, limit: int, fetch: Any) -> Dict[str, Any]:
    body, problem = fetch(OTX_ENDPOINT % (host, max(1, int(limit))), timeout)
    if problem:
        return {"id": "otx", "state": states.COULD_NOT_ASK, "count": 0, "urls": [],
                "detail": problem}
    urls = parse_otx(body)
    return {
        "id": "otx",
        "state": states.ANSWERED if urls else states.EMPTY,
        "count": len(urls),
        "urls": urls,
        "detail": "" if urls else "the pulse list holds no URL for this host",
    }


# Asked together, in this order, and each one's answer is kept: a provider that
# is down says nothing about the host, so the others still answer for it.
PROVIDERS: Tuple[Tuple[str, str, Any], ...] = (
    ("Wayback Machine", "wayback_cdx", _wayback),
    ("Common Crawl", "commoncrawl", _common_crawl),
    ("urlscan.io", "urlscan", _urlscan),
    ("AlienVault OTX", "otx", _otx),
)


def _ask_all(host: str, timeout: float, limit: int, fetch: Any) -> List[Dict[str, Any]]:
    """Every provider asked at once, each answer kept in PROVIDERS order."""
    from concurrent.futures import ThreadPoolExecutor

    def one(provider: Any) -> Dict[str, Any]:
        name, source_id, function = provider
        try:
            result = function(host, timeout, limit, fetch)
        except Exception as exc:  # noqa: BLE001 - one provider must not sink the rest
            result = {"id": source_id, "state": states.COULD_NOT_ASK, "count": 0,
                      "urls": [], "detail": "%s: %s" % (type(exc).__name__, exc)}
        result["name"] = name
        return result

    with ThreadPoolExecutor(max_workers=len(PROVIDERS)) as pool:
        return list(pool.map(one, PROVIDERS))


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _keep_and_fill(host: str, providers: List[Dict[str, Any]], now: str) -> List[Dict[str, Any]]:
    """Keep every live answer with its date, and fill a provider that is down.

    A provider that could not be asked is filled in from the last answer this
    deployment kept for it, marked cached and carrying the day it arrived: a
    surface found this morning is still a lead this afternoon, and a run has to
    be able to say which of the two it is reading.
    """
    filled: List[Dict[str, Any]] = []
    for item in providers:
        key = "archive:%s:%s" % (item.get("id"), host)
        if item.get("urls"):
            cache.remember(key, {"urls": item["urls"], "count": item["count"]}, at=now)
            filled.append(dict(item, as_of=now, cached=False))
            continue
        if item.get("state") == states.COULD_NOT_ASK:
            kept = cache.recall(key, now=now)
            if kept:
                payload = kept["payload"]
                urls = [str(value) for value in payload.get("urls") or []]
                if urls:
                    filled.append(dict(
                        item,
                        state=states.ANSWERED,
                        count=len(urls),
                        urls=urls,
                        cached=True,
                        as_of=kept["at"],
                        detail="%s; filled in from the answer kept on %s (%d day(s) old)"
                               % (item.get("detail") or "could not be asked",
                                  str(kept["at"])[:10], int(kept["age_days"])),
                    ))
                    continue
        filled.append(dict(item, cached=False, as_of=None))
    return filled


def _union(results: Sequence[Dict[str, Any]]) -> List[str]:
    """Every URL the answering providers recorded, once, in provider order."""
    seen = set()
    urls: List[str] = []
    for result in results:
        for value in result.get("urls") or []:
            key = str(value).strip().rstrip("/")
            if not key or key in seen:
                continue
            seen.add(key)
            urls.append(str(value).strip())
    return urls


def discover(
    host: str,
    *,
    timeout: float = 10,
    limit: int = MAX_URLS,
    fetch: Optional[Any] = None,
) -> Dict[str, Any]:
    """Every URL the archives recorded for this host, from all of them at once.

    The four providers are peers, not a chain: one of them being down is a fact
    about that service, and the others still answer for the host. Every provider
    is named in `providers` with what it said, so a run that finds nothing can
    say which sources it could not reach rather than implying the surface is
    empty. `source` names the providers that answered, and the URLs are the
    union of theirs, deduped in provider order.

    `fetch` exists so a test can answer without the network; it takes (url,
    timeout) and returns (body, problem).
    """
    fetcher = fetch or _fetch
    host = (host or "").strip().lower()
    if not host:
        return {
            "state": states.COULD_NOT_ASK,
            "count": 0,
            "urls": [],
            "source": SOURCE_ID,
            "providers": [],
            "sentence": "No host was named, so no archive was asked.",
        }

    now = _now()
    providers = _ask_all(host, timeout, limit, fetcher)
    providers = _keep_and_fill(host, providers, now)
    answering = [item for item in providers if item.get("urls")]
    urls = _union(answering)
    if urls:
        names = ", ".join(
            ("%s (%d, kept from %s)" % (item["name"], item["count"], str(item.get("as_of"))[:10])
             if item.get("cached") else "%s (%d)" % (item["name"], item["count"]))
            for item in answering
        )
        return {
            "state": states.ANSWERED,
            "count": len(urls),
            "urls": urls,
            "source": ",".join(str(item["id"]) for item in answering),
            "providers": providers,
            "sentence": (
                "%d URL(s) for %s are recorded across %s. They are archived records, not "
                "live routes: each one is planned as a path worth asking about, and the "
                "run's own check says whether it answers today."
                % (len(urls), host, names)
            ),
        }

    if all(item["state"] == states.COULD_NOT_ASK for item in providers):
        state = states.COULD_NOT_ASK
        detail = "; ".join("%s: %s" % (item["name"], item["detail"]) for item in providers)
        sentence = "No archive could be read, so the recorded surface is unknown: %s." % detail
    else:
        state = states.EMPTY
        detail = "; ".join(
            "%s: %s" % (item["name"], item["detail"] or "nothing") for item in providers
        )
        sentence = (
            "The archives hold no URL for %s, so there is no recorded surface to test "
            "either (%s)." % (host, detail)
        )
    return {
        "state": state,
        "count": 0,
        "urls": [],
        "source": SOURCE_ID,
        "providers": providers,
        "sentence": sentence,
    }


_NOT_A_PATH = set(" *'\"\t\r\n{}<>|\\^`")


def _is_path(parts: Any) -> bool:
    """Whether a recorded URL is a path something could have served."""
    path = str(getattr(parts, "path", "") or "")
    if not path or path == "/":
        return True
    return not any(character in _NOT_A_PATH for character in path)


def _kind(value: str) -> str:
    path = urlsplit(value).path.lower()
    if "/api/" in path or path.endswith((".json", ".xml")) or "/v1/" in path or "/v2/" in path:
        return "api_endpoint"
    return "path"


def entries(urls: Iterable[str], host: str) -> List[Dict[str, Any]]:
    """Archived URLs as endpoint entries, in the shape the map already reads.

    Only the host's own URLs are kept: an archived URL on another host is a
    different site's path and this run has no authorisation for it. Query
    parameters are observed, because the archive recorded the URL that carried
    them; nothing is inferred.
    """
    host = (host or "").strip().lower()
    seen = set()
    out: List[Dict[str, Any]] = []
    for raw in urls:
        value = str(raw or "").strip()
        if not value.startswith(("http://", "https://")):
            continue
        parts = urlsplit(value)
        if (parts.hostname or "").lower() != host:
            continue
        # An index also records strings a page's own script or template left
        # behind - "https://host/*", "https://host/'+link". Those are not paths
        # anything served, so asking for them would be a request made up from a
        # broken record.
        if not _is_path(parts):
            continue
        key = value.rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        parameters = [
            {
                "name": name,
                "in": "query",
                "source": "wayback",
                "confidence": "observed",
            }
            for name, _ in parse_qsl(parts.query, keep_blank_values=True)
            if name
        ]
        out.append(
            {
                "value": value,
                "kind": _kind(value),
                "method": "GET",
                "parameters": parameters,
                "parameter_count": len(parameters),
                "host": host,
                "state": "referenced",
                "existence": "unchecked",
                "source": SOURCE_ID,
                "source_url": query_url(host),
            }
        )
    return out


def merge(step: Dict[str, Any], result: Dict[str, Any], host: str) -> Dict[str, Any]:
    """A step with the archived URLs folded in, and a sentence that says so.

    The caller only reaches here when extraction found nothing, so this never
    competes with a page's own links; it fills an empty step.
    """
    found = entries(result.get("urls") or [], host)
    if not found:
        return step
    merged = dict(step or {})
    existing = list(merged.get("endpoints") or [])
    known = {str(item.get("value") or "").rstrip("/") for item in existing}
    for entry in found:
        if str(entry["value"]).rstrip("/") in known:
            continue
        existing.append(entry)
    merged["endpoints"] = existing
    merged["count"] = len(existing)
    merged["with_parameters"] = sum(1 for item in existing if item.get("parameters"))
    merged["state"] = states.ANSWERED
    merged["source"] = SOURCE_ID
    # Where each path came from and when that source said it: a cached answer is
    # a lead from the day it was kept, and the report must not read as today's.
    merged["sources"] = [
        {
            "name": item.get("name"),
            "id": item.get("id"),
            "state": item.get("state"),
            "count": item.get("count"),
            "as_of": item.get("as_of"),
            "cached": bool(item.get("cached")),
        }
        for item in (result.get("providers") or [])
        if item.get("urls")
    ]
    sentence = (merged.get("sentence") or "").strip()
    merged["sentence"] = (sentence + " " + (result.get("sentence") or "")).strip()
    return merged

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

The archive is asked only when endpoint extraction came back with nothing, so a
site that serves its own links is never slowed down by this.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from . import states

STEP = "endpoints"
SOURCE_ID = "wayback_cdx"
SOURCE_LABEL = "Wayback Machine index"
CDX_ENDPOINT = "https://web.archive.org/cdx/search/cdx"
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


def discover(
    host: str,
    *,
    timeout: float = 10,
    limit: int = MAX_URLS,
    fetch: Optional[Any] = None,
) -> Dict[str, Any]:
    """Archived URLs for this host, from the first index that can answer.

    Two indexes are tried in order, because one of them being down is a fact
    about that service, not about the target: the Wayback Machine's CDX index,
    then Common Crawl's. The first that returns URLs ends the search, and every
    provider that was asked is named in `providers` with what it said, so a run
    that finds nothing can say which sources it could not reach.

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

    providers: List[Dict[str, Any]] = []
    for name, provider in (("Wayback Machine", _wayback), ("Common Crawl", _common_crawl)):
        result = provider(host, timeout, limit, fetcher)
        result["name"] = name
        providers.append(result)
        if result.get("urls"):
            return {
                "state": states.ANSWERED,
                "count": result["count"],
                "urls": result["urls"],
                "source": result["id"],
                "providers": providers,
                "sentence": (
                    "%d URL(s) for %s are recorded in %s. They are archived records, not "
                    "live routes: each one is planned as a path worth asking about, and the "
                    "run's own check says whether it answers today."
                    % (result["count"], host, name)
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
    sentence = (merged.get("sentence") or "").strip()
    merged["sentence"] = (sentence + " " + (result.get("sentence") or "")).strip()
    return merged

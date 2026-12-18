# -*- coding: utf-8 -*-
"""Paths, hosts and API endpoints pulled from what the site actually serves.

Nothing here guesses a path. Every entry is a string the site sent, with the
file it came from, so a reader can open that file and see it. The HTML is the
first file; the JavaScript bundles it references are the rest.

A path in a bundle is a reference, not a live route: minified code keeps
branches for features that are off. That is why every entry carries the file
it came from and the report calls them candidates.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlsplit

from engine.sources import http, states
from engine.sources.states import SourceOutcome

STEP = "endpoints"

MAX_SCRIPTS = 10
MAX_SCRIPT_BYTES = 1_500_000
MAX_ENDPOINTS = 120

ABS_URL_RE = re.compile(r"https?://[^\s\"'<>()\\`{}\[\]|^]+", re.IGNORECASE)
PROTO_URL_RE = re.compile(r"//[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s\"'<>()\\`{}\[\]|^]*)?", re.IGNORECASE)
PATH_RE = re.compile(r"[\"'`](/(?:[A-Za-z0-9._~!$&'()*+,;=:@%\-]+/?){1,12})[\"'`]")
HTML_HREF_RE = re.compile(r"(?:href|src|action)\s*=\s*[\"']([^\"'#][^\"']*)[\"']", re.IGNORECASE)

NOISE_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2",
    ".ttf", ".eot", ".map", ".webp", ".avif", ".mp4", ".webm", ".mp3", ".pdf",
    ".bmp", ".tiff", ".otf",
)

NOISE_FRAGMENTS = (
    "/node_modules/",
    "/webpack/",
    "/cdn-cgi/",
    "/_next/static/",
    "/static/media/",
    "data:",
    "javascript:",
    "mailto:",
    "tel:",
    "blob:",
    "about:",
)

API_HINTS = (
    "/api/", "/api", "/v1/", "/v2/", "/v3/", "/v4/", "/graphql", "/gql",
    "/rest/", "/rpc/", "/jsonrpc", "/.well-known/", "/oauth", "/auth/",
    "/internal/", "/admin/", "/_next/data/", "/socket.io", "/ws/",
)

KIND_ORDER = {"api_endpoint": 0, "url": 1, "path": 2, "host": 3, "script": 4}


def _is_noise(value: str) -> bool:
    low = value.lower()
    if not low or low == "/":
        return True
    if any(fragment in low for fragment in NOISE_FRAGMENTS):
        return True
    path = urlsplit(low).path
    return path.endswith(NOISE_EXTENSIONS)


def classify(value: str, host: str) -> str:
    """What kind of thing this string is, from its shape and its host."""
    low = value.lower()
    if low.startswith(("http://", "https://", "//")):
        other = urlsplit(low if not low.startswith("//") else "https:" + low).hostname or ""
        if other and other != host and not other.endswith("." + host) and not host.endswith("." + other):
            return "url"
        value = urlsplit(low if not low.startswith("//") else "https:" + low).path or "/"
        low = value.lower()
    if any(hint in low for hint in API_HINTS):
        return "api_endpoint"
    return "path"


def from_html(body: str, page_url: str) -> List[Dict[str, Any]]:
    """Candidate endpoints written into the HTML itself."""
    host = (urlsplit(page_url).hostname or "").lower()
    found: List[Dict[str, Any]] = []
    for match in HTML_HREF_RE.findall(body or ""):
        value = match.strip()
        if not value or value.startswith("#"):
            continue
        if _is_noise(value):
            continue
        found.append({"value": value, "kind": classify(value, host), "source_url": page_url})
    for match in ABS_URL_RE.findall(body or ""):
        if _is_noise(match):
            continue
        found.append({"value": match, "kind": classify(match, host), "source_url": page_url})
    return found


def script_urls(body: str, page_url: str) -> List[str]:
    """Every JavaScript file the HTML loads, as absolute URLs."""
    urls: List[str] = []
    for match in re.findall(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", body or "", re.IGNORECASE):
        absolute = urljoin(page_url, match.strip())
        if absolute.lower().split("?")[0].endswith(".js") or ".js?" in absolute.lower():
            if absolute not in urls:
                urls.append(absolute)
    return urls


def from_bundle(body: str, bundle_url: str, host: str) -> List[Dict[str, Any]]:
    """Candidate endpoints written into one JavaScript bundle."""
    found: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for match in ABS_URL_RE.findall(body or ""):
        if _is_noise(match) or match in seen:
            continue
        seen.add(match)
        found.append({"value": match, "kind": classify(match, host), "source_url": bundle_url})
    for match in PATH_RE.findall(body or ""):
        if _is_noise(match) or match in seen:
            continue
        seen.add(match)
        found.append({"value": match, "kind": classify(match, host), "source_url": bundle_url})
    return found


def _dedupe(entries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One entry per value, keeping the first file that mentioned it."""
    by_value: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        value = entry.get("value")
        if not value:
            continue
        key = value.rstrip("/") if value != "/" else value
        existing = by_value.get(key)
        if existing is None:
            by_value[key] = dict(entry)
        elif entry.get("kind") and KIND_ORDER.get(entry["kind"], 9) < KIND_ORDER.get(existing.get("kind"), 9):
            existing["kind"] = entry["kind"]
    ordered = sorted(
        by_value.values(),
        key=lambda item: (KIND_ORDER.get(item.get("kind"), 9), len(item.get("value", "")), item.get("value", "")),
    )
    return ordered[:MAX_ENDPOINTS]


def _home_url(host: str) -> str:
    return "https://%s/" % host


def extract(
    host: str,
    *,
    timeout: float = 12,
    max_scripts: int = MAX_SCRIPTS,
    max_script_bytes: int = MAX_SCRIPT_BYTES,
    page: Any = None,
) -> Dict[str, Any]:
    """Fetch the site and its bundles, and pull candidate endpoints out.

    The page is fetched over HTTPS, then HTTP if HTTPS never answered. A site
    that refuses us produces a blocked outcome with the reason, not an empty
    endpoint list.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    import time

    started = time.monotonic()
    host = (host or "").strip().lower().rstrip(".")
    outcomes: List[SourceOutcome] = []
    entries: List[Dict[str, Any]] = []
    page_url = ""

    if not host:
        return {
            "endpoints": [],
            "count": 0,
            "outcomes": [],
            "state": states.COULD_NOT_ASK,
            "sentence": "No host was handed to the endpoint step.",
            "duration_ms": 0,
        }

    if page is None:
        page = http.fetch(
            _home_url(host),
            timeout=timeout,
            expect="html",
            retries=0,
            headers=dict(http.BROWSER_HEADERS, **{"User-Agent": http.BROWSER_USER_AGENT}),
        )
        if not page.ok:
            over_http = http.fetch(
                "http://%s/" % host,
                timeout=timeout,
                expect="html",
                retries=0,
                headers=dict(http.BROWSER_HEADERS, **{"User-Agent": http.BROWSER_USER_AGENT}),
            )
            if over_http.ok:
                page = over_http
            else:
                reason = "HTTPS: %s; HTTP: %s" % (
                    page.detail or "no answer",
                    over_http.detail or "no answer",
                )
                state = page.state if page.state == states.BLOCKED else states.COULD_NOT_ASK
                outcomes.append(
                    SourceOutcome(
                        id="page",
                        label="the site's HTML",
                        step=STEP,
                        state=state,
                        detail=reason,
                        url=_home_url(host),
                        duration_ms=page.duration_ms + over_http.duration_ms,
                    )
                )
                return {
                    "endpoints": [],
                    "count": 0,
                    "outcomes": outcomes,
                    "state": state,
                    "partial": False,
                    "sentence": (
                        "The site did not serve its HTML (%s), so no endpoint could be read "
                        "from it. Nothing was found because nothing was served." % reason
                    ),
                    "duration_ms": int((time.monotonic() - started) * 1000),
                }
    if not page.ok:
        state = page.state if page.state == states.BLOCKED else states.COULD_NOT_ASK
        outcomes.append(
            SourceOutcome(
                id="page",
                label="the site's HTML",
                step=STEP,
                state=state,
                detail=page.detail or "no answer",
                url=page.url or _home_url(host),
                duration_ms=page.duration_ms,
            )
        )
        return {
            "endpoints": [],
            "count": 0,
            "outcomes": outcomes,
            "state": state,
            "partial": False,
            "sentence": (
                "The site did not serve its HTML (%s), so no endpoint could be read from "
                "it. Nothing was found because nothing was served." % (page.detail or "no answer")
            ),
            "duration_ms": int((time.monotonic() - started) * 1000),
        }

    page_url = page.final_url or _home_url(host)
    entries.extend(from_html(page.body, page_url))
    outcomes.append(
        SourceOutcome(
            id="page",
            label="the site's HTML",
            step=STEP,
            state=states.ANSWERED,
            detail="%d bytes, HTTP %s" % (len(page.body), page.status),
            count=len(entries),
            url=page_url,
            duration_ms=page.duration_ms,
        )
    )

    bundles = script_urls(page.body, page_url)[:max_scripts]
    if not bundles:
        outcomes.append(
            SourceOutcome(
                id="bundles",
                label="JavaScript bundles",
                step=STEP,
                state=states.EMPTY,
                detail="the HTML references no JavaScript file",
                url=page_url,
            )
        )
    else:
        began = time.monotonic()
        fetched = 0
        blocked = 0
        unreachable = 0
        reasons: List[str] = []
        with ThreadPoolExecutor(max_workers=min(6, len(bundles))) as pool:
            futures = {
                pool.submit(
                    http.fetch, url, timeout=timeout, expect="text", retries=0,
                    max_bytes=max_script_bytes,
                ): url
                for url in bundles
            }
            for future in as_completed(futures):
                url = futures[future]
                try:
                    answer = future.result()
                except Exception as exc:  # noqa: BLE001
                    unreachable += 1
                    reasons.append("%s: %s" % (url, type(exc).__name__))
                    continue
                if answer.ok:
                    fetched += 1
                    entries.extend(from_bundle(answer.body, url, host))
                elif answer.state == states.BLOCKED:
                    blocked += 1
                    reasons.append("%s: %s" % (url, answer.detail))
                else:
                    unreachable += 1
                    reasons.append("%s: %s" % (url, answer.detail))
        detail = "%d of %d bundles read" % (fetched, len(bundles))
        if reasons:
            detail += "; " + "; ".join(reasons[:3])
        outcomes.append(
            SourceOutcome(
                id="bundles",
                label="JavaScript bundles",
                step=STEP,
                state=states.ANSWERED if fetched else (states.BLOCKED if blocked else states.COULD_NOT_ASK),
                detail=detail,
                count=fetched,
                url=page_url,
                duration_ms=int((time.monotonic() - began) * 1000),
            )
        )

    deduped = _dedupe(entries)
    for entry in deduped:
        entry["host"] = (urlsplit(entry["value"]).hostname or host) if entry["value"].startswith(("http", "//")) else host
    step_state = states.rollup(outcomes)
    api_count = sum(1 for entry in deduped if entry["kind"] == "api_endpoint")
    if step_state == states.ANSWERED:
        sentence = (
            "%d candidate endpoint(s) from the HTML and %d bundle(s), %d of them API-shaped. "
            "Each is a string the site served, not a route that was called."
            % (len(deduped), sum(1 for item in outcomes if item.id == "bundles" and item.state == states.ANSWERED), api_count)
        )
    elif step_state == states.EMPTY:
        sentence = "The site served its HTML and named no path in it or in its bundles."
    else:
        sentence = states.sentence(STEP, outcomes, "endpoints")
    return {
        "endpoints": deduped,
        "count": len(deduped),
        "outcomes": outcomes,
        "state": step_state,
        "partial": states.is_partial(outcomes),
        "sentence": sentence,
        "page_url": page_url,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }

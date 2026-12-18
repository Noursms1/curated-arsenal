# -*- coding: utf-8 -*-
"""Paths, hosts, API endpoints and their parameters, pulled from what the site
actually serves.

Nothing here guesses a path. Every entry is a string the site sent, with the
file it came from, so a reader can open that file and see it. The HTML is the
first file; the JavaScript bundles it references are the rest.

A path in a bundle is a reference, not a live route: minified code keeps
branches for features that are off. So every entry carries the file it came
from, whether it was actually fetched, and - where the site showed one - the
parameters the endpoint takes. A parameter that a form or a query string spells
out is observed; a parameter inferred from a path segment is inferred, and the
entry says which.

This module only reports. It does not request a candidate path to see whether
it answers: that is a test, and the run gate decides those.
"""
from __future__ import annotations

import html as html_module
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit

from engine.sources import http, states
from engine.sources.states import SourceOutcome

STEP = "endpoints"

MAX_SCRIPTS = 10
MAX_SCRIPT_BYTES = 1_500_000
MAX_ENDPOINTS = 120
MAX_PARAMETERS = 12

# A path literal in a quoted string, with any query string the code wrote with it.
PATH_RE = re.compile(
    r"[\"'`](/(?:[A-Za-z0-9._~!$&'()*+,;=:@%\-]+/?){1,12}(?:\?[^\"'`\s]{0,300})?)[\"'`]"
)
ABS_URL_RE = re.compile(r"https?://[^\s\"'<>()\\`{}\[\]|^]+", re.IGNORECASE)
PROTO_URL_RE = re.compile(r"//[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s\"'<>()\\`{}\[\]|^]*)?", re.IGNORECASE)
HTML_HREF_RE = re.compile(r"(?:href|src|action)\s*=\s*[\"']([^\"'#][^\"']*)[\"']", re.IGNORECASE)

FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
FORM_ATTR_RE = re.compile(r"(\w+)\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
INPUT_RE = re.compile(r"<(?:input|select|textarea)\b([^>]*)>", re.IGNORECASE)
INPUT_ATTR_RE = re.compile(r"(\w+)\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
FORM_ACTION_RE = re.compile(r"action\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
FORM_METHOD_RE = re.compile(r"method\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)

# A JSON body written next to a path: JSON.stringify({ ... }) or a bare object
# after "body:". Only a shallow object, because a deep one cannot be read out of
# minified code without guessing.
JSON_BODY_RE = re.compile(r"JSON\.stringify\(\s*\{([^{}]{1,600})\}", re.IGNORECASE)
JSON_KEY_RE = re.compile(r"[\"']?([A-Za-z_$][A-Za-z0-9_$]{0,40})[\"']?\s*:")
METHOD_NEAR_RE = re.compile(r"method\s*:\s*[\"'](get|post|put|patch|delete)[\"']", re.IGNORECASE)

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

KIND_ORDER = {"api_endpoint": 0, "form": 1, "url": 2, "path": 3, "host": 4, "script": 5}

# A path segment that stands in for an identifier: {id}, :id, <id>, a number, a
# uuid, or a long hex run. Those are the segments a tester walks.
IDENTIFIER_SEGMENT_RE = re.compile(
    r"^(?:\{[^}/]{1,40}\}|:[A-Za-z_][A-Za-z0-9_]{0,40}|<[^>/]{1,40}>"
    r"|\d{2,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-f]{16,})$",
    re.IGNORECASE,
)

# A segment named like an identifier even without a placeholder.
IDENTIFIER_NAME_RE = re.compile(
    r"^(?:[a-z]+_)?(?:id|ids|uuid|guid|uid|slug|key|ref|number|no)$", re.IGNORECASE
)

# A hostname a browser would actually resolve. A template literal leaves things
# like https://$ or https://search in the file, and those are not endpoints.
HOSTNAME_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.IGNORECASE,
)


def is_absolute_url(value: str) -> bool:
    """True when the string is an absolute URL with a host that could resolve."""
    low = (value or "").strip()
    if not low.lower().startswith(("http://", "https://", "//")):
        return False
    host = urlsplit(low if not low.startswith("//") else "https:" + low).hostname or ""
    return bool(HOSTNAME_RE.match(host))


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


# --------------------------------------------------------------------------
# parameters
# --------------------------------------------------------------------------
def _parameter(name: str, where: str, confidence: str, source: str) -> Dict[str, str]:
    return {"name": name, "in": where, "confidence": confidence, "source": source}


def query_parameters(value: str) -> List[Dict[str, str]]:
    """Parameters spelled out in the query string of a URL or path."""
    query = urlsplit(value).query
    if not query:
        return []
    found: List[Dict[str, str]] = []
    seen: Set[str] = set()
    for name, _value in parse_qsl(query, keep_blank_values=True):
        name = name.strip()
        if not name or name in seen:
            continue
        seen.add(name)
        found.append(_parameter(name, "query", "observed", "the query string"))
    return found[:MAX_PARAMETERS]


def path_parameters(value: str) -> List[Dict[str, str]]:
    """Path segments that stand in for an identifier, or are named like one.

    The name is a guess when the segment is a placeholder: /users/{id} names a
    parameter "id" only because the site wrote it that way. A segment that is a
    bare number or uuid names nothing, so it is reported as the position it
    occupies rather than given a name it does not have.
    """
    path = urlsplit(value).path
    found: List[Dict[str, str]] = []
    seen: Set[str] = set()
    for index, segment in enumerate([part for part in path.split("/") if part]):
        name: Optional[str] = None
        confidence = "inferred"
        if IDENTIFIER_SEGMENT_RE.match(segment):
            inner = segment.strip("{}:<>")
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", inner):
                name = inner
            else:
                name = "segment%d" % (index + 1)
        elif IDENTIFIER_NAME_RE.match(segment):
            name = segment
            confidence = "observed"
        if not name or name in seen:
            continue
        seen.add(name)
        found.append(
            _parameter(
                name,
                "path",
                confidence,
                "the path segment %s" % segment[:40],
            )
        )
    return found[:MAX_PARAMETERS]


def forms(body: str, page_url: str) -> List[Dict[str, Any]]:
    """Every form on the page: where it posts, how, and the fields it carries."""
    found: List[Dict[str, Any]] = []
    for attributes, inner in FORM_RE.findall(body or ""):
        action_match = FORM_ACTION_RE.search(attributes) or FORM_ACTION_RE.search(inner or "")
        method_match = FORM_METHOD_RE.search(attributes)
        action = (action_match.group(1).strip() if action_match else "") or page_url
        method = (method_match.group(1).strip().upper() if method_match else "GET") or "GET"
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            method = "GET"
        fields: List[Dict[str, str]] = []
        seen: Set[str] = set()
        for input_attrs in INPUT_RE.findall(inner or ""):
            pairs = {key.lower(): value for key, value in INPUT_ATTR_RE.findall(input_attrs)}
            name = (pairs.get("name") or "").strip()
            if not name or name in seen:
                continue
            seen.add(name)
            fields.append(
                _parameter(
                    name,
                    "body" if method == "POST" else "query",
                    "observed",
                    "a form field of type %s" % (pairs.get("type") or "text"),
                )
            )
        found.append(
            {
                "value": action,
                "kind": "form",
                "method": method,
                "parameters": fields[:MAX_PARAMETERS],
                "source_url": page_url,
            }
        )
    return found


def json_body_keys(body: str) -> List[Tuple[int, List[str]]]:
    """Object keys written inside a JSON.stringify({...}), with where they start."""
    found: List[Tuple[int, List[str]]] = []
    for match in JSON_BODY_RE.finditer(body or ""):
        keys: List[str] = []
        for key in JSON_KEY_RE.findall(match.group(1)):
            if key not in keys:
                keys.append(key)
        if keys:
            found.append((match.start(), keys[:MAX_PARAMETERS]))
    return found


def _method_near(body: str, position: int, default: str = "GET") -> str:
    window = (body or "")[position: position + 260]
    match = METHOD_NEAR_RE.search(window)
    return match.group(1).upper() if match else default


def _json_keys_near(keys: List[Tuple[int, List[str]]], position: int, window: int = 400) -> List[str]:
    """The JSON body written closest to a path, on either side of it.

    fetch("/api/x", {body: JSON.stringify({...})}) puts the keys after the path;
    const body = JSON.stringify({...}); fetch("/api/x", {body}) puts them
    before. Both are the same call, so distance decides, not direction, and the
    window keeps a key block from another call out of this one.
    """
    best: Optional[Tuple[int, List[str]]] = None
    for start, names in keys:
        distance = abs(start - position)
        if distance > window:
            continue
        if best is None or distance < abs(best[0] - position):
            best = (start, names)
    return list(best[1]) if best else []


def parameters_for(
    value: str,
    *,
    body: str = "",
    position: Optional[int] = None,
    method: str = "GET",
) -> List[Dict[str, str]]:
    """Every parameter this endpoint visibly takes, from all the places one shows."""
    found: List[Dict[str, str]] = []
    found.extend(query_parameters(value))
    found.extend(path_parameters(value))
    if body and position is not None:
        for name in _json_keys_near(json_body_keys(body), position):
            found.append(_parameter(name, "body", "observed", "a JSON body key"))
    seen: Set[Tuple[str, str]] = set()
    unique: List[Dict[str, str]] = []
    for item in found:
        key = (item["name"], item["in"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique[:MAX_PARAMETERS]


# --------------------------------------------------------------------------
# extraction
# --------------------------------------------------------------------------
def from_html(body: str, page_url: str) -> List[Dict[str, Any]]:
    """Candidate endpoints written into the HTML itself, forms included."""
    host = (urlsplit(page_url).hostname or "").lower()
    found: List[Dict[str, Any]] = []
    for form in forms(body, page_url):
        if not _is_noise(form["value"]):
            found.append(form)
    for match in HTML_HREF_RE.findall(body or ""):
        # A query written as &amp; in the markup is still one query string.
        value = html_module.unescape(match).strip()
        if not value or value.startswith("#"):
            continue
        if _is_noise(value):
            continue
        if value.lower().startswith(("http://", "https://", "//")) and not is_absolute_url(value):
            continue
        found.append(
            {
                "value": value,
                "kind": classify(value, host),
                "source_url": page_url,
                "method": "GET",
                "parameters": parameters_for(value),
            }
        )
    for match in ABS_URL_RE.findall(body or ""):
        match = html_module.unescape(match)
        if _is_noise(match) or not is_absolute_url(match):
            continue
        found.append(
            {
                "value": match,
                "kind": classify(match, host),
                "source_url": page_url,
                "method": "GET",
                "parameters": parameters_for(match),
            }
        )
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
    """Candidate endpoints written into one JavaScript bundle, with parameters."""
    found: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    keys = json_body_keys(body)
    for match in ABS_URL_RE.finditer(body or ""):
        value = match.group(0)
        if _is_noise(value) or value in seen or not is_absolute_url(value):
            continue
        seen.add(value)
        found.append(
            {
                "value": value,
                "kind": classify(value, host),
                "source_url": bundle_url,
                "method": _method_near(body, match.end()),
                "parameters": parameters_for(
                    value, body=body, position=match.start(), method=_method_near(body, match.end())
                ),
            }
        )
    for match in PATH_RE.finditer(body or ""):
        value = match.group(1)
        if _is_noise(value) or value in seen:
            continue
        seen.add(value)
        method = _method_near(body, match.end())
        found.append(
            {
                "value": value,
                "kind": classify(value, host),
                "source_url": bundle_url,
                "method": method,
                "parameters": parameters_for(value, body=body, position=match.start(), method=method),
            }
        )
    return found


def endpoint_key(value: str) -> Tuple[str, str, str]:
    """An endpoint is a path, not a path plus the query someone sent to it.

    /contact-sales?campaign=a and /contact-sales?campaign=b are one endpoint
    with two parameters. Keying on the whole string makes them look like two
    targets and fills the plan with the same path four times.
    """
    text = str(value or "")
    if text.lower().startswith("//"):
        text = "https:" + text
    parts = urlsplit(text)
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return (parts.scheme.lower(), parts.netloc.lower(), path.rstrip("/") or "/")


def _queryless(value: str) -> str:
    """The endpoint without its query string, so the plan names the route."""
    text = str(value or "")
    return text.split("?", 1)[0] if "?" in text else text


def _dedupe(entries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One entry per endpoint, keeping the first file that mentioned it.

    Parameters are merged rather than replaced: the same path can appear in the
    HTML and in a bundle, the bundle is often where its fields are written, and
    two links to one path carry different query strings.
    """
    by_value: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for entry in entries:
        value = entry.get("value")
        if not value:
            continue
        key = endpoint_key(value)
        existing = by_value.get(key)
        if existing is None:
            by_value[key] = {
                "value": _queryless(entry.get("value")),
                "kind": entry.get("kind"),
                "source_url": entry.get("source_url"),
                "method": entry.get("method") or "GET",
                "parameters": list(entry.get("parameters") or []),
                "sources": [entry.get("source_url")],
            }
            continue
        if entry.get("kind") and KIND_ORDER.get(entry["kind"], 9) < KIND_ORDER.get(existing.get("kind"), 9):
            existing["kind"] = entry["kind"]
        if entry.get("source_url") and entry["source_url"] not in existing["sources"]:
            existing["sources"].append(entry["source_url"])
        if (entry.get("method") or "GET") != "GET" and existing.get("method") == "GET":
            existing["method"] = entry["method"]
        known = {(item["name"], item["in"]) for item in existing["parameters"]}
        for item in entry.get("parameters") or []:
            if (item["name"], item["in"]) not in known:
                existing["parameters"].append(item)
                known.add((item["name"], item["in"]))
        existing["parameters"] = existing["parameters"][:MAX_PARAMETERS]
    ordered = sorted(
        by_value.values(),
        key=lambda item: (
            KIND_ORDER.get(item.get("kind"), 9),
            0 if item.get("parameters") else 1,
            len(item.get("value", "")),
            item.get("value", ""),
        ),
    )
    return ordered[:MAX_ENDPOINTS]


def _home_url(host: str) -> str:
    return "https://%s/" % host


def _browser_headers() -> Dict[str, str]:
    return dict(http.BROWSER_HEADERS, **{"User-Agent": http.BROWSER_USER_AGENT})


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

    An entry is "confirmed" only when this run fetched that exact URL and it
    answered: the page itself and the bundles that were read. Everything else is
    "referenced", which is a string in a file, not a route that was called.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    import time

    started = time.monotonic()
    host = (host or "").strip().lower().rstrip(".")
    outcomes: List[SourceOutcome] = []
    entries: List[Dict[str, Any]] = []
    fetched: Set[str] = set()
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
            _home_url(host), timeout=timeout, expect="html", retries=0, headers=_browser_headers()
        )
        if not page.ok:
            over_http = http.fetch(
                "http://%s/" % host,
                timeout=timeout,
                expect="html",
                retries=0,
                headers=_browser_headers(),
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
    fetched.add(page_url.rstrip("/") or page_url)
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
        read = 0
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
                    read += 1
                    fetched.add(url.rstrip("/") or url)
                    entries.extend(from_bundle(answer.body, url, host))
                elif answer.state == states.BLOCKED:
                    blocked += 1
                    reasons.append("%s: %s" % (url, answer.detail))
                else:
                    unreachable += 1
                    reasons.append("%s: %s" % (url, answer.detail))
        detail = "%d of %d bundles read" % (read, len(bundles))
        if reasons:
            detail += "; " + "; ".join(reasons[:3])
        outcomes.append(
            SourceOutcome(
                id="bundles",
                label="JavaScript bundles",
                step=STEP,
                state=states.ANSWERED if read else (states.BLOCKED if blocked else states.COULD_NOT_ASK),
                detail=detail,
                count=read,
                url=page_url,
                duration_ms=int((time.monotonic() - began) * 1000),
            )
        )

    deduped = _dedupe(entries)
    for entry in deduped:
        entry["host"] = (
            (urlsplit(entry["value"]).hostname or host)
            if entry["value"].startswith(("http", "//"))
            else host
        )
        key = str(entry.get("value") or "").rstrip("/")
        entry["state"] = "confirmed" if key in fetched else "referenced"
        entry["parameter_count"] = len(entry.get("parameters") or [])

    step_state = states.rollup(outcomes)
    api_count = sum(1 for entry in deduped if entry["kind"] == "api_endpoint")
    with_parameters = sum(1 for entry in deduped if entry.get("parameters"))
    if step_state == states.ANSWERED:
        sentence = (
            "%d candidate endpoint(s) from the HTML and its bundles, %d of them API-shaped, "
            "%d carrying a parameter. Each is a string the site served, not a route that was "
            "called." % (len(deduped), api_count, with_parameters)
        )
    elif step_state == states.EMPTY:
        sentence = "The site served its HTML and named no path in it or in its bundles."
    else:
        sentence = states.sentence(STEP, outcomes, "endpoints")
    return {
        "endpoints": deduped,
        "count": len(deduped),
        "with_parameters": with_parameters,
        "outcomes": outcomes,
        "state": step_state,
        "partial": states.is_partial(outcomes),
        "sentence": sentence,
        "page_url": page_url,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }

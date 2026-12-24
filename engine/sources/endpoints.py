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

This module reports, and it asks one question of a path: does it answer. That
is the only request it makes on its own account - one GET per candidate path,
no payload, no variants - and only after engine.recon has read the program's
own rules and found that automated requests are not forbidden. Everything else
it knows comes from what the site already served.
"""
from __future__ import annotations

import html as html_module
import json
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

# The existence check. One GET per candidate path, and this many of them per
# run unless the caller asks for fewer. ROUTE_DELAY is the gap between two of
# them: a program that states a rate replaces it, and a program that states
# nothing gets one request a second, which no policy this chain reads has ever
# called too fast.
DEFAULT_ROUTE_CHECKS = 10
MAX_ROUTE_CHECKS = 50
DEFAULT_ROUTE_DELAY = 1.0
ROUTE_MAX_BYTES = 20_000

# What asking one path established. "unchecked" is where every path starts and
# is not a fact about it; the rest are what came back.
EXISTENCE_ANSWERED = "answered"
EXISTENCE_REDIRECTED = "redirected"
EXISTENCE_REFUSED = "refused"
EXISTENCE_REJECTED = "rejected"
EXISTENCE_NOT_FOUND = "not_found"
EXISTENCE_UNREACHABLE = "could_not_ask"
EXISTENCE_UNCHECKED = "unchecked"

# The states that mean the route is there. A refusal and a rejected request are
# both answers: the path exists and it kept us out, which is a better target
# than a page nobody guarded.
EXISTS = (EXISTENCE_ANSWERED, EXISTENCE_REDIRECTED, EXISTENCE_REFUSED, EXISTENCE_REJECTED)

# A redirect that lands on one of these went to a sign-in door, which is worth
# saying in words rather than leaving as a URL.
LOGIN_MARKERS = (
    "login", "log-in", "signin", "sign-in", "sign_in", "sso", "auth",
    "session", "register", "signup", "sign-up", "account/verify",
)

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

# Files, not routes. Asking a bundle or a stylesheet whether it answers says
# nothing about the application, and it is not what the existence check is for.
STATIC_EXTENSIONS = NOISE_EXTENSIONS + (".js", ".mjs", ".json", ".xml", ".txt", ".csv")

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


# --------------------------------------------------------------------------
# every source the page carries, and what was read of each
# --------------------------------------------------------------------------
# A host is named in a `data-` attribute, an inline script, an embedded JSON
# block, a form or a web app manifest as readily as in a bundle. Two fetched
# bundles holding 45,992 and 901,331 bytes contained no api or gateway host at
# all, while the same page's HTML carried nine references to one host in body
# attributes: extraction that reads only the JavaScript reports a page with no
# surface when the page names nine hosts. So every source is read, and each
# one's coverage is recorded by bytes and by type, so a report can say what it
# looked at and what it did not.
CANNOT_DETERMINE = "cannot_determine"

ATTRIBUTE_RE = re.compile(r"""([A-Za-z_:][-\w:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
INLINE_SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>",
                              re.IGNORECASE | re.DOTALL)
SCRIPT_SRC_RE = re.compile(r"""\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
SCRIPT_TYPE_RE = re.compile(r"""\btype\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
SCRIPT_ID_RE = re.compile(r"""\bid\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
MANIFEST_LINK_RE = re.compile(
    r"""<link\b[^>]*\brel\s*=\s*["'][^"']*manifest[^"']*["'][^>]*>""", re.IGNORECASE)
QUOTED_REF_RE = re.compile(r"""["']((?:https?://|//|/)[^"'\\\s<>]{1,300})["']""")

# Script bodies that are data rather than code: read as JSON, and walked for the
# strings inside them.
JSON_SCRIPT_TYPES = (
    "application/json",
    "application/ld+json",
    "application/manifest+json",
    "importmap",
    "speculationrules",
)
JSON_SCRIPT_IDS = ("__next_data__", "__nuxt_data__", "__apollo_state__")

# The attributes from_html already reads, so this pass does not read them twice.
HREF_ATTRIBUTES = ("href", "src", "action")

# One row per source: what it was, what reading it produced, and how many bytes
# went in. A row is recorded whether or not it found anything, because a source
# that was read and had nothing is a fact and a source that was never read is
# not the same fact.
SOURCE_ROWS = (
    ("html", "the page's HTML"),
    ("html_attributes", "URLs and paths in the page's attributes"),
    ("inline_scripts", "the page's inline scripts"),
    ("embedded_json", "JSON embedded in the page"),
    ("forms", "the page's forms"),
    ("manifest", "the web app manifest"),
    ("bundles", "the page's JavaScript bundles"),
)


def _coverage_row(source: str, label: str, state: str, bytes_read: int = 0,
                  count: int = 0, hosts: int = 0, detail: str = "") -> Dict[str, Any]:
    """One source's coverage: what was read, how much of it, and what it named."""
    return {
        "source": source,
        "label": label,
        "state": state,
        "bytes": int(bytes_read),
        "count": int(count),
        "hosts": int(hosts),
        "detail": detail,
    }


def _looks_like_ref(value: str) -> bool:
    """Whether this string is a URL or a path rather than prose or a class name."""
    text = (value or "").strip()
    if not text or len(text) > 2000:
        return False
    if any(character.isspace() for character in text):
        # A srcset or a style list is several values; none of them is one ref.
        return False
    low = text.lower()
    if low.startswith(("http://", "https://")):
        return True
    if low.startswith("//"):
        return True
    return text.startswith("/")


def _entry(value: str, page_url: str, host: str, found_in: str,
           method: str = "GET") -> Dict[str, Any]:
    """One candidate endpoint, with the file and the kind of place it was found."""
    return {
        "value": value,
        "kind": classify(value, host),
        "source_url": page_url,
        "method": method,
        "parameters": parameters_for(value),
        "found_in": found_in,
    }


def _accept(value: str) -> bool:
    text = html_module.unescape((value or "").strip())
    if not _looks_like_ref(text) or _is_noise(text):
        return False
    if text.lower().startswith(("http://", "https://", "//")) and not is_absolute_url(text):
        return False
    return True


def attribute_refs(body: str, page_url: str) -> List[Dict[str, Any]]:
    """URLs and paths written into any of the page's attributes.

    `href`, `src` and `action` are read by from_html and are skipped here so the
    same link is not counted twice. Everything else - `data-esiurl`,
    `data-validate-basket`, `content`, `value` - is read, because a host named
    there is the same host.
    """
    host = (urlsplit(page_url).hostname or "").lower()
    found: List[Dict[str, Any]] = []
    for match in ATTRIBUTE_RE.finditer(body or ""):
        name = (match.group(1) or "").lower()
        if name in HREF_ATTRIBUTES:
            continue
        raw = match.group(2) if match.group(2) is not None else (match.group(3) or "")
        value = html_module.unescape(raw).strip()
        if not _accept(value):
            continue
        found.append(_entry(value, page_url, host, "the page's %s attribute" % name))
    return found


def _script_blocks(body: str) -> List[Tuple[str, str]]:
    """(attributes, body) for every inline script on the page."""
    blocks: List[Tuple[str, str]] = []
    for match in INLINE_SCRIPT_RE.finditer(body or ""):
        attributes = match.group(1) or ""
        if SCRIPT_SRC_RE.search(attributes):
            continue
        blocks.append((attributes, match.group(2) or ""))
    return blocks


def inline_script_refs(body: str, page_url: str) -> List[Dict[str, Any]]:
    """URLs and quoted paths written into the page's own inline scripts."""
    host = (urlsplit(page_url).hostname or "").lower()
    found: List[Dict[str, Any]] = []
    for _attributes, text in _script_blocks(body):
        found.extend(_text_refs(text, page_url, host, "an inline script"))
    return found


def _text_refs(text: str, page_url: str, host: str, found_in: str) -> List[Dict[str, Any]]:
    """Absolute URLs and quoted paths in a piece of text, deduplicated."""
    found: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for match in ABS_URL_RE.finditer(text or ""):
        value = html_module.unescape(match.group(0)).rstrip('.,;)"')
        if value in seen or not _accept(value):
            continue
        seen.add(value)
        found.append(_entry(value, page_url, host, found_in))
    for match in QUOTED_REF_RE.finditer(text or ""):
        value = html_module.unescape(match.group(1)).rstrip('.,;)"')
        if value in seen or not _accept(value):
            continue
        seen.add(value)
        found.append(_entry(value, page_url, host, found_in))
    return found


def embedded_json_refs(body: str, page_url: str) -> List[Dict[str, Any]]:
    """Strings inside the JSON a page embeds, walked rather than pattern-matched.

    Next.js, Nuxt and Apollo put the whole page's data in one script block, and a
    host named there is a host the page uses. The block is parsed, so a string in
    it is read as a string rather than as a fragment of code that happens to look
    like one.
    """
    host = (urlsplit(page_url).hostname or "").lower()
    found: List[Dict[str, Any]] = []
    for attributes, text in _script_blocks(body):
        kind = (SCRIPT_TYPE_RE.search(attributes).group(1) if SCRIPT_TYPE_RE.search(attributes) else "").lower()
        block_id = (SCRIPT_ID_RE.search(attributes).group(1) if SCRIPT_ID_RE.search(attributes) else "").lower()
        if kind not in JSON_SCRIPT_TYPES and block_id not in JSON_SCRIPT_IDS:
            continue
        try:
            document = json.loads(text)
        except ValueError:
            # A block that will not parse is still text on the page: read it the
            # way an inline script is read, and the coverage row says so.
            found.extend(_text_refs(text, page_url, host, "JSON embedded in the page"))
            continue
        found.extend(_json_refs(document, page_url, host))
    return found


def _json_refs(document: Any, page_url: str, host: str) -> List[Dict[str, Any]]:
    """Every string in a parsed document that names a URL or a path."""
    found: List[Dict[str, Any]] = []
    stack = [document]
    seen_values: Set[str] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        elif isinstance(item, str):
            if item in seen_values or not _accept(item):
                continue
            seen_values.add(item)
            found.append(_entry(item, page_url, host, "JSON embedded in the page"))
    return found


def manifest_url(body: str, page_url: str) -> str:
    """The web app manifest the page links, as an absolute URL, or empty."""
    for tag in MANIFEST_LINK_RE.findall(body or ""):
        match = re.search(r"""\bhref\s*=\s*["']([^"']+)["']""", tag, re.IGNORECASE)
        if match:
            return urljoin(page_url, match.group(1).strip())
    return ""


def from_manifest(document: Any, manifest_url_value: str) -> List[Dict[str, Any]]:
    """The URLs a web app manifest names, as endpoint entries.

    A manifest is the page's own statement about where its app starts, what it
    scopes and which icons and shortcuts it loads, and it is served as JSON, so
    it is read rather than pattern-matched.
    """
    if not isinstance(document, dict):
        return []
    host = (urlsplit(manifest_url_value).hostname or "").lower()
    values: List[str] = []
    for key in ("start_url", "scope", "id"):
        value = document.get(key)
        if isinstance(value, str):
            values.append(value)
    for icon in document.get("icons") or []:
        if isinstance(icon, dict) and isinstance(icon.get("src"), str):
            values.append(icon["src"])
    for shortcut in document.get("shortcuts") or []:
        if isinstance(shortcut, dict) and isinstance(shortcut.get("url"), str):
            values.append(shortcut["url"])
    share = document.get("share_target")
    if isinstance(share, dict) and isinstance(share.get("action"), str):
        values.append(share["action"])
    for related in document.get("related_applications") or []:
        if isinstance(related, dict) and isinstance(related.get("url"), str):
            values.append(related["url"])
    found: List[Dict[str, Any]] = []
    for value in values:
        if not _accept(value):
            continue
        found.append(_entry(value, manifest_url_value, host, "the web app manifest"))
    return found


def _host_count(entries: Iterable[Dict[str, Any]]) -> int:
    """How many distinct hosts these entries name, for a coverage row."""
    hosts: Set[str] = set()
    for entry in entries or []:
        value = str(entry.get("value") or "")
        if not value.startswith(("http", "//")):
            continue
        if value.startswith("//"):
            value = "https:" + value
        name = (urlsplit(value).hostname or "").lower()
        if name:
            hosts.add(name)
    return len(hosts)


def _json_block_bytes(body: str) -> int:
    """How many bytes of JSON the page embeds, for its coverage row."""
    total = 0
    for attributes, text in _script_blocks(body):
        kind = (SCRIPT_TYPE_RE.search(attributes).group(1)
                if SCRIPT_TYPE_RE.search(attributes) else "").lower()
        block_id = (SCRIPT_ID_RE.search(attributes).group(1)
                    if SCRIPT_ID_RE.search(attributes) else "").lower()
        if kind in JSON_SCRIPT_TYPES or block_id in JSON_SCRIPT_IDS:
            total += len(text or "")
    return total


def _read_manifest(body: str, page_url: str, host: str, *, timeout: float = 12,
                   session: Optional[Dict[str, Any]] = None, fetch: Any = None
                   ) -> Tuple[str, int, List[Dict[str, Any]]]:
    """Read the page's web app manifest, when it links one.

    Returns (state, bytes read, entries). No manifest linked is empty rather
    than a failure: the page said nothing about an app, and that is an answer.
    """
    url = manifest_url(body, page_url)
    if not url:
        return states.EMPTY, 0, []
    reader = fetch or http.fetch
    answer = reader(url, timeout=timeout, expect="text", retries=0,
                    max_bytes=256_000, headers=_browser_headers(session))
    if not answer.ok:
        state = answer.state if answer.state == states.BLOCKED else states.COULD_NOT_ASK
        return state, 0, []
    size = len(answer.body or "")
    try:
        document = json.loads(answer.body or "")
    except ValueError:
        # A manifest that will not parse was served and could not be read: that
        # is a refusal of the source, not an empty one.
        return states.BLOCKED, size, []
    entries = from_manifest(document, url)
    return (states.ANSWERED if entries else states.EMPTY), size, entries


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


SPEC_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v2/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/.well-known/openapi.json",
)
SPEC_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


def spec_endpoints(body: str, spec_url: str) -> List[Dict[str, Any]]:
    """The routes an OpenAPI or Swagger document describes, as endpoint entries.

    A host that answers JSON to every path is telling you its surface, and its own
    description is the most reliable statement of it: paths, methods and
    parameters are written down rather than guessed from a page. Nothing here
    claims a route answered - the run's own check decides that - so every entry is
    referenced and unchecked.
    """
    import json as _json

    try:
        document = _json.loads((body or "").strip() or "{}")
    except ValueError:
        return []
    if not isinstance(document, dict):
        return []
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return []
    base = ""
    servers = document.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        base = str(servers[0].get("url") or "").rstrip("/")
    if not base:
        base = str(document.get("basePath") or "").rstrip("/")
    found: List[Dict[str, Any]] = []
    for path, operations in paths.items():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(operations, dict):
            continue
        shared = operations.get("parameters")
        for method, operation in operations.items():
            if str(method).lower() not in SPEC_METHODS or not isinstance(operation, dict):
                continue
            parameters: List[Dict[str, str]] = []
            for source in (shared, operation.get("parameters")):
                for item in source or []:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("name") or "").strip()
                    where = str(item.get("in") or "query").strip().lower()
                    if not name or where not in ("query", "path", "header", "cookie"):
                        continue
                    parameters.append(_parameter(name, where, "observed", spec_url))
            value = base + path if base else path
            found.append({
                "value": value,
                "kind": "api_endpoint",
                "source_url": spec_url,
                "method": str(method).upper(),
                "parameters": parameters[:MAX_PARAMETERS],
            })
    return found


def from_spec(
    host: str,
    *,
    timeout: float = 12,
    fetch: Optional[Any] = None,
    session: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Ask the host for its own API description, at the usual addresses."""
    import requests

    asked: List[Dict[str, Any]] = []
    if not host:
        return {"endpoints": [], "count": 0, "state": states.COULD_NOT_ASK,
                "sentence": "No host was named, so no API description was asked for.",
                "spec_url": None, "asked": asked}
    headers = _browser_headers(session)
    headers["Accept"] = "application/json, text/yaml;q=0.5"
    for path in SPEC_PATHS:
        url = "https://%s%s" % (host, path)
        if fetch is not None:
            body, status, problem = fetch(url, timeout)
        else:
            try:
                response = requests.get(url, headers=headers, timeout=timeout,
                                        allow_redirects=True)
                body, status, problem = response.text or "", response.status_code, None
            except Exception as exc:  # noqa: BLE001 - a failed ask is a state, not a crash
                body, status, problem = "", None, "%s: %s" % (type(exc).__name__, exc)
        if problem:
            asked.append({"url": url, "state": states.COULD_NOT_ASK, "detail": problem})
            continue
        if status and status >= 400:
            asked.append({"url": url, "state": states.EMPTY, "detail": "HTTP %d" % status})
            continue
        entries = spec_endpoints(body, url)
        if entries:
            asked.append({"url": url, "state": states.ANSWERED, "count": len(entries)})
            return {
                "endpoints": entries,
                "count": len(entries),
                "state": states.ANSWERED,
                "spec_url": url,
                "asked": asked,
                "sentence": (
                    "%d route(s) come from the host's own API description at %s: paths, methods "
                    "and parameters as the document states them. Each is a route to ask about, "
                    "not one this run has seen answer." % (len(entries), url)
                ),
            }
        asked.append({"url": url, "state": states.EMPTY,
                      "detail": "answered, but not a document with paths"})
    reachable = [item for item in asked if item["state"] != states.COULD_NOT_ASK]
    return {
        "endpoints": [],
        "count": 0,
        "state": states.EMPTY if reachable else states.COULD_NOT_ASK,
        "spec_url": None,
        "asked": asked,
        "sentence": (
            "The host publishes no API description at the usual addresses (%s)."
            % ", ".join(SPEC_PATHS)
            if reachable else
            "None of the API description addresses could be reached."
        ),
    }


def merge_spec(step: Dict[str, Any], spec: Dict[str, Any]) -> Dict[str, Any]:
    """A step with the host's own API description folded in."""
    found = list(spec.get("endpoints") or [])
    if not found:
        return step
    merged = dict(step or {})
    existing = list(merged.get("endpoints") or [])
    known = {str(item.get("value") or "").rstrip("/") for item in existing}
    for entry in found:
        if str(entry.get("value") or "").rstrip("/") in known:
            continue
        existing.append(entry)
    merged["endpoints"] = existing
    merged["count"] = len(existing)
    merged["with_parameters"] = sum(1 for item in existing if item.get("parameters"))
    merged["state"] = states.ANSWERED
    merged["source"] = "openapi"
    merged["spec_url"] = spec.get("spec_url")
    merged["sources"] = [{"name": "the host's API description", "id": "openapi",
                          "state": states.ANSWERED, "count": len(found),
                          "as_of": None, "cached": False}]
    sentence = (merged.get("sentence") or "").strip()
    merged["sentence"] = (sentence + " " + (spec.get("sentence") or "")).strip()
    return merged


def _home_url(host: str) -> str:
    return "https://%s/" % host


def _browser_headers(session: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """The headers a browser sends, plus the session's own when there is one.

    A target that hides its application behind a login answers a visitor with a
    sign-in page, and every endpoint read from that page is the login's. The
    session is the cookies and headers of the researcher's own test account, and
    it goes out exactly as a browser would send it: its headers in place, its
    cookies as one Cookie header. Nothing here decides whether it may be used;
    that happened before the run started.
    """
    headers = dict(http.BROWSER_HEADERS, **{"User-Agent": http.BROWSER_USER_AGENT})
    if not session:
        return headers
    for name, value in (session.get("headers") or {}).items():
        if name and value:
            headers[str(name)] = str(value)
    cookies = session.get("cookies") or {}
    if cookies:
        headers["Cookie"] = "; ".join("%s=%s" % (name, value) for name, value in cookies.items())
    return headers


def extract(
    host: str,
    *,
    timeout: float = 12,
    max_scripts: int = MAX_SCRIPTS,
    max_script_bytes: int = MAX_SCRIPT_BYTES,
    page: Any = None,
    session: Optional[Dict[str, Any]] = None,
    fetcher: Any = None,
) -> Dict[str, Any]:
    """Fetch the site and its bundles, and pull candidate endpoints out.

    The page is fetched over HTTPS, then HTTP if HTTPS never answered. A site
    that refuses us produces a blocked outcome with the reason, not an empty
    endpoint list.

    An entry is "confirmed" only when this run saw that exact URL answer: the
    page itself, the bundles that were read, and any candidate path the
    existence check in confirm_paths asked about and got an answer from.
    Everything else is "referenced", which is a string in a file, not a route
    that was called.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    import time

    started = time.monotonic()
    fetch = fetcher or http.fetch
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
        page = fetch(
            _home_url(host),
            timeout=timeout,
            expect="html",
            retries=0,
            headers=_browser_headers(session),
        )
        if not page.ok:
            over_http = fetch(
                "http://%s/" % host,
                timeout=timeout,
                expect="html",
                retries=0,
                headers=_browser_headers(session),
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
    coverage: List[Dict[str, Any]] = []
    page_bytes = len(page.body or "")
    from_html_entries = from_html(page.body, page_url)
    entries.extend(from_html_entries)
    outcomes.append(
        SourceOutcome(
            id="page",
            label="the site's HTML",
            step=STEP,
            state=states.ANSWERED,
            detail="%d bytes, HTTP %s%s"
            % (
                len(page.body),
                page.status,
                ", with the session %s" % session.get("label")
                if session and session.get("label") else "",
            ),
            count=len(entries),
            url=page_url,
            duration_ms=page.duration_ms,
        )
    )
    coverage.append(_coverage_row(
        "html", "the page's HTML", states.ANSWERED, page_bytes, len(from_html_entries),
        _host_count(from_html_entries),
        "%d bytes, read for links, forms, text and absolute URLs written anywhere in it"
        % page_bytes))

    # Every source the page carries is read, not only its bundles. Each pass
    # records how many bytes it looked at and how many references it named, so
    # a source that was read and had nothing is distinguishable from one that
    # was never read.
    attribute_entries = attribute_refs(page.body, page_url)
    entries.extend(attribute_entries)
    coverage.append(_coverage_row(
        "html_attributes", "URLs and paths in the page's attributes",
        states.ANSWERED if attribute_entries else states.EMPTY, page_bytes,
        len(attribute_entries), _host_count(attribute_entries),
        "read from the page's %d bytes" % page_bytes))

    inline_entries = inline_script_refs(page.body, page_url)
    entries.extend(inline_entries)
    inline_bytes = sum(len(text) for _attributes, text in _script_blocks(page.body))
    coverage.append(_coverage_row(
        "inline_scripts", "the page's inline scripts",
        states.ANSWERED if inline_entries else states.EMPTY, inline_bytes,
        len(inline_entries), _host_count(inline_entries),
        "%d byte(s) of inline script" % inline_bytes))

    json_entries = embedded_json_refs(page.body, page_url)
    entries.extend(json_entries)
    json_bytes = _json_block_bytes(page.body)
    coverage.append(_coverage_row(
        "embedded_json", "JSON embedded in the page",
        states.ANSWERED if json_entries else states.EMPTY, json_bytes,
        len(json_entries), _host_count(json_entries),
        "%d byte(s) of embedded JSON" % json_bytes))

    form_entries = forms(page.body, page_url)
    coverage.append(_coverage_row(
        "forms", "the page's forms", states.ANSWERED if form_entries else states.EMPTY,
        page_bytes, len(form_entries), _host_count(form_entries),
        "%d form(s) on the page" % len(form_entries)))

    manifest_state, manifest_bytes, manifest_entries = _read_manifest(
        page.body, page_url, host, timeout=timeout, session=session, fetch=fetch)
    entries.extend(manifest_entries)
    coverage.append(_coverage_row(
        "manifest", "the web app manifest", manifest_state, manifest_bytes,
        len(manifest_entries), _host_count(manifest_entries),
        "%d byte(s) of manifest" % manifest_bytes if manifest_bytes else "no manifest read"))

    bundles = script_urls(page.body, page_url)[:max_scripts]
    read = 0
    blocked = 0
    bundle_bytes = 0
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
        unreachable = 0
        reasons: List[str] = []
        with ThreadPoolExecutor(max_workers=min(6, len(bundles))) as pool:
            futures = {
                pool.submit(
                    fetch, url, timeout=timeout, expect="text", retries=0,
                    max_bytes=max_script_bytes, headers=_browser_headers(session),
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
                    bundle_bytes += len(answer.body or "")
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
        entry["existence"] = EXISTENCE_ANSWERED if key in fetched else EXISTENCE_UNCHECKED
        entry["parameter_count"] = len(entry.get("parameters") or [])

    if bundles:
        bundle_entries = [item for item in entries
                          if (item.get("source_url") or "") in bundles]
        coverage.append(_coverage_row(
            "bundles", "the page's JavaScript bundles",
            states.ANSWERED if read else (states.BLOCKED if blocked else states.COULD_NOT_ASK),
            bundle_bytes, len(bundle_entries), _host_count(bundle_entries),
            "%d of %d bundle(s) read, %d byte(s)" % (read, len(bundles), bundle_bytes)))
    else:
        coverage.append(_coverage_row(
            "bundles", "the page's JavaScript bundles", states.EMPTY, 0, 0, 0,
            "the HTML references no JavaScript file"))

    step_state = states.rollup(outcomes)
    page_host = (urlsplit(page_url).hostname or "").lower()
    named_hosts = {entry["host"] for entry in deduped
                   if entry.get("host") and entry["host"] != page_host}
    unread = [row for row in coverage
              if row["state"] in (states.BLOCKED, states.COULD_NOT_ASK)]
    api_count = sum(1 for entry in deduped if entry["kind"] == "api_endpoint")
    with_parameters = sum(1 for entry in deduped if entry.get("parameters"))
    if not named_hosts and unread:
        # Nothing was found, and not every source was read: the honest answer is
        # that this run cannot say whether the page names a host, not that the
        # page names none. Reading the bundles alone is how a page with nine
        # hosts in its attributes looks empty.
        step_state = CANNOT_DETERMINE
        sentence = (
            "No host was found, and %d of the %d sources this step reads did not answer "
            "(%s), so this run cannot say whether the page names one. That is not the "
            "same as a page that names none."
            % (len(unread), len(coverage), ", ".join(row["label"] for row in unread))
        )
    elif step_state == states.ANSWERED:
        sentence = (
            "%d candidate endpoint(s) from %d source(s) - the HTML, its attributes, its inline "
            "scripts, the JSON it embeds, its forms, its manifest and its bundles - %d of them "
            "API-shaped, %d carrying a parameter. Each is a string the site served, not a route "
            "that was called."
            % (len(deduped), sum(1 for row in coverage if row["count"]), api_count,
               with_parameters)
        )
    elif step_state == states.EMPTY:
        sentence = (
            "The site served its HTML and named no path in it, in its attributes, in its inline "
            "scripts, in the JSON it embeds, in its forms, in its manifest or in its bundles."
        )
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
        "coverage": coverage,
        "coverage_complete": not unread,
        "bytes_read": sum(row["bytes"] for row in coverage if row["source"] != "html"),
        "page_url": page_url,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


# --------------------------------------------------------------------------
# does the path answer
# --------------------------------------------------------------------------
# One GET per candidate path. Not a test: nothing is varied, no payload is sent,
# no query string is added, and the answer is recorded as a fact about the route
# rather than as a finding. A path that answers and a path that 404s are both
# useful, and they are kept apart.
def route_candidates(
    step: Dict[str, Any],
    host: str,
    limit: int = DEFAULT_ROUTE_CHECKS,
    priority: Optional[Sequence[str]] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """The paths worth asking about, and how many were left over the cap.

    Only paths on the host this run was authorised for are candidates. A path on
    another host under the apex is a different asset with its own scope entry,
    and the chain has no authority to ask it anything, so it stays referenced.
    Only GET is a candidate: asking a POST route with no body establishes
    nothing and is a request nobody approved.
    """
    wanted = max(0, min(int(limit), MAX_ROUTE_CHECKS))
    # A path the plan already wants to test is asked about before one it has no
    # use for: the cap is small, and spending it on a numeric path out of a
    # bundle leaves the entry that would actually be worked on unconfirmed.
    order = {value: index for index, value in enumerate(priority or [])}
    target = (host or "").strip().lower().rstrip(".")
    seen: Set[str] = set()
    eligible: List[Dict[str, Any]] = []
    for entry in step.get("endpoints") or []:
        value = str(entry.get("value") or "")
        if not value:
            continue
        if (entry.get("method") or "GET").upper() != "GET":
            continue
        if entry.get("state") == "confirmed":
            continue
        if entry.get("existence") not in (None, EXISTENCE_UNCHECKED):
            continue
        # A path that came from an archive or from the host's own API description
        # carries no host field, and it is still a path on this host: the archive
        # was asked for this host and the document was read from it. Reading the
        # host out of the value is what turns those into the one plain GET that
        # confirms or drops them, instead of leaving them referenced forever.
        entry_host = (entry.get("host") or "").strip().lower().rstrip(".")
        if not entry_host:
            if is_absolute_url(value):
                entry_host = (urlsplit(value).hostname or "").strip().lower().rstrip(".")
            elif value.startswith("/"):
                entry_host = target
        if entry_host != target:
            continue
        if _is_noise(value):
            continue
        if any(token in value for token in ("{", "}", "$", "<", ">", "*", "?")):
            continue
        path = urlsplit(value).path if is_absolute_url(value) else value.split("?")[0]
        if not path or path in seen:
            continue
        if path.lower().endswith(STATIC_EXTENSIONS):
            continue
        seen.add(path)
        eligible.append(entry)
    eligible.sort(
        key=lambda item: (
            order.get(item.get("value"), len(order)),
            0 if item.get("parameters") else 1,
            KIND_ORDER.get(item.get("kind"), 9),
            len(item.get("value") or ""),
            item.get("value") or "",
        )
    )
    return eligible[:wanted], max(0, len(eligible) - wanted)


def _existence_of(status: Optional[int], answer: Any) -> str:
    """What one answer says about the route, from the status and the shape.

    A challenge page served with a 200 is the edge answering, not the route, and
    calling that "answered" would be the same mistake as calling a blocked scan
    clean. It is a refusal: something exists there and it kept us out.
    """
    if status is None:
        return EXISTENCE_UNREACHABLE
    if getattr(answer, "state", "") == states.BLOCKED and 200 <= status < 300:
        return EXISTENCE_REFUSED
    if 200 <= status < 300:
        return EXISTENCE_ANSWERED
    if 300 <= status < 400:
        return EXISTENCE_REDIRECTED
    if status in (401, 403, 407, 429):
        return EXISTENCE_REFUSED
    if status in (404, 410):
        return EXISTENCE_NOT_FOUND
    if 400 <= status < 500:
        return EXISTENCE_REJECTED
    return EXISTENCE_UNREACHABLE


def check_route(
    url: str,
    *,
    timeout: float = 12,
    fetcher: Any = None,
    session: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """One GET, and one follow when it redirects, recorded as facts.

    A 301 is not an answer from the route: it is a pointer to somewhere else. So
    the redirect is recorded, and then followed once - a second GET, no payload,
    to the same host only - and what comes back from there is what the row is
    judged on. A redirect that lands on another host is not followed: it would
    leave the target, and the row says so instead of guessing.

    One follow, never a chain: a second redirect is recorded as the answer and
    the row stays unconfirmed, because following it would be a third request.
    """
    import time as _time

    fetch = fetcher or http.fetch
    began = _time.monotonic()
    # The program's required identification replaces the browser defaults: it is
    # a condition of testing this program, not a preference.
    sent = dict(_browser_headers(session))
    if headers:
        sent.update(headers)
    answer = fetch(
        url,
        timeout=timeout,
        expect="html",
        retries=0,
        max_bytes=ROUTE_MAX_BYTES,
        headers=sent,
        allow_redirects=False,
    )
    status = getattr(answer, "status", None)
    headers = {str(k).lower(): str(v) for k, v in (getattr(answer, "headers", None) or {}).items()}
    location = headers.get("location") or ""
    content_type = (headers.get("content-type") or "").split(";")[0].strip().lower()
    existence = _existence_of(status, answer)

    landing = ""
    follow: Optional[Dict[str, Any]] = None
    if location:
        target = urlsplit(urljoin(url, location))
        landing = "login" if any(marker in (target.path or "").lower() for marker in LOGIN_MARKERS) else "other page"
    if status is not None and 300 <= status < 400 and location:
        target_url = urljoin(url, location)
        same_host = (urlsplit(target_url).hostname or "").lower() == (urlsplit(url).hostname or "").lower()
        if same_host:
            followed = fetch(
                target_url,
                timeout=timeout,
                expect="html",
                retries=0,
                max_bytes=ROUTE_MAX_BYTES,
                headers=sent,
                allow_redirects=False,
            )
            follow_status = getattr(followed, "status", None)
            follow_existence = _existence_of(follow_status, followed)
            follow_headers = {
                str(k).lower(): str(v) for k, v in (getattr(followed, "headers", None) or {}).items()
            }
            follow = {
                "url": target_url,
                "status": follow_status,
                "existence": follow_existence,
                "location": follow_headers.get("location") or "",
                "content_type": (follow_headers.get("content-type") or "").split(";")[0].strip().lower(),
                "detail": getattr(followed, "detail", "") or "",
            }
            # The follow is what the row is judged on, unless it redirected again.
            if follow_existence != EXISTENCE_REDIRECTED:
                existence = follow_existence
        else:
            follow = {
                "url": target_url,
                "status": None,
                "existence": EXISTENCE_REDIRECTED,
                "location": location,
                "content_type": "",
                "detail": "not followed: %s is another host" % (urlsplit(target_url).hostname or ""),
            }
    return {
        "requested_url": url,
        "state": existence,
        "status": status,
        "location": location,
        "lands_on": landing,
        "final_url": getattr(answer, "final_url", "") or url,
        "content_type": content_type,
        "detail": getattr(answer, "detail", "") or "",
        "followed": follow,
        "duration_ms": int((_time.monotonic() - began) * 1000),
    }


def _route_sentence(checks: Dict[str, int], attempted: int, over_cap: int,
                    followed: int = 0, redirected: int = 0) -> str:
    """What the checks established, in one sentence, with every count in it."""
    if not attempted:
        return "No candidate path was asked for, so none of them is confirmed."
    parts = []
    if checks.get(EXISTENCE_ANSWERED):
        parts.append("%d answered" % checks[EXISTENCE_ANSWERED])
    if checks.get(EXISTENCE_REFUSED):
        parts.append("%d refused the request" % checks[EXISTENCE_REFUSED])
    if checks.get(EXISTENCE_REJECTED):
        parts.append("%d rejected it" % checks[EXISTENCE_REJECTED])
    if checks.get(EXISTENCE_NOT_FOUND):
        parts.append("%d came back 404" % checks[EXISTENCE_NOT_FOUND])
    if checks.get(EXISTENCE_UNREACHABLE):
        parts.append("%d never answered" % checks[EXISTENCE_UNREACHABLE])
    if redirected:
        parts.append("%d still redirected after one follow" % redirected)
    sentence = "%d candidate path(s) were asked for once each, with no payload: %s." % (
        attempted,
        ", ".join(parts) if parts else "and none of them said anything",
    )
    if followed:
        sentence += (
            " %d of them redirected first; each redirect was followed once, and the row rests "
            "on what came back from there." % followed
        )
    if redirected:
        sentence += (
            " A redirect is not an answer from the route: the %d above were followed once and "
            "redirected again, so they are not confirmed." % redirected
        )
    if over_cap:
        sentence += " %d more were left unasked, over this run's cap." % over_cap
    return sentence


def confirm_paths(
    step: Dict[str, Any],
    *,
    host: str,
    limit: int = DEFAULT_ROUTE_CHECKS,
    delay: float = DEFAULT_ROUTE_DELAY,
    timeout: float = 12,
    fetcher: Any = None,
    sleeper: Any = None,
    priority: Optional[Sequence[str]] = None,
    session: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Ask each candidate path once and write what came back onto the entry.

    The sleep between requests is the politeness the policy asks for, and it is
    paid before the request rather than after, so a run that stops at the cap
    never sends one request more than the cap allows.
    """
    import time as _time

    wait = sleeper or _time.sleep
    began = _time.monotonic()
    candidates, over_cap = route_candidates(step, host, limit=limit, priority=priority)
    counts: Dict[str, int] = {}
    checked: List[Dict[str, Any]] = []
    followed_count = 0
    for index, entry in enumerate(candidates):
        if index and delay > 0:
            wait(delay)
        value = str(entry.get("value") or "")
        url = value if is_absolute_url(value) else _home_url(host).rstrip("/") + (
            value if value.startswith("/") else "/" + value
        )
        result = check_route(
            url, timeout=timeout, fetcher=fetcher, session=session, headers=headers
        )
        follow = result.get("followed") or {}
        if follow.get("status") is not None:
            followed_count += 1
        entry["existence"] = result["state"]
        entry["route"] = result
        # "Confirmed" means this run saw the route answer, and a refusal or a
        # rejection is an answer: the path is there and it did something. A 404
        # is not, and neither is a redirect: the redirect was followed once, and
        # only what came back from the follow can confirm the row.
        if result["state"] in EXISTS and result["state"] != EXISTENCE_REDIRECTED:
            entry["state"] = "confirmed"
        counts[result["state"]] = counts.get(result["state"], 0) + 1
        checked.append({"endpoint": value, **result})
    return {
        "state": "checked" if candidates else "not_checked",
        "reason": None if candidates else "no_candidate_path",
        "sentence": _route_sentence(
            counts,
            len(candidates),
            over_cap,
            followed=followed_count,
            redirected=counts.get(EXISTENCE_REDIRECTED, 0),
        ),
        "attempted": len(candidates),
        "requests": len(candidates) + followed_count,
        "followed": followed_count,
        "cap": max(0, min(int(limit), MAX_ROUTE_CHECKS)),
        "over_cap": over_cap,
        "delay_seconds": delay,
        "answered": counts.get(EXISTENCE_ANSWERED, 0),
        "redirected": counts.get(EXISTENCE_REDIRECTED, 0),
        "refused": counts.get(EXISTENCE_REFUSED, 0),
        "rejected": counts.get(EXISTENCE_REJECTED, 0),
        "not_found": counts.get(EXISTENCE_NOT_FOUND, 0),
        "could_not_ask": counts.get(EXISTENCE_UNREACHABLE, 0),
        "results": checked,
        "duration_ms": int((_time.monotonic() - began) * 1000),
    }


def no_route_checks(reason: str, sentence: str = "") -> Dict[str, Any]:
    """The route check did not run, and the report says why rather than nothing."""
    return {
        "state": "not_checked",
        "reason": reason,
        "sentence": sentence or "No candidate path was asked for.",
        "attempted": 0,
        "requests": 0,
        "followed": 0,
        "cap": 0,
        "over_cap": 0,
        "delay_seconds": 0,
        "answered": 0,
        "redirected": 0,
        "refused": 0,
        "rejected": 0,
        "not_found": 0,
        "could_not_ask": 0,
        "results": [],
        "duration_ms": 0,
    }

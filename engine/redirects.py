"""Open redirect: does a host send the caller somewhere the caller chose?

The check reads one thing, the `Location` header of a response to a URL whose
redirect parameter carries a host we control the string of. It never follows the
redirect, never fetches the destination, and never asks the target to do
anything: the evidence is the status and the header.

Proven against a response built to redirect where we say, and against one that
redirects to its own path - `tests/test_redirects.py` swaps the page read for
both. A redirect to a host that merely contains our string as a substring
(`notexample.com`, `example.com.evil.test`) is the common false positive, so the
comparison is on the parsed host, not on the text.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

try:
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore

CLASS_REDIRECT = "open_redirect"

# A host that cannot exist and that we own the string of. Nothing is ever served
# from it; the only question is whether a Location header names it.
PROBE_HOST = "arsenal-redirect-probe.example"

# Parameter names that carry a destination, most common first.
PARAMS = (
    "url", "next", "redirect", "redirect_uri", "redirect_to", "redirect_url",
    "return", "return_to",
    "returnurl", "return_url", "returnto", "continue", "continueto",
    "dest", "destination", "target", "uri", "r", "u", "to", "callback", "goto",
    "out", "link", "gonext", "forward", "rurl",
)

REDIRECT_STATUSES = (301, 302, 303, 307, 308)


def _get() -> Optional[Callable[..., Any]]:
    return requests.get if requests is not None else None


def read(url: str, get: Optional[Callable[..., Any]] = None,
         headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    get = get if get is not None else _get()
    if get is None:
        return {"status": None, "location": None, "error": "no http client available"}
    try:
        resp = get(url, timeout=8, allow_redirects=False,
                   headers=dict(headers or {}), verify=True)
        return {"status": resp.status_code,
                "location": (resp.headers or {}).get("Location") or (resp.headers or {}).get("location"),
                "error": None}
    except Exception as exc:
        return {"status": None, "location": None, "error": type(exc).__name__}


def points_at_probe(location: str, probe_host: str = PROBE_HOST) -> bool:
    """Is the redirect's own host the probe? Substring matches do not count."""
    if not location:
        return False
    try:
        host = (urlsplit(location).hostname or "").lower()
    except ValueError:
        return False
    return host == probe_host or host.endswith("." + probe_host)


def with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    query.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def check(url: str, get: Optional[Callable[..., Any]] = None,
          params: Iterable[str] = PARAMS,
          probe_host: str = PROBE_HOST,
          headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Try each destination parameter once. Stop at the first that leaves the site."""
    tried: List[Dict[str, Any]] = []
    for name in params:
        target = with_param(url, name, "https://%s/" % probe_host)
        page = read(target, get=get, headers=headers)
        entry = {"param": name, "status": page["status"], "location": page["location"],
                 "error": page["error"]}
        tried.append(entry)
        if page["error"]:
            return {
                "class": CLASS_REDIRECT, "url": url, "verdict": "unproven",
                "claim": "unproven", "tried": tried,
                "note": "the request did not complete: %s" % page["error"],
                "inferred": None, "evidence": {"tried": len(tried)},
            }
        if page["status"] in REDIRECT_STATUSES and points_at_probe(page["location"] or "", probe_host):
            return {
                "class": CLASS_REDIRECT, "url": url, "verdict": "finding",
                "claim": "observed",
                "tried": tried,
                "note": "parameter %s produced a redirect to a host we chose" % name,
                "inferred": ("a link the site hands out would send its recipient to that host; "
                             "nothing was fetched from it and no browser followed it"),
                "evidence": {"status": page["status"], "location": page["location"],
                             "param": name, "requested": target},
            }
    return {
        "class": CLASS_REDIRECT, "url": url, "verdict": "clean", "claim": "observed",
        "tried": tried,
        "note": "no destination parameter produced a redirect off the site",
        "inferred": None,
        "evidence": {"tried": len(tried)},
    }

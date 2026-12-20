"""Three no-account checks that read a response and nothing else: CORS, exposed
files, and the security headers a response is missing.

Each one is proven the same way the rest of the pipeline proves a check: against a
response built to contain the flaw. The page read is injected, so a test can hand
the check a response with `Access-Control-Allow-Origin` echoing the caller, or a
`/.git/HEAD` that really is a git ref, and require it to fire. A check that has
only ever seen the live internet cannot be shown to work.

Two rules the records keep:

- observed is the header, the status, the bytes. What the flaw would let an
  attacker do is `inferred` and is never written as if it were seen.
- a missing security header is not a vulnerability on its own. The header check
  reports what is absent and claims nothing more; it exists so a run can say what
  it saw, not to manufacture a finding.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlsplit

try:
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore

CLASS_CORS = "cors_misconfiguration"
CLASS_EXPOSURE = "exposed_file"
CLASS_HEADERS = "missing_security_header"

# A caller origin we control the string of. Nothing is ever served to it; the
# value only has to be one a server can choose to reflect.
PROBE_ORIGIN = "https://arsenal-probe.example"

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)

# Paths that only exist when something that should not be public is. Each entry
# is (path, a marker the body must contain for the answer to count).
EXPOSURE_PATHS = (
    ("/.git/HEAD", ("ref: refs/", "refs/heads/")),
    ("/.svn/entries", ("dir", "svn")),
    ("/.env", ("APP_", "DB_", "SECRET")),
    ("/.DS_Store", ("Bud1",)),
    ("/server-status", ("Apache Server Status", "Server Status")),
)

# Paths that answer 200 for ordinary reasons on ordinary sites. Kept so a run can
# say why an answer was not counted instead of quietly dropping it.
SOFT_404_MARKERS = ("not found", "404", "page you are looking for", "doesn't exist")


def _get() -> Optional[Callable[..., Any]]:
    return requests.get if requests is not None else None


def read(url: str, get: Optional[Callable[..., Any]] = None,
         headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """One GET, no redirects followed, no body kept beyond what a check needs."""
    get = get if get is not None else _get()
    if get is None:
        return {"status": None, "headers": {}, "body": "", "error": "no http client available"}
    try:
        resp = get(url, timeout=6, allow_redirects=False,
                   headers=dict(headers or {}), verify=True)
        return {
            "status": resp.status_code,
            "headers": {k.lower(): v for k, v in dict(resp.headers or {}).items()},
            "body": (resp.text or "")[:8000],
            "error": None,
        }
    except Exception as exc:
        return {"status": None, "headers": {}, "body": "", "error": type(exc).__name__}


DOTENV_LINE = re.compile(r"^[A-Z][A-Z0-9_]{2,}\s*=", re.MULTILINE)
GIT_REF = re.compile(r"^(ref: refs/|[0-9a-f]{40}\s*$)", re.MULTILINE)


def looks_like_markup(body: str) -> bool:
    """An HTML page served at a file path is a soft 404, not a file.

    Learned twice live: an SPA shell matched `=` for `/.env`, then the Ubiquiti
    community page matched `svn` for `/.svn/entries`. A marker only means
    something if the body cannot be a page at all.
    """
    head = (body or "").lstrip()[:400].lower()
    return head.startswith("<!doctype") or head.startswith("<html") or "<html" in head


def looks_like_dotenv(body: str) -> bool:
    """Lines of KEY=value and no markup. An HTML shell is not a dotenv file."""
    if not body or body.lstrip()[:1] == "<":
        return False
    return bool(DOTENV_LINE.search(body))


def sha256_of(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()


def check_cors(url: str, get: Optional[Callable[..., Any]] = None,
               origin: str = PROBE_ORIGIN,
               headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Does the response hand its body to an origin of our choosing?"""
    sent = dict(headers or {})
    sent["Origin"] = origin
    page = read(url, get=get, headers=sent)
    allow = page["headers"].get("access-control-allow-origin")
    creds = (page["headers"].get("access-control-allow-credentials") or "").lower()
    record: Dict[str, Any] = {
        "class": CLASS_CORS,
        "url": url,
        "origin_sent": origin,
        "status": page["status"],
        "allow_origin": allow,
        "allow_credentials": creds or None,
        "verdict": "clean",
        "claim": "observed",
        "evidence": {"status": page["status"], "headers": {
            k: page["headers"][k] for k in
            ("access-control-allow-origin", "access-control-allow-credentials",
             "vary", "access-control-allow-methods") if k in page["headers"]}},
        "inferred": None,
        "note": None,
    }
    if page["error"]:
        record.update(verdict="unproven", claim="unproven",
                      note="the request did not complete: %s" % page["error"])
        return record
    if allow is None:
        record["note"] = "no Access-Control-Allow-Origin"
        return record
    if allow.strip() == origin and creds == "true":
        # Credentials plus reflection is the shape that matters, but it is only a
        # finding where the body is not already public. Ask the same URL with no
        # Origin: tequila.kiwi.com reflects any origin with credentials and serves
        # the same public page either way, so what is readable is not private.
        without = read(url, get=get, headers=headers)
        same = (without["status"] == page["status"]
                and sha256_of(without["body"]) == sha256_of(page["body"]))
        record["evidence"]["without_origin"] = {
            "status": without["status"], "sha256": sha256_of(without["body"]),
            "same_as_with_origin": same,
        }
        if same:
            record.update(verdict="candidate",
                          note="reflects any origin with credentials, but the body is the same public response - "
                               "what matters is whether an authenticated path answers the same way")
            record["inferred"] = ("a page on that origin could read this public body with the user's cookies, "
                                  "which exposes nothing on its own; an authenticated response is what would")
            return record
        record.update(verdict="finding", note="the response reflects the caller's origin, allows credentials, and its body differs without one")
        record["inferred"] = ("a page on that origin could read this response with the user's cookies; "
                              "not exercised here, only the headers and the body were read")
        return record
    if allow.strip() == origin:
        # Reflection without credentials is only a finding if the body is not the
        # same for everyone. Ask the same URL again with no Origin header: a
        # public page answers identically, and a response that changes was
        # built for the caller. Learned on t.co, which reflects any origin on a
        # public landing page and would otherwise have been reported.
        without = read(url, get=get, headers=headers)
        baseline = read(url, get=get, headers=headers)
        same = (without["status"] == page["status"]
                and sha256_of(without["body"]) == sha256_of(page["body"]))
        # Two requests with no Origin at all. If they already differ, the page
        # varies on its own and the difference with Origin present is not
        # attributable to the reflection. Learned on x.com.
        stable = (baseline["status"] == without["status"]
                  and sha256_of(baseline["body"]) == sha256_of(without["body"]))
        record["evidence"]["without_origin"] = {
            "status": without["status"], "sha256": sha256_of(without["body"]),
            "same_as_with_origin": same,
            "stable_between_identical_requests": stable,
        }
        if same:
            record.update(verdict="informational",
                          note="the response reflects any origin, but its body is identical without one - a public response")
            record["inferred"] = "nothing to read that is not already public"
            return record
        if not stable:
            record.update(verdict="informational",
                          note="the body differs between two identical requests with no origin, so the difference is not the reflection")
            record["inferred"] = "the page varies on its own; nothing here shows a response built for the caller"
            return record
        record.update(verdict="finding",
                      note="the response reflects the caller's origin and its body differs without one")
        record["inferred"] = ("a page on that origin could read this response; whether that matters "
                              "depends on what the body contains and whether it needs a session")
        return record
    if allow.strip() == "*" and creds == "true":
        record.update(verdict="clean", note="wildcard with credentials, which browsers refuse to honour")
        return record
    record["note"] = "allows %s, not the caller" % allow
    return record


def check_exposure(url: str, get: Optional[Callable[..., Any]] = None,
                   headers: Optional[Dict[str, str]] = None,
                   paths: Iterable = EXPOSURE_PATHS) -> Dict[str, Any]:
    """Is a file that should be private answering on this host?"""
    parts = urlsplit(url)
    base = "%s://%s" % (parts.scheme or "https", parts.netloc or parts.path)
    hits, misses = [], []
    unreachable = None
    for path, markers in paths:
        if unreachable:
            misses.append({"path": path, "status": None, "why": "host unreachable: %s" % unreachable})
            continue
        target = urljoin(base + "/", path.lstrip("/"))
        page = read(target, get=get, headers=headers)
        if page["error"] or page["status"] is None:
            # One refused connection is the host's answer; reading four more paths
            # through the same failure only spends time.
            unreachable = page["error"] or "no response"
            misses.append({"path": path, "status": None, "why": page["error"]})
            continue
        body = page["body"] or ""
        if looks_like_markup(body):
            misses.append({"path": path, "status": page["status"], "why": "the body is an HTML page"})
            continue
        if path == "/.env":
            matched = ["KEY=value line"] if looks_like_dotenv(body) else []
        elif path == "/.git/HEAD":
            matched = ["git ref"] if GIT_REF.search(body) else []
        else:
            matched = [m for m in markers if m.lower() in body.lower()]
        looks_soft = any(s in body[:400].lower() for s in SOFT_404_MARKERS)
        if page["status"] == 200 and matched and not (path == "/.env" and looks_soft):
            hits.append({"path": path, "status": page["status"], "markers": matched,
                         "bytes": len(body), "sha256": sha256_of(body),
                         "excerpt": body[:200]})
        else:
            misses.append({"path": path, "status": page["status"],
                           "why": "no marker" if page["status"] == 200 else "status %s" % page["status"]})
    record = {
        "class": CLASS_EXPOSURE,
        "url": base,
        "verdict": "finding" if hits else ("unproven" if unreachable and not hits else "clean"),
        "claim": "observed",
        "hits": hits,
        "checked": [m["path"] for m in misses],
        "not_checked": [],
        "note": None,
        "inferred": None,
    }
    if hits:
        record["note"] = "%d path(s) answered with content that only exists when it is exposed" % len(hits)
        record["inferred"] = ("the file is readable without a session; what it grants depends on its "
                              "contents, which are kept as the evidence rather than summarised")
    elif unreachable:
        record["claim"] = "unproven"
        record["note"] = "the host did not answer (%s), so no path was read" % unreachable
    else:
        record["note"] = "no exposed path answered with its marker"
    return record


def check_headers(url: str, get: Optional[Callable[..., Any]] = None,
                  headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """What a response does not send. Informational: absence is not a finding."""
    page = read(url, get=get, headers=headers)
    present = {name: page["headers"].get(name) for name in SECURITY_HEADERS if name in page["headers"]}
    absent = [name for name in SECURITY_HEADERS if name not in page["headers"]]
    return {
        "class": CLASS_HEADERS,
        "url": url,
        "status": page["status"],
        "verdict": "clean" if page["error"] else "informational",
        "claim": "observed",
        "present": present,
        "absent": absent,
        "note": ("the request did not complete: %s" % page["error"]) if page["error"]
                else "%d of %d security headers present" % (len(present), len(SECURITY_HEADERS)),
        "inferred": None,
    }


CHECKS: Dict[str, Callable[..., Dict[str, Any]]] = {
    CLASS_CORS: check_cors,
    CLASS_EXPOSURE: check_exposure,
    CLASS_HEADERS: check_headers,
}


def run(hosts: Iterable[str], *, checks: Optional[Iterable[str]] = None,
        get: Optional[Callable[..., Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        limit: Optional[int] = None) -> Dict[str, Any]:
    """Run the named checks over the given URLs, in order, capped."""
    names = [name for name in (checks or CHECKS) if name in CHECKS]
    picked: List[str] = []
    for url in hosts:
        if limit is not None and len(picked) >= limit:
            break
        if url and url not in picked:
            picked.append(url)
    records = []
    for url in picked:
        for name in names:
            record = CHECKS[name](url, get=get, headers=headers)
            records.append(record)
    counts: Dict[str, int] = {}
    for record in records:
        key = "%s:%s" % (record["class"], record["verdict"])
        counts[key] = counts.get(key, 0) + 1
    return {
        "urls": len(picked),
        "checks": names,
        "counts": counts,
        "findings": [r for r in records if r["verdict"] == "finding"],
        "records": records,
        "proof": "tests/test_exposure.py hands each check a response built to contain the flaw",
    }

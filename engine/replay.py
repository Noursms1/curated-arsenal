# -*- coding: utf-8 -*-
"""Replay and fuzz: one request, one insertion point, a set of payloads.

Every tool that probes an input today writes its own loop: build the URL, put
the payload in, send it, read the answer. That loop is where the differences
creep in - one tool URL-encodes and another does not, one follows redirects and
another does not, one sends a marker and another sends something destructive.
This module is the single loop, so a check is a request plus a payload set:

    req = replay.request("GET", "https://app.example/search",
                         place={"in": "query", "name": "q"})
    out = replay.run(req, replay.PAYLOADS["xss"], max_requests=6)

Nothing here decides whether a target may be touched: the caller authorises it,
the pipeline's gate decides first, and every request this module sends is one
the caller asked for. Nothing here is destructive either - the sets below are
detection-shaped markers, not exploits - and the cap on requests is hard: the
run stops at it and says so rather than finishing the set quietly.
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

import requests

from engine.sources import http as http_source

PLACES = ("query", "body", "json", "header", "path")

DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_REQUESTS = 12
DEFAULT_DELAY = 1.0
BODY_LIMIT = 20_000

# Detection-shaped payloads. A marker that comes back proves the input reached
# the response; the rest are the shapes that make a parser or a template engine
# answer differently. None of them writes, deletes or executes anything on the
# target, and none is a weaponised exploit.
PAYLOADS: Dict[str, List[str]] = {
    "marker": ["zqxjkv9137"],
    "html": ["<zqxjkv9137>", "\"zqxjkv9137", "'zqxjkv9137"],
    "xss": ["<script>zqxjkv9137</script>", "\"><svg/onload=zqxjkv9137>"],
    "sqli_boolean": ["zqxjkv9137' AND '1'='1", "zqxjkv9137' AND '1'='2"],
    "sqli_error": ["zqxjkv9137'", "zqxjkv9137\")", "zqxjkv9137' OR '1'='1"],
    "path_traversal": ["../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd"],
    "open_redirect": ["https://example.com/zqxjkv9137", "//example.com/zqxjkv9137"],
    "ssti": ["{{7*7}}zqxjkv9137", "${7*7}zqxjkv9137", "<%= 7*7 %>zqxjkv9137"],
    "command_injection": [";zqxjkv9137", "|zqxjkv9137", "$(zqxjkv9137)"],
    "ssrf": ["http://127.0.0.1/zqxjkv9137", "http://[::1]/zqxjkv9137"],
}

PAYLOAD_NAMES = tuple(PAYLOADS)


def payloads(name: str) -> List[str]:
    """A named set, or the marker set when the name is unknown."""
    return list(PAYLOADS.get(name) or PAYLOADS["marker"])


def request(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Any = None,
    place: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """One request to replay, and where a payload goes in it.

    `place` is {"in": one of PLACES, "name": the parameter, field or header}.
    A request with no place is a baseline: it can be sent, but not fuzzed.
    """
    return {
        "method": str(method or "GET").upper(),
        "url": str(url or ""),
        "headers": {str(k): str(v) for k, v in (headers or {}).items()},
        "body": body,
        "place": dict(place) if place else None,
    }


MODES = ("replace", "append")


def _check_place(req: Dict[str, Any]) -> Dict[str, Any]:
    """The insertion point, validated: where it goes, what it targets, how.

    `mode` is "replace" (the default) or "append": append keeps the parameter's
    existing value and puts the payload after it, which is what a tool that
    appends to a real value already sends. A path may name its target by
    `name`, by `index` (0-based over the path segments) or by `match` (the first
    segment equal to that value), because a real path like /api/objects/17 has
    no placeholder to substitute.
    """
    place = req.get("place") or {}
    where = str(place.get("in") or "").lower()
    mode = str(place.get("mode") or "replace").lower()
    name = str(place.get("name") or "")
    if where not in PLACES:
        raise ValueError("insertion point must be one of %s" % ", ".join(PLACES))
    if mode not in MODES:
        raise ValueError("mode must be one of %s" % ", ".join(MODES))
    if where == "path" and (place.get("index") is not None or place.get("match") is not None):
        return {"in": where, "name": name, "mode": mode,
                "index": place.get("index"), "match": place.get("match")}
    if not name:
        raise ValueError("an insertion point needs a name")
    return {"in": where, "name": name, "mode": mode}


def _path_with(req_url: str, place: Dict[str, Any], payload: str) -> str:
    """The URL with the payload in the path, by placeholder, index or value."""
    parts = urlsplit(req_url)
    segments = parts.path.split("/")
    encoded = quote(payload, safe="")
    if place.get("index") is not None:
        wanted = int(place["index"])
        filled = [position for position, segment in enumerate(segments) if segment]
        if wanted == len(filled):
            # One past the last segment: the id a walk appends to a resource
            # path, /api/objects -> /api/objects/17.
            segments.append(encoded)
            return urlunsplit(parts._replace(path="/".join(segments)))
        seen = -1
        for position, segment in enumerate(segments):
            if not segment:
                continue
            seen += 1
            if seen == wanted:
                segments[position] = segment + encoded if place["mode"] == "append" else encoded
                break
        else:
            raise ValueError("the path has no segment %d" % wanted)
        return urlunsplit(parts._replace(path="/".join(segments)))
    if place.get("match") is not None:
        target = str(place["match"])
        for position, segment in enumerate(segments):
            if segment == target:
                segments[position] = segment + encoded if place["mode"] == "append" else encoded
                break
        else:
            raise ValueError("the path has no segment %r" % target)
        return urlunsplit(parts._replace(path="/".join(segments)))
    return req_url.replace("{%s}" % place["name"], encoded)


def with_payload(req: Dict[str, Any], payload: str) -> Dict[str, Any]:
    """The same request with the payload in its insertion point.

    Query and path are URL-encoded so the payload arrives as one value; a body
    field is form-encoded; a JSON field is set as a string; a header is set as
    it stands, because a header value is not a URL.
    """
    place = _check_place(req)
    out = {
        "method": req.get("method") or "GET",
        "url": req.get("url") or "",
        "headers": dict(req.get("headers") or {}),
        "body": req.get("body"),
        "place": dict(req.get("place") or {}),
        "payload": payload,
    }
    if place["in"] == "query":
        parts = urlsplit(out["url"])
        query = parts.query
        pairs = []
        replaced = False
        for item in query.split("&") if query else []:
            key, _, existing = item.partition("=")
            if key == place["name"]:
                value = (existing + quote(payload, safe="") if place["mode"] == "append"
                         else quote(payload, safe=""))
                pairs.append("%s=%s" % (key, value))
                replaced = True
            else:
                pairs.append(item)
        if not replaced:
            pairs.append("%s=%s" % (place["name"], quote(payload, safe="")))
        out["url"] = urlunsplit(parts._replace(query="&".join(pairs)))
    elif place["in"] == "path":
        out["url"] = _path_with(out["url"], place, payload)
    elif place["in"] == "header":
        existing = out["headers"].get(place["name"]) or ""
        out["headers"][place["name"]] = existing + payload if place["mode"] == "append" else payload
    elif place["in"] == "json":
        body = out["body"]
        if isinstance(body, str):
            try:
                body = json.loads(body) if body.strip() else {}
            except ValueError:
                body = {}
        if not isinstance(body, dict):
            body = {}
        body = dict(body)
        existing = body.get(place["name"])
        if place["mode"] == "append" and isinstance(existing, str):
            body[place["name"]] = existing + payload
        else:
            body[place["name"]] = payload
        out["body"] = json.dumps(body)
        out["headers"].setdefault("Content-Type", "application/json")
    else:  # body
        body = out["body"]
        fields: Dict[str, Any] = {}
        if isinstance(body, str) and body.strip():
            for item in body.split("&"):
                key, _, value = item.partition("=")
                fields[key] = value
        elif isinstance(body, dict):
            fields = dict(body)
        if place["mode"] == "append":
            fields[place["name"]] = str(fields.get(place["name"]) or "") + payload
        else:
            fields[place["name"]] = payload
        out["body"] = urlencode(fields)
        out["headers"].setdefault("Content-Type", "application/x-www-form-urlencoded")
    return out


def send(
    req: Dict[str, Any],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    fetcher: Any = None,
) -> Dict[str, Any]:
    """Send one request and record what came back, in the shape a comparer reads."""
    if fetcher is not None:
        return fetcher(req)
    began = time.monotonic()
    try:
        response = requests.request(
            req.get("method") or "GET",
            req.get("url") or "",
            headers=dict(req.get("headers") or {}) or {"User-Agent": http_source.USER_AGENT},
            data=req.get("body") if req.get("body") is not None else None,
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.exceptions.RequestException as exc:
        return {
            "status": None,
            "length": 0,
            "body": "",
            "headers": {},
            "content_type": "",
            "location": "",
            "elapsed_ms": int((time.monotonic() - began) * 1000),
            "error": "%s: %s" % (type(exc).__name__, str(exc)[:200]),
        }
    body = ""
    try:
        body = (response.text or "")[:BODY_LIMIT]
    except Exception:  # noqa: BLE001 - a body that cannot be decoded is still an answer
        body = ""
    headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
    return {
        "status": response.status_code,
        "length": len(response.content or b""),
        "body": body,
        "headers": headers,
        "content_type": (headers.get("content-type") or "").split(";")[0].strip().lower(),
        "location": headers.get("location") or "",
        "elapsed_ms": int((time.monotonic() - began) * 1000),
        "error": "",
    }


def run_requests(
    requests_in: Iterable[Dict[str, Any]],
    *,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    delay: float = DEFAULT_DELAY,
    timeout: float = DEFAULT_TIMEOUT,
    fetcher: Any = None,
    sleeper: Any = None,
) -> Dict[str, Any]:
    """Send each prepared request in turn, inside the same cap and shape run() uses.

    Some checks vary the whole request rather than one insertion point - a
    different method, a different header, a path variant - so there is no payload
    set to place. The loop, the delay and the request cap are still worth
    sharing, and the attempt shape is the one the comparer reads.
    """
    wait = sleeper or time.sleep
    cap = max(0, int(max_requests))
    items = [dict(item) for item in requests_in or []]
    if not items:
        return {"state": "nothing_to_send", "sentence": "No request was prepared, so nothing was sent.",
                "requests": 0, "cap": cap, "attempts": [], "skipped_requests": 0}
    attempts: List[Dict[str, Any]] = []
    skipped = 0
    for index, req in enumerate(items):
        if index >= cap:
            skipped = len(items) - index
            break
        if index and delay > 0:
            wait(delay)
        answer = send(req, timeout=timeout, fetcher=fetcher)
        attempts.append({
            "index": index,
            "label": req.get("label") or req.get("method") or "",
            "request": req,
            "response": answer,
        })
    sentence = "%d request(s) sent of %d" % (len(attempts), len(items))
    if skipped:
        sentence += "; %d left unsent because they are over the cap of %d" % (skipped, cap)
    return {
        "state": "sent" if attempts else "capped",
        "sentence": sentence + ".",
        "requests": len(attempts),
        "cap": cap,
        "attempts": attempts,
        "skipped_requests": skipped,
    }


def run(
    req: Dict[str, Any],
    payload_set: Iterable[str],
    *,
    baseline: bool = True,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    delay: float = DEFAULT_DELAY,
    timeout: float = DEFAULT_TIMEOUT,
    fetcher: Any = None,
    sleeper: Any = None,
) -> Dict[str, Any]:
    """Send the baseline and then each payload, inside a hard request cap.

    The cap counts requests, not payloads: the baseline is one, every payload is
    one, and the run stops at the cap and says how many payloads it did not
    send. That is the number a program's rate is spent against.
    """
    wait = sleeper or time.sleep
    cap = max(0, int(max_requests))
    items = [str(payload) for payload in payload_set]
    if not items:
        return {
            "state": "nothing_to_send",
            "sentence": "No payload was given, so nothing was sent.",
            "requests": 0,
            "baseline": None,
            "attempts": [],
            "skipped_payloads": 0,
            "cap": cap,
        }
    budget = cap
    base: Optional[Dict[str, Any]] = None
    if baseline:
        if budget <= 0:
            return {
                "state": "capped",
                "sentence": "The request cap is 0, so not even the baseline was sent.",
                "requests": 0,
                "baseline": None,
                "attempts": [],
                "skipped_payloads": len(items),
                "cap": cap,
            }
        base = send(req, timeout=timeout, fetcher=fetcher)
        budget -= 1
    attempts: List[Dict[str, Any]] = []
    skipped = 0
    sent = 0
    for payload in items:
        if budget <= 0:
            skipped = len(items) - sent
            break
        if sent and delay > 0:
            wait(delay)
        placed = with_payload(req, payload)
        answer = send(placed, timeout=timeout, fetcher=fetcher)
        attempts.append(
            {
                "payload": payload,
                "url": placed["url"],
                "headers": placed["headers"],
                "body": placed.get("body"),
                "response": answer,
            }
        )
        sent += 1
        budget -= 1
    requests_sent = (1 if base is not None else 0) + sent
    sentence = "%d request(s) sent, %d payload(s) of %d" % (requests_sent, sent, len(items))
    if skipped:
        sentence += "; %d left unsent because they are over the cap of %d" % (skipped, cap)
    if base is not None and base.get("error"):
        sentence += "; the baseline did not answer: %s" % base["error"]
    return {
        "state": "sent",
        "sentence": sentence + ".",
        "requests": requests_sent,
        "cap": cap,
        "baseline": base,
        "attempts": attempts,
        "skipped_payloads": skipped,
    }

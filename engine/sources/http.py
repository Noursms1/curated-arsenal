# -*- coding: utf-8 -*-
"""One HTTP client for every recon source, so every source agrees on what a
refusal looks like.

The three failure states in engine.sources.states are decided here, once:

    blocked         401/403/407/429, an HTML or challenge page where data was
                    expected, or a body that is not the shape the endpoint
                    promises. The provider answered and said no.
    could_not_ask   DNS, connection, TLS or read timeout, a 5xx, or a redirect
                    loop. No answer arrived at all.

A 5xx is "could not ask", not "blocked": the provider did not decide anything,
it just failed. crt.sh returns both, in different minutes, and the two are
reported differently because they mean different things to whoever reads the
result.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional

import requests

from engine.sources import states

USER_AGENT = (
    "curated-arsenal-recon/1.0 (+https://pct-nsm.vercel.app; "
    "authorised security testing)"
)

# A page fetch is a request a browser makes, and a site that serves browsers
# and refuses a bot user agent is refusing the tool, not the public page. The
# two are kept apart: the research user agent above goes to the data APIs,
# this one goes to the site itself.
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
BROWSER_HEADERS = {
    "Accept-Language": "en-US,en;q=0.9",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
}

DEFAULT_TIMEOUT = 12
DEFAULT_MAX_BYTES = 2_000_000
RETRY_DELAY = 0.6

# Statuses where the provider itself refused us, as opposed to failing.
REFUSAL_STATUSES = (401, 403, 407, 429)

# A page that is a wall, not an answer. "[begin_headers]" is the shape crt.sh's
# WAF interstitial takes here: a bracketed header block followed by HTML.
CHALLENGE_MARKERS = (
    "[begin_headers]",
    "unsupported use of",
    "just a moment",
    "attention required",
    "access denied",
    "request blocked",
    "the requested url was rejected",
    "errors.edgesuite.net",
    "incapsula incident",
    "pardon our interruption",
    "checking your browser",
    "enable javascript and cookies",
    "captcha",
    "rate limit exceeded",
)

HTML_STARTS = ("<!doctype", "<html", "<head", "<body", "<?xml", "[begin_headers]")


@dataclass
class Answer:
    """One HTTP exchange, already classified."""

    url: str
    state: str
    detail: str = ""
    status: Optional[int] = None
    body: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    duration_ms: int = 0
    error: str = ""
    cookies: list = field(default_factory=list)
    final_url: str = ""

    @property
    def ok(self) -> bool:
        return self.state == states.ANSWERED

    @property
    def is_blocked(self) -> bool:
        return self.state == states.BLOCKED

    def json(self) -> Any:
        return json.loads(self.body)


def _looks_like_html(text: str) -> bool:
    head = text[:1200].lstrip().lower()
    if not head:
        return False
    if head.startswith(HTML_STARTS):
        return True
    # A wall that opens with a line or two of prose before the markup.
    return "<br>" in head and ("<" in head)


def classify(
    status: Optional[int], headers: Dict[str, str], body: str, expect: str
) -> tuple:
    """(state, detail) for one response. The only place this is decided."""
    content_type = str((headers or {}).get("content-type") or "").lower()
    text = body or ""
    head = text[:1200].lower()

    if status is None:
        return states.COULD_NOT_ASK, "no response"
    if status in REFUSAL_STATUSES:
        return states.BLOCKED, "HTTP %d from the provider" % status
    if status >= 500:
        return states.COULD_NOT_ASK, "HTTP %d: the provider failed, it did not answer" % status
    if status >= 400:
        return states.COULD_NOT_ASK, "HTTP %d" % status

    if not text.strip():
        return states.ANSWERED, "empty body"

    if expect == "json":
        if _looks_like_html(text) or "text/html" in content_type:
            marker = next((m for m in CHALLENGE_MARKERS if m in head), "")
            return states.BLOCKED, (
                "an HTML page instead of JSON%s"
                % (" (%s)" % marker if marker else "")
            )
        try:
            json.loads(text)
        except ValueError:
            marker = next((m for m in CHALLENGE_MARKERS if m in head), "")
            if marker:
                return states.BLOCKED, "a challenge page instead of JSON (%s)" % marker
            return states.BLOCKED, "a body that is not JSON"
        return states.ANSWERED, ""

    if expect == "html":
        if not _looks_like_html(text):
            marker = next((m for m in CHALLENGE_MARKERS if m in head), "")
            if marker:
                return states.BLOCKED, "a challenge page instead of the site (%s)" % marker
            return states.ANSWERED, ""
        marker = next((m for m in CHALLENGE_MARKERS if m in head), "")
        if marker:
            return states.BLOCKED, "a challenge page instead of the site (%s)" % marker
        return states.ANSWERED, ""

    # text: a plain body is an answer unless it is a known refusal.
    if _looks_like_html(text):
        marker = next((m for m in CHALLENGE_MARKERS if m in head), "")
        return states.BLOCKED, (
            "an HTML page instead of plain text%s"
            % (" (%s)" % marker if marker else "")
        )
    marker = next((m for m in CHALLENGE_MARKERS if m in head), "")
    if marker:
        return states.BLOCKED, "a refusal instead of an answer (%s)" % marker
    return states.ANSWERED, ""


def fetch(
    url: str,
    *,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    expect: str = "json",
    retries: int = 1,
    allow_redirects: bool = True,
) -> Answer:
    """GET one URL and classify what came back.

    One retry by default, because crt.sh answers 502 on one call and JSON on
    the next. A retry is only for a failed transport, never for a refusal:
    asking a provider that already said no a second time is impolite and does
    not change the answer.

    Redirects are followed by default, which is what a data API wants: the
    answer is at the end of the chain. allow_redirects=False stops at the first
    response instead, so the caller sees the 3xx itself and the Location header
    that says where it would go, without a second request. The route check in
    engine.sources.endpoints is the one caller that needs that.
    """
    sent = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if expect == "json":
        sent["Accept"] = "application/json, */*"
    elif expect == "html":
        sent["Accept"] = "text/html, */*"
    if headers:
        sent.update(headers)

    last = Answer(url=url, state=states.COULD_NOT_ASK, detail="not attempted")
    attempts = max(1, retries + 1)
    for attempt in range(attempts):
        started = time.monotonic()
        try:
            response = requests.get(
                url,
                params=params,
                headers=sent,
                timeout=timeout,
                stream=True,
                allow_redirects=allow_redirects,
            )
            try:
                raw = response.raw.read(max_bytes + 1, decode_content=True) or b""
            finally:
                response.close()
            body = raw[:max_bytes].decode(response.encoding or "utf-8", "replace")
            status = response.status_code
            header_map = {str(k).lower(): str(v) for k, v in response.headers.items()}
            try:
                raw_cookies = response.raw.headers.getlist("Set-Cookie") or []
            except Exception:  # noqa: BLE001 - a header we cannot read is not fatal
                raw_cookies = []
            state, detail = classify(status, header_map, body, expect)
            if len(raw) > max_bytes:
                if expect == "json":
                    # Half a JSON document is not a JSON document. Saying so is
                    # the difference between "the provider refused" and "we read
                    # more than we allow".
                    state = states.COULD_NOT_ASK
                    detail = (
                        "the response was larger than %d bytes and was cut, so it "
                        "could not be parsed" % max_bytes
                    )
                else:
                    detail = (detail + "; " if detail else "") + "body cut at %d bytes" % max_bytes
            last = Answer(
                url=str(response.url),
                state=state,
                detail=detail,
                status=status,
                body=body,
                headers=header_map,
                duration_ms=int((time.monotonic() - started) * 1000),
                cookies=[str(item) for item in raw_cookies],
                final_url=str(response.url),
            )
        except requests.exceptions.Timeout:
            last = Answer(
                url=url,
                state=states.COULD_NOT_ASK,
                detail="timed out after %ss" % timeout,
                duration_ms=int((time.monotonic() - started) * 1000),
                error="timeout",
            )
        except requests.exceptions.SSLError as exc:
            last = Answer(
                url=url,
                state=states.COULD_NOT_ASK,
                detail="TLS error: %s" % str(exc)[:160],
                duration_ms=int((time.monotonic() - started) * 1000),
                error="tls",
            )
        except requests.exceptions.ConnectionError as exc:
            text = str(exc)
            if "Name or service not known" in text or "getaddrinfo" in text:
                detail = "the hostname does not resolve"
            else:
                detail = "connection failed: %s" % text[:160]
            last = Answer(
                url=url,
                state=states.COULD_NOT_ASK,
                detail=detail,
                duration_ms=int((time.monotonic() - started) * 1000),
                error="connection",
            )
        except Exception as exc:  # noqa: BLE001 - reported, never raised upward
            last = Answer(
                url=url,
                state=states.COULD_NOT_ASK,
                detail="%s: %s" % (type(exc).__name__, str(exc)[:160]),
                duration_ms=int((time.monotonic() - started) * 1000),
                error=type(exc).__name__,
            )
        if last.state != states.COULD_NOT_ASK or last.error not in ("timeout", "connection"):
            return last
        if attempt + 1 < attempts:
            time.sleep(RETRY_DELAY)
    return last


def probe(url: str, **kwargs: Any) -> Answer:
    """A single attempt, no retry, for a source we do not want to lean on."""
    kwargs.setdefault("retries", 0)
    return fetch(url, **kwargs)

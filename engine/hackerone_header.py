# -*- coding: utf-8 -*-
"""Attach the ``HackerOne: <handle>`` header to a tool's outbound HTTP.

HackerOne asks researchers to send that header on every request made while
testing a program, so their traffic is identifiable as legitimate testing
rather than an anonymous attack. The tools are standalone scripts that build
their own requests, so the header is installed once per process, before the
tool runs, by patching the HTTP client they all end up using:

    http.client.HTTPConnection.request

Requests through ``requests``, ``urllib.request`` and bare ``http.client`` all
funnel through that method, so one patch covers every HTTP/1.1 call a tool
makes. A tool that speaks a different protocol (raw sockets, DNS, ICMP) is not
covered, and no header can be added there.

The handle is optional. Without one the patch is not installed and nothing is
sent: an absent header is better than an invented handle.
"""
from __future__ import annotations

import re
from typing import Dict, Optional

HEADER_NAME = "HackerOne"
HANDLE_ENV = "ARSENAL_HACKERONE_HANDLE"
SITECUSTOMIZE_NAME = "sitecustomize.py"

# HackerOne usernames are letters, digits, dash, underscore and dot.
HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# Written into the tool sandbox. Python imports sitecustomize at start up, so
# the patch is in place before the tool builds its first request.
SITECUSTOMIZE_SOURCE = '''# -*- coding: utf-8 -*-
"""Installed per run: adds the HackerOne header when a handle is configured."""
import os
import sys

_handle = os.environ.get("%(env)s", "").strip()
if _handle:
    try:
        import hackerone_header

        hackerone_header.install(_handle)
    except Exception:  # never break a tool because the header could not be added
        pass
''' % {"env": HANDLE_ENV}


def normalize_handle(raw: Optional[str]) -> Optional[str]:
    """Validate a researcher handle. Returns None when there is nothing to use.

    Raises ValueError for a value that is present but not a usable handle, so a
    bad handle is reported instead of silently dropped.
    """
    if raw is None:
        return None
    value = str(raw).strip()
    if not value:
        return None
    value = value.lstrip("@")
    if not HANDLE_RE.match(value):
        raise ValueError(
            "hackerone_handle must be a HackerOne username: letters, digits, "
            "dash, underscore or dot, up to 64 characters."
        )
    return value


# The four answers `identity_state` can give. A run is refused on DISAGREES and
# on nothing else: one source, or none, has nothing to disagree with.
AGREES = "agrees"
DISAGREES = "disagrees"
SINGLE_SOURCE = "single_source"
ABSENT = "absent"


def _bare(value: Optional[str]) -> str:
    return str(value or "").strip().lstrip("@")


def identity_state(username: Optional[str], handle: Optional[str]) -> Dict[str, str]:
    """Do the API username and the outbound handle name the same researcher?

    Two independent sources supply the identity a run goes out under: the
    HackerOne API username the request authenticates with (the Basic-auth
    username typed per browser tab, or the deployment's HACKERONE_API_USERNAME),
    and the handle that becomes the ``HackerOne:`` header (per request, or the
    deployment's ARSENAL_HACKERONE_HANDLE). They are the same person by
    definition, so a run where both are known and they differ authenticates as
    one researcher and identifies as another - and the header is the one the
    program reads.

    Usernames are compared case-insensitively, because HackerOne treats them that
    way: a difference of case is not a difference of person.
    """
    left = _bare(username)
    right = _bare(handle)
    if not left and not right:
        return {
            "state": ABSENT,
            "detail": "neither source names a researcher, so no header is sent and "
                      "there is nothing to compare",
            "username": "",
            "handle": "",
        }
    if not left or not right:
        known = "username" if left else "handle"
        return {
            "state": SINGLE_SOURCE,
            "detail": "only the %s is set, so there is no second source to disagree "
                      "with" % known,
            "username": left,
            "handle": right,
        }
    if left.casefold() == right.casefold():
        return {
            "state": AGREES,
            "detail": "the API username and the outbound handle name the same "
                      "researcher (%s)" % left,
            "username": left,
            "handle": right,
        }
    return {
        "state": DISAGREES,
        "detail": "the HackerOne API username is %r and the handle sent as the "
                  "HackerOne header is %r. They must name the same researcher: one of "
                  "the two is stale, and the header is what the program reads, so the "
                  "run is refused rather than sent identifying as someone else. "
                  "Clear the tab's saved username or correct "
                  "ARSENAL_HACKERONE_HANDLE so both name the same account."
                  % (left, right),
        "username": left,
        "handle": right,
    }


def install(handle: str) -> bool:
    """Patch the HTTP client so every request carries the header. Idempotent.

    Hooks, because the header has to survive every route to the wire:

      request     direct http.client callers, which pass a headers dict
      putrequest  resets the per-request flag, since a connection is reused
      putheader   notices a header the caller set itself
      endheaders  adds the header when nothing has set it, before the block is
                  sent

    requests and urllib3 override request(), which is why endheaders is the
    hook that actually catches them.
    """
    try:
        import http.client
    except ImportError:  # pragma: no cover - stdlib is always there
        return False
    connection = http.client.HTTPConnection
    if getattr(connection.endheaders, "_arsenal_hackerone", False):
        return True
    original_request = connection.request
    original_putrequest = connection.putrequest
    original_putheader = connection.putheader
    original_endheaders = connection.endheaders
    lowered = HEADER_NAME.lower()

    def request(self, method, url, body=None, headers=None, **kwargs):
        merged = dict(headers or {})
        if not any(str(name).lower() == lowered for name in merged):
            merged[HEADER_NAME] = handle
        return original_request(self, method, url, body=body, headers=merged, **kwargs)

    def putrequest(self, method, url, *args, **kwargs):
        self._arsenal_hackerone_set = False
        return original_putrequest(self, method, url, *args, **kwargs)

    def putheader(self, header, *values):
        if str(header).lower() == lowered:
            self._arsenal_hackerone_set = True
        return original_putheader(self, header, *values)

    def endheaders(self, message_body=None, **kwargs):
        if not getattr(self, "_arsenal_hackerone_set", False):
            self._arsenal_hackerone_set = True
            original_putheader(self, HEADER_NAME, handle)
        return original_endheaders(self, message_body, **kwargs)

    for patched in (request, putrequest, putheader, endheaders):
        patched._arsenal_hackerone = True
    connection.request = request
    connection.putrequest = putrequest
    connection.putheader = putheader
    connection.endheaders = endheaders
    return True

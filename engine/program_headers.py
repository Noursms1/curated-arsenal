# -*- coding: utf-8 -*-
"""Send the headers a program requires on every request a tool makes.

A program's rules of engagement can require a user agent and a request header,
and Intigriti publishes both as fields (engine.intigriti_profile renders them).
HackerOne's equivalent is the single ``HackerOne: <handle>`` header, which
engine.hackerone_header installs. This module does the same job for a set of
headers a program named, and it is deliberately the same mechanism: the tools
are standalone scripts that build their own requests, so the patch is installed
once per process, before the tool runs, on the HTTP client they all end up
using.

    http.client.HTTPConnection.request

Requests through ``requests``, ``urllib.request`` and bare ``http.client`` all
funnel through that method, so one patch covers every HTTP/1.1 call a tool
makes. A tool that speaks a different protocol (raw sockets, DNS, ICMP) is not
covered, and no header can be added there.

Two things this module will not do:

* Send a header the program did not ask for. An empty set installs nothing.
* Break a request to add one. Host, Content-Length, Transfer-Encoding and
  Authorization are refused rather than rewritten: a mismatched length or a
  replaced credential fails the request instead of identifying it.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

HEADERS_ENV = "ARSENAL_PROGRAM_HEADERS"
SITECUSTOMIZE_NAME = "sitecustomize.py"

# Written into the tool sandbox when a program requires headers. Python imports
# sitecustomize at start up, so the patch is in place before the tool builds its
# first request. The HackerOne header is installed from the same bootstrap when
# a handle is configured, so a run against a program on both platforms sends
# both.
SITECUSTOMIZE_SOURCE = '''# -*- coding: utf-8 -*-
"""Installed per run: the program's required headers, and the HackerOne header."""
import json
import os
import sys

_headers = os.environ.get("%(headers_env)s", "").strip()
if _headers:
    try:
        import program_headers

        program_headers.install(json.loads(_headers))
    except Exception:  # never break a tool because a header could not be added
        pass

# The scope guard is installed from the same bootstrap, so a child cannot have
# the headers without the limit that says where they may go.
_scope = os.environ.get("%(scope_env)s", "").strip()
if _scope:
    try:
        import net_guard

        net_guard.install()
    except Exception:  # a guard that cannot install must not read as permission
        import sys as _sys
        _sys.stderr.write("arsenal: the scope guard did not install")

_handle = os.environ.get("%(handle_env)s", "").strip()
if _handle:
    try:
        import hackerone_header

        hackerone_header.install(_handle)
    except Exception:  # never break a tool because a header could not be added
        pass
''' % {"headers_env": HEADERS_ENV, "handle_env": "ARSENAL_HACKERONE_HANDLE",
       "scope_env": "ARSENAL_SCOPE_HOSTS"}

# Headers a caller may not set through this path. A Host or Content-Length that
# does not match the request body breaks the request rather than identifying it,
# and an Authorization header here would replace the tool's own credential.
REFUSED = frozenset({"host", "content-length", "transfer-encoding", "authorization"})


def validate(headers: Any) -> Tuple[Dict[str, str], List[str]]:
    """The headers that can be installed, and the ones that were refused."""
    accepted: Dict[str, str] = {}
    refused: List[str] = []
    if not isinstance(headers, dict):
        return accepted, refused
    for name, value in headers.items():
        text = str(name or "").strip()
        if not text or text.lower() in REFUSED:
            if text:
                refused.append(text)
            continue
        accepted[text] = str(value if value is not None else "")
    return accepted, refused


def install(headers: Dict[str, str]) -> bool:
    """Patch the HTTP client so every request carries these headers. Idempotent.

    A header the program requires replaces whatever the tool would have sent.
    That is deliberate: the requirement is a condition of testing the program,
    and a tool's own default user agent is not a reason to break it. The headers
    that cannot be replaced without breaking the request itself (Host,
    Content-Length, Transfer-Encoding, and Authorization, which is the tool's own
    credential) are refused in validate() instead of being rewritten here.

    Hooks, because the header has to survive every route to the wire:

      request     direct http.client callers, which pass a headers dict
      putrequest  resets the per-request record, since a connection is reused
      putheader   replaces the value for a header this program requires
      endheaders  adds a required header the caller never set, before the block
                  is sent; requests and urllib3 override request(), which is why
                  this is the hook that actually catches them
    """
    wanted, _refused = validate(headers)
    if not wanted:
        return False
    try:
        import http.client
    except ImportError:  # pragma: no cover - stdlib is always there
        return False
    connection = http.client.HTTPConnection
    if getattr(connection.endheaders, "_arsenal_program_headers", False):
        return True
    original_request = connection.request
    original_putrequest = connection.putrequest
    original_putheader = connection.putheader
    original_endheaders = connection.endheaders
    by_lower = {name.lower(): (name, value) for name, value in wanted.items()}

    def request(self, method, url, body=None, headers=None, **kwargs):
        merged = dict(headers or {})
        for name, value in wanted.items():
            merged[name] = value
        return original_request(self, method, url, body=body, headers=merged, **kwargs)

    def putrequest(self, method, url, *args, **kwargs):
        self._arsenal_program_set = set()
        return original_putrequest(self, method, url, *args, **kwargs)

    def putheader(self, header, *values):
        entry = by_lower.get(str(header).lower())
        if entry is not None:
            name, value = entry
            seen = getattr(self, "_arsenal_program_set", set())
            seen.add(name.lower())
            self._arsenal_program_set = seen
            return original_putheader(self, name, value)
        return original_putheader(self, header, *values)

    def endheaders(self, message_body=None, **kwargs):
        seen = set(getattr(self, "_arsenal_program_set", set()))
        for name, value in wanted.items():
            if name.lower() in seen:
                continue
            seen.add(name.lower())
            original_putheader(self, name, value)
        self._arsenal_program_set = seen
        return original_endheaders(self, message_body, **kwargs)

    for patched in (request, putrequest, putheader, endheaders):
        patched._arsenal_program_headers = True
    connection.request = request
    connection.putrequest = putrequest
    connection.putheader = putheader
    connection.endheaders = endheaders
    return True


# A header whose value is a credential. The run record keeps its name and a
# digest, never the value: a report has to show what identified the traffic, and
# a session cookie is not what identified it, it is what authorised it.
SECRET_HEADER_RE = re.compile(r"(?i)authori[sz]ation|cookie|token|api[-_]?key|secret|session|passw")


def record_is_safe(record: Optional[Dict[str, str]]) -> list:
    """The problems with a header record, so a bad one fails rather than looks fine.

    This is the control beside record_safe: a record that carries a credential's
    value is rejected here, which is what makes "present" a refusal rather than
    just the shape the current code happens to produce.
    """
    problems = []
    for name, value in (record or {}).items():
        text = str(name or "")
        if SECRET_HEADER_RE.search(text) and str(value) != "present":
            problems.append(
                "the header %r is a credential and the record carries %r instead of "
                "'present'" % (text, value)
            )
    return problems


def record_safe(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    """The headers a run record may carry: the value, or the word "present".

    Not a digest. A short or guessable secret is recovered from its hash by
    trying candidates offline, so a hash of a credential in a record is the
    credential in a record with extra steps. If a caller ever needs to detect
    that the value changed, that is an HMAC keyed from outside the record.
    """
    recorded: Dict[str, str] = {}
    for name, value in (headers or {}).items():
        text = str(name or "").strip()
        if not text:
            continue
        recorded[text] = "present" if SECRET_HEADER_RE.search(text) else str(
            value if value is not None else "")
    return recorded


def install_for_program(program: str, handle: Optional[str] = None) -> bool:
    """Install a program's required headers for a script the runner did not start.

    A tool started by engine.runner gets a bootstrap written for it. A script run
    by hand - an inventory pass, a bundle fetch - gets nothing, and that is how
    three hours of traffic went out with no program header at all. One call at
    the top of such a script is the fix:

        from engine import program_headers
        program_headers.install_for_program("grab", handle="nour-h1")

    Raises ValueError when the program requires a header this run cannot form,
    because sending the placeholder instead is worse than stopping.
    """
    from . import program_profiles

    profile = program_profiles.get_profile(program)
    if not profile:
        # A named program with no profile is a stop, not a silent no-op: the caller
        # asked for the program's identification and would otherwise send none.
        raise ValueError(
            "no profile for program %r: the run would carry no identification header, so it is refused "
            "rather than sent unidentified" % program)
    block = program_profiles.required_headers(profile, handle=handle)
    if block["problems"]:
        raise ValueError("; ".join(block["problems"]))
    return install(block["headers"])


def env_for(headers: Dict[str, str]) -> Dict[str, str]:
    """The environment a tool needs so the bootstrap installs these headers."""
    wanted, _refused = validate(headers)
    if not wanted:
        return {}
    return {HEADERS_ENV: json.dumps(wanted, sort_keys=True)}

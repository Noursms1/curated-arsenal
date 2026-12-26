# -*- coding: utf-8 -*-
"""One reading of "is this host inside these entries", for every caller.

Three places ask that question, and until now each answered it itself:

  * the scope check that admits a target (`engine.scope.matches`),
  * the ceiling a child is installed with and the connection guard that enforces
    it (`engine.net_guard._in_scope`, `._within`),
  * the site that decides which hosts a pipeline check may name
    (`engine.pipeline.scope_hosts_for`).

Two of them disagreed. The scope check reads `*.example.com` as "any host under
example.com"; the guard read it as a host literally named `*.example.com` and
refused every subdomain of a zone the program's own scope covered. A rule
written in one place and forgotten in another is how the same question gets two
answers, so the question is asked here and the answer is the same wherever it is
asked.

The semantics are the scope check's, unchanged - they are what the stored
engagements and every existing test were written against:

  exact      "api.example.com"   that host only. A parent entry does not
                                 authorise a subdomain, and a subdomain entry
                                 does not authorise the parent.
  wildcard   "*.example.com"     any host with at least one extra label under
                                 example.com, at any depth. It does not
                                 authorise the apex itself.
  cidr       "203.0.113.0/24"    a literal address inside the network. A name
                                 that resolves into the network is not
                                 permission: the resolution can change between
                                 the check and the connection.

A pattern that is not one of these - `*`, `*example.com`, `foo.*.example.com` -
is refused where a scope is read, not interpreted at run time. An entry the
matcher cannot parse matches nothing, so the failure is a refusal and never a
permission.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Optional, Sequence, Tuple

EXACT = "exact"
WILDCARD = "wildcard"
CIDR = "cidr"


class InvalidEntry(ValueError):
    """A scope entry that is not one of the three shapes, or a broken one."""


def normalise(host: Any) -> str:
    """A host as it is compared: lower case, no brackets, no trailing dot, ASCII.

    Punycode is applied so a name written in Arabic or German and the same name
    written in its ASCII form are one host. A name that cannot be encoded is
    returned as it stands and will not match anything, rather than raising in
    the middle of a connection.
    """
    text = str(host or "").strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.rstrip(".")
    if not text:
        return ""
    try:
        text = text.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        return text
    return text


def split_entry(entry: Any) -> Tuple[str, Optional[int]]:
    """An entry as (host, port), where the port is optional.

    The port is separated before anything else looks at the entry, so a host
    comparison never sees `:443` as part of a name.
    """
    text = str(entry or "").strip()
    if not text:
        return "", None
    if text.count(":") == 1 and not text.startswith("["):
        host, _, port = text.partition(":")
        try:
            return normalise(host), int(port)
        except ValueError:
            return normalise(text), None
    return normalise(text), None


def _refuse_star(text: str) -> None:
    """A `*` is only a wildcard as the whole first label of a name."""
    if "*" not in text:
        return
    if not text.startswith("*.") or text.count("*") != 1 or len(text) <= 2:
        raise InvalidEntry(
            "%r is not a scope entry: a wildcard is written '*.example.com', and a "
            "pattern like '*', '*example.com' or 'foo.*.example.com' is refused rather "
            "than interpreted" % text
        )


def parse(entry: Any) -> Tuple[str, str, Optional[int]]:
    """One entry as (kind, value, port), or `InvalidEntry` if it is not one.

    The value of a wildcard is the base name without the `*.`, so the matcher
    and `engine.scope.Asset` hold the same thing.
    """
    if isinstance(entry, dict):
        kind = str(entry.get("type") or entry.get("kind") or EXACT).lower()
        value = str(entry.get("value") or entry.get("asset") or "").strip()
        if not value:
            raise InvalidEntry("scope entry has no value")
        if kind == WILDCARD:
            _refuse_star(value if value.startswith("*.") else "*." + value)
            base = value[2:] if value.startswith("*.") else value
            return WILDCARD, normalise(base), None
        if kind == CIDR:
            try:
                return CIDR, str(ipaddress.ip_network(value, strict=False)), None
            except ValueError:
                raise InvalidEntry("%r is not a network" % value)
        if kind == EXACT:
            _refuse_star(value)
            host, port = split_entry(value)
            return EXACT, host, port
        raise InvalidEntry("unknown scope entry type: %s" % kind)

    raw = str(entry or "").strip()
    if not raw:
        raise InvalidEntry("empty scope entry")
    _refuse_star(raw)
    host, port = split_entry(raw)
    if raw.startswith("*."):
        return WILDCARD, normalise(raw[2:]), port
    if "/" in raw:
        try:
            return CIDR, str(ipaddress.ip_network(raw, strict=False)), port
        except ValueError:
            raise InvalidEntry("%r is not a network" % raw)
    return EXACT, host, port


def matches_parsed(kind: str, value: str, host: Any, port: Optional[int] = None) -> bool:
    """Whether a host is inside one already-parsed entry."""
    name = normalise(host)
    if not name:
        return False
    if kind == EXACT:
        return name == normalise(value)
    if kind == WILDCARD:
        base = normalise(value)
        if not base:
            return False
        # At least one extra label, at any depth; the apex is not covered.
        return name.endswith("." + base)
    if kind == CIDR:
        try:
            address = ipaddress.ip_address(name)
        except ValueError:
            # A name is not an address, and a name that resolves into the
            # network is not permission for it.
            return False
        try:
            return address in ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
    return False


def matches_entry(entry: Any, host: Any, port: Optional[int] = None) -> bool:
    """Whether a host is inside one entry, read as it stands."""
    try:
        kind, value, entry_port = parse(entry)
    except InvalidEntry:
        return False
    if entry_port is not None and port is not None and entry_port != int(port):
        return False
    return matches_parsed(kind, value, host)


def matches_any(entries: Optional[Sequence[Any]], host: Any,
                port: Optional[int] = None) -> bool:
    """Whether a host is inside any of these entries."""
    for entry in entries or ():
        if matches_entry(entry, host, port):
            return True
    return False


def refusal_for(entries: Optional[Sequence[Any]], host: Any,
                port: Optional[int] = None) -> Optional[str]:
    """The entry that admitted this host, or None - for a sentence that names it."""
    for entry in entries or ():
        if matches_entry(entry, host, port):
            return str(entry)
    return None

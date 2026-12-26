# -*- coding: utf-8 -*-
"""Scope primitives: targets, scope entries and how they match.

The access model is bug-bounty testing, one engagement at a time. A caller
names a program and a target; the target must match an entry in the scope
stored for that program (engine.engagements owns the storage).

Matching rules, deliberately narrow:

  exact     "api.example.com"   that host only. A parent domain entry does
                                NOT authorise its subdomains, and a subdomain
                                entry does not authorise the apex.
  wildcard  "*.example.com"     any host with at least one extra label under
                                example.com. Still does not authorise the apex.
  cidr      "203.0.113.0/24"    an IP range, for network tools.

  out_of_scope entries are checked first and always win over a wildcard.

No entry, no scan.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from . import hostmatch

DEFAULT_RATE_LIMIT = 6

ASSET_KINDS = ("exact", "wildcard", "cidr")

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$")
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeError(Exception):
    """Base class for scope problems."""


class InvalidTarget(ScopeError):
    """The caller passed something that is not a usable target."""


class ScopeDenied(ScopeError):
    """The target is not covered by the program's stored scope.

    The party is required rather than defaulted. A scope refusal is normally the
    program's, and the raiser says so at the site that knows; a caller that
    cannot say which party refused has not established the refusal, and the type
    does not let it pretend otherwise.
    """

    def __init__(self, reason: str, message: str, *, party: str):
        from engine.refusal import PARTY_LABELS, Refusal  # engine.scope is imported early

        Refusal(reason, message, party=party)  # validates the party and its spelling
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.party = party
        self.party_label = PARTY_LABELS[party]


@dataclass(frozen=True)
class Asset:
    kind: str  # exact | wildcard | cidr
    value: str

    @property
    def label(self) -> str:
        return "*." + self.value if self.kind == "wildcard" else self.value


@dataclass(frozen=True)
class Authorization:
    """What a scope check produced, recorded in the response and the run record.

    verification is the honest distinction:

      "verified"  the target matched an entry in a scope file committed for that
                  program, so the entry did not come from the caller.
      "attested"  no scope file exists for the program. The caller declared the
                  in-scope entry and the app checked the target against that
                  declaration. It is a record of what the caller claimed, not a
                  check against the program's published policy.
    """

    program: str
    program_name: str
    scope_entry: str
    scope_entry_type: str
    verification: str
    source: str
    scope_stored_at: str
    attested_by: Optional[str] = None
    verified_against: Optional[str] = None
    # What the engagement file itself says about where it came from, kept beside
    # the source rather than standing in for it: source says the server held the
    # record, this says who wrote it down.
    source_detail: Optional[Any] = None
    # Set when the run stood on a last-known permission rather than a current
    # reading of the policy: the sentence the caller accepted, in the policy's own
    # terms. Scope verification and this are separate facts and are recorded
    # separately.
    rule_attestation: Optional[str] = None
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT
    # Which asset the target matched and what the program said about it, so a
    # result is always attributable to a program and its rules.
    asset: Optional[Dict[str, Any]] = None
    # "program" when the caller's selected program drove the check, so nothing
    # can be mistaken for a looser path.
    scope_mode: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "program": self.program,
            "program_name": self.program_name,
            "scope_entry": self.scope_entry,
            "scope_entry_type": self.scope_entry_type,
            "verification": self.verification,
            "verified_against": self.verified_against,
            "source": self.source,
            "source_detail": self.source_detail,
            "scope_stored_at": self.scope_stored_at,
            "attested_by": self.attested_by,
            "rule_attestation": self.rule_attestation,
            "scope_mode": self.scope_mode,
            "asset": self.asset,
        }


def normalise_host(raw: str) -> str:
    host = (raw or "").strip().lower().strip(".")
    if not host:
        raise InvalidTarget("empty target")
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        raise InvalidTarget("target is not a valid hostname")
    return host


def extract_host(target: str) -> str:
    """Turn whatever the caller sent into a bare hostname or IP.

    Accepts "example.com", "https://example.com:8443/a?b", "example.com:443",
    "[2001:db8::1]" and "2001:db8::1".
    """
    if not isinstance(target, str):
        raise InvalidTarget("target must be a string")
    value = target.strip()
    if not value:
        raise InvalidTarget("empty target")
    if len(value) > 2048:
        raise InvalidTarget("target is too long")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise InvalidTarget("target contains control characters")
    if "://" in value:
        host = urlsplit(value).hostname or ""
    elif value.startswith("[") and "]" in value:
        host = value[1 : value.index("]")]
    elif value.count(":") == 1:
        host = value.split(":", 1)[0]
    else:
        host = value
    host = normalise_host(host)
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not _HOST_RE.match(host):
        raise InvalidTarget("target is not a valid hostname")
    labels = host.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        raise InvalidTarget("target is not a valid hostname")
    if len(labels) < 2:
        raise InvalidTarget("target is not a fully qualified hostname")
    return host


def _refuse_star(text: str) -> None:
    """Refuse a star that is not the whole first label of a name."""
    if "*" not in text:
        return
    if not text.startswith("*.") or text.count("*") != 1 or len(text) <= 2:
        raise ScopeError(
            "%r is not a scope entry: a wildcard is written '*.example.com', and a "
            "pattern like '*', '*example.com' or 'foo.*.example.com' is refused rather "
            "than interpreted" % text
        )


def parse_asset(entry: Any) -> Asset:
    """Accept "example.com", "*.example.com", "10.0.0.0/8" or a typed object."""
    if isinstance(entry, str):
        raw = entry.strip()
        if not raw:
            raise ScopeError("empty scope entry")
        # A star is a wildcard only as the whole first label. `*`, `*example.com` and
        # `foo.*.example.com` are refused here, where a scope is read, rather than
        # becoming a literal host nobody can match at run time.
        _refuse_star(raw)
        if raw.startswith("*."):
            return Asset("wildcard", normalise_host(raw[2:]))
        if "/" in raw:
            return Asset("cidr", str(ipaddress.ip_network(raw, strict=False)))
        return Asset("exact", normalise_host(raw))
    if isinstance(entry, dict):
        kind = str(entry.get("type") or "exact").lower()
        value = str(entry.get("value") or entry.get("asset") or "").strip()
        if not value:
            raise ScopeError("scope entry has no value")
        if kind == "wildcard":
            _refuse_star(value if value.startswith("*.") else "*." + value)
            return Asset("wildcard", normalise_host(value[2:] if value.startswith("*.") else value))
        if kind == "cidr":
            return Asset("cidr", str(ipaddress.ip_network(value, strict=False)))
        if kind == "exact":
            return Asset("exact", normalise_host(value))
        raise ScopeError("unknown scope entry type: %s" % kind)
    raise ScopeError("scope entry must be a string or an object")


def parse_assets(entries: Optional[List[Any]]) -> List[Asset]:
    return [parse_asset(entry) for entry in (entries or [])]


def matches(asset: Asset, host: str) -> bool:
    """Whether this host is inside this asset, read by the shared matcher.

    The rule lives in `engine.hostmatch` because the guard and the pipeline ask the
    same question, and two answers to one question is how a wildcard zone came to be
    refused by the guard while this function admitted it.
    """
    return hostmatch.matches_parsed(asset.kind, asset.value, host)


def first_match(assets: List[Asset], host: str) -> Optional[Asset]:
    for asset in assets:
        if matches(asset, host):
            return asset
    return None

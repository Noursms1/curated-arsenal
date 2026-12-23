# -*- coding: utf-8 -*-
"""Read a program's scope and rules of engagement from the Intigriti researcher API.

Intigriti is the second program source beside HackerOne, and it answers a
different question better. HackerOne publishes a program's rules as prose in a
policy field, which is why engine.program_profiles exists: somebody reads the
policy once and records what it says. Intigriti publishes the same rules as
fields on the program record:

    rulesOfEngagement.content.testingRequirements.automatedTooling
        the maximum requests per second the program allows
    ...testingRequirements.userAgent
        the user agent the researcher must send
    ...testingRequirements.requestHeader
        the header the researcher must send, written "Name: value"
    ...safeHarbour
        whether the program offers safe harbour

Those four are read here as data, not as text, so no one has to read a policy
by hand for an Intigriti program. engine.intigriti_profile turns them into the
profile shape the gate and the pipeline already read.

Authentication. The documentation disagrees with itself: the Authentication page
says "Authorization: Bearer <PAT>" and the Configuration page says the PAT is
used as the username and password for HTTP basic authentication. Both pages are
current, and only the API knows which one it accepts. So the client tries the
documented schemes in order, remembers the one that answered, and sends that
one from then on. Nothing is guessed and nothing is sent twice per request once
the scheme is known.

The PAT is a credential. It is never logged, never returned, never written to a
file, and never included in an error message. The cache is keyed by a hash of
it, so even the key cannot be read back as the token.

Nothing here decides whether a run may start: it reports what the program says,
and the gate decides.
"""
from __future__ import annotations

import base64
import hashlib
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .scope import Asset, normalise_host

API_ROOT = "https://api.intigriti.com/external/researcher"
API_VERSION = "v1"

PROGRAMS_PATH = "/%s/programs" % API_VERSION
PROGRAM_PATH = "/%s/programs/%%s" % API_VERSION
DOMAINS_PATH = "/%s/programs/%%s/domains/%%s" % API_VERSION
RULES_PATH = "/%s/programs/%%s/rules-of-engagements/%%s" % API_VERSION
ACTIVITIES_PATH = "/%s/programs/activities" % API_VERSION

# The PAT and the researcher's own Intigriti username. The username is not a
# secret and is not returned by any endpoint here, but a program's required
# header and user agent are written with a <username> placeholder, so a run
# cannot send them without it.
PAT_ENV = "ARSENAL_INTIGRITI_PAT"
USERNAME_ENV = "ARSENAL_INTIGRITI_USERNAME"
PAT_HEADER = "X-Intigriti-Token"
USERNAME_HEADER = "X-Intigriti-Username"

CACHE_SECONDS_ENV = "ARSENAL_INTIGRITI_CACHE_SECONDS"
DEFAULT_CACHE_SECONDS = 300
MAX_CACHE_ENTRIES = 128
TIMEOUT_SECONDS = 15
PAGE_SIZE = 500

# Tried in this order. "bearer" is what the Authentication page and the OpenAPI
# document both name; the two basic shapes are what the Configuration page
# describes, once with the PAT in both fields and once with an empty password,
# because the page does not say which. The first scheme that answers is kept.
AUTH_SCHEMES = ("bearer", "basic_pair", "basic_token")

OTHER_DETAIL_PREFIX = "other:"

# Domain types a hostname scan can match, keyed by the type name the API sends
# in `type.value`. Intigriti sends the name beside the id, so the name is what
# is read: an id table would be a guess about a numbering the docs never list.
# Every entry in a program's domain list is in scope; the question here is only
# whether this app can match a target against it. A type that is not in this
# table is counted as unmatchable rather than assumed to be a host.
HOST_DOMAIN_TYPES = {
    "wildcard": "wildcard",
    "url": "exact",
    "domain": "exact",
    "hostname": "exact",
    "host": "exact",
    "api": "exact",
    "ip-address": "cidr",
    "ip address": "cidr",
    "ipaddress": "cidr",
    "ip": "cidr",
    "cidr": "cidr",
    "network": "cidr",
    "ip-range": "cidr",
    "ip range": "cidr",
    # The live API sends the type name "IpRange" (and "Url", "iOS"), while the
    # published table writes them with spaces. The name is what is matched, so
    # the spellings it is seen with are all here; an IP range read as unmatchable
    # is a refusal of a target that is in scope.
    "iprange": "cidr",
}


class IntigritiError(Exception):
    """A lookup that did not produce a usable answer. Never carries the PAT."""


class IntigritiCredentialsRejected(IntigritiError):
    """Intigriti refused the PAT under every documented authentication scheme."""


class IntigritiForbidden(IntigritiError):
    """The PAT was understood but does not grant this resource, or was throttled.

    A 403 is an answer about access, not about a program existing. It is kept
    apart from IntigritiUnavailable on purpose: the platform's own web page answers
    403 "You actually don't have access to this page" for a wrong URL as well, and a
    wrong URL is this client's bug, never a verdict about the program. So a 403 from
    the API is reported as restricted access with the reasons the platform gives,
    and nothing here may translate it into "the program is not available".
    """

    reason = "restricted"

    def __init__(self, message: str, *, reasons: Optional[List[str]] = None):
        super().__init__(message)
        self.reasons = list(reasons or [])


class IntigritiUnavailable(IntigritiError):
    """Intigriti could not be reached, or the program is not visible to this account."""


class IntigritiNotFound(IntigritiUnavailable):
    """Intigriti answered 404 for a resource this account cannot see."""


REJECTED_MESSAGE = (
    "Intigriti rejected the personal access token under every documented "
    "authentication scheme. The docs describe two: a Bearer token, and the PAT "
    "used as the username and password for basic authentication. Check that the "
    "token has not been revoked or expired on the personal access tokens page."
)
# What a 403 can mean and what would unlock it, each with where the fact comes
# from. "platform" is read from Intigriti's own documentation and from what the
# API answered here; "reported" is a fact another agent established by reading the
# program pages, which is not a field this API returns, so the card names it as
# theirs rather than dressing it as ours.
FORBIDDEN_CAUSES = [
    {
        "cause": "the token lacks the permission this endpoint needs",
        "source": "platform",
        "unlock": "a personal access token with the permission this endpoint needs",
    },
    {
        "cause": "the program changed its terms and they have not been accepted again since",
        "source": "platform",
        "unlock": "accept the program's current terms on its page",
    },
    {
        "cause": "the account is not identity-checked, which some programs require before their "
                 "detail is readable",
        "source": "reported by another agent's review of the program pages, 2026-12-22; the "
                  "researcher API carries no field for it",
        "unlock": "complete Intigriti's identity verification on the account",
    },
    {
        "cause": "the request went over the API rate limit of 600 reads per 5 minutes",
        "source": "platform",
        "unlock": "wait for the five-minute window to reset",
    },
]
FORBIDDEN_REASONS = [item["cause"] for item in FORBIDDEN_CAUSES]
FORBIDDEN_MESSAGE = (
    "Intigriti accepted the token and refused this request, which is restricted "
    "access and not a statement that the program does not exist. The platform's "
    "own reasons for a 403 here are: " + "; ".join(FORBIDDEN_REASONS) + "."
)


def company_handle(record: Any) -> Optional[str]:
    """The company handle a program URL starts with, read from the API's own link.

    On app.intigriti.com a program URL is /researcher/programs/<company>/<program>/detail,
    and the first segment is the company handle, which is not always the program
    handle: aswatson/theperfumeshop opens, theperfumeshop/theperfumeshop answers
    Forbidden. So the company handle is taken from the link the API returned and
    never inferred from the program handle.
    """
    link = ""
    if isinstance(record, dict):
        link = str(((record.get("webLinks") or {}).get("detail")) or "")
    else:
        link = str(getattr(record, "web_link", "") or "")
    parts = [part for part in urlsplit(link).path.split("/") if part]
    if len(parts) >= 4 and parts[0] == "researcher" and parts[1] == "programs":
        return parts[2]
    return None


def program_url(record: Any) -> Tuple[Optional[str], Optional[str]]:
    """A program's page URL, and why there is none when there is none.

    The link is the one the API returned. Nothing is composed from the program
    handle: a composed URL can be wrong in a way the platform answers with
    Forbidden, and that answer would then be read as an access verdict.
    """
    if isinstance(record, dict):
        link = str(((record.get("webLinks") or {}).get("detail")) or "").strip()
    else:
        link = str(getattr(record, "web_link", "") or "").strip()
    if not link:
        return None, ("the record carries no web link, so no program URL is shown; a URL "
                      "composed from the program handle can be wrong and the platform "
                      "answers a wrong URL with Forbidden")
    return link, None


def auth_headers(scheme: str, pat: str) -> Dict[str, str]:
    """The Authorization header for one documented scheme."""
    token = (pat or "").strip()
    if scheme == "bearer":
        return {"Authorization": "Bearer %s" % token}
    password = token if scheme == "basic_pair" else ""
    raw = ("%s:%s" % (token, password)).encode("utf-8")
    return {"Authorization": "Basic %s" % base64.b64encode(raw).decode("ascii")}


def _fingerprint(pat: str) -> str:
    """A stable key for a PAT that cannot be read back as the PAT."""
    return hashlib.sha256((pat or "").encode("utf-8")).hexdigest()[:16]


# scheme per token fingerprint, so a process does not renegotiate on every call.
_SCHEMES: Dict[str, str] = {}
_SCHEME_LOCK = threading.Lock()


def remembered_scheme(pat: str) -> Optional[str]:
    with _SCHEME_LOCK:
        return _SCHEMES.get(_fingerprint(pat))


def remember_scheme(pat: str, scheme: str) -> None:
    with _SCHEME_LOCK:
        if len(_SCHEMES) > 32:
            _SCHEMES.clear()
        _SCHEMES[_fingerprint(pat)] = scheme


def forget_scheme(pat: str) -> None:
    with _SCHEME_LOCK:
        _SCHEMES.pop(_fingerprint(pat), None)


@dataclass(frozen=True)
class Domain:
    """One entry in a program's domain list.

    Every entry here is in scope. `tier` is the program's own priority tier and
    is kept for display: it is not an eligibility flag, and nothing gates on it.
    """

    identifier: str
    type_id: Optional[int] = None
    type_name: str = ""
    tier_id: Optional[int] = None
    tier_name: str = ""
    description: str = ""
    domain_id: str = ""

    @property
    def kind(self) -> Optional[str]:
        return HOST_DOMAIN_TYPES.get(self.type_name.strip().lower())


@dataclass(frozen=True)
class TestingRequirements:
    """The four fields under rulesOfEngagement.content.testingRequirements.

    `automated_tooling` is a rate in requests per second, and it is nullable.
    The program pages render a null as "Not applicable", not as a prohibition:
    1Password's program leaves it empty and sets its limit in prose instead. So
    None is recorded as "the field does not state a rate", never as a refusal.
    """

    automated_tooling: Optional[int] = None
    user_agent: Optional[str] = None
    request_header: Optional[str] = None
    intigriti_me: Optional[bool] = None


@dataclass(frozen=True)
class RulesOfEngagement:
    version_id: str = ""
    created_at: Optional[int] = None
    description: str = ""
    requirements: TestingRequirements = field(default_factory=TestingRequirements)
    safe_harbour: Optional[bool] = None
    attachments: Tuple[Dict[str, Any], ...] = ()

    @property
    def created_iso(self) -> Optional[str]:
        return _iso(self.created_at)


@dataclass(frozen=True)
class Program:
    program_id: str
    handle: str = ""
    name: str = ""
    following: Optional[bool] = None
    status: str = ""
    type: str = ""
    confidentiality: str = ""
    min_bounty: Optional[Dict[str, Any]] = None
    max_bounty: Optional[Dict[str, Any]] = None
    web_link: str = ""
    domains: Tuple[Domain, ...] = ()
    domains_version_id: str = ""
    domains_created_at: Optional[int] = None
    rules: Optional[RulesOfEngagement] = None
    # A program's own tier table, when its record carries one: the tier id, its
    # label and the severity bands it covers. The API carries the id and the label
    # on every domain row and nothing about what a finding there is worth, so this
    # is empty on every program seen so far - and read rather than assumed, so a
    # program that does publish one is not shown a bare label.
    tiers: List[Dict[str, Any]] = field(default_factory=list)
    fetched_at: str = ""

    def domain_named(self, name: str) -> Optional[Domain]:
        wanted = (name or "").strip().lower()
        for domain in self.domains:
            if domain.identifier.strip().lower() == wanted:
                return domain
        return None


def _iso(epoch: Optional[int]) -> Optional[str]:
    if not isinstance(epoch, int) or epoch <= 0:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _text(value: Any) -> str:
    return str(value or "").strip()


def _enum(value: Any) -> Tuple[Optional[int], str]:
    """An enumeration view model as (id, value), whichever half is present."""
    if isinstance(value, dict):
        identifier = value.get("id")
        return (
            identifier if isinstance(identifier, int) else None,
            _text(value.get("value")),
        )
    if isinstance(value, str):
        return None, value.strip()
    return None, ""


def _int_or_none(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_requirements(payload: Any) -> TestingRequirements:
    """The testing requirements block, with a null rate kept as None."""
    if not isinstance(payload, dict):
        return TestingRequirements()
    user_agent = payload.get("userAgent")
    request_header = payload.get("requestHeader")
    intigriti_me = payload.get("intigritiMe")
    return TestingRequirements(
        automated_tooling=_int_or_none(payload.get("automatedTooling")),
        user_agent=_text(user_agent) or None,
        request_header=_text(request_header) or None,
        intigriti_me=intigriti_me if isinstance(intigriti_me, bool) else None,
    )


def parse_rules(payload: Any) -> Optional[RulesOfEngagement]:
    """One rules-of-engagement version, however the response wrapped it.

    The single-program resource nests it as {"rulesOfEngagement": {...}} and the
    rules endpoint returns the same object. Both are read, and a program that
    has published no rules gets None rather than an empty posture.
    """
    if not isinstance(payload, dict):
        return None
    block = payload.get("rulesOfEngagement")
    if isinstance(block, dict):
        payload = block
    elif "content" not in payload and "id" not in payload:
        return None
    content = payload.get("content")
    if not isinstance(content, dict):
        content = {}
    attachments = payload.get("attachments")
    return RulesOfEngagement(
        version_id=_text(payload.get("id")),
        created_at=_int_or_none(payload.get("createdAt")),
        description=_text(content.get("description")),
        requirements=parse_requirements(content.get("testingRequirements")),
        safe_harbour=content.get("safeHarbour") if isinstance(content.get("safeHarbour"), bool) else None,
        attachments=tuple(item for item in attachments or [] if isinstance(item, dict)),
    )


def parse_domains(block: Any) -> Tuple[Tuple[Domain, ...], str, Optional[int]]:
    """One domains version: its entries, its version id and when it was made."""
    if not isinstance(block, dict):
        return (), "", None
    entries = block.get("content")
    domains: List[Domain] = []
    for item in entries or []:
        if not isinstance(item, dict):
            continue
        identifier = _text(item.get("endpoint"))
        if not identifier:
            continue
        type_id, type_name = _enum(item.get("type"))
        tier_id, tier_name = _enum(item.get("tier"))
        domains.append(
            Domain(
                identifier=identifier,
                type_id=type_id,
                type_name=type_name,
                tier_id=tier_id,
                tier_name=tier_name,
                description=_text(item.get("description")),
                domain_id=_text(item.get("id")),
            )
        )
    return tuple(domains), _text(block.get("id")), _int_or_none(block.get("createdAt"))


def parse_program(payload: Any, *, fetched_at: Optional[str] = None) -> Program:
    """One program detail record, mapped field by field."""
    if not isinstance(payload, dict):
        raise IntigritiUnavailable("Intigriti returned a program record this build could not read.")
    domains, domains_version, domains_created = parse_domains(payload.get("domains"))
    status_id, status = _enum(payload.get("status"))
    type_id, program_type = _enum(payload.get("type"))
    confidentiality_id, confidentiality = _enum(payload.get("confidentialityLevel"))
    web_links = payload.get("webLinks") if isinstance(payload.get("webLinks"), dict) else {}
    return Program(
        program_id=_text(payload.get("id")),
        handle=_text(payload.get("handle")),
        name=_text(payload.get("name")),
        following=payload.get("following") if isinstance(payload.get("following"), bool) else None,
        status=status or (_text(status_id) if status_id is not None else ""),
        type=program_type or (_text(type_id) if type_id is not None else ""),
        confidentiality=confidentiality
        or (_text(confidentiality_id) if confidentiality_id is not None else ""),
        min_bounty=payload.get("minBounty") if isinstance(payload.get("minBounty"), dict) else None,
        max_bounty=payload.get("maxBounty") if isinstance(payload.get("maxBounty"), dict) else None,
        web_link=_text(web_links.get("detail")),
        domains=domains,
        domains_version_id=domains_version,
        domains_created_at=domains_created,
        rules=parse_rules(payload.get("rulesOfEngagement")),
        tiers=parse_tiers(payload),
        fetched_at=fetched_at or _now_iso(),
    )


def parse_tiers(payload: Any) -> List[Dict[str, Any]]:
    """The tier table a program record publishes, if it publishes one.

    Nothing is invented here: a record with no table gives an empty list, which the
    manifest turns into a sentence on the card rather than a bare tier label.
    """
    if not isinstance(payload, dict):
        return []
    rows: List[Dict[str, Any]] = []
    for holder in (payload, payload.get("domains") if isinstance(payload.get("domains"), dict) else {}):
        if not isinstance(holder, dict):
            continue
        for key in ("tiers", "tierDefinitions", "severityTables"):
            table = holder.get(key)
            if not isinstance(table, list):
                continue
            for item in table:
                if not isinstance(item, dict):
                    continue
                label = _text(item.get("value") or item.get("name") or item.get("label"))
                if not label:
                    continue
                bands = item.get("severities") or item.get("bands") or item.get("severity")
                kept = []
                if isinstance(bands, list):
                    for band in bands:
                        if isinstance(band, dict):
                            kept.append(band)
                rows.append({"id": item.get("id") if isinstance(item.get("id"), int) else None,
                             "value": label, "severities": kept})
    return rows


def parse_programs(payload: Any) -> List[Dict[str, Any]]:
    """The program overview page, mapped defensively.

    Only the fields the response carried are passed on, and the raw key names
    come back with the list so a mapping that turns out wrong can be corrected
    from the response instead of from a guess.
    """
    if not isinstance(payload, dict):
        return []
    records = payload.get("records")
    if not isinstance(records, list):
        return []
    programs: List[Dict[str, Any]] = []
    for item in records:
        if not isinstance(item, dict):
            continue
        status_id, status = _enum(item.get("status"))
        type_id, program_type = _enum(item.get("type"))
        confidentiality_id, confidentiality = _enum(item.get("confidentialityLevel"))
        web_links = item.get("webLinks") if isinstance(item.get("webLinks"), dict) else {}
        programs.append(
            {
                "id": _text(item.get("id")),
                "handle": _text(item.get("handle")),
                "name": _text(item.get("name")),
                "following": item.get("following") if isinstance(item.get("following"), bool) else None,
                "status": status or None,
                "status_id": status_id,
                "type": program_type or None,
                "type_id": type_id,
                "confidentiality": confidentiality or None,
                "confidentiality_id": confidentiality_id,
                "min_bounty": item.get("minBounty") if isinstance(item.get("minBounty"), dict) else None,
                "max_bounty": item.get("maxBounty") if isinstance(item.get("maxBounty"), dict) else None,
                "web_link": _text(web_links.get("detail")) or None,
            }
        )
    return programs


def parse_activities(payload: Any) -> List[Dict[str, Any]]:
    """Scope and rules-of-engagement changes, as version pairs to re-fetch."""
    if not isinstance(payload, dict):
        return []
    records = payload.get("records")
    if not isinstance(records, list):
        return []
    activities: List[Dict[str, Any]] = []
    for item in records:
        if not isinstance(item, dict):
            continue
        kind_id, kind = _enum(item.get("type"))
        activity = item.get("activity") if isinstance(item.get("activity"), dict) else {}
        activities.append(
            {
                "program_id": _text(item.get("programId")),
                "type": kind or None,
                "type_id": kind_id,
                "from_version_id": _text(activity.get("fromVersionId")) or None,
                "to_version_id": _text(activity.get("toVersionId")) or None,
                "created_at": _int_or_none(item.get("createdAt")),
                "created_iso": _iso(_int_or_none(item.get("createdAt"))),
                "following": item.get("following") if isinstance(item.get("following"), bool) else None,
            }
        )
    return activities


def empty_counts() -> Dict[str, Any]:
    """The same three buckets the HackerOne parse produces, so one reader serves both."""
    return {"matchable": 0, "matchable_types": {}, "unmatchable": {}, "excluded": 0, "total": 0}


OUT_OF_SCOPE_TIER = "out of scope"


def _normalise_word(value: Any) -> str:
    """A tier or type name lowercased with its spaces collapsed, for comparing."""
    return " ".join(str(value or "").split()).strip().lower()


def _host_of(value: str) -> str:
    text = (value or "").strip()
    if "://" in text:
        return normalise_host(urlsplit(text).hostname or "")
    return normalise_host(text.split("/")[0])


def assets_of(program: Program) -> Tuple[List[Asset], List[Asset], Dict[str, Dict[str, Any]], Dict[str, int], Dict[str, Any]]:
    """A program's domains, split three ways: matchable, excluded, unmatchable.

    Intigriti marks an entry's tier, and one of those tiers is Out Of Scope: the
    live record carries such entries, so a domain in the list is not automatically
    in scope. Those entries are returned separately and never enter the matchable
    set, because a target matching one has to be refused, not authorised. The
    remaining split is whether this app can match a target against the entry at
    all; the ones it cannot are counted by type so a refusal can say how much of
    the program's scope it did not consider.
    """
    assets: List[Asset] = []
    excluded: List[Asset] = []
    details: Dict[str, Dict[str, Any]] = {}
    other: Dict[str, int] = {}
    counts = empty_counts()
    for domain in program.domains:
        counts["total"] += 1
        if _normalise_word(domain.tier_name) == OUT_OF_SCOPE_TIER:
            # The program itself says this entry is out of scope. It is listed on
            # the card as excluded and it authorises nothing.
            counts["excluded"] += 1
            host = _host_of(domain.identifier)
            if host:
                excluded.append(Asset("exact", host))
                details[host] = {
                    "identifier": domain.identifier,
                    "type": domain.type_name,
                    "tier": domain.tier_name or None,
                    "description": domain.description or None,
                    "matchable": False,
                    "in_scope": False,
                }
            continue
        kind = domain.kind
        if kind is None:
            key = (domain.type_name or "untyped").strip().lower()
            other[key] = other.get(key, 0) + 1
            counts["unmatchable"][key] = counts["unmatchable"].get(key, 0) + 1
            details[OTHER_DETAIL_PREFIX + domain.identifier.strip().lower()] = {
                "identifier": domain.identifier,
                "type": domain.type_name,
                "tier": domain.tier_name or None,
                "description": domain.description or None,
                "matchable": False,
                "in_scope": True,
            }
            continue
        try:
            if kind == "wildcard":
                asset = Asset("wildcard", normalise_host(domain.identifier.lstrip("*.")))
            elif kind == "cidr":
                asset = (
                    Asset("cidr", domain.identifier)
                    if "/" in domain.identifier
                    else Asset("exact", domain.identifier.strip())
                )
            else:
                host = _host_of(domain.identifier)
                if not host:
                    continue
                asset = Asset("exact", host)
        except Exception:  # noqa: BLE001 - an entry we cannot parse is not a permission
            continue
        counts["matchable"] += 1
        key = (domain.type_name or "untyped").strip().lower()
        counts["matchable_types"][key] = counts["matchable_types"].get(key, 0) + 1
        if all(existing.label != asset.label for existing in assets):
            assets.append(asset)
        details[asset.label] = {
            "identifier": domain.identifier,
            "type": domain.type_name,
            "tier": domain.tier_name or None,
            "description": domain.description or None,
            "matchable": True,
            "in_scope": True,
        }
    return assets, excluded, details, other, counts


@dataclass
class ProgramScope:
    """A program's scope in the shape the rest of the app already reads.

    The attribute names match engine.hackerone_api.ProgramScope on purpose: the
    authorisation path, the program card and the refusal sentences were written
    against that object, and a second source should not need a second path
    through them. What is new is the rules of engagement, which HackerOne does
    not publish as fields.
    """

    program: str
    assets: List[Asset] = field(default_factory=list)
    out_of_scope: List[Asset] = field(default_factory=list)
    fetched_at: str = ""
    details: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    policy: Optional[str] = None
    instructions: List[str] = field(default_factory=list)
    other_assets: Dict[str, int] = field(default_factory=dict)
    counts: Dict[str, Any] = field(default_factory=empty_counts)
    program_id: str = ""
    program_name: str = ""
    web_link: str = ""
    rules: Optional[RulesOfEngagement] = None
    rate_per_second: Optional[int] = None
    user_agent: Optional[str] = None
    request_header: Optional[str] = None
    safe_harbour: Optional[bool] = None
    intigriti_me: Optional[bool] = None
    domains_version_id: str = ""
    rules_version_id: str = ""
    source: str = "intigriti"
    # The profile built from this program's rules of engagement, when the caller
    # that fetched the record also built one. The gate reads it so a structured
    # rule - a zero rate, a required header - decides, instead of the prose.
    profile: Optional[Dict[str, Any]] = None
    # The record this scope was built from, so the profile can be built without
    # a second lookup. Never serialised: it is the same data the scope carries.
    record: Optional[Program] = None

    def detail_for(self, label: str) -> Dict[str, Any]:
        return dict(self.details.get(label) or {})

    def as_summary(self) -> Dict[str, Any]:
        return {
            "program": self.program,
            "source": self.source,
            "asset_count": len(self.assets),
            "out_of_scope_count": len(self.out_of_scope),
            "other_asset_count": sum(self.other_assets.values()),
            "fetched_at": self.fetched_at,
            "rate_per_second": self.rate_per_second,
            "safe_harbour": self.safe_harbour,
        }


def scope_from(program: Program) -> ProgramScope:
    """A parsed program as the scope object the app reads."""
    assets, excluded, details, other, counts = assets_of(program)
    rules = program.rules
    requirements = rules.requirements if rules else TestingRequirements()
    return ProgramScope(
        program=program.handle or program.program_id,
        assets=assets,
        out_of_scope=excluded,
        fetched_at=program.fetched_at,
        details=details,
        policy=rules.description if rules and rules.description else None,
        instructions=[domain.description for domain in program.domains if domain.description],
        other_assets=other,
        counts=counts,
        program_id=program.program_id,
        program_name=program.name,
        web_link=program.web_link,
        rules=rules,
        rate_per_second=requirements.automated_tooling,
        user_agent=requirements.user_agent,
        request_header=requirements.request_header,
        safe_harbour=rules.safe_harbour if rules else None,
        intigriti_me=requirements.intigriti_me,
        domains_version_id=program.domains_version_id,
        rules_version_id=rules.version_id if rules else "",
    )


class ScopeCache:
    """A tiny TTL cache, keyed by token fingerprint and program."""

    def __init__(
        self,
        seconds: Optional[int] = None,
        max_entries: int = MAX_CACHE_ENTRIES,
        clock: Optional[Callable[[], float]] = None,
    ):
        self.seconds = cache_seconds() if seconds is None else seconds
        self.max_entries = max_entries
        self._clock = clock or time.monotonic
        self._entries: Dict[str, Tuple[float, ProgramScope]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[ProgramScope]:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            stored_at, scope = entry
            if self._clock() - stored_at > self.seconds:
                self._entries.pop(key, None)
                return None
            return scope

    def set(self, key: str, scope: ProgramScope) -> None:
        with self._lock:
            if len(self._entries) >= self.max_entries:
                self._entries.clear()
            self._entries[key] = (self._clock(), scope)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def cache_seconds() -> int:
    raw = os.environ.get(CACHE_SECONDS_ENV, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_CACHE_SECONDS
    return value if value >= 0 else DEFAULT_CACHE_SECONDS


CACHE = ScopeCache()


def _requests_module():
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        raise IntigritiUnavailable("The HTTP client is not available on the server.")
    return requests


def _json(response) -> Any:
    status = getattr(response, "status_code", 0)
    if status == 401:
        raise IntigritiCredentialsRejected(REJECTED_MESSAGE)
    if status == 403:
        raise IntigritiForbidden(FORBIDDEN_MESSAGE)
    if status == 404:
        raise IntigritiNotFound("Intigriti has no such resource for this account.")
    if status == 429:
        raise IntigritiUnavailable(
            "Intigriti is rate limiting these requests; the token was not judged."
        )
    if status >= 400:
        raise IntigritiUnavailable("Intigriti answered %d for this request." % status)
    try:
        return response.json()
    except Exception:  # noqa: BLE001 - a body we cannot read has no record to give
        raise IntigritiUnavailable("Intigriti returned a body that is not JSON.")


def _get(path: str, pat: str, params: Optional[Dict[str, Any]] = None, timeout: int = TIMEOUT_SECONDS) -> Any:
    """One GET, authenticating with the scheme this token last answered to.

    A 401 means the scheme was not the one this API wants, so the next
    documented scheme is tried. Any other status is the API's answer and is
    reported as it came.
    """
    requests = _requests_module()
    token = (pat or "").strip()
    if not token:
        raise IntigritiCredentialsRejected(
            "No Intigriti personal access token was supplied, so nothing was requested."
        )
    known = remembered_scheme(token)
    order = list(AUTH_SCHEMES)
    if known in order:
        order.remove(known)
        order.insert(0, known)
    rejected = 0
    for scheme in order:
        headers = {"Accept": "application/json"}
        headers.update(auth_headers(scheme, token))
        try:
            response = requests.get(
                API_ROOT + path, params=params or {}, headers=headers, timeout=timeout
            )
        except Exception:  # noqa: BLE001 - the message must carry no request detail
            raise IntigritiUnavailable("Intigriti could not be reached.")
        if getattr(response, "status_code", 0) == 401:
            rejected += 1
            continue
        if scheme != known:
            remember_scheme(token, scheme)
        return _json(response)
    raise IntigritiCredentialsRejected(REJECTED_MESSAGE)


def fetch_programs(pat: str, *, limit: int = PAGE_SIZE, offset: int = 0, following: Optional[bool] = None) -> Dict[str, Any]:
    """The programs this account can see."""
    params: Dict[str, Any] = {"limit": max(0, min(int(limit), PAGE_SIZE)), "offset": max(0, int(offset))}
    if following is not None:
        params["following"] = "true" if following else "false"
    payload = _get(PROGRAMS_PATH, pat, params)
    programs = parse_programs(payload)
    return {
        "programs": programs,
        "count": len(programs),
        "max_count": _int_or_none((payload or {}).get("maxCount")),
        "source": "intigriti_researcher_api",
        "api_version": API_VERSION,
        "fetched_at": _now_iso(),
    }


def fetch_program(program_id: str, pat: str, *, timeout: int = TIMEOUT_SECONDS) -> Program:
    """One program: its domains, its rules of engagement, its links."""
    identifier = (program_id or "").strip()
    if not identifier:
        raise IntigritiUnavailable("No program id was supplied.")
    payload = _get(PROGRAM_PATH % identifier, pat, None, timeout)
    return parse_program(payload)


def fetch_program_scope(program_id: str, pat: str) -> ProgramScope:
    """One program's scope, cached briefly per token and program.

    A burst of scans against one program makes one lookup rather than one per
    request, and the cache key is a hash of the token so the token itself is not
    held as a key. The record the scope was built from travels on the scope, so
    a caller that needs both (the gate wants the profile built from the record,
    the authorisation wants the scope) still pays one lookup.
    """
    key = "%s|%s" % (_fingerprint(pat), (program_id or "").strip().lower())
    cached = CACHE.get(key)
    if cached is not None:
        return cached
    record = fetch_program(program_id, pat)
    scope = scope_from(record)
    scope.record = record
    CACHE.set(key, scope)
    return scope


def fetch_program_bundle(program_id: str, pat: str) -> Tuple[Program, ProgramScope]:
    """The record and the scope a single lookup produced."""
    scope = fetch_program_scope(program_id, pat)
    record = getattr(scope, "record", None)
    if record is None:  # pragma: no cover - only a scope built by hand
        record = fetch_program(program_id, pat)
    return record, scope


def fetch_domains(program_id: str, version_id: str, pat: str) -> ProgramScope:
    """One domains version on its own, for following an activity feed."""
    payload = _get(DOMAINS_PATH % ((program_id or "").strip(), (version_id or "").strip()), pat)
    domains, version, created = parse_domains((payload or {}).get("domains") if isinstance(payload, dict) else None)
    program = Program(
        program_id=(program_id or "").strip(),
        domains=domains,
        domains_version_id=version,
        domains_created_at=created,
        fetched_at=_now_iso(),
    )
    return scope_from(program)


def fetch_rules(program_id: str, version_id: str, pat: str) -> Optional[RulesOfEngagement]:
    """One rules-of-engagement version on its own."""
    payload = _get(RULES_PATH % ((program_id or "").strip(), (version_id or "").strip()), pat)
    return parse_rules(payload)


def fetch_activities(
    pat: str,
    *,
    created_since: Optional[int] = None,
    following: Optional[bool] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    """Scope and rules changes, newest first, with the version ids to re-fetch."""
    params: Dict[str, Any] = {"limit": max(0, min(int(limit), PAGE_SIZE)), "offset": max(0, int(offset))}
    if created_since is not None:
        params["createdSince"] = int(created_since)
    if following is not None:
        params["following"] = "true" if following else "false"
    payload = _get(ACTIVITIES_PATH, pat, params)
    activities = parse_activities(payload)
    return {
        "activities": activities,
        "count": len(activities),
        "max_count": _int_or_none((payload or {}).get("maxCount")),
        "source": "intigriti_researcher_api",
        "fetched_at": _now_iso(),
    }


def check_token(pat: str) -> Dict[str, Any]:
    """Whether this token is real, answered by the cheapest endpoint there is.

    The researcher API has no identity endpoint, so the check is the programs
    list with a limit of one: a 200 means the token authenticated, and a 401
    under every scheme means it did not. Nothing about the account is returned,
    because the API does not return it.
    """
    result = fetch_programs(pat, limit=1)
    return {
        "ok": True,
        "source": "intigriti_researcher_api",
        "scheme": remembered_scheme((pat or "").strip()),
        "program_count": result.get("count"),
        "max_count": result.get("max_count"),
    }

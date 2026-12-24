# -*- coding: utf-8 -*-
"""Pull a program's structured scope from the HackerOne API, with a short cache.

Used when the caller supplies HackerOne API credentials with the request. The
credentials travel in request headers, are used once for that lookup, are never
written anywhere, and are never included in a response, a log line or the run
record. Nothing in this module logs.

HackerOne's API only returns the structured scope of programs the account is a
member of, so an account that is not in a program gets the same answer as a
program that does not exist. That limit is real and the docs say so.

Cache: one entry per (account, program) for a short window, so a burst of scans
against one program makes one lookup rather than one per request.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import contract
from .scope import Asset, normalise_host

API_ROOT = "https://api.hackerone.com/v1"
SCOPES_PATH = "/hackers/programs/%s/structured_scopes"
CACHE_SECONDS_ENV = "ARSENAL_HACKERONE_CACHE_SECONDS"
DEFAULT_CACHE_SECONDS = 300
MAX_CACHE_ENTRIES = 128
MAX_PAGES = 3
# The programs list is the one call that is a list of everything the account can
# work on, so its cap is the one a person would notice: three pages of a hundred
# is three hundred programs, and an account with more saw a list that stopped
# without saying so. Scopes keep MAX_PAGES.
MAX_PROGRAM_PAGES = 10
PAGE_SIZE = 100
TIMEOUT_SECONDS = 15

USERNAME_HEADER = "X-HackerOne-Username"
TOKEN_HEADER = "X-HackerOne-Token"
# A deployment can hold the pair itself, so a scan sent without the headers
# runs in verified mode instead of attested. The headers win when both are
# sent: a caller who names their own credentials is never overridden.
USERNAME_ENV = "HACKERONE_API_USERNAME"
TOKEN_ENV = "HACKERONE_API_TOKEN"

# HackerOne asset types that name a host this app can check a target against.
# Details for an entry a hostname scan cannot check are kept under this prefix,
# keyed apart from the host labels, so a target that names one of them can be
# answered with "in scope as that asset" rather than "not in scope".
OTHER_DETAIL_PREFIX = "other:"

HOST_ASSET_TYPES = {
    "URL": "exact",
    "DOMAIN": "exact",
    "WILDCARD": "wildcard",
    "IP_ADDRESS": "cidr",
    # HackerOne lists ranges as `cidr` and single addresses as `ip_address`.
    # Both are matchable, and leaving `cidr` out put the same entry on both sides
    # of one refusal sentence.
    "CIDR": "cidr",
}


class HackerOneError(Exception):
    """A lookup that did not produce a usable scope. Never carries credentials."""


class HackerOneCredentialsRejected(HackerOneError):
    """HackerOne refused the credentials."""


class HackerOneUnavailable(HackerOneError):
    """HackerOne could not be reached, or the program is not visible to us."""


class HackerOneNotFound(HackerOneUnavailable):
    """HackerOne answered 404 for a resource this account cannot see."""


# HackerOne documents a 401 as "no valid credentials", and includes a detail
# sentence only when the cause is safe to disclose: no credentials were sent,
# the request did not reach the API host, a customer-API token or SCIM
# credentials were used, or the account is not active. An unknown username or a
# wrong token comes back as a bare 401 with no detail. A 403 means the token was
# understood but does not grant this action, which is not the same complaint,
# and a 429 means the credentials were never judged at all. Reporting all three
# as one sentence hides the answer HackerOne took the trouble to send.
REJECTED_BASE = "HackerOne rejected the API credentials."
REJECTED_NO_REASON = (
    "HackerOne did not say why; a researcher token authenticates with your "
    "HackerOne username and the token value, an organization token with the "
    "identifier from Organization Settings, API Tokens, and the token must not "
    "be revoked."
)
FORBIDDEN_BASE = "HackerOne accepted the token but does not allow this action."
RATE_LIMITED_BASE = (
    "HackerOne is rate limiting these requests; the credentials were not judged."
)


def _error_detail(response) -> str:
    """HackerOne's own sentence for a refusal, when it chose to disclose one.

    HackerOne writes this field for the caller and it never carries the
    credential. A body we cannot read, or one without the field, yields an
    empty string rather than a guess.
    """
    try:
        payload = response.json()
    except Exception:  # noqa: BLE001 - a body we cannot read has no detail to give
        return ""
    if not isinstance(payload, dict):
        return ""
    errors = payload.get("errors")
    if not isinstance(errors, list) or not errors:
        return ""
    first = errors[0]
    if not isinstance(first, dict):
        return ""
    return str(first.get("detail") or "").strip()


def _with_detail(base: str, detail: str, fallback: str = "") -> str:
    extra = detail or fallback
    if not extra:
        return base
    if not extra.endswith("."):
        extra += "."
    return "%s %s" % (base, extra)


def _refusal(response, status: int) -> HackerOneError:
    """The exception for a 401, 403 or 429, with HackerOne's reason when given."""
    detail = _error_detail(response)
    if status == 403:
        return HackerOneCredentialsRejected(_with_detail(FORBIDDEN_BASE, detail))
    if status == 429:
        return HackerOneUnavailable(_with_detail(RATE_LIMITED_BASE, detail))
    return HackerOneCredentialsRejected(
        _with_detail(REJECTED_BASE, detail, REJECTED_NO_REASON)
    )


@dataclass(frozen=True)
class ProgramScope:
    program: str
    assets: List[Asset] = field(default_factory=list)
    out_of_scope: List[Asset] = field(default_factory=list)
    fetched_at: str = ""
    # asset label -> the fields HackerOne sent for it, so a result can say which
    # asset it matched and whether that asset pays a bounty or accepts reports.
    details: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    policy: Optional[str] = None
    instructions: List[str] = field(default_factory=list)
    # In-scope assets HackerOne lists that a hostname scan has no way to match,
    # counted by asset_type. Counted rather than dropped in silence, so a
    # refusal can say how much of the program's scope it could not consider.
    other_assets: Dict[str, int] = field(default_factory=dict)
    # matchable + unmatchable + excluded, over the entries HackerOne returned.
    # The same numbers the program card shows, from the same parse.
    counts: Dict[str, Any] = field(default_factory=dict)

    def detail_for(self, label: str) -> Dict[str, Any]:
        return dict(self.details.get(label) or {})

    def as_summary(self) -> Dict[str, Any]:
        return {
            "program": self.program,
            "asset_count": len(self.assets),
            "out_of_scope_count": len(self.out_of_scope),
            "other_asset_count": sum(self.other_assets.values()),
            "fetched_at": self.fetched_at,
        }


PROGRAMS_PATH = "/hackers/programs"
SCOPE_EXCLUSIONS_SUFFIX = "/scope_exclusions"

# Program attributes HackerOne documents for a hacker token. Only the ones the
# response actually carries are passed on: the panel never renders a field the
# API did not send.
PROGRAM_FIELDS = (
    "handle",
    "name",
    "state",
    "submission_state",
    "offers_bounties",
    "open_scope",
    "currency",
    "public_mode",
    "triage_active",
    "started_accepting_at",
    "bookmarked",
    "allows_bounty_splitting",
    "fast_payments",
    "gold_standard_safe_harbor",
    "gateway",
    "number_of_reports_for_user",
    "number_of_valid_reports_for_user",
    "bounty_earned_for_user",
    "last_invitation_accepted_at_for_user",
)

ASSET_FIELDS = (
    "asset_identifier",
    "asset_type",
    "eligible_for_bounty",
    "eligible_for_submission",
    "max_severity",
    "instruction",
    "confidentiality_requirement",
    "integrity_requirement",
    "availability_requirement",
    "reference",
)

# The cap on a program's policy text, and why it is this number.
#
# It was 20,000 with no reason recorded, and that was wrong in a way the gate could not
# see: on 24 Dec 2026, 30 of the 592 programs the account can see published a policy
# longer than that - 24 open, 6 paused - including files (77,215 characters), cloudflare
# (47,279), zebra_vdp (43,868) and slack (36,827), so a prohibition after character
# 20,000 read as "cannot tell" instead of "forbidden".
#
# The ceiling is not the API's - HackerOne documents no limit on the policy string - it
# is what this deployment can carry: the longest text seen is 77,215 characters, and the
# document store that keeps a run's history refuses a whole document over 4 MiB
# (engine/history.py MAX_BYTES). 128 KiB clears the longest policy seen by 1.7x and keeps
# a single program's text far below the size at which it could crowd a stored document.
#
# The cap stays a cap: a text over it is still cut and still reported as cut
# (`policy_truncated`), and the submission reading treats a cut policy as silence rather
# than as a complete one, so raising this number widens what is read without ever making
# a partial read look whole.
POLICY_LIMIT = 131072


def _present(source: Dict[str, Any], fields) -> Dict[str, Any]:
    """The subset of fields the response actually carried, and nothing else."""
    out: Dict[str, Any] = {}
    for field in fields:
        if field in source and source[field] is not None:
            out[field] = source[field]
    return out


def _attributes(item: Any) -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    attributes = item.get("attributes")
    return attributes if isinstance(attributes, dict) else {}


def _resource_attributes(payload: Any) -> Dict[str, Any]:
    """The attributes of one JSON:API resource, however HackerOne wrapped it.

    The documented shape for a single program is {"data": {"attributes": ...}}.
    Production also answers with the bare resource: attributes, id,
    relationships and type at the top level and no "data" key at all, which the
    panel reported as "carried no program record this page could read" while
    naming exactly those keys. Both mean the same record, so both are read.
    """
    if not isinstance(payload, dict):
        return {}
    attributes = _attributes(payload.get("data"))
    if attributes:
        return attributes
    return _attributes(payload)


class ScopeCache:
    """A tiny TTL cache, keyed by account and program."""

    def __init__(
        self,
        seconds: Optional[int] = None,
        max_entries: int = MAX_CACHE_ENTRIES,
        clock: Optional[Callable[[], float]] = None,
    ):
        self.seconds = cache_seconds() if seconds is None else seconds
        self.max_entries = max_entries
        # Injected so a test can move time instead of racing it: a zero-second
        # TTL is a coin flip on a platform whose clock ticks coarsely.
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

# Raw program attributes from the list call, per account and handle. The list
# already carries name, state and policy; when the single-program resource does
# not answer, that is where the panel's program record comes from.
_LIST_ATTRIBUTES: Dict[str, Dict[str, Any]] = {}
_LIST_LOCK = threading.Lock()

# How many programs' raw attributes this process keeps. It has to hold a whole list:
# the list is written first and read immediately after, to badge every row from the
# policy it already carried. It used to clear the whole dict once it passed 512
# entries, which on a 592-program account dropped the first 513 and left a list load
# with 79 badgeable rows - the cap evicted the answer before the reader arrived.
LIST_ATTRIBUTES_LIMIT = 2048


def _remember_program_attributes(username: str, handle: str, attributes: Dict[str, Any]) -> None:
    with _LIST_LOCK:
        key = "%s|%s" % (username.strip().lower(), handle.lower())
        if key not in _LIST_ATTRIBUTES and len(_LIST_ATTRIBUTES) >= LIST_ATTRIBUTES_LIMIT:
            # Oldest first: dicts keep insertion order, so this drops what was read
            # longest ago rather than everything at once.
            for stale in list(_LIST_ATTRIBUTES.keys())[:len(_LIST_ATTRIBUTES) - LIST_ATTRIBUTES_LIMIT + 1]:
                _LIST_ATTRIBUTES.pop(stale, None)
        _LIST_ATTRIBUTES[key] = dict(attributes)


def program_attributes_from_list(username: str, handle: str) -> Dict[str, Any]:
    with _LIST_LOCK:
        return dict(_LIST_ATTRIBUTES.get("%s|%s" % (username.strip().lower(), handle.lower())) or {})


def list_policy_read(username: str, handle: str) -> Optional[Dict[str, Any]]:
    """What the list response already returned for one program, as a policy read.

    The list carries every program's policy, so the automation badge can be earned
    without a second request to HackerOne. This returns the text that arrived, whether
    it had to be cut at the same limit the detail path cuts it at, and the same brief
    the detail path builds - so a verdict cannot differ by route.

    None when the list carried no policy for this program. That is not a policy that
    is silent; it is a program whose policy has not been read, and the badge for it
    stays `not read yet`.
    """
    attributes = program_attributes_from_list(username, handle)
    policy = attributes.get("policy")
    if not isinstance(policy, str) or not policy.strip():
        return None
    truncated = len(policy) > POLICY_LIMIT
    text = policy[:POLICY_LIMIT]
    return {
        "handle": handle,
        "policy": text,
        "policy_truncated": truncated,
        "brief": _brief(text, [], read_ok=True, truncated=truncated, handle=handle),
    }


def credentials_present(username: Optional[str], token: Optional[str]) -> bool:
    return bool((username or "").strip() and (token or "").strip())


def parse_assets(payload: Dict[str, Any]) -> Tuple[List[Asset], List[Asset]]:
    """Split a structured_scopes page into in-scope and out-of-scope assets."""
    in_scope, out_of_scope, _details = parse_assets_detailed(payload)
    return in_scope, out_of_scope


def empty_counts() -> Dict[str, Any]:
    """The three buckets every reader of a program's assets must share.

    An entry lands in exactly one of them: excluded (HackerOne lists it but does
    not accept submissions for it), matchable (a host, wildcard or IP range a
    hostname scan can check) or unmatchable (any other type). Every entry with
    an identifier counts towards total, so the three sum to it and no asset type
    can appear in more than one bucket.
    """
    return {
        "matchable": 0,
        "matchable_types": {},
        "unmatchable": {},
        "excluded": 0,
        "total": 0,
    }


def merge_counts(target: Dict[str, Any], page: Dict[str, Any]) -> Dict[str, Any]:
    """Add one page's counts into a running total, in place."""
    for name in ("matchable", "excluded", "total"):
        target[name] = target.get(name, 0) + page.get(name, 0)
    for bucket in ("matchable_types", "unmatchable"):
        running = target.setdefault(bucket, {})
        for asset_type, count in (page.get(bucket) or {}).items():
            running[asset_type] = running.get(asset_type, 0) + count
    return target


def unmatchable_asset_for(scope: Any, target: str) -> Dict[str, Any]:
    """The program's own entry for a target whose type a hostname scan cannot check.

    Returns {} when the program lists nothing for this target, which is the
    genuine "not in scope" case. A store id is written both as the package name
    and, for Apple, with an "id" prefix, so both spellings are tried.
    """
    details = getattr(scope, "details", None) or {}
    wanted = str(target or "").strip().lower()
    if not wanted:
        return {}
    spellings = [wanted]
    if wanted.startswith("id") and wanted[2:].isdigit():
        spellings.append(wanted[2:])
    elif wanted.isdigit():
        spellings.append("id" + wanted)
    for spelling in spellings:
        detail = details.get(OTHER_DETAIL_PREFIX + spelling)
        if detail:
            return dict(detail)
    return {}


def asset_count(count: int) -> str:
    """"1 asset", "21 assets": a count a sentence can carry."""
    return "%d asset" % count if count == 1 else "%d assets" % count


def _named_types(mapping: Dict[str, int]) -> str:
    return ", ".join(
        "%d %s" % (count, asset_type) for asset_type, count in sorted(mapping.items())
    )


def describe_counts(counts: Dict[str, Any]) -> str:
    """A program's assets as one readable breakdown, bucket by bucket.

    Every entry lands in exactly one bucket, so the numbers add up to the total
    the program card shows and no asset type is named on more than one side.
    """
    counts = counts or {}
    unmatchable = dict(counts.get("unmatchable") or {})
    matchable = int(counts.get("matchable") or 0)
    excluded = int(counts.get("excluded") or 0)
    buckets = []
    if matchable:
        types_named = _named_types(counts.get("matchable_types") or {})
        buckets.append(
            "%d a hostname scan can match%s"
            % (matchable, " (" + types_named + ")" if types_named else "")
        )
    if unmatchable:
        buckets.append(
            "%d of types it cannot match (%s)"
            % (sum(unmatchable.values()), _named_types(unmatchable))
        )
    if excluded:
        buckets.append("%d listed out of scope for submission" % excluded)
    if not buckets:
        return "none"
    if len(buckets) == 1:
        return buckets[0]
    return ", ".join(buckets[:-1]) + " and " + buckets[-1]


def counts_arithmetic(counts: Dict[str, Any]) -> str:
    """"5 + 11 + 5 = 21": the buckets and the total they sum to."""
    counts = counts or {}
    terms = [
        int(counts.get("matchable") or 0),
        sum((counts.get("unmatchable") or {}).values()),
        int(counts.get("excluded") or 0),
    ]
    total = counts.get("total")
    if total is None:
        total = sum(terms)
    shown = [n for n in terms if n]
    if len(shown) < 2:
        # Nothing to add up: the sentence says the total without an equation.
        return ""
    return "%s = %d" % (" + ".join(str(n) for n in shown), total)


def parse_assets_counted(
    payload: Dict[str, Any]
) -> Tuple[List[Asset], List[Asset], Dict[str, Dict[str, Any]], Dict[str, int], Dict[str, Any]]:
    """The assets, their fields, and the counts of every entry HackerOne returned.

    HackerOne lists assets a hostname scan has no way to match: app store ids,
    source repositories, hardware. They are counted by type instead of being
    dropped in silence, so a refusal can say how much of the program's scope it
    could not consider rather than implying the program has fewer assets.

    The counts are over entries, not over the deduplicated matchable list, so
    that matchable + unmatchable + excluded is exactly the number of assets the
    program card shows.
    """
    in_scope: List[Asset] = []
    out_of_scope: List[Asset] = []
    details: Dict[str, Dict[str, Any]] = {}
    other: Dict[str, int] = {}
    counts = empty_counts()
    for item in payload.get("data", []) or []:
        attributes = item.get("attributes", {}) or {}
        raw_type = str(attributes.get("asset_type") or "").upper()
        identifier = str(attributes.get("asset_identifier") or "").strip()
        if not identifier:
            continue
        counts["total"] += 1
        if attributes.get("eligible_for_submission") is False:
            # Listed, but not open to submissions: neither matchable nor one of
            # the types a hostname scan cannot reach.
            counts["excluded"] += 1
            if raw_type not in HOST_ASSET_TYPES:
                continue
        if raw_type not in HOST_ASSET_TYPES:
            if attributes.get("eligible_for_submission") is not False:
                key = raw_type.lower() or "untyped"
                other[key] = other.get(key, 0) + 1
                counts["unmatchable"][key] = counts["unmatchable"].get(key, 0) + 1
                details[OTHER_DETAIL_PREFIX + identifier.lower()] = {
                    "identifier": identifier,
                    "type": raw_type,
                    "eligible_for_bounty": attributes.get("eligible_for_bounty"),
                    "eligible_for_submission": attributes.get("eligible_for_submission"),
                    "max_severity": attributes.get("max_severity"),
                    "instruction": attributes.get("instruction"),
                    "matchable": False,
                }
            continue
        if attributes.get("eligible_for_submission") is not False:
            counts["matchable"] += 1
            matchable_key = raw_type.lower() or "untyped"
            counts["matchable_types"][matchable_key] = (
                counts["matchable_types"].get(matchable_key, 0) + 1
            )
        kind = HOST_ASSET_TYPES[raw_type]
        try:
            if kind == "wildcard":
                asset = Asset("wildcard", normalise_host(identifier.lstrip("*.")))
            elif kind == "cidr":
                asset = (
                    Asset("cidr", identifier)
                    if "/" in identifier
                    else Asset("exact", identifier)
                )
            else:
                value = identifier
                host = (urlsplit(value).hostname or "") if "://" in value else value.split("/")[0]
                if not host:
                    continue
                asset = Asset("exact", normalise_host(host))
        except Exception:  # noqa: BLE001 - skip an entry we cannot parse
            continue
        target = in_scope if attributes.get("eligible_for_submission") is not False else out_of_scope
        if all(existing.label != asset.label for existing in target):
            target.append(asset)
        details[asset.label] = {
            "identifier": identifier,
            "type": raw_type,
            "eligible_for_bounty": attributes.get("eligible_for_bounty"),
            "eligible_for_submission": attributes.get("eligible_for_submission"),
            "max_severity": attributes.get("max_severity"),
            "instruction": attributes.get("instruction"),
            "matchable": True,
        }
    return in_scope, out_of_scope, details, other, counts


def parse_assets_detailed(
    payload: Dict[str, Any]
) -> Tuple[List[Asset], List[Asset], Dict[str, Dict[str, Any]]]:
    """The assets plus, per asset, the fields HackerOne sent for it."""
    in_scope, out_of_scope, details, _other, _counts = parse_assets_counted(payload)
    return in_scope, out_of_scope, details


ME_PATH = "/hackers/me"


def fetch_identity(username: str, token: str, *, timeout: int = TIMEOUT_SECONDS) -> Dict[str, str]:
    """Who HackerOne says these credentials belong to.

    Used when someone saves credentials in the panel: an identity check answers
    in one call whether the token is real, instead of waiting for a scan to come
    back attested. Raises HackerOneCredentialsRejected or HackerOneUnavailable,
    and neither message carries the credentials.
    """
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        raise HackerOneUnavailable("The HTTP client is not available on the server.")

    try:
        response = requests.get(
            API_ROOT + ME_PATH,
            auth=(username.strip(), token.strip()),
            headers={"Accept": "application/json"},
            timeout=timeout,
        )
    except Exception:  # noqa: BLE001 - the message must carry no request detail
        raise HackerOneUnavailable("HackerOne could not be reached.")
    status = getattr(response, "status_code", 0)
    if status in (401, 403, 429):
        raise _refusal(response, status)
    if status >= 400:
        raise HackerOneUnavailable("HackerOne answered %d for the identity check." % status)
    try:
        payload = response.json()
    except ValueError:
        raise HackerOneUnavailable("HackerOne returned a body that is not JSON.")
    attributes = ((payload.get("data") or {}).get("attributes") or {})
    handle = str(attributes.get("username") or "").strip()
    if not handle:
        raise HackerOneUnavailable("HackerOne answered without a username.")
    return {"username": handle, "name": str(attributes.get("name") or "").strip()}


def _get(url: str, username: str, token: str, params: Optional[Dict[str, Any]] = None, timeout: int = TIMEOUT_SECONDS):
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        raise HackerOneUnavailable("The HTTP client is not available on the server.")
    try:
        return requests.get(
            url,
            params=params or {},
            auth=(username.strip(), token.strip()),
            headers={"Accept": "application/json"},
            timeout=timeout,
        )
    except Exception:  # noqa: BLE001 - the message must carry no request detail
        raise HackerOneUnavailable("HackerOne could not be reached.")


def _json(response) -> Dict[str, Any]:
    status = getattr(response, "status_code", 0)
    if status in (401, 403, 429):
        raise _refusal(response, status)
    if status == 404:
        raise HackerOneNotFound(
            "HackerOne has no such program for this account, or the account is not a member of it."
        )
    if status >= 400:
        raise HackerOneUnavailable("HackerOne answered %d." % status)
    try:
        payload = response.json()
    except ValueError:
        raise HackerOneUnavailable("HackerOne returned a body that is not JSON.")
    return payload if isinstance(payload, dict) else {}


def fetch_programs(username: str, token: str, *, timeout: int = TIMEOUT_SECONDS) -> Dict[str, Any]:
    """The programs this account is a member of, as HackerOne returns them.

    The response is mapped defensively: only fields HackerOne actually sent are
    passed on, and the raw key names come back too so a mapping that does not
    match reality can be fixed from what the response really contained instead
    of another guess.
    """
    key = "%s|programs" % username.strip().lower()
    cached = CACHE.get(key)
    if cached is not None:
        return cached  # type: ignore[return-value]

    programs: List[Dict[str, Any]] = []
    attribute_keys: set = set()
    top_keys: set = set()
    url = API_ROOT + PROGRAMS_PATH
    pages_read = 0
    truncated = False
    for page in range(1, MAX_PROGRAM_PAGES + 1):
        pages_read = page
        payload = _json(_get(url, username, token, {"page[number]": page, "page[size]": PAGE_SIZE}, timeout))
        top_keys.update(payload.keys())
        for item in payload.get("data", []) or []:
            attributes = _attributes(item)
            attribute_keys.update(attributes.keys())
            summary = _present(attributes, PROGRAM_FIELDS)
            if summary.get("handle"):
                programs.append(summary)
                _remember_program_attributes(username, summary["handle"], attributes)
        if not (payload.get("links") or {}).get("next"):
            break
    else:
        # Every page the cap allows still pointed at another one: this is a
        # stopped list, not the account's whole list, and it says so.
        truncated = True
    result = {
        "programs": programs,
        "count": len(programs),
        "pages_read": pages_read,
        "truncated": truncated,
        "response_keys": sorted(top_keys),
        "attribute_keys": sorted(attribute_keys),
        "fetched_at": contract.isoformat(contract.utc_now()),
    }
    CACHE.set(key, result)  # type: ignore[arg-type]
    return result


def _rules_verdict(
    policy_text: Optional[str],
    assets: List[Dict[str, Any]],
    handle: Optional[str] = None,
) -> Dict[str, Any]:
    from . import program_rules

    instructions = [
        str(asset.get("instruction")) for asset in assets if asset.get("instruction")
    ]
    # The handle lets a program profile decide, which is the same reading the run
    # gate uses, so the card and a refusal cannot disagree about this program.
    return program_rules.check(
        policy_text, instructions, program_rules.CLASS_AUTOMATED, handle=handle
    )


def _submission_brief(
    policy_text: Optional[str],
    *,
    handle: Optional[str] = None,
    truncated: bool = False,
    read_ok: bool = True,
) -> Dict[str, Any]:
    """The submission gate's reading of the same policy, with no evidence yet.

    It is built from the same text as the scan card, so the two readings cannot
    quote different sentences from one program. No report has been composed at
    this point, so nothing here is met: a condition the policy states comes back
    not checkable, which is the honest answer and never a quiet pass.
    """
    from . import submission_brief

    return submission_brief.build(
        policy_text,
        None,
        read_ok=read_ok,
        truncated=truncated,
        handle=handle,
    )


def _brief(
    policy_text: Optional[str],
    assets: List[Dict[str, Any]],
    *,
    read_ok: bool,
    truncated: bool,
    handle: Optional[str] = None,
) -> Dict[str, Any]:
    """The pre-scan card: what the policy says, quoted, plus this app's own verdict.

    Built from the same policy text and the same check as _rules_verdict, so the
    card can never show a different policy from the one the run gate reads.
    """
    from . import program_brief

    instructions = [
        str(asset.get("instruction")) for asset in assets if asset.get("instruction")
    ]
    return program_brief.build(
        policy_text,
        instructions,
        read_ok=read_ok,
        truncated=truncated,
        handle=handle or None,
    )


def _program_record(handle: str, username: str, token: str, timeout: int) -> Dict[str, Any]:
    """The program's own attributes, or the ones the list already returned."""
    try:
        response = _get(API_ROOT + PROGRAMS_PATH + "/" + handle, username, token, timeout=timeout)
        status = getattr(response, "status_code", 0)
        if status in (401, 403, 429):
            raise _refusal(response, status)
        if status < 400:
            try:
                payload = response.json()
            except ValueError:
                payload = {}
            attributes = _resource_attributes(payload)
            if attributes:
                _remember_program_attributes(username, handle, attributes)
                return attributes
    except HackerOneCredentialsRejected:
        raise
    except HackerOneError:
        pass
    return program_attributes_from_list(username, handle)


POLICY_VERSIONS_PATH = "/hackers/programs/%s/policy_versions"


def fetch_policy_versions(
    handle: str, username: str, token: str, *, timeout: int = TIMEOUT_SECONDS
) -> List[Dict[str, Any]]:
    """A program's policy revisions, newest first, as HackerOne lists them.

    HackerOne added this endpoint on 2026-12-14: every version of a program's policy,
    as the program page's "Policy changes" shows them. It is the formal answer to the
    question a per-step citation has to answer - "has this policy moved since the
    reading this verdict stands on?" - without re-reading and re-hashing the text on
    every step.

    A deployment whose credentials cannot read it gets an empty list rather than an
    error: no credentials, another platform, a program the account cannot see, or an
    API that does not have the endpoint yet. The caller then stands on the SHA-256 of
    the text, which changes exactly when the bytes do, so a changed policy is still
    never served from a reading taken before the change.
    """
    key = "%s|policy_versions|%s" % (username.strip().lower(), handle)
    cached = CACHE.get(key)
    if cached is not None:
        return cached  # type: ignore[return-value]

    url = API_ROOT + POLICY_VERSIONS_PATH % handle
    response = _get(url, username, token, timeout=timeout)
    status = getattr(response, "status_code", 0)
    if status in (401, 403, 429):
        raise _refusal(response, status)
    if status == 404:
        # The endpoint is not there for this account or this program. That is a
        # version question this deployment cannot answer formally, not a failure.
        CACHE.set(key, [])  # type: ignore[arg-type]
        return []
    if status >= 400:
        raise HackerOneUnavailable(
            "HackerOne answered %d for the program's policy versions." % status)
    payload = _json(response)
    rows = payload.get("data") if isinstance(payload, dict) else None
    versions: List[Dict[str, Any]] = []
    for row in rows or ():
        attributes = (row or {}).get("attributes") or {}
        versions.append({
            "id": str((row or {}).get("id") or "") or None,
            "created_at": attributes.get("created_at"),
        })
    CACHE.set(key, versions)  # type: ignore[arg-type]
    return versions


def fetch_program_detail(
    handle: str, username: str, token: str, *, timeout: int = TIMEOUT_SECONDS,
    fresh: bool = False,
) -> Dict[str, Any]:
    """One program: its own fields, its structured scope, its exclusions.

    `policy` is the program's prose rules as written. Nothing here parses them
    into rules, and there is no rate-limit field in the API to parse.

    `fresh` skips this module's read cache. A panel may show a five-minute-old
    reading; a run that will cite the policy it acted on cannot, because the
    snapshot it records has to be the text that was read for that run and not
    the text something else read earlier.
    """
    key = "%s|program|%s" % (username.strip().lower(), handle)
    if not fresh:
        cached = CACHE.get(key)
        if cached is not None:
            return cached  # type: ignore[return-value]

    base = API_ROOT + PROGRAMS_PATH + "/" + handle
    # The program's own record is a convenience: its name, state and policy. The
    # scope is what a scan is checked against, so a program record HackerOne will
    # not serve must not stop the scope from loading, and must not be reported as
    # a failure when the scope did load.
    program_attributes: Dict[str, Any] = {}
    details_available = True
    details_error: Optional[str] = None
    details_status: Optional[int] = None
    details_source = "program"
    details_response_keys: List[str] = []
    try:
        response = _get(base, username, token, timeout=timeout)
        details_status = getattr(response, "status_code", 0)
        if details_status in (401, 403, 429):
            raise _refusal(response, details_status)
        if details_status >= 400:
            raise HackerOneUnavailable("HackerOne answered %d for the program record." % details_status)
        try:
            program_payload = response.json()
        except ValueError:
            raise HackerOneUnavailable("HackerOne returned a body that is not JSON.")
        program_attributes = _resource_attributes(program_payload)
        if not program_attributes:
            details_available = False
            details_error = "empty_record"
            details_source = None
            if isinstance(program_payload, dict):
                details_response_keys = sorted(program_payload.keys())
                inner = program_payload.get("data")
                if isinstance(inner, dict):
                    details_response_keys = details_response_keys + [
                        "data." + key for key in sorted(inner.keys())
                    ]
    except HackerOneCredentialsRejected:
        raise
    except HackerOneError as exc:
        details_available = False
        details_error = "hackerone_unavailable"
        details_source = None

    if not program_attributes:
        # The list call already returned this program's name, state and policy.
        fallback = program_attributes_from_list(username, handle)
        if fallback:
            program_attributes = fallback
            details_source = "list"
    if program_attributes:
        # The gate reads this program's policy through _program_record, which
        # falls back to the remembered record. Remembering what this call just
        # read is what keeps the card and the gate on the same text.
        _remember_program_attributes(username, handle, program_attributes)
    program = _present(program_attributes, PROGRAM_FIELDS)
    policy = program_attributes.get("policy")
    policy_text = policy if isinstance(policy, str) else ""
    policy_truncated = len(policy_text) > POLICY_LIMIT
    if policy_truncated:
        policy_text = policy_text[:POLICY_LIMIT]

    assets: List[Dict[str, Any]] = []
    asset_keys: set = set()
    scope_counts: Dict[str, Any] = empty_counts()
    scope_url = base + "/structured_scopes"
    for page in range(1, MAX_PAGES + 1):
        payload = _json(_get(scope_url, username, token, {"page[number]": page, "page[size]": PAGE_SIZE}, timeout))
        # The same parse the run gate uses, so the card and a refusal count the
        # same entries: matchable + unmatchable + excluded == total.
        _paged_assets, _paged_excluded, _paged_details, _paged_other, page_counts = parse_assets_counted(payload)
        merge_counts(scope_counts, page_counts)
        for item in payload.get("data", []) or []:
            attributes = _attributes(item)
            asset_keys.update(attributes.keys())
            asset = _present(attributes, ASSET_FIELDS)
            if asset.get("asset_identifier"):
                assets.append(asset)
        if not (payload.get("links") or {}).get("next"):
            break

    exclusions: List[Dict[str, Any]] = []
    exclusion_keys: set = set()
    try:
        payload = _json(
            _get(base + SCOPE_EXCLUSIONS_SUFFIX, username, token, {"page[number]": 1, "page[size]": PAGE_SIZE}, timeout)
        )
        for item in payload.get("data", []) or []:
            attributes = _attributes(item)
            exclusion_keys.update(attributes.keys())
            exclusions.append(_present(attributes, ASSET_FIELDS) or _present(attributes, tuple(attributes.keys())))
    except HackerOneUnavailable:
        # Exclusions are a separate resource; a program without them is not an
        # error, and the panel shows the list only when there is one.
        exclusions = []

    result = {
        "handle": program.get("handle") or handle,
        "name": program.get("name"),
        "state": program.get("state"),
        "submission_state": program.get("submission_state"),
        "offers_bounties": program.get("offers_bounties"),
        "open_scope": program.get("open_scope"),
        "policy": policy_text or None,
        "policy_truncated": policy_truncated,
        # The same check the run-time gate performs, so the panel can never say
        # allowed and the run then refuse.
        "rules": _rules_verdict(policy_text, assets, handle),
        # The reading aid shown before anything runs: every line quoted from this
        # same policy, with "not stated" wherever the policy is silent.
        "brief": _brief(
            policy_text,
            assets,
            read_ok=details_available is not False,
            truncated=policy_truncated,
            handle=program.get("handle") or handle,
        ),
        "details_available": details_available,
        "details_error": details_error,
        "details_status": details_status,
        "details_source": details_source,
        "details_response_keys": details_response_keys,
        "policy_source": details_source if (policy_text or None) else None,
        "assets": assets,
        # One set of counts for the card and for any refusal about this program.
        "scope_counts": scope_counts,
        "exclusions": exclusions,
        "response_keys": sorted(set(program_attributes.keys()) | set(asset_keys)),
        "asset_keys": sorted(asset_keys),
        "exclusion_keys": sorted(exclusion_keys),
        # What a report has to contain, from the same policy text the scan card
        # reads and in the same fetch. Additive: it changes nothing the run gate
        # or the scan card decides, and it carries no evidence yet, so every
        # condition it states is reported as not checkable rather than met.
        "submission_brief": _submission_brief(
            policy_text,
            handle=program.get("handle") or handle,
            truncated=policy_truncated,
            read_ok=details_available is not False,
        ),
        "fetched_at": contract.isoformat(contract.utc_now()),
    }
    CACHE.set(key, result)  # type: ignore[arg-type]
    return result


def fetch_program_scope(
    program: str,
    username: str,
    token: str,
    *,
    timeout: int = TIMEOUT_SECONDS,
    use_cache: bool = True,
) -> ProgramScope:
    """The program's scope, from cache when it is fresh, else from HackerOne.

    Raises HackerOneCredentialsRejected or HackerOneUnavailable. Messages never
    contain the credentials and never contain request detail.
    """
    key = "%s|%s" % (username.strip().lower(), program)
    if use_cache:
        cached = CACHE.get(key)
        if cached is not None:
            return cached
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        raise HackerOneUnavailable("The HTTP client is not available on the server.")

    url = API_ROOT + SCOPES_PATH % program
    assets: List[Asset] = []
    excluded: List[Asset] = []
    details: Dict[str, Dict[str, Any]] = {}
    other_assets: Dict[str, int] = {}
    counts: Dict[str, Any] = empty_counts()
    for page in range(1, MAX_PAGES + 1):
        try:
            response = requests.get(
                url,
                params={"page[number]": page, "page[size]": PAGE_SIZE},
                auth=(username.strip(), token.strip()),
                headers={"Accept": "application/json"},
                timeout=timeout,
            )
        except Exception:  # noqa: BLE001 - the message must carry no request detail
            raise HackerOneUnavailable("HackerOne could not be reached.")
        status = getattr(response, "status_code", 0)
        if status in (401, 403, 429):
            raise _refusal(response, status)
        if status == 404:
            raise HackerOneUnavailable(
                "HackerOne has no program with that handle, or the account is not a "
                "member of it."
            )
        if status >= 400:
            raise HackerOneUnavailable("HackerOne answered %d for this program." % status)
        try:
            payload = response.json()
        except ValueError:
            raise HackerOneUnavailable("HackerOne returned a body that is not JSON.")
        page_assets, page_excluded, page_details, page_other, page_counts = parse_assets_counted(payload)
        merge_counts(counts, page_counts)
        assets.extend(page_assets)
        excluded.extend(page_excluded)
        details.update(page_details)
        for asset_type, count in page_other.items():
            other_assets[asset_type] = other_assets.get(asset_type, 0) + count
        if not (payload.get("links") or {}).get("next"):
            break
    # The program's own exclusions are part of its scope. A program with none is
    # not an error; a failure to read them is, because a check that ignores them
    # would allow a target the program lists as out of scope.
    try:
        exclusion_payload = _json(
            _get(
                API_ROOT + SCOPES_PATH.replace("structured_scopes", "scope_exclusions") % program,
                username,
                token,
                {"page[number]": 1, "page[size]": PAGE_SIZE},
                timeout,
            )
        )
        _, page_excluded, exclusion_details = parse_assets_detailed(exclusion_payload)
        for asset in page_excluded:
            if all(existing.label != asset.label for existing in excluded):
                excluded.append(asset)
        for label, detail in exclusion_details.items():
            details.setdefault(label, detail)
    except HackerOneNotFound:
        pass

    if not assets:
        if counts.get("total"):
            arithmetic = counts_arithmetic(counts)
            raise HackerOneUnavailable(
                "HackerOne returned no host assets this app can scan for that "
                "program. It lists %s: %s.%s"
                % (
                    asset_count(counts["total"]),
                    describe_counts(counts),
                    (" That is %s." % arithmetic) if arithmetic else "",
                )
            )
        raise HackerOneUnavailable(
            "HackerOne returned no host assets this app can scan for that program."
        )
    # The program's rule text travels with its scope: a scan has to be checked
    # against what the program allows, not only against which targets it lists.
    policy_text = None
    try:
        record_attributes = _program_record(program, username, token, timeout)
        policy = record_attributes.get("policy")
        policy_text = policy if isinstance(policy, str) else None
    except HackerOneError:
        policy_text = None

    scope = ProgramScope(
        program=program,
        assets=assets,
        out_of_scope=excluded,
        fetched_at=contract.isoformat(contract.utc_now()),
        details=details,
        policy=policy_text,
        instructions=[
            str(detail.get("instruction"))
            for detail in details.values()
            if detail.get("instruction")
        ],
        other_assets=other_assets,
        counts=counts,
    )
    if use_cache:
        CACHE.set(key, scope)
    return scope

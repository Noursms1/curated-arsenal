# -*- coding: utf-8 -*-
"""Read an engagement's scope and brief from Bugcrowd's Hacker API.

Bugcrowd is the third program source beside HackerOne and Intigriti, and it is
the first one whose researcher-facing API is documented as a product rather than
as a beta: a token the researcher creates on the platform, three scopes, and a
handful of endpoints that return their own data and nothing else.

What that means for this client, endpoint by endpoint:

    GET /v1/engagements                       the engagements this account can join
    GET /v1/engagements/{id}/scope            in-scope targets, out-of-scope rows,
                                              and the engagement's VRT exclusions
    GET /v1/engagements/{id}/brief            the brief as markdown plus the
                                              structured safe harbour, disclosure
                                              and reward range
    GET /v1/submissions                       this researcher's own submissions

The scope endpoint is the reason this module exists. Intigriti publishes rules as
fields and HackerOne publishes a policy as prose; Bugcrowd publishes a scope as
data - a target list with ids, and a list of vulnerability classes the engagement
does not want - and until something reads it, a run is planned against a page
somebody looked at once.

Authentication. One header, `Authorization: Token <value>`, where the value the
platform shows at creation already begins with the word `Token`. The client sends
what it was given, adding the prefix only when it is missing, and it never logs,
returns or writes the token: the cache key is a hash of it, so even the key cannot
be read back as the credential. A token is valid on one hacking platform only, so
the platform (US or EU) is part of every call rather than a detail the caller can
forget.

Nothing here decides whether a run may start: it reports what the engagement
says, and the gate decides.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

API_ROOT_US = "https://hacker-api.bugcrowd.com"
API_ROOT_EU = "https://hacker-api.eu.bugcrowd.net"
API_VERSION = "v1"

ENGAGEMENTS_PATH = "/%s/engagements" % API_VERSION
ENGAGEMENT_PATH = "/%s/engagements/%%s" % API_VERSION
SCOPE_PATH = "/%s/engagements/%%s/scope" % API_VERSION
BRIEF_PATH = "/%s/engagements/%%s/brief" % API_VERSION
BRIEF_VERSIONS_PATH = "/%s/engagements/%%s/brief/versions" % API_VERSION
ANNOUNCEMENTS_PATH = "/%s/engagements/%%s/announcements" % API_VERSION
SUBMISSIONS_PATH = "/%s/submissions" % API_VERSION
SUBMISSION_PATH = "/%s/submissions/%%s" % API_VERSION

TOKEN_ENV = "ARSENAL_BUGCROWD_TOKEN"
PLATFORM_ENV = "ARSENAL_BUGCROWD_PLATFORM"
TOKEN_HEADER = "Authorization"
TOKEN_PREFIX = "Token "

TIMEOUT_SECONDS = 15
PAGE_SIZE = 100

PLATFORMS = {"us": API_ROOT_US, "eu": API_ROOT_EU}

# The error codes the reference documents, so a refusal can name the one the
# platform sent instead of repeating its status code.
ERROR_MEANINGS = {
    "invalid_token": "the token is missing, malformed, wrong, or from another hacking platform",
    "token_revoked": "the token has been revoked",
    "token_expired": "the token has passed its expiry date",
    "hacker_api_disabled": "the Hacker API is not enabled for this account",
    "forbidden": "the Hacker API is not available",
    "user_banned": "the account has a platform-level ban",
    "identity_not_verified": "the account needs a verified identity to use the API",
    "insufficient_scope": "the token lacks the scope this endpoint needs",
    "write_access_disabled": "write access is not enabled for the account",
    "submissions_not_accepted": "the engagement is not accepting submissions",
    "draft_submission_required": "submissions can only be created as drafts",
    "not_found": "the resource does not exist or is not available to this account",
    "scope_not_published": "the engagement has no published scope yet",
    "brief_not_published": "the engagement has no such published brief",
    "brief_version_not_found": "that brief version is unknown, hidden or pre-launch",
    "submission_not_found": "the submission does not exist or is not this account's",
    "invalid_state": "the state filter is not one the endpoint accepts",
    "invalid_severity": "the severity filter is not one the endpoint accepts",
    "invalid_sort": "the sort field is not one the endpoint accepts",
    "invalid_include": "the include value is not one the endpoint accepts",
    "invalid_draft_flag": "draft must be true",
    "bad_request": "the request was invalid",
    "invalid_json": "the request body was not valid JSON",
}


class BugcrowdError(Exception):
    """A lookup that did not produce a usable answer. Never carries the token."""


class BugcrowdCredentialsRejected(BugcrowdError):
    """The token was refused: missing, wrong, expired, revoked, or another platform's."""


class BugcrowdForbidden(BugcrowdError):
    """The token was understood and the request is not allowed (scope, identity, bans)."""


class BugcrowdNotFound(BugcrowdError):
    """The engagement, brief, scope or submission is not available to this account."""


class BugcrowdRateLimited(BugcrowdError):
    """A documented rate limit was exceeded; `retry_after` says how long to wait."""

    def __init__(self, message: str, retry_after: Optional[int] = None):
        super().__init__(message)
        self.retry_after = retry_after


class BugcrowdUnavailable(BugcrowdError):
    """The API did not answer, or answered with something that is not its own shape."""


def platform_of(value: Optional[str] = None) -> str:
    """Which hacking platform to call: 'us' unless the caller says 'eu'."""
    wanted = str(value or os.environ.get(PLATFORM_ENV) or "us").strip().lower()
    if wanted not in PLATFORMS:
        raise BugcrowdError(
            "the hacking platform must be 'us' or 'eu'; %r is neither, and a token is valid on one "
            "platform only" % (value or wanted))
    return wanted


def base_url(platform: Optional[str] = None) -> str:
    return PLATFORMS[platform_of(platform)]


def token_header_value(token: Optional[str]) -> str:
    """The header value, with the word `Token` in front if the caller left it off.

    The platform shows the value with the prefix already in it, and its own
    documentation says to send it exactly as copied. A caller who passes only the
    secret is one prefix short of a 401, so the prefix is added - and a value that
    carries some other scheme is refused rather than rewritten, because
    `Bearer <token>` is a different header and guessing would hide the mistake.
    """
    text = str(token or "").strip()
    if not text:
        raise BugcrowdCredentialsRejected(
            "no Bugcrowd API token was supplied. Create one on the platform's API Credentials "
            "page; it is sent per request and never stored here")
    lowered = text.lower()
    if lowered.startswith("token "):
        return text
    if lowered.startswith(("bearer ", "basic ")):
        raise BugcrowdCredentialsRejected(
            "the token was supplied as %r, but the Hacker API takes the value the platform shows, "
            "which begins with 'Token '" % text.split(" ", 1)[0])
    return TOKEN_PREFIX + text


def fingerprint(token: str) -> str:
    """A cache key that cannot be read back as the token."""
    return hashlib.sha256(("bugcrowd:" + str(token)).encode("utf-8")).hexdigest()[:16]


def _requests_module():
    try:
        import requests  # noqa: F401
        return requests
    except ImportError as exc:  # pragma: no cover - the deployment always has it
        raise BugcrowdUnavailable("the requests library is not installed on this deployment") from exc


def _error_of(payload: Any) -> Tuple[Optional[str], str]:
    """The platform's own error code and message, from its errors array."""
    if isinstance(payload, dict):
        errors = payload.get("errors")
        if isinstance(errors, list) and errors:
            first = errors[0] if isinstance(errors[0], dict) else {}
            code = str(first.get("code") or "").strip() or None
            detail = str(first.get("detail") or first.get("title") or "").strip()
            return code, detail
        if payload.get("error"):
            return None, str(payload.get("error"))
    return None, ""


def _get(path: str, token: str, *, platform: Optional[str] = None,
         params: Optional[Dict[str, Any]] = None,
         timeout: int = TIMEOUT_SECONDS) -> Any:
    """One GET, with the platform's errors turned into typed ones.

    The token is never placed in a message, a log line or an exception: the
    errors here name the platform's own code, which is what a person needs to act
    on and what says nothing about the credential.
    """
    requests = _requests_module()
    url = base_url(platform) + path
    headers = {
        TOKEN_HEADER: token_header_value(token),
        "Accept": "application/json",
    }
    try:
        response = requests.get(url, headers=headers, params=params or {}, timeout=timeout)
    except Exception as exc:  # requests raises a family of transport errors
        raise BugcrowdUnavailable("the Hacker API could not be reached (%s)" % type(exc).__name__) from exc
    try:
        payload = response.json() if response.content else {}
    except ValueError:
        payload = {}
    code, detail = _error_of(payload)
    where = "GET %s answered %s" % (path.split("?")[0], response.status_code)
    if code:
        where += " (%s: %s)" % (code, ERROR_MEANINGS.get(code, detail or "no meaning recorded"))
    elif detail:
        where += " (%s)" % detail
    if response.status_code == 401:
        raise BugcrowdCredentialsRejected(
            "%s. A token is valid on one hacking platform only, so check that the token and the "
            "platform match, and that it has not expired" % where)
    if response.status_code == 403:
        raise BugcrowdForbidden(where)
    if response.status_code == 404:
        raise BugcrowdNotFound(where)
    if response.status_code == 429:
        retry = response.headers.get("Retry-After")
        raise BugcrowdRateLimited(
            "%s. The documented limits are 60 reads and 20 writes a minute per token, shared by "
            "the account, and 120 requests a minute per IP" % where,
            int(retry) if str(retry or "").isdigit() else None)
    if response.status_code >= 500:
        raise BugcrowdUnavailable(where)
    if response.status_code >= 400:
        raise BugcrowdError(where)
    return payload


@dataclass
class Engagement:
    """One engagement, with the attributes the list and the single call return."""

    engagement_id: str
    code: Optional[str] = None
    name: Optional[str] = None
    state: Optional[str] = None
    engagement_type: Optional[str] = None
    tagline: Optional[str] = None
    industry: Optional[str] = None
    safe_harbor_status: Optional[str] = None
    is_demo: Optional[bool] = None
    starts_at: Optional[str] = None
    ends_at: Optional[str] = None
    fetched_at: Optional[str] = None
    links: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    def as_record(self) -> Dict[str, Any]:
        """The shape the report module reads: id at the top, attributes under it."""
        return {
            "id": self.engagement_id,
            "attributes": {
                "code": self.code,
                "name": self.name,
                "state": self.state,
                "engagement_type": self.engagement_type,
                "tagline": self.tagline,
                "industry": self.industry,
                "safe_harbor_status": self.safe_harbor_status,
                "is_demo": self.is_demo,
                "starts_at": self.starts_at,
                "ends_at": self.ends_at,
            },
            "links": dict(self.links),
        }


def parse_engagement(payload: Any) -> Optional[Engagement]:
    """One engagement from `data`, or None when the payload is not one."""
    if not isinstance(payload, dict):
        return None
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    if not isinstance(data, dict) or not data.get("id"):
        return None
    attributes = data.get("attributes") if isinstance(data.get("attributes"), dict) else data
    return Engagement(
        engagement_id=str(data.get("id")),
        code=attributes.get("code"),
        name=attributes.get("name"),
        state=attributes.get("state"),
        engagement_type=attributes.get("engagement_type"),
        tagline=attributes.get("tagline"),
        industry=attributes.get("industry"),
        safe_harbor_status=attributes.get("safe_harbor_status"),
        is_demo=attributes.get("is_demo"),
        starts_at=attributes.get("starts_at"),
        ends_at=attributes.get("ends_at"),
        links=data.get("links") or {},
        raw=data,
    )


def parse_engagements(payload: Any) -> Dict[str, Any]:
    """The list call: the engagements, the pagination, and the shape they arrived in."""
    data = (payload or {}).get("data") if isinstance(payload, dict) else None
    rows = [parse_engagement({"data": item}) for item in (data or []) if isinstance(item, dict)]
    rows = [row for row in rows if row is not None]
    return {
        "count": len(rows),
        "engagements": [row.as_record() for row in rows],
        "pagination": (payload or {}).get("pagination") or {},
        "states": _count([row.state for row in rows]),
        "types": _count([row.engagement_type for row in rows]),
    }


def parse_scope(payload: Any) -> Dict[str, Any]:
    """The scope as it arrives: in-scope targets, out-of-scope rows, VRT exclusions.

    The response is flat rather than wrapped in `data`, which is why this parses
    the payload itself and not `payload['data']`. The keys are carried through
    as published; the report module is where they get meaning.
    """
    payload = payload if isinstance(payload, dict) else {}
    if isinstance(payload.get("data"), dict):
        payload = payload["data"]
    in_scope = [row for row in payload.get("in_scope") or [] if isinstance(row, dict)]
    out_of_scope = [row for row in payload.get("out_of_scope") or [] if isinstance(row, dict)]
    exclusions = [row for row in payload.get("vrt_exclusions") or [] if isinstance(row, dict)]
    return {
        "engagement_id": payload.get("engagement_id"),
        "vrt_version": payload.get("vrt_version"),
        "last_updated_at": payload.get("last_updated_at"),
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "vrt_exclusions": exclusions,
        "counts": {
            "in_scope": len(in_scope),
            "out_of_scope": len(out_of_scope),
            "vrt_exclusions": len(exclusions),
            "by_type": _count([row.get("type") for row in in_scope]),
            "redacted": len([row for row in in_scope if str(row.get("value")) == "REDACTED"]),
        },
    }


def parse_brief(payload: Any) -> Dict[str, Any]:
    """The brief, with its markdown kept whole and its structured fields kept as they are."""
    payload = payload if isinstance(payload, dict) else {}
    if isinstance(payload.get("data"), dict):
        payload = payload["data"]
    if isinstance(payload.get("attributes"), dict):
        payload = dict(payload["attributes"], **{k: v for k, v in payload.items() if k != "attributes"})
    return {
        "engagement_id": payload.get("engagement_id"),
        "version_id": payload.get("version_id"),
        "published_at": payload.get("published_at"),
        "name": payload.get("name"),
        "tagline": payload.get("tagline"),
        "industry": payload.get("industry"),
        "safe_harbor_status": payload.get("safe_harbor_status"),
        "collaboration_enabled": payload.get("collaboration_enabled"),
        "description": payload.get("description"),
        "targets_overview": payload.get("targets_overview"),
        "additional_information": payload.get("additional_information"),
        "resources": payload.get("resources") or [],
        "disclosure": payload.get("disclosure") or {},
        "reward_range": payload.get("reward_range"),
    }


def parse_submission(payload: Any) -> Dict[str, Any]:
    """One submission, including the VRT id and the target id it was filed against."""
    payload = payload if isinstance(payload, dict) else {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    attributes = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
    return {
        "id": data.get("id"),
        "engagement_id": attributes.get("engagement_id"),
        "target_id": attributes.get("target_id"),
        "title": attributes.get("title"),
        "severity": attributes.get("severity"),
        "vrt_id": attributes.get("vrt_id"),
        "state": attributes.get("state"),
        "draft": attributes.get("draft"),
        "submitted_at": attributes.get("submitted_at"),
        "last_activity_at": attributes.get("last_activity_at"),
        "needs_action": attributes.get("needs_your_action"),
        "validation_messages": payload.get("validation_messages") or [],
        "activities": payload.get("included") or [],
    }


def _count(values: Iterable[Any]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for value in values:
        key = str(value or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


# --------------------------------------------------------------- the calls
def fetch_engagements(token: str, *, platform: Optional[str] = None,
                      limit: int = PAGE_SIZE, offset: int = 0) -> Dict[str, Any]:
    """Every engagement this account can join. `limit` of 0 asks for all of them."""
    params: Dict[str, Any] = {"offset": max(0, int(offset))}
    if limit:
        params["limit"] = max(1, min(100, int(limit)))
    return parse_engagements(_get(ENGAGEMENTS_PATH, token, platform=platform, params=params))


def fetch_engagement(engagement_id: str, token: str, *, platform: Optional[str] = None) -> Engagement:
    payload = _get(ENGAGEMENT_PATH % engagement_id, token, platform=platform)
    engagement = parse_engagement(payload)
    if engagement is None:
        raise BugcrowdUnavailable(
            "the single-engagement call returned no engagement object; the response shape is not "
            "the one the reference documents")
    return engagement


def fetch_scope(engagement_id: str, token: str, *, platform: Optional[str] = None) -> Dict[str, Any]:
    return parse_scope(_get(SCOPE_PATH % engagement_id, token, platform=platform))


def fetch_brief(engagement_id: str, token: str, *, platform: Optional[str] = None,
                version_id: Optional[str] = None) -> Dict[str, Any]:
    params = {"version_id": version_id} if version_id else None
    return parse_brief(_get(BRIEF_PATH % engagement_id, token, platform=platform, params=params))


def fetch_brief_versions(engagement_id: str, token: str, *, platform: Optional[str] = None,
                         limit: int = 25, offset: int = 0) -> Dict[str, Any]:
    payload = _get(BRIEF_VERSIONS_PATH % engagement_id, token, platform=platform,
                   params={"limit": max(1, min(100, int(limit))), "offset": max(0, int(offset))})
    rows = (payload or {}).get("data") if isinstance(payload, dict) else None
    return {"count": len(rows or []), "versions": rows or [],
            "pagination": (payload or {}).get("pagination") or {}}


def fetch_submissions(token: str, *, platform: Optional[str] = None,
                      state: Optional[str] = None, severity: Optional[str] = None,
                      engagement_id: Optional[str] = None,
                      limit: int = 20, offset: int = 0) -> Dict[str, Any]:
    params: Dict[str, Any] = {"limit": max(1, min(100, int(limit))), "offset": max(0, int(offset))}
    for key, value in (("state", state), ("severity", severity), ("engagement_id", engagement_id)):
        if value:
            params[key] = value
    payload = _get(SUBMISSIONS_PATH, token, platform=platform, params=params)
    rows = (payload or {}).get("data") if isinstance(payload, dict) else None
    return {
        "count": len(rows or []),
        "submissions": [row for row in rows or [] if isinstance(row, dict)],
        "pagination": (payload or {}).get("pagination") or {},
    }


def fetch_submission(submission_id: str, token: str, *, platform: Optional[str] = None,
                     include_activities: bool = True) -> Dict[str, Any]:
    params = {"include": "activities"} if include_activities else None
    return parse_submission(_get(SUBMISSION_PATH % submission_id, token, platform=platform, params=params))


def fetch_engagement_bundle(engagement_id: str, token: str, *,
                            platform: Optional[str] = None) -> Tuple[Engagement, Dict[str, Any], Dict[str, Any]]:
    """The engagement, its scope and its brief: the three calls a plan needs."""
    engagement = fetch_engagement(engagement_id, token, platform=platform)
    scope = fetch_scope(engagement_id, token, platform=platform)
    brief = fetch_brief(engagement_id, token, platform=platform)
    return engagement, scope, brief


def check_token(token: str, *, platform: Optional[str] = None) -> Dict[str, Any]:
    """Whether this token can read the engagement list, and what it can see.

    One read, the smallest the API offers: a token with the `read:engagement_list`
    scope answers, a token without it answers 403 insufficient_scope, and a wrong
    token answers 401. Nothing is inferred from a successful read beyond that.
    """
    result = fetch_engagements(token, platform=platform, limit=1)
    return {
        "ok": True,
        "platform": platform_of(platform),
        "engagement_count": result.get("count"),
        "pagination": result.get("pagination"),
        "scope": "read:engagement_list answered",
    }


# ------------------------------------------------- the scope the app already reads
@dataclass
class EngagementScope:
    """An engagement's scope in the shape the rest of the app reads.

    The attribute names match `engine.hackerone_api.ProgramScope` and
    `engine.intigriti_api.ProgramScope` on purpose: the authorisation path, the
    program card and the refusal sentences were written against that object, and a
    third source should not need a third path through them.
    """

    program: str
    assets: List[Any] = field(default_factory=list)
    out_of_scope: List[Any] = field(default_factory=list)
    fetched_at: str = ""
    details: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    policy: Optional[str] = None
    instructions: List[str] = field(default_factory=list)
    other_assets: Dict[str, int] = field(default_factory=dict)
    counts: Dict[str, Any] = field(default_factory=dict)
    program_id: str = ""
    program_name: str = ""
    web_link: str = ""
    rules: Optional[Dict[str, Any]] = None
    rate_per_second: Optional[float] = None
    user_agent: Optional[str] = None
    request_header: Optional[str] = None
    safe_harbour: Optional[bool] = None
    source: str = "bugcrowd"
    profile: Optional[Dict[str, Any]] = None
    record: Optional[Dict[str, Any]] = None
    vrt_version: Optional[str] = None
    scope_last_updated_at: Optional[str] = None
    brief_version_id: Optional[str] = None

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
            "vrt_version": self.vrt_version,
        }


def scope_from(engagement: Engagement, scope: Dict[str, Any], brief: Optional[Dict[str, Any]] = None,
               profile: Optional[Dict[str, Any]] = None) -> EngagementScope:
    """An engagement, its scope and its brief as the scope object the app reads.

    Only a target this repository can reach by host becomes an `Asset`: a URL
    becomes its host, a wildcard stays a wildcard, a CIDR stays a CIDR. An
    application id, a hardware target or an "other" row is counted in
    `other_assets` instead, because a hostname scan of a package is a scan of
    nothing and saying "not in scope" about it would be a different claim.
    """
    from engine.scope import Asset

    brief = brief or {}
    attributes = engagement.as_record().get("attributes") or {}
    assets: List[Asset] = []
    out_assets: List[Asset] = []
    other: Dict[str, int] = {}
    details: Dict[str, Dict[str, Any]] = {}

    for row in scope.get("in_scope") or []:
        if not isinstance(row, dict):
            continue
        value = str(row.get("value") or "").strip()
        if not value or value == "REDACTED":
            continue
        kind, matched = _asset_kind(value, row.get("type"))
        if kind is None:
            other[str(row.get("type") or "other")] = other.get(str(row.get("type") or "other"), 0) + 1
            continue
        asset = Asset(kind=kind, value=matched)
        assets.append(asset)
        details[asset.label] = {
            "type": row.get("type"),
            "description": row.get("description"),
            "target_group": row.get("target_group_name"),
            "categories": row.get("categories") or [],
            "target_id": row.get("id"),
        }
    for row in scope.get("out_of_scope") or []:
        if not isinstance(row, dict):
            continue
        value = str(row.get("value") or "").strip()
        if not value:
            continue
        kind, matched = _asset_kind(value, row.get("type"))
        if kind is None:
            other[str(row.get("type") or "other")] = other.get(str(row.get("type") or "other"), 0) + 1
            continue
        out_assets.append(Asset(kind=kind, value=matched))

    block = dict((profile or {}).get("bugcrowd") or {})
    if not block and brief:
        # No profile was supplied, so the brief is read here with the one reader
        # the gate uses: a second parser of the same sentence is how a run gets a
        # rate from one place and a refusal from another.
        from engine import bugcrowd_report
        rules = bugcrowd_report.brief_rules(brief)
        block = {
            "automation_forbidden_by_brief": rules.get("automation_forbidden"),
            "brief_rate_per_second": rules.get("rate_per_second"),
            "brief_rate_quote": rules.get("rate_quote"),
        }
    return EngagementScope(
        program=str(attributes.get("code") or engagement.engagement_id),
        assets=assets,
        out_of_scope=out_assets,
        fetched_at=str(engagement.fetched_at or ""),
        details=details,
        policy=str(brief.get("description") or "") or None,
        instructions=[part for part in (
            str(brief.get("targets_overview") or "").strip(),
            str(brief.get("additional_information") or "").strip(),
        ) if part],
        other_assets=other,
        counts={
            "in_scope": len(scope.get("in_scope") or []),
            "out_of_scope": len(scope.get("out_of_scope") or []),
            "matchable": len(assets),
            "unmatchable": sum(other.values()),
            "vrt_exclusions": len(scope.get("vrt_exclusions") or []),
        },
        program_id=engagement.engagement_id,
        program_name=str(attributes.get("name") or ""),
        web_link="https://bugcrowd.com/%s" % attributes.get("code") if attributes.get("code") else "",
        rules={
            "automation_forbidden_by_brief": block.get("automation_forbidden_by_brief"),
            "brief_rate_per_second": block.get("brief_rate_per_second"),
            "brief_rate_quote": block.get("brief_rate_quote"),
            "safe_harbor_status": brief.get("safe_harbor_status") or attributes.get("safe_harbor_status"),
            "disclosure": brief.get("disclosure"),
            "reward_range": brief.get("reward_range"),
        },
        rate_per_second=block.get("brief_rate_per_second"),
        safe_harbour=(str(brief.get("safe_harbor_status") or "").lower() in ("full", "partial")
                      if brief.get("safe_harbor_status") else None),
        profile=profile,
        record=engagement.as_record(),
        vrt_version=scope.get("vrt_version"),
        scope_last_updated_at=scope.get("last_updated_at"),
        brief_version_id=brief.get("version_id"),
    )


# A scope row's type words that mean "not something a hostname scan can reach".
# The reference does not publish the enum, so this is a list of the words that
# name a package or a device, and a value under one of them is never treated as a
# host however much it looks like one: `com.example.app` is a package id that
# happens to be dotted, and scanning it as a hostname scans a domain nobody owns.
_NON_HOST_TYPES = {
    "android", "ios", "mobile", "mobile application", "application", "package",
    "hardware", "device", "physical", "other", "binary", "source",
}


def _asset_kind(value: str, row_type: Optional[str] = None) -> Tuple[Optional[str], str]:
    """Which kind of asset a scope value is, and the value to match it by."""
    text = value.strip()
    lowered = text.lower()
    if str(row_type or "").strip().lower() in _NON_HOST_TYPES:
        return None, text
    if lowered.startswith("*."):
        return "wildcard", lowered[2:].strip(".")
    if "/" in text and not text.lower().startswith("http"):
        try:
            import ipaddress
            ipaddress.ip_network(text, strict=False)
            return "cidr", text
        except ValueError:
            return None, text
    if lowered.startswith(("http://", "https://")):
        from urllib.parse import urlsplit
        host = (urlsplit(text).hostname or "").strip().lower()
        return ("exact", host) if host else (None, text)
    # A bare hostname is a host; anything else - a package id, a hardware model,
    # a free-text row - is not something a hostname scan can reach.
    import re
    if re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", lowered):
        return "exact", lowered
    return None, text

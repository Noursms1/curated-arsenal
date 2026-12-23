# -*- coding: utf-8 -*-
"""Intigriti's asset model, severity scale and submission shape, in one place.

A report written for one platform and translated at submission time is a report
written twice, and the second writing is done by whoever is in a hurry. So the
finding is shaped here, in the fields Intigriti's own form asks for, from the
facts Intigriti publishes:

  * the asset model, read from the program's domains version: seven types, of
    which three can be matched to a target this repository can reach (a URL, a
    wildcard and an IP range), and tiers, of which one means out of scope;
  * the severity scale: five levels with fixed CVSS ranges, so a score decides
    the level and a level is never asserted beside a score that contradicts it;
  * the submission fields, in the order the form asks for them, from Intigriti's
    own guide: title, asset, endpoint, type, CVSS, details, impact, recommended
    solution, the IP used for testing, and attachments.

The vocabulary in `config/intigriti.json` is quoted from the sources named
there, including the two places where the published documentation and the live
API disagree: the domain type values (the API sends `Url`, `iOS` and `IpRange`)
and the tier list (the API also carries Tier 4 and Tier 5). The value is what is
read; the published spelling is only a fallback, matched case-insensitively.

What this module will not do, stated as limits rather than as behaviour:

  * it does not compute a CVSS base score from a vector. It checks that a score
    is present, in range, and carries a vector of a version the calculator
    produces, and it reports the score the caller gave. A vector whose arithmetic
    disagrees with the score is a difference this build cannot see;
  * it does not choose the vulnerability type. Intigriti's form offers a list the
    API does not carry, so the type here is a suggestion and the draft says so;
  * it does not submit. The researcher API has no submission endpoint (checked:
    404 on both paths), so the draft is text for the web form;
  * it cannot see a prose exclusion. An asset is out of scope here when its tier
    says so; a sentence in the rules description that excludes something is
    carried as text for a person to read.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from engine import intigriti_conduct

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE_DIR, "config", "intigriti.json")

READY = "ready"
REFUSED = "refused"

# A domain row's type, by the value the API sends. The published table and the
# live values differ in spelling, so the key is a normalised form of the value
# and the id is a fallback that is never trusted over the value.
_TYPE_ALIASES = {
    "url": "url", "uri": "url", "website": "url",
    "wildcard": "wildcard", "subdomain": "wildcard",
    "iprange": "ip_range", "ip": "ip_range", "ipaddress": "ip_range",
    "android": "android", "ios": "ios",
    "device": "device", "hardware": "device",
    "other": "other",
}
_TYPE_IDS = {1: "url", 2: "android", 3: "ios", 4: "ip_range", 5: "device", 6: "other", 7: "wildcard"}

# The kinds a target of this repository can be matched to. A device is not
# reachable from here at all; an application id is a package, not a host.
MATCHABLE = ("url", "wildcard", "ip_range")

# Where a proof of concept does not belong: the code of conduct asks for it as an
# attachment on the platform instead of a link to a third-party host. The list is
# file and video hosts, not every host: a link to an advisory or a CVE is a
# reference, and the rule is about hosting the reproduction.
_OFFSITE_POC_HOSTS = (
    "youtube.com", "youtu.be", "vimeo.com", "streamable.com", "loom.com",
    "drive.google.com", "docs.google.com", "dropbox.com", "wetransfer.com",
    "1drv.ms", "onedrive.live.com", "box.com", "mega.nz", "mediafire.com",
    "gist.github.com", "pastebin.com", "ghostbin.com", "transfer.sh", "file.io",
    "imgur.com", "streamja.com", "gofile.io", "anonfiles.com",
)


def load(path: Optional[str] = None) -> Dict[str, Any]:
    return intigriti_conduct.load(path or CONFIG_PATH)


def _normalise_word(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").strip().lower())


def asset_type(row: Optional[Dict[str, Any]], config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One domain row's type, read from its value and never from its id alone."""
    row = row or {}
    kind = None
    raw = row.get("value") if isinstance(row.get("value"), dict) else row
    value = str((raw or {}).get("value") or row.get("value") or "").strip()
    ident = (raw or {}).get("id") if isinstance(raw, dict) else row.get("id")
    kind = _TYPE_ALIASES.get(_normalise_word(value))
    if kind is None and isinstance(ident, int):
        kind = _TYPE_IDS.get(ident)
    return {
        "kind": kind or "unrecognised",
        "value": value or None,
        "id": ident if isinstance(ident, int) else None,
        "matchable": kind in MATCHABLE,
        "source": "value" if _normalise_word(value) in _TYPE_ALIASES else ("id" if kind else "neither"),
    }


def tier(row: Optional[Dict[str, Any]], config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One domain row's tier, and whether it is in scope at all."""
    row = row or {}
    config = config or load()
    block = ((config.get("api") or {}).get("domain_tiers") or {})
    raw = row.get("value") if isinstance(row.get("value"), dict) else row
    value = str((raw or {}).get("value") or "").strip()
    ident = (raw or {}).get("id") if isinstance(raw, dict) else row.get("id")
    out_of_scope = _normalise_word(block.get("out_of_scope_value") or "Out Of Scope")
    no_bounty = _normalise_word(block.get("no_bounty_value") or "No Bounty")
    normalised = _normalise_word(value)
    if not value:
        # An absent tier is not an absent restriction. It is read as in scope
        # only when the id says so, and otherwise as unknown, which the caller
        # treats as out of scope.
        for known_id, known_value in (block.get("observed") or {}).items():
            if known_id == ident:
                value = known_value
                normalised = _normalise_word(value)
                break
    return {
        "value": value or None,
        "id": ident if isinstance(ident, int) else None,
        "in_scope": bool(normalised) and normalised != out_of_scope,
        "out_of_scope": normalised == out_of_scope,
        "no_bounty": normalised == no_bounty,
    }


TIER_BANDS_ABSENT = ("No severity bands are published for this tier: the researcher API carries "
                     "the tier's id and its label and nothing about what a finding on it is worth")
# The row-level form of the same fact: the table has a line per asset, so the row
# says what is missing in three words and the tier summary says why in a sentence.
TIER_BANDS_ABSENT_SHORT = "no published bands"


def tier_bands(program: Optional[Dict[str, Any]],
               config: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
    """What a program publishes about its own tiers, keyed by the tier's label.

    A tier label is a display index, not a portable rank: one program's "Tier 1"
    is another program's third row, and the live API has been seen returning ids
    4, 3, 6 and 7 for the four tiers of a single program. So a row that shows a
    label and nothing else implies a judgement it cannot back. This reads the
    program's own tier table where the record carries one - a list of tiers with
    their severity bands - and reports nothing where it does not, which the row
    then says in words.
    """
    config = config or load()
    record = program or {}
    candidates = []
    for holder in (record, (record.get("domains") or {})):
        if not isinstance(holder, dict):
            continue
        for key in ("tiers", "tierDefinitions", "severityTables", "tierBands"):
            value = holder.get(key)
            if isinstance(value, list):
                candidates.extend(value)
    out: Dict[str, Dict[str, Any]] = {}
    for item in candidates:
        if not isinstance(item, dict):
            continue
        label = str(item.get("value") or item.get("name") or item.get("label") or "").strip()
        if not label:
            continue
        bands = item.get("bands") or item.get("severities") or item.get("severity")
        rows = []
        if isinstance(bands, list):
            for band in bands:
                if not isinstance(band, dict):
                    continue
                rows.append({
                    "name": str(band.get("name") or band.get("value") or "").strip() or None,
                    "min": band.get("min", band.get("from")),
                    "max": band.get("max", band.get("to")),
                })
        out[_normalise_word(label)] = {
            "label": label,
            "id": item.get("id") if isinstance(item.get("id"), int) else None,
            "bands": [row for row in rows if row["name"]] or None,
            "note": None if rows else TIER_BANDS_ABSENT,
        }
    return out


def assets_of(program: Optional[Dict[str, Any]], config: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Every domain row in a program record, normalised, in the order published."""
    config = config or load()
    bands = tier_bands(program, config)
    domains = (program or {}).get("domains") or {}
    rows = domains.get("content") if isinstance(domains, dict) else domains
    out: List[Dict[str, Any]] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        kind = asset_type(row.get("type") or {}, config)
        band = tier(row.get("tier") or {}, config)
        published = bands.get(_normalise_word(band["value"])) or {}
        out.append({
            "endpoint": str(row.get("endpoint") or "").strip(),
            "type": kind["kind"],
            "type_value": kind["value"],
            "matchable": kind["matchable"],
            "tier": band["value"],
            # The tier's own id, because the label is a display index: the live
            # API returns tierId 4 for "Tier 1" on one program and 4, 3, 6 and 7
            # for four different tiers on another. A label with no id beside it
            # cannot be traced back to the row the program published.
            "tier_id": band["id"],
            "tier_bands": published.get("bands") or None,
            "tier_note": (TIER_BANDS_ABSENT_SHORT if published.get("bands") is None
                          else None) or published.get("note") or TIER_BANDS_ABSENT_SHORT,
            "in_scope": band["in_scope"],
            "no_bounty": band["no_bounty"],
            "description": str(row.get("description") or "").strip(),
            "required_skills": row.get("requiredSkills") or [],
        })
    return out


def _rate_of(program: Optional[Dict[str, Any]]) -> Optional[int]:
    rules = ((program or {}).get("rulesOfEngagement") or {}).get("content") or {}
    value = ((rules.get("testingRequirements") or {}).get("automatedTooling"))
    return value if isinstance(value, int) else None


PLACEHOLDER = re.compile(r"[<{]\s*username\s*[>}]", re.I)


def manifest(program: Optional[Dict[str, Any]], *,
             username: Optional[str] = None,
             config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The program as an inventory: assets, rules, the gaps a run must respect, and the limits.

    This is what makes a scope come from Intigriti rather than from typing: the
    assets, their tiers and the rules of engagement are read from the record the
    researcher API returned, and every gap between what the program published and
    what a run can honour is named rather than smoothed over.
    """
    config = config or load()
    program = program or {}
    api = config.get("api") or {}
    rows = assets_of(program, config)
    in_scope = [row for row in rows if row["in_scope"]]
    excluded = [row for row in rows if not row["in_scope"]]
    rules = ((program.get("rulesOfEngagement") or {}).get("content") or {})
    requirements = rules.get("testingRequirements") or {}
    rate = _rate_of(program)
    header = str(requirements.get("requestHeader") or "").strip()
    agent = str(requirements.get("userAgent") or "").strip()
    description = str(rules.get("description") or "")

    gaps: List[Dict[str, Any]] = []
    if rate is None:
        gaps.append({
            "id": "rate_not_stated",
            "detail": "The program publishes no automated-tooling rate (automatedTooling is null). "
                      "That is not a rate of zero and not a permission: the run's rate is the "
                      "caller's, and it is recorded as the caller's.",
        })
    elif rate == 0:
        gaps.append({
            "id": "rate_zero",
            "detail": "The program publishes an automated-tooling rate of 0, which is not a "
                      "permission to send any request.",
        })
    for label, value in (("request_header", header), ("user_agent", agent)):
        if value and PLACEHOLDER.search(value):
            filled = PLACEHOLDER.sub(str(username).strip(), value) if username else None
            gaps.append({
                "id": "%s_placeholder" % label,
                "detail": ("The program requires %r, which names the researcher's Intigriti "
                           "username." % value) + (
                    " Rendered with the username given: %r." % filled if filled else
                    " No username was given, so a run cannot form it and must not send the "
                    "placeholder as a literal value."),
                "formable": bool(filled),
            })
    if rules.get("safeHarbour") is False:
        gaps.append({
            "id": "no_safe_harbour",
            "detail": "The program records no safe harbour. Not a prohibition: a risk the run "
                      "record names.",
        })
    if excluded:
        gaps.append({
            "id": "assets_out_of_scope",
            "detail": "%d asset(s) carry the Out Of Scope tier and are excluded from every "
                      "scope decision." % len(excluded),
        })
    unmatchable = [row for row in in_scope if not row["matchable"]]
    if unmatchable:
        gaps.append({
            "id": "assets_not_matchable",
            "detail": "%d in-scope asset(s) are of a type this repository cannot reach by host: "
                      "%s. A scan of one needs the package or the device, not a URL."
                      % (len(unmatchable),
                         ", ".join(sorted({row["type"] for row in unmatchable}))),
        })

    return {
        "program": {
            "id": program.get("id"),
            "handle": program.get("handle"),
            "name": program.get("name"),
            "status": ((program.get("status") or {}).get("value")),
            "type": ((program.get("type") or {}).get("value")),
            "confidentiality": ((program.get("confidentialityLevel") or {}).get("value")),
            "industry": program.get("industry"),
            "min_bounty": program.get("minBounty"),
            "max_bounty": program.get("maxBounty"),
            "web_link": ((program.get("webLinks") or {}).get("detail")),
        },
        "versions": {
            "domains": {
                "id": ((program.get("domains") or {}).get("id")),
                "created_at": ((program.get("domains") or {}).get("createdAt")),
            },
            "rules": {
                "id": ((program.get("rulesOfEngagement") or {}).get("id")),
                "created_at": ((program.get("rulesOfEngagement") or {}).get("createdAt")),
            },
        },
        "assets": {
            "count": len(rows),
            "in_scope": len(in_scope),
            "out_of_scope": len(excluded),
            "by_type": _count(rows, "type"),
            "by_tier": _count(rows, "tier"),
            "tiers": _tier_summary(rows),
            "rows": rows,
        },
        "rules": {
            "automated_tooling_per_second": rate,
            "per_minute": rate * 60 if isinstance(rate, int) else None,
            "user_agent": agent or None,
            "request_header": header or None,
            "intigriti_me": requirements.get("intigritiMe"),
            "safe_harbour": rules.get("safeHarbour"),
            "description_chars": len(description),
            "description_sha256": hashlib.sha256(description.encode("utf-8")).hexdigest() if description else None,
            "description": description or None,
        },
        "gaps": gaps,
        "limits": _limits(api, config),
    }


def record_as_payload(record: Any) -> Dict[str, Any]:
    """A parsed Program, in the shape the researcher API answers with.

    The engine reads the API into dataclasses and the tools read the saved JSON
    directly, so the manifest has two ways in and one definition. This is the
    adapter, not a second reading: every field it names is one the dataclass
    already carries, and a field the API did not send stays absent rather than
    being filled with a guess.
    """
    if isinstance(record, dict):
        return record
    domains = [
        {
            "id": getattr(domain, "domain_id", "") or None,
            "type": {"id": getattr(domain, "type_id", None), "value": getattr(domain, "type_name", "") or ""},
            "tier": {"id": getattr(domain, "tier_id", None), "value": getattr(domain, "tier_name", "") or ""},
            "endpoint": getattr(domain, "identifier", "") or "",
            "description": getattr(domain, "description", "") or "",
        }
        for domain in getattr(record, "domains", ()) or ()
    ]
    rules = getattr(record, "rules", None)
    requirements = getattr(rules, "requirements", None) if rules else None
    return {
        "id": getattr(record, "program_id", None),
        "handle": getattr(record, "handle", "") or "",
        "name": getattr(record, "name", "") or "",
        "status": {"value": getattr(record, "status", "") or ""},
        "type": {"value": getattr(record, "type", "") or ""},
        "confidentialityLevel": {"value": getattr(record, "confidentiality", "") or ""},
        "minBounty": getattr(record, "min_bounty", None),
        "maxBounty": getattr(record, "max_bounty", None),
        "webLinks": {"detail": getattr(record, "web_link", "") or ""},
        "domains": {
            "id": getattr(record, "domains_version_id", "") or None,
            "createdAt": getattr(record, "domains_created_at", None),
            "content": domains,
        },
        "tiers": list(getattr(record, "tiers", ()) or ()),
        "rulesOfEngagement": {
            "id": getattr(rules, "version_id", None) if rules else None,
            "createdAt": getattr(rules, "created_at", None) if rules else None,
            "content": {
                "description": getattr(rules, "description", "") or "" if rules else "",
                "safeHarbour": getattr(rules, "safe_harbour", None) if rules else None,
                "testingRequirements": {
                    "automatedTooling": getattr(requirements, "automated_tooling", None),
                    "userAgent": getattr(requirements, "user_agent", None),
                    "requestHeader": getattr(requirements, "request_header", None),
                    "intigritiMe": getattr(requirements, "intigriti_me", None),
                },
            },
        },
    }


def manifest_from_record(record: Any, *, username: Optional[str] = None,
                         config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The inventory for a record the engine already parsed."""
    return manifest(record_as_payload(record), username=username, config=config)


def _tier_summary(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Each tier on the card once, with its id, its bands, and what it cannot say."""
    seen: Dict[str, Dict[str, Any]] = {}
    for row in rows or []:
        label = row.get("tier")
        if not label:
            continue
        key = _normalise_word(label)
        entry = seen.setdefault(key, {
            "label": label,
            "ids": [],
            "bands": row.get("tier_bands") or None,
            "note": (TIER_BANDS_ABSENT if row.get("tier_bands") is None
                     else None) or row.get("tier_note") or TIER_BANDS_ABSENT,
            "assets": 0,
        })
        entry["assets"] += 1
        if row.get("tier_id") is not None and row["tier_id"] not in entry["ids"]:
            entry["ids"].append(row["tier_id"])
    return sorted(seen.values(), key=lambda item: (-item["assets"], str(item["label"])))


def _count(rows: Iterable[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        name = str(row.get(key) or "unknown")
        counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items()))


def _limits(api: Dict[str, Any], config: Dict[str, Any]) -> List[Dict[str, str]]:
    limits = [
        {"id": str(item.get("what")), "detail": str(item.get("consequence") or "")}
        for item in api.get("not_exposed") or []
    ]
    limits.append({
        "id": "detail_403",
        # This entry exists to tell a reader what a 403 can mean, not to report a
        # property of the platform: the count depends on whose account is asking,
        # and the first count taken here was a sample of twenty measured through a
        # path that could not tell restriction from outage.
        "detail": "A 403 on the single-program call is restricted access, and it has four causes: "
                  "the token lacks the permission the endpoint needs; the program's terms have not "
                  "been accepted again since it changed them; the account is not identity-checked, "
                  "which some programs require before their detail is readable; or the request went "
                  "over 600 reads per 5 minutes. How many programs that affects depends on the "
                  "account, not on the platform: for this user's account another agent counted 237 "
                  "programs on 2026-12-22, of which 173 are readable and 64 restricted, with no "
                  "Forbidden at all once the program URL used the company handle.",
    })
    limits.append({
        "id": "value_spellings",
        "detail": "The live API spells domain types Url, iOS and IpRange, and carries Tier 4 and "
                  "Tier 5 although the published table lists neither. Values are read, never ids.",
    })
    limits.append({
        "id": "page_cap",
        "detail": "The programs list returns 50 records by default and accepts limit up to 500.",
    })
    limits.append({
        "id": "no_offline_copy",
        "detail": "Nothing here fetches: this tool reads a saved program record, so a stale file "
                  "is a stale inventory and the version ids in the output are what say so.",
    })
    return limits


def severity_for_cvss(score: Any, config: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Intigriti's level for a CVSS score, from the ranges Intigriti publishes."""
    config = config or load()
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if value <= 0.0 or value > 10.0:
        return None
    for level in ((config.get("severity_scale") or {}).get("levels") or []):
        if float(level.get("min")) <= value <= float(level.get("max")):
            return dict(level)
    return None


def _vector_problem(vector: Any) -> Optional[str]:
    text = str(vector or "").strip()
    if not text:
        return "no CVSS vector was given"
    if not re.match(r"^CVSS:(3\.[01]|4\.0)/", text):
        return ("the vector %r is not a CVSS 3.0, 3.1 or 4.0 vector, which are the versions "
                "Intigriti's calculator produces" % text[:40])
    return None


def match_target(assets: Iterable[Dict[str, Any]], target: str) -> Dict[str, Any]:
    """Which asset a target belongs to, and whether that asset is in scope.

    Three kinds can be matched, and each is matched by its own rule rather than by
    a substring: a URL by host and the path prefix it was published with, a
    wildcard by host suffix (a strict subdomain, never the apex), an IP range by
    membership in the CIDR. The rest are reported as unmatched with the reason,
    because a Device row cannot be reached by a host and saying "not in scope"
    about it would be a different claim.
    """
    raw = str(target or "").strip()
    if not raw:
        return {"matched": False, "in_scope": False, "asset": None,
                "reason": "no target was given"}
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    path = parsed.path or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None

    best: Optional[Tuple[int, int, Dict[str, Any], str]] = None
    unmatched: List[str] = []
    for row in assets:
        endpoint = str(row.get("endpoint") or "").strip()
        kind = row.get("type")
        if not endpoint:
            continue
        if kind == "ip_range" and address is not None:
            try:
                network = ipaddress.ip_network(endpoint, strict=False)
            except ValueError:
                unmatched.append("%s (not a CIDR block)" % endpoint)
                continue
            if address in network:
                best = _better(best, (1, len(str(network.netmask)), row,
                                      "the address is inside %s" % endpoint))
            continue
        if kind == "wildcard":
            suffix = endpoint[2:] if endpoint.startswith("*.") else endpoint.lstrip("*.")
            suffix = suffix.strip().lower().rstrip(".")
            if host and suffix and host.endswith("." + suffix):
                best = _better(best, (2, len(suffix), row,
                                      "the host is a subdomain of %s" % suffix))
            continue
        if kind == "url":
            published = urlsplit(endpoint if "://" in endpoint else "//" + endpoint)
            published_host = (published.hostname or "").strip().lower().rstrip(".")
            if not published_host or published_host != host:
                continue
            prefix = published.path or ""
            if prefix and prefix != "/" and not (path == prefix or path.startswith(prefix.rstrip("/") + "/")):
                unmatched.append("%s (path outside %s)" % (endpoint, prefix))
                continue
            best = _better(best, (3, len(prefix), row,
                                  "the target is under the published URL %s" % endpoint))

    if best is None:
        reachable = [row for row in assets if row.get("matchable")]
        return {
            "matched": False,
            "in_scope": False,
            "asset": None,
            "reason": ("no in-scope asset matches %s; %d asset(s) of a type this can match were "
                       "checked%s" % (raw, len(reachable),
                                      ("; " + "; ".join(unmatched[:3])) if unmatched else "")),
        }
    row = best[2]
    return {
        "matched": True,
        "in_scope": bool(row.get("in_scope")),
        "asset": row,
        "reason": best[3] + ("; the asset's tier is %s" % row.get("tier") if row.get("tier") else ""),
    }


def _better(current, candidate):
    """The more specific of two matching assets.

    A URL row that matches is more specific than a wildcard for the same host: it
    names the host exactly and the path it was published with, and a report filed
    against the wildcard loses that. Rank first, then the length of the suffix or
    the prefix, so the deepest matching row wins within a kind.
    """
    if current is None or candidate[:2] > current[:2]:
        return candidate
    return current


def class_name(kind: Any) -> Optional[str]:
    """The library's name for a class id, so a suggestion reads as a sentence."""
    from engine import class_library

    wanted = str(kind or "").strip()
    for row in class_library.CLASSES:
        if row.get("id") == wanted:
            return str(row.get("name") or wanted)
    return wanted or None


def offsite_poc(text: str) -> List[str]:
    """Hosts in this text where a proof of concept should not be hosted."""
    found: List[str] = []
    for match in re.finditer(r"https?://([^\s/)\"'<>]+)", str(text or ""), re.I):
        host = match.group(1).lower().split(":")[0]
        for blocked in _OFFSITE_POC_HOSTS:
            if host == blocked or host.endswith("." + blocked):
                if blocked not in found:
                    found.append(blocked)
                break
    return found


def _evidence_problem(finding: Dict[str, Any]) -> Optional[str]:
    items = [item for item in (finding.get("evidence") or []) if isinstance(item, dict)]
    if not items:
        return ("no evidence was given. A submission with no request, response or marker is the "
                "unverified output Intigriti's code of conduct says may be closed without "
                "response")
    if not any(str(item.get("excerpt") or "").strip() for item in items):
        return "every evidence item is empty, so there is nothing in the report to check"
    return None


# How hard a problem blocks a submission, when there is more than one. The
# attestation comes first because nothing else can be judged until the run is
# allowed to exist; an asset the program excludes next, because the platform
# closes the report rather than arguing about it; then the score, then the
# evidence, which a triager asks for instead of closing. Anything unlisted comes
# after those, and a warning always comes after a refusal.
_PROBLEM_ORDER = {
    "ai_disclosure": 0,
    "asset": 1,
    "endpoint": 2,
    "title": 2,
    "cvss": 3,
    "severity": 3,
    "details": 4,
    "impact": 5,
    "attachments": 6,
}


def order_problems(problems: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The problems in the order a reader should meet them.

    A refusal screen that shows ten problems in the order the checks happen to
    run reads as a wall of red, which is the same as a generic failure. The
    hardest-blocking comes first, warnings last, and the order the checks ran is
    kept within a rank so two runs of the same finding read the same way.
    """
    indexed = list(enumerate(problems or []))
    indexed.sort(key=lambda pair: (
        bool(pair[1].get("blocking") is False),
        _PROBLEM_ORDER.get(str(pair[1].get("field") or ""), len(_PROBLEM_ORDER)),
        pair[0],
    ))
    return [item for _, item in indexed]


def compose(finding: Optional[Dict[str, Any]], inventory: Optional[Dict[str, Any]], *,
            conduct: Optional[Dict[str, Any]] = None,
            config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The submission draft in Intigriti's fields, or the reasons it cannot be one.

    A refusal here is not a failure of the tool: it is the sentence a researcher
    would otherwise read from a triager three days later. Each problem names the
    field, the reason, and the rule it came from.
    """
    config = config or load()
    finding = finding or {}
    inventory = inventory or {}
    problems: List[Dict[str, Any]] = []

    def refuse(field: str, reason: str, quote: Optional[str] = None) -> None:
        problems.append({"field": field, "reason": reason, "quote": quote, "blocking": True})

    def warn(field: str, reason: str, quote: Optional[str] = None) -> None:
        problems.append({"field": field, "reason": reason, "quote": quote, "blocking": False})

    conduct = conduct or {}
    if conduct.get("status") != intigriti_conduct.ALLOWED:
        refuse("ai_disclosure", "the code of conduct's questions are not answered for this "
                                "finding: %s" % (conduct.get("message") or "no attestation was recorded"),
               intigriti_conduct.quote("personal_verification", config))

    score = finding.get("cvss_score")
    level = severity_for_cvss(score, config)
    if score in (None, ""):
        refuse("cvss", "no CVSS score was given, and Intigriti's severity is read from the score")
    elif level is None:
        refuse("cvss", "a CVSS score of %r is outside 0.1-10.0; 0.0 is unscored and is not a "
                       "severity Intigriti's scale carries" % (score,))
    vector_problem = _vector_problem(finding.get("cvss_vector"))
    if vector_problem:
        refuse("cvss", vector_problem)

    if str(finding.get("severity") or "").strip().lower() in ("info", "informational"):
        refuse("severity", "an informational finding has no severity on Intigriti's five-level "
                           "scale, so there is nothing to submit under it")
    declared = str(finding.get("severity") or "").strip().lower()
    if declared and level and declared not in ("info", "informational") and declared != level["id"]:
        refuse("severity", "the finding calls this %s and a CVSS score of %s is %s on "
                           "Intigriti's scale; the score decides" % (declared, score, level["name"]))

    asset_target = str(finding.get("asset") or finding.get("target") or "").strip()
    match = match_target(inventory.get("assets", {}).get("rows") or [], asset_target)
    if not match.get("matched"):
        refuse("asset", match.get("reason") or "the asset does not match a listed asset")
    elif not match.get("in_scope"):
        refuse("asset", "the asset is listed but its tier excludes it: %s" % (match.get("reason") or ""),
               intigriti_conduct.quote("strict_scope", config) or
               ((config.get("code_of_conduct") or {}).get("other_rules") or [{}])[0].get("text"))

    endpoint = str(finding.get("endpoint") or "").strip()
    if not endpoint:
        warn("endpoint", "no endpoint was given; Intigriti marks it optional but recommended")
    elif match.get("matched"):
        inner = match_target([match["asset"]], endpoint)
        if not inner.get("matched"):
            refuse("endpoint", "the endpoint %s is not under the asset it is reported against (%s)"
                   % (endpoint, match["asset"].get("endpoint")))

    evidence_problem = _evidence_problem(finding)
    if evidence_problem:
        refuse("details", evidence_problem, intigriti_conduct.quote("unverified_output", config))

    for field in ("title", "details", "impact"):
        if not str(finding.get(field) or "").strip():
            refuse(field, "Intigriti's form requires this field and the finding does not carry it")

    hosted = offsite_poc(json.dumps(finding, default=str))
    if hosted:
        refuse("attachments", "the report points at a proof of concept or recording hosted off the "
                              "platform (%s). The code of conduct asks for it as an attachment "
                              "instead" % ", ".join(hosted),
               intigriti_conduct.quote("poc_hosting", config) or
               next((rule.get("text") for rule in (config.get("code_of_conduct") or {}).get("other_rules") or []
                     if rule.get("id") == "poc_hosting"), None))

    if conduct.get("ai_used") is True and not str(conduct.get("disclosure") or "").strip():
        refuse("ai_disclosure", "AI was used and the disclosure is empty",
               intigriti_conduct.quote("disclosure", config))

    first_seen = finding.get("first_seen")
    if first_seen:
        warn("first_seen", "the finding was first seen %s; Intigriti's code of conduct expects a "
                           "live-target finding to be reported within 48 hours unless more time is "
                           "needed to investigate and write it up" % first_seen)

    draft = {
        "platform": "intigriti",
        "program": (inventory.get("program") or {}),
        "versions": (inventory.get("versions") or {}),
        "fields": _fields(finding, match, level, conduct),
        "severity": level,
        "ai_disclosure": intigriti_conduct.disclosure_sentence(conduct),
        "attachments_note": ((config.get("submission") or {}).get("fields") or [{}])[-1].get("note"),
        "submission": "composed here; Intigriti's researcher API has no submission endpoint, so "
                      "this is text for the web form",
    }
    return {
        "state": REFUSED if any(item["blocking"] for item in problems) else READY,
        "problems": order_problems(problems),
        "draft": draft if not any(item["blocking"] for item in problems) else None,
        "asset_match": match,
    }


def _fields(finding: Dict[str, Any], match: Dict[str, Any], level: Optional[Dict[str, Any]],
            conduct: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The form's fields, in the order Intigriti's guide asks for them."""
    fields = [
        {"id": "title", "label": "Submission title", "value": str(finding.get("title") or "").strip()},
        {"id": "asset", "label": "Asset the testing was performed on",
         "value": (match.get("asset") or {}).get("endpoint") or str(finding.get("asset") or ""),
         "tier": (match.get("asset") or {}).get("tier")},
        {"id": "endpoint", "label": "Endpoint where the vulnerable component can be found",
         "value": str(finding.get("endpoint") or "").strip() or None},
        {"id": "vulnerability_type", "label": "Type of vulnerability",
         "value": finding.get("vulnerability_type") or class_name(finding.get("kind")),
         "class": finding.get("kind"),
         "needs_pick": True,
         "note": "Intigriti's form offers its own list and the API does not carry it, so this is "
                 "a suggestion to confirm in the form"},
        {"id": "cvss", "label": "CVSS score and vector",
         "value": {"score": finding.get("cvss_score"), "vector": finding.get("cvss_vector")},
         "severity": level},
        {"id": "details", "label": "Details and reproduction steps",
         "value": str(finding.get("details") or "").strip()},
        {"id": "impact", "label": "Impact", "value": str(finding.get("impact") or "").strip()},
        {"id": "remediation", "label": "Recommended solution",
         "value": str(finding.get("remediation") or "").strip() or None},
        {"id": "testing_ip", "label": "IP address used during testing",
         "value": str(finding.get("testing_ip") or "").strip() or None},
        {"id": "attachments", "label": "Attachments",
         "value": [item.get("label") for item in (finding.get("evidence") or []) if isinstance(item, dict)],
         "note": "the request, the response and any screenshot go here, not on a third-party host"},
        {"id": "ai_disclosure", "label": "Use of AI (the code of conduct requires this)",
         "value": intigriti_conduct.disclosure_sentence(conduct) or None},
    ]
    return fields

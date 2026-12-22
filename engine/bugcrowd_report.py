# -*- coding: utf-8 -*-
"""Bugcrowd's scope, brief and submission shape, in one place.

A report written for one platform and translated at submission time is a report
written twice, and the second writing is the one done in a hurry. So the finding
is shaped here, in the fields Bugcrowd's own form asks for, from what Bugcrowd
actually publishes:

  * the scope, read from `GET /v1/engagements/{id}/scope`: in-scope targets with
    a type, a value and a target group; out-of-scope rows with a reason; and
    `vrt_exclusions`, which is the platform's own structured way of saying a
    vulnerability class is not wanted on this engagement;
  * the brief, read from `GET /v1/engagements/{id}/brief`: markdown, plus
    structured safe harbour, collaboration, disclosure and reward range. The
    brief supersedes the platform terms, so it is the layer that decides;
  * the severity, which on Bugcrowd is a pick from the Vulnerability Rating
    Taxonomy and not a score - `engine.bugcrowd_vrt` does that mapping, and this
    module refuses a finding the taxonomy does not describe rather than filing it
    under a heading that is nearly right;
  * the submission fields from Bugcrowd's own guide: summary title, target,
    technical severity, vulnerability details (location and description) and
    attachments, with the form's 25,000-character limit and its "cannot be edited
    after submitting" rule.

What this module will not do, stated as limits rather than as behaviour:

  * it does not submit. `POST /v1/submissions` is documented as "Coming Soon" and
    says of itself "This endpoint is not available yet", so the draft is text for
    the web form;
  * it does not convert a CVSS score into a VRT entry, or the other way round;
  * it does not decide that a subdomain of a listed host is out of scope, and it
    does not decide that it is safely in scope either: it matches the host to the
    listed target, composes the report against it, and says in the draft that the
    brief decides whether subdomains are included;
  * it cannot read a prose exclusion out of the brief. The structured scope and
    the structured `vrt_exclusions` are what this build reads; a sentence in the
    brief that excludes something is carried as text for a person to read.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from engine import bugcrowd_vrt

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE_DIR, "config", "bugcrowd.json")
MAP_PATH = os.path.join(BASE_DIR, "config", "bugcrowd_vrt_map.json")

READY = "ready"
REFUSED = "refused"

# Hosts where a proof of concept should not be published: the terms ask for the
# evidence as an attachment, and name YouTube and Imgur as the examples of a
# public host. The list is file and video hosts, not every host: a link to an
# advisory or a CVE is a reference, and the rule is about hosting the
# reproduction.
_PUBLIC_POC_HOSTS = (
    "youtube.com", "youtu.be", "vimeo.com", "streamable.com", "loom.com",
    "drive.google.com", "docs.google.com", "dropbox.com", "wetransfer.com",
    "1drv.ms", "onedrive.live.com", "box.com", "mega.nz", "mediafire.com",
    "gist.github.com", "pastebin.com", "ghostbin.com", "transfer.sh", "file.io",
    "imgur.com", "streamja.com", "gofile.io", "anonfiles.com", "streamable.com",
)

# How a listed target's value is matched. The scope object carries a `type` per
# row, but the documented enum for it is not published with the reference, so the
# value decides the match and the type is carried through for the reader. A
# matcher that trusted an unlisted enum would refuse every target on the day the
# enum grew a word.
_HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def load(path: Optional[str] = None) -> Dict[str, Any]:
    return bugcrowd_vrt.load_config(path or CONFIG_PATH)


def class_map(path: Optional[str] = None) -> Dict[str, Any]:
    """The class-to-VRT table, with the taxonomy it was written against."""
    target = path or MAP_PATH
    key = "map:%s" % target
    if key in bugcrowd_vrt.CACHE:
        return bugcrowd_vrt.CACHE[key]
    with open(target, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    bugcrowd_vrt.CACHE[key] = payload
    return payload


def _normalise(value: Any) -> str:
    return str(value or "").strip()


def _host(value: str) -> str:
    text = _normalise(value)
    if not text:
        return ""
    parsed = urlsplit(text if "://" in text else "//" + text)
    return (parsed.hostname or "").strip().lower().rstrip(".")


def _path(value: str) -> str:
    text = _normalise(value)
    if not text:
        return ""
    parsed = urlsplit(text if "://" in text else "//" + text)
    return parsed.path or ""


def _digest(text: str) -> Optional[str]:
    if not text:
        return None
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def target_rows(scope: Optional[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """The scope's in-scope and out-of-scope rows, normalised, in published order."""
    scope = scope or {}
    in_scope: List[Dict[str, Any]] = []
    for row in scope.get("in_scope") or []:
        if not isinstance(row, dict):
            continue
        in_scope.append({
            "id": row.get("id"),
            "type": _normalise(row.get("type")) or None,
            "value": _normalise(row.get("value")),
            "description": _normalise(row.get("description")) or None,
            "target_group": _normalise(row.get("target_group_name")) or None,
            "target_group_description": _normalise(row.get("target_group_description")) or None,
            "categories": [str(item) for item in (row.get("categories") or [])],
            "reward_range": row.get("reward_range") or None,
            "redacted": _normalise(row.get("value")) == "REDACTED",
        })
    out_of_scope: List[Dict[str, Any]] = []
    for row in scope.get("out_of_scope") or []:
        if not isinstance(row, dict):
            continue
        out_of_scope.append({
            "type": _normalise(row.get("type")) or None,
            "value": _normalise(row.get("value")),
            "reason": _normalise(row.get("reason")) or None,
        })
    return in_scope, out_of_scope


def exclusions(scope: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The engagement's structured class exclusions, as rows a report can check.

    `exclusion_type` is the field that says how hard the exclusion is. The
    reference's own sample shows "conditional"; no published enum lists the rest,
    so a value other than "conditional" is read as an exclusion that applies
    (the safe reading: it is a list of things the program said it does not want),
    and the type is carried through so a reader can see which word it was.
    """
    rows: List[Dict[str, Any]] = []
    for row in (scope or {}).get("vrt_exclusions") or []:
        if not isinstance(row, dict):
            continue
        ids = []
        for item in row.get("vrt_ids") or []:
            if isinstance(item, dict):
                ids.append({"vrt_id": _normalise(item.get("id")), "version": _normalise(item.get("version"))})
        rows.append({
            "id": row.get("id"),
            "vrt_ids": ids,
            "exclusion_type": _normalise(row.get("exclusion_type")) or None,
            "conditional": _normalise(row.get("exclusion_type")).lower() == "conditional",
            "all_targets": bool(row.get("all_targets")),
            "targets": [{"id": item.get("id"), "name": _normalise(item.get("name"))}
                        for item in (row.get("targets") or []) if isinstance(item, dict)],
            "target_groups": [{"id": item.get("id"), "name": _normalise(item.get("name"))}
                              for item in (row.get("target_groups") or []) if isinstance(item, dict)],
            "notes": _normalise(row.get("notes")) or None,
        })
    return rows


def brief_rules(brief: Optional[Dict[str, Any]], config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """What the brief says about automation, read narrowly and carried as quotes.

    The brief is markdown, and it supersedes the platform terms, so the gate has
    to read it. What it can read is a named, small set of phrases: a prohibition
    on automated tools, and a numeric rate. Everything else is a gap a person
    sees. A keyword read that claimed more than that would be the thing this
    repository refuses elsewhere: a prose rule turned into a permission.
    """
    config = config or load()
    brief = brief or {}
    text = "\n\n".join(
        part for part in (
            _normalise(brief.get("description")),
            _normalise(brief.get("targets_overview")),
            _normalise(brief.get("additional_information")),
        ) if part
    )
    lowered = text.lower()
    prohibitions = [
        "automated tools are not permitted",
        "automated testing is prohibited",
        "automated scanning is prohibited",
        "do not use automated tools",
        "no automated tools",
        "no automated scanning",
        "automated testing is not permitted",
        "automated scanners are not allowed",
    ]
    found = [phrase for phrase in prohibitions if phrase in lowered]
    forbidden_sentence = None
    if found:
        position = lowered.find(found[0])
        forbidden_sentence = _sentence_around(text, position, position + len(found[0]))
    rate = None
    rate_quote = None
    for match in re.finditer(
            r"(?:no more than|maximum of|max(?:imum)?|at most|under|below|fewer than|less than)"
            r"\s+(\d+)\s+requests?\s+per\s+(second|minute)",
            lowered):
        amount = int(match.group(1))
        per = match.group(2)
        value = amount if per == "second" else max(1, round(amount / 60.0, 4))
        sentence = _sentence_around(text, match.start(), match.end())
        if rate is None or value < rate:
            rate = value
            rate_quote = sentence
    return {
        "automation_forbidden": bool(found),
        "forbidden_phrases": found,
        "forbidden_sentence": forbidden_sentence,
        "rate_per_second": rate,
        "rate_quote": rate_quote,
        "prose_chars": len(text),
        "note": (
            "read from the brief's own text with a named phrase list; a sentence that forbids "
            "automated tools in words this list does not carry is a gap, not a permission"
            if text else "the brief carries no text to read"
        ),
    }


def _sentence_around(text: str, start: int, end: int) -> str:
    left = max(text.rfind(".", 0, start), text.rfind("\n", 0, start)) + 1
    right = text.find(".", end)
    if right == -1:
        right = min(len(text), end + 160)
    return re.sub(r"\s+", " ", text[left:right + 1]).strip()


def manifest(engagement: Optional[Dict[str, Any]], scope: Optional[Dict[str, Any]],
             brief: Optional[Dict[str, Any]], *, config: Optional[Dict[str, Any]] = None,
             handle: Optional[str] = None) -> Dict[str, Any]:
    """An engagement as the inventory a run is planned against.

    Three sources, each one a call the client makes: the engagement, its scope and
    its brief. Every gap between what the engagement published and what a run can
    honour is named here rather than smoothed over.
    """
    config = config or load()
    engagement = engagement or {}
    scope = scope or {}
    brief = brief or {}
    attributes = engagement.get("attributes") if isinstance(engagement.get("attributes"), dict) else engagement
    in_scope, out_of_scope = target_rows(scope)
    excluded = exclusions(scope)
    rules = brief_rules(brief, config)
    version = bugcrowd_vrt.version_note(scope.get("vrt_version"), config)
    redacted = [row for row in in_scope if row.get("redacted")]

    gaps: List[Dict[str, Any]] = []
    if not scope:
        gaps.append({
            "id": "no_scope",
            "detail": "The engagement returned no scope. A run has nothing to be checked against, "
                      "and an empty scope is not a wide one.",
        })
    if redacted:
        gaps.append({
            "id": "scope_redacted",
            "detail": "%d target(s) are returned as REDACTED because the engagement is paused; the "
                      "names are in the web UI only." % len(redacted),
        })
    if rules["rate_per_second"] is None:
        gaps.append({
            "id": "rate_not_stated",
            "detail": "The brief states no numeric request rate this build could read. Bugcrowd's "
                      "platform terms set none either, so the run uses this repository's own rate "
                      "and records it as its own, and the brief may still tighten it.",
        })
    if not rules["automation_forbidden"]:
        gaps.append({
            "id": "automation_rule_from_platform",
            "detail": "The brief carries no prohibition on automated tools that this build's phrase "
                      "list recognises, so the platform's own sentence applies: automation is not "
                      "forbidden, and it must stop the moment the target shows strain. The run "
                      "carries that stop condition rather than assuming a permission.",
        })
    else:
        gaps.append({
            "id": "automation_forbidden_by_brief",
            "detail": "The brief forbids automated tools in its own words (%s). The brief supersedes "
                      "the platform terms, so the run is refused."
                      % ", ".join(repr(item) for item in rules["forbidden_phrases"]),
        })
    if version.get("state") == "differs":
        gaps.append({"id": "vrt_version_differs", "detail": version.get("note")})
    if excluded:
        gaps.append({
            "id": "vrt_exclusions",
            "detail": "%d class exclusion(s) apply to this engagement; a finding whose VRT entry is "
                      "on one of them is refused at submission." % len(excluded),
        })
    if out_of_scope:
        gaps.append({
            "id": "out_of_scope_rows",
            "detail": "%d row(s) are listed as out of scope with a reason. Testing is only on the "
                      "listed targets, so these are refused rather than ranked." % len(out_of_scope),
        })
    if brief.get("safe_harbor_status") is None:
        gaps.append({
            "id": "no_safe_harbour",
            "detail": "The brief records no safe harbour. Not a prohibition: a risk the run record "
                      "names.",
        })
    if handle is None:
        gaps.append({
            "id": "handle_not_supplied",
            "detail": "No Bugcrowd handle was supplied. The API does not expose one, so a brief that "
                      "requires the researcher's handle in a header cannot be rendered here.",
        })

    return {
        "platform": "bugcrowd",
        "engagement": {
            "id": engagement.get("id"),
            "code": attributes.get("code"),
            "name": attributes.get("name"),
            "state": attributes.get("state"),
            "type": attributes.get("engagement_type"),
            "tagline": attributes.get("tagline"),
            "industry": attributes.get("industry"),
            "safe_harbor_status": attributes.get("safe_harbor_status"),
            "is_demo": attributes.get("is_demo"),
            "starts_at": attributes.get("starts_at"),
            "ends_at": attributes.get("ends_at"),
        },
        "scope": {
            "vrt_version": scope.get("vrt_version"),
            "vrt_version_state": version.get("state"),
            "last_updated_at": scope.get("last_updated_at"),
            "counts": {
                "in_scope": len(in_scope),
                "out_of_scope": len(out_of_scope),
                "vrt_exclusions": len(excluded),
                "by_type": _count(in_scope, "type"),
            },
            "in_scope": in_scope,
            "out_of_scope": out_of_scope,
            "vrt_exclusions": excluded,
        },
        "brief": {
            "version_id": brief.get("version_id"),
            "published_at": brief.get("published_at"),
            "name": brief.get("name"),
            "safe_harbor_status": brief.get("safe_harbor_status"),
            "collaboration_enabled": brief.get("collaboration_enabled"),
            "disclosure": brief.get("disclosure"),
            "reward_range": brief.get("reward_range"),
            "resources": brief.get("resources") or [],
            "sections": {
                "description_chars": len(_normalise(brief.get("description"))),
                "targets_overview_chars": len(_normalise(brief.get("targets_overview"))),
                "additional_information_chars": len(_normalise(brief.get("additional_information"))),
                "description_sha256": _digest(_normalise(brief.get("description"))),
                "targets_overview_sha256": _digest(_normalise(brief.get("targets_overview"))),
            },
            # The text itself, so a person reads what the brief says instead of
            # this build's reading of it.
            "description": _normalise(brief.get("description")) or None,
            "targets_overview": _normalise(brief.get("targets_overview")) or None,
            "additional_information": _normalise(brief.get("additional_information")) or None,
        },
        "rules": {
            "automation_forbidden_by_brief": rules["automation_forbidden"],
            "automation_phrases": rules["forbidden_phrases"],
            "brief_rate_per_second": rules["rate_per_second"],
            "brief_rate_quote": rules["rate_quote"],
            "platform_automation_quote": ((config.get("standard_disclosure_terms") or {}).get("automation") or {}).get("quote"),
            "brief_supersedes": ((config.get("standard_disclosure_terms") or {}).get("brief_supersedes") or {}).get("quote"),
            "safe_harbour": brief.get("safe_harbor_status") or attributes.get("safe_harbor_status"),
            "read_note": rules["note"],
        },
        "gaps": gaps,
        "limits": _limits(config),
    }


def _count(rows: Iterable[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        name = str(row.get(key) or "unknown")
        counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items()))


def _limits(config: Dict[str, Any]) -> List[Dict[str, str]]:
    limits = [
        {"id": str(item.get("what")), "detail": str(item.get("consequence") or "")}
        for item in ((config.get("api") or {}).get("not_exposed") or [])
    ]
    limits.append({
        "id": "no_offline_copy",
        "detail": "Nothing here fetches: this tool reads saved records, so a stale file is a stale "
                  "inventory and the scope's last_updated_at is what says so.",
    })
    limits.append({
        "id": "no_prose_exclusion",
        "detail": "A sentence in the brief that excludes a target or a class is carried as text; "
                  "the structured scope and vrt_exclusions are what a decision is made from.",
    })
    limits.append({
        "id": "target_type_enum_unpublished",
        "detail": "The scope carries a type per target, and the reference does not publish the enum, "
                  "so a target is matched on its value and the type is carried for the reader.",
    })
    return limits


def match_target(rows: Iterable[Dict[str, Any]], target: str) -> Dict[str, Any]:
    """Which listed target a host, URL or package belongs to.

    The rules are the value's own: a URL by host and the path it was published
    with, a wildcard by strict subdomain, a CIDR by membership, and anything else
    by exact string. A subdomain of a listed host is matched as such and named as
    such, because whether a brief includes subdomains is the brief's to say and
    this build does not answer it either way.
    """
    raw = _normalise(target)
    if not raw:
        return {"matched": False, "in_scope": False, "target": None, "how": None,
                "reason": "no target was given"}
    host = _host(raw)
    path = _path(raw)
    try:
        address = ipaddress.ip_address(host) if host else None
    except ValueError:
        address = None

    best: Optional[Tuple[int, int, Dict[str, Any], str]] = None
    subdomain_of: Optional[Dict[str, Any]] = None
    for row in rows:
        value = _normalise(row.get("value"))
        if not value:
            continue
        if value.startswith("*."):
            suffix = value[2:].lower().rstrip(".")
            if host and suffix and host.endswith("." + suffix):
                best = _better(best, (3, len(suffix), row, "subdomain of the wildcard %s" % value))
            continue
        if "/" in value:
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError:
                network = None
            if network is not None and address is not None and address in network:
                best = _better(best, (4, int(network.prefixlen), row,
                                      "the address is inside %s" % value))
            elif network is not None:
                continue
        if "://" in value:
            listed_host = _host(value)
            listed_path = _path(value)
            if not listed_host or listed_host != host:
                continue
            if listed_path and listed_path != "/" and not (
                    path == listed_path or path.startswith(listed_path.rstrip("/") + "/")):
                continue
            best = _better(best, (5, len(listed_path), row,
                                  "the target is under the listed URL %s" % value))
            continue
        if host and _HOSTNAME_RE.match(value.lower()) and value.lower() == host:
            best = _better(best, (2, len(value), row, "the host is the listed target %s" % value))
            continue
        if host and _HOSTNAME_RE.match(value.lower()) and host.endswith("." + value.lower()):
            if subdomain_of is None:
                subdomain_of = row
            continue
        if value.lower() == raw.lower():
            best = _better(best, (1, len(value), row, "the target is the listed value %s" % value))

    if best is not None:
        row = best[2]
        return {
            "matched": True,
            "in_scope": True,
            "target": row,
            "how": best[3],
            "reason": best[3],
            "subdomain_of": None,
        }
    if subdomain_of is not None:
        return {
            "matched": True,
            "in_scope": True,
            "target": subdomain_of,
            "how": "subdomain_of_listed_host",
            "reason": ("%s is a subdomain of the listed target %s; Bugcrowd's terms put testing on "
                       "listed systems, and whether this brief includes subdomains is the brief's "
                       "to say" % (host, subdomain_of.get("value"))),
            "subdomain_of": subdomain_of,
        }
    return {
        "matched": False,
        "in_scope": False,
        "target": None,
        "how": None,
        "reason": ("no in-scope target matches %s. Testing is only on the systems the brief lists "
                   "under Targets, so this is refused rather than composed" % raw),
    }


def _better(current, candidate):
    """The more specific of two matching targets: rank first, then depth."""
    if current is None or candidate[:2] > current[:2]:
        return candidate
    return current


def match_out_of_scope(rows: Iterable[Dict[str, Any]], target: str) -> Optional[Dict[str, Any]]:
    """Whether an out-of-scope row names this target, which outranks a match."""
    raw = _normalise(target)
    host = _host(raw)
    for row in rows:
        value = _normalise(row.get("value"))
        if not value:
            continue
        if value.startswith("*."):
            suffix = value[2:].lower().rstrip(".")
            if host and host.endswith("." + suffix):
                return row
            continue
        if "://" in value:
            if _host(value) == host:
                return row
            continue
        if "/" in value:
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError:
                network = None
            if network is not None:
                try:
                    if ipaddress.ip_address(host) in network:
                        return row
                except ValueError:
                    pass
                continue
        if value.lower() in (host, raw.lower()):
            return row
        if host and host.endswith("." + value.lower()) and _HOSTNAME_RE.match(value.lower()):
            return row
    return None


def map_finding(finding: Optional[Dict[str, Any]],
                config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Which VRT entry a finding belongs to, and how sure that is.

    Three ways in, in order: the finding names a `vrt_id` itself; the class map
    has a row that names one entry (or a variant the finding's own fields pick);
    or nothing matches and the result is unmapped with the reason. A deprecated
    id is followed through the mapping file and then verified, because a mapping
    that lands nowhere is not an entry.
    """
    config = config or load()
    finding = finding or {}
    mapping = class_map()
    kind = _normalise(finding.get("vrt_class") or finding.get("kind")).lower()

    explicit = _normalise(finding.get("vrt_id"))
    if explicit:
        followed = bugcrowd_vrt.follow_deprecated(explicit, config)
        if followed.get("deprecated"):
            resolved = followed.get("resolved")
            if not resolved:
                return {
                    "state": bugcrowd_vrt.DEPRECATED_UNRESOLVED,
                    "asked": explicit,
                    "entry": None,
                    "priority": {"priority": None, "state": "unknown"},
                    "reason": followed.get("note"),
                    "candidates": [item["vrt_id"] for item in followed.get("targets") or []],
                    "source": "deprecated_mapping",
                }
            entry = resolved.get("entry")
            return {
                "state": bugcrowd_vrt.MAPPED,
                "asked": explicit,
                "entry": entry,
                "priority": bugcrowd_vrt.priority_of(entry),
                "reason": ("the id %s is deprecated; the taxonomy's own mapping moves it to %s at "
                           "version %s" % (explicit, resolved.get("mapped_from") and entry.get("path"),
                                           resolved.get("mapped_at"))),
                "source": "finding",
                "deprecated_from": explicit,
            }
        found = bugcrowd_vrt.resolve(explicit, config)
        if found.get("found"):
            entry = found["entry"]
            return {
                "state": bugcrowd_vrt.MAPPED,
                "asked": explicit,
                "entry": entry,
                "priority": bugcrowd_vrt.priority_of(entry),
                "reason": "the finding named the entry itself",
                "source": "finding",
            }
        return {
            "state": bugcrowd_vrt.UNMAPPED,
            "asked": explicit,
            "entry": None,
            "priority": {"priority": None, "state": "unknown"},
            "reason": found.get("reason"),
            "candidates": found.get("candidates") or [],
            "source": "finding",
        }

    row = (mapping.get("classes") or {}).get(kind)
    if row is None:
        return {
            "state": bugcrowd_vrt.UNMAPPED,
            "asked": None,
            "entry": None,
            "priority": {"priority": None, "state": "unknown"},
            "reason": ("no class map row for %r: this build has no VRT entry for that kind of "
                       "finding, and the taxonomy has to be searched for one" % (kind or "")),
            "candidates": bugcrowd_vrt.search(kind.replace("_", " "), 6, config) if kind else [],
            "source": "class_map",
        }
    if row.get("state") == "unmapped":
        return {
            "state": bugcrowd_vrt.UNMAPPED,
            "asked": None,
            "entry": None,
            "priority": {"priority": None, "state": "unknown"},
            "reason": row.get("why"),
            "candidates": row.get("candidates") or [],
            "source": "class_map",
        }

    chosen = _normalise(finding.get("vrt_variant"))
    if not chosen:
        for rule in row.get("choose") or []:
            when = rule.get("when") or {}
            if all(finding.get(key) == value for key, value in when.items()):
                chosen = _normalise(rule.get("vrt_id"))
                break
    if chosen:
        allowed = [_normalise(item) for item in row.get("variants") or []]
        if allowed and chosen not in allowed and not chosen.startswith(_normalise(row.get("vrt_id"))):
            return {
                "state": bugcrowd_vrt.UNMAPPED,
                "asked": chosen,
                "entry": None,
                "priority": {"priority": None, "state": "unknown"},
                "reason": ("the variant %r is not one of the entries this class can take (%s)"
                           % (chosen, ", ".join(allowed))),
                "candidates": allowed,
                "source": "finding",
            }
        found = bugcrowd_vrt.resolve(chosen, config)
        if found.get("found"):
            entry = found["entry"]
            return {
                "state": bugcrowd_vrt.MAPPED,
                "asked": chosen,
                "entry": entry,
                "priority": bugcrowd_vrt.priority_of(entry),
                "reason": "the finding named the variant",
                "source": "finding",
            }

    found = bugcrowd_vrt.resolve(row.get("vrt_id"), config)
    if not found.get("found"):
        return {
            "state": bugcrowd_vrt.UNMAPPED,
            "asked": row.get("vrt_id"),
            "entry": None,
            "priority": {"priority": None, "state": "unknown"},
            "reason": ("the class map names %r and the taxonomy does not carry it: %s"
                       % (row.get("vrt_id"), found.get("reason"))),
            "candidates": [],
            "source": "class_map",
        }
    entry = found["entry"]
    if row.get("state") == "needs_variant" or entry.get("children"):
        return {
            "state": bugcrowd_vrt.NEEDS_VARIANT,
            "asked": row.get("vrt_id"),
            "entry": entry,
            "priority": bugcrowd_vrt.priority_of(entry),
            "reason": row.get("why"),
            "variants": [_variant_summary(item, config) for item in row.get("variants") or []],
            "source": "class_map",
        }
    return {
        "state": bugcrowd_vrt.MAPPED,
        "asked": row.get("vrt_id"),
        "entry": entry,
        "priority": bugcrowd_vrt.priority_of(entry),
        "reason": row.get("why"),
        "source": "class_map",
    }


def _variant_summary(vrt_id: str, config: Dict[str, Any]) -> Dict[str, Any]:
    found = bugcrowd_vrt.resolve(vrt_id, config)
    entry = found.get("entry") or {}
    priority = bugcrowd_vrt.priority_of(entry)
    return {
        "vrt_id": vrt_id,
        "name": entry.get("name"),
        "priority": priority.get("priority"),
        "priority_state": priority.get("state"),
    }


def excluded_by_engagement(mapping: Dict[str, Any], rows: Iterable[Dict[str, Any]],
                           target_row: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Whether the engagement's own vrt_exclusions name this entry or its parent.

    A scope can exclude a class for every target or for named ones, and the entry
    a report lands on can be a child of the excluded one, so the path is compared
    from the root: excluding `broken_access_control.idor` excludes its variants.
    """
    entry = mapping.get("entry") or {}
    path = _normalise(entry.get("path"))
    if not path:
        return None
    target_id = (target_row or {}).get("id")
    for row in rows:
        if not row.get("all_targets"):
            names = {item.get("id") for item in row.get("targets") or []}
            if target_id is None or target_id not in names:
                continue
        for item in row.get("vrt_ids") or []:
            wanted = _normalise(item.get("vrt_id"))
            if not wanted:
                continue
            if path == wanted or path.startswith(wanted + "."):
                return {"exclusion": row, "vrt_id": wanted}
    return None


def public_poc_hosts(text: str) -> List[str]:
    """Hosts in this text where the terms say a proof of concept should not live."""
    found: List[str] = []
    for match in re.finditer(r"https?://([^\s/)\"'<>]+)", str(text or ""), re.I):
        host = match.group(1).lower().split(":")[0]
        for blocked in _PUBLIC_POC_HOSTS:
            if host == blocked or host.endswith("." + blocked):
                if blocked not in found:
                    found.append(blocked)
                break
    return found


def non_qualifying(finding: Dict[str, Any], config: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Whether the class is on Bugcrowd's own list of issues it does not want.

    The list is the platform's, quoted in config, and the rule is the list's own:
    it strongly suggests not reporting these unless a chained attack with higher
    impact is shown. So the refusal stands unless the finding says it chained one.
    """
    config = config or load()
    kind = _normalise(finding.get("vrt_class") or finding.get("kind")).lower()
    row = (class_map().get("classes") or {}).get(kind) or {}
    if not row.get("non_qualifying"):
        return None
    if finding.get("chained_attack") is True:
        return None
    return {
        "id": "non_qualifying",
        "preamble": ((config.get("standard_disclosure_terms") or {}).get("non_qualifying") or {}).get("preamble"),
        "detail": ("%s is on Bugcrowd's list of submission types that do not qualify for a reward: "
                   "missing HTTP security headers. The platform's own advice is not to report it "
                   "unless a chained attack with higher impact is shown, and this finding does not "
                   "show one." % (row.get("vrt_id") or kind)),
    }


def _evidence_problem(finding: Dict[str, Any]) -> Optional[str]:
    items = [item for item in (finding.get("evidence") or []) if isinstance(item, dict)]
    if not items:
        return ("no evidence was given. Bugcrowd's code of conduct closes a submission that has no "
                "proof of concept and asks for it again, so there is nothing to submit yet")
    if not any(_normalise(item.get("excerpt")) for item in items):
        return "every evidence item is empty, so there is nothing in the report to check"
    return None


def compose(finding: Optional[Dict[str, Any]], inventory: Optional[Dict[str, Any]], *,
            conduct: Optional[Dict[str, Any]] = None,
            config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The submission draft in Bugcrowd's fields, or the reasons it cannot be one.

    A refusal here is not a failure of the tool: it is the sentence a triager
    would otherwise send three days later, in the platform's own terms.
    """
    config = config or load()
    finding = finding or {}
    inventory = inventory or {}
    problems: List[Dict[str, Any]] = []

    def refuse(field: str, reason: str, quote: Optional[str] = None) -> None:
        problems.append({"field": field, "reason": reason, "quote": quote, "blocking": True})

    def warn(field: str, reason: str, quote: Optional[str] = None) -> None:
        problems.append({"field": field, "reason": reason, "quote": quote, "blocking": False})

    # The gate's answers, asked again where the report is written: the report is
    # what the platform's rule about human review is read against.
    conduct = conduct or {}
    if conduct.get("status") != "allowed":
        refuse("human_review", "the platform's questions are not answered for this finding: %s"
               % (conduct.get("message") or "no attestation was recorded"),
               (config.get("code_of_conduct") or {}).get("ai_bullets") and _quote("manual_review", config))

    target_raw = _normalise(finding.get("target") or finding.get("asset"))
    scope = inventory.get("scope") or {}
    rows = scope.get("in_scope") or []
    out_rows = scope.get("out_of_scope") or []
    out_hit = match_out_of_scope(out_rows, target_raw) if target_raw else None
    match = match_target(rows, target_raw)
    if out_hit is not None:
        refuse("target", "the target %s is listed as out of scope (%s). %s"
               % (target_raw, out_hit.get("reason") or "no reason given",
                  (config.get("standard_disclosure_terms") or {}).get("scope_rule", {}).get("quote") or ""))
    elif not match.get("matched"):
        refuse("target", match.get("reason"),
               (config.get("standard_disclosure_terms") or {}).get("scope_rule", {}).get("quote"))
    elif match.get("how") == "subdomain_of_listed_host":
        warn("target", match.get("reason"))

    mapping = map_finding(finding, config)
    if mapping.get("state") == bugcrowd_vrt.UNMAPPED:
        refuse("technical_severity",
               "%s. The form requires a VRT entry and this build will not pick one that does not "
               "describe the finding" % (mapping.get("reason") or "the taxonomy has no entry for it"))
    elif mapping.get("state") == bugcrowd_vrt.DEPRECATED_UNRESOLVED:
        refuse("technical_severity", str(mapping.get("reason")))
    elif mapping.get("state") == bugcrowd_vrt.NEEDS_VARIANT:
        warn("technical_severity",
             "the entry %s has variants and the finding did not pick one, so the report states the "
             "entry and says the priority varies: %s"
             % ((mapping.get("entry") or {}).get("path"), ", ".join(
                 "%s (%s)" % (item["vrt_id"], item["priority"] if item["priority"] is not None else "varies")
                 for item in mapping.get("variants") or [])))

    excluded = excluded_by_engagement(mapping, scope.get("vrt_exclusions") or [],
                                      match.get("target"))
    if excluded:
        row = excluded.get("exclusion") or {}
        if row.get("conditional"):
            warn("technical_severity",
                 "the engagement excludes %s conditionally%s"
                 % (excluded.get("vrt_id"), (": " + row["notes"]) if row.get("notes") else
                    ". The exclusion is conditional, so read the brief's condition before submitting"))
        else:
            refuse("technical_severity",
                   "the engagement's scope excludes %s (%s), so a finding under it is not wanted here"
                   % (excluded.get("vrt_id"), row.get("exclusion_type") or "no type given"))

    title = _normalise(finding.get("title"))
    if not title:
        refuse("title", "the form requires a summary title and the finding does not carry one")
    details = _normalise(finding.get("details") or finding.get("description"))
    if not details:
        refuse("description",
               "the form requires a description with replication steps, and Bugcrowd closes a "
               "submission that has none",
               _quote("no_placeholder_submissions", config))
    else:
        limit = int((((config.get("submission") or {}).get("limits") or {})
                     .get("description_max_chars")) or 25000)
        if len(details) > limit:
            refuse("description",
                   "the description is %d characters and the form accepts %d; the report is not cut "
                   "here, because a report trimmed silently loses the step that mattered"
                   % (len(details), limit))
    steps = finding.get("reproduction_steps")
    if steps is not None and not (isinstance(steps, list) and any(_normalise(item) for item in steps)):
        refuse("reproduction_steps",
               "the reproduction steps are empty, and the code of conduct asks for them in the "
               "original report", _quote("no_placeholder_submissions", config))

    evidence_problem = _evidence_problem(finding)
    if evidence_problem:
        refuse("attachments", evidence_problem, _quote("no_placeholder_submissions", config))

    hosted = public_poc_hosts(json.dumps(finding, default=str))
    if hosted:
        refuse("attachments",
               "the report points at a proof of concept hosted on a public site (%s). Bugcrowd's "
               "terms ask for the evidence as an attachment instead, and for anything over 100MB "
               "to go on a password-protected host" % ", ".join(hosted),
               ((config.get("standard_disclosure_terms") or {}).get("poc_hosting") or {}).get("quote"))

    blocked_class = non_qualifying(finding, config)
    if blocked_class:
        refuse("technical_severity", blocked_class["detail"], blocked_class.get("preamble"))

    if conduct.get("ai_used") is True and conduct.get("confidentiality_kept") is not True:
        refuse("human_review",
               "a GenAI tool was used and the confidentiality condition is not attested: the code of "
               "conduct allows the tool only in a manner that avoids disclosure of confidential "
               "information", _quote("confidentiality_of_data", config))

    draft = None
    if not any(item["blocking"] for item in problems):
        draft = {
            "platform": "bugcrowd",
            "engagement": inventory.get("engagement") or {},
            "scope_versions": {
                "vrt_version": scope.get("vrt_version"),
                "last_updated_at": scope.get("last_updated_at"),
                "brief_version_id": (inventory.get("brief") or {}).get("version_id"),
            },
            "fields": _fields(finding, match, mapping, conduct, config),
            "severity": {
                "priority": (mapping.get("priority") or {}).get("priority"),
                "state": (mapping.get("priority") or {}).get("state"),
                "api_value": (((mapping.get("priority") or {}).get("level") or {}).get("api_value")),
                "note": ((config.get("api") or {}).get("severity_scale") or {}).get("program_may_differ", {}).get("quote"),
            },
            "submission": ("composed here; the Hacker API's create-submission endpoint is documented "
                           "as coming soon, so this is text for the web form"),
        }
    return {
        "state": REFUSED if any(item["blocking"] for item in problems) else READY,
        "problems": problems,
        "draft": draft,
        "target_match": match,
        "vrt": mapping,
    }


def _quote(quote_id: str, config: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """A sentence from the binding terms, by id, so a refusal carries its source."""
    config = config or load()
    for bullet in ((config.get("code_of_conduct") or {}).get("ai_bullets") or []):
        if bullet.get("id") == quote_id:
            return str(bullet.get("text"))
    for rule in ((config.get("code_of_conduct") or {}).get("other_rules") or []):
        if rule.get("id") == quote_id:
            return str(rule.get("text"))
    return None


def _fields(finding: Dict[str, Any], match: Dict[str, Any], mapping: Dict[str, Any],
            conduct: Dict[str, Any], config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The form's fields, in the order Bugcrowd's guide asks for them."""
    entry = mapping.get("entry") or {}
    priority = mapping.get("priority") or {}
    target_row = match.get("target") or {}
    return [
        {"id": "title", "label": "Summary Title", "value": _normalise(finding.get("title"))},
        {"id": "target", "label": "Target",
         "value": target_row.get("value") or _normalise(finding.get("target")),
         "target_id": target_row.get("id"),
         "target_type": target_row.get("type"),
         "how_matched": match.get("how")},
        {"id": "technical_severity", "label": "Technical Severity (VRT)",
         "value": {
             "vrt_id": entry.get("path"),
             "names": entry.get("lineage"),
             "priority": priority.get("priority"),
             "priority_state": priority.get("state"),
             "priority_name": (priority.get("level") or {}).get("name"),
         },
         "needs_variant": mapping.get("state") == bugcrowd_vrt.NEEDS_VARIANT,
         "variants": mapping.get("variants") or None},
        {"id": "vulnerability_details", "label": "Vulnerability details",
         "location": _normalise(finding.get("endpoint") or finding.get("url")) or None,
         "description": _normalise(finding.get("details") or finding.get("description")),
         "sections": {
             "overview": _normalise(finding.get("overview")) or None,
             "walkthrough_and_poc": _normalise(finding.get("walkthrough")) or None,
             "evidence": [item.get("label") for item in (finding.get("evidence") or [])
                          if isinstance(item, dict)],
             "demonstrated_impact": _normalise(finding.get("impact")) or None,
         }},
        {"id": "attachments", "label": "Attachments",
         "value": [item.get("label") for item in (finding.get("evidence") or [])
                   if isinstance(item, dict)],
         "note": "the proof of concept, the screenshots and the recording go here, not on a public host"},
        {"id": "human_review", "label": "Human review (the code of conduct requires it)",
         "value": ("attested: the report was read and validated by the researcher"
                   if conduct.get("human_reviewed") is True else None)},
    ]


def severity_for_priority(priority: Any) -> Optional[str]:
    """The API's severity value for a VRT priority number."""
    try:
        number = int(priority)
    except (TypeError, ValueError):
        return None
    level = bugcrowd_vrt.PRIORITIES.get(number)
    return level.get("api_value") if level else None

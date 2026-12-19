# -*- coding: utf-8 -*-
"""Which host of a program's scope is worth asking, and what to ask it.

Five programs in a row answered the same way: the asset root is a client-rendered
front page with no parameter on it. The front page of a mature program has been
looked at by everyone; it is not where anything is left. This module replaces
"start at the homepage" with a decision that is written down before a request is
sent:

1. The whole in-scope asset list is the input, not one host.
2. Each host is ranked by its job. A host whose job is to take a parameter from a
   stranger - search, login, sso, oauth, redirect, invite, reset - is worth more
   than a marketing page, because that is where a proven check has something to
   bite and it needs no account.
3. Parameterised URLs come from the archives first. A host with no archived
   parameterised URL is named as exactly that - `no_archived_parameterised_url` -
   instead of being run against and reported clean. The homepage is the fallback,
   not the starting point.

Every host comes back with a role, an archive outcome, the parameters the archive
showed, and a sentence saying what that means for a run. Nothing here sends a
request of its own: the archive fetch is injected, so the decision can be tested
without the network and paid for by whoever calls it.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

ROLES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("parameter_taker", ("search", "find", "query", "lookup")),
    ("identity", ("login", "signin", "sign-in", "auth", "sso", "oauth", "idp", "account")),
    ("flow", ("redirect", "invite", "reset", "password", "verify", "confirm", "callback")),
    ("api", ("api", "rest", "graphql", "gateway")),
    ("application", ("app", "portal", "console", "dashboard", "my")),
    ("content", ("www", "www2", "blog", "docs", "help", "support", "status")),
)

FOUND = "parameterised_urls_found"
NO_ARCHIVE = "no_archived_parameterised_url"
ARCHIVE_UNAVAILABLE = "archive_unavailable"

CDX_ENDPOINT = "http://web.archive.org/cdx/search/cdx"
CDX_TIMEOUT = 18
CDX_LIMIT = 400


def host_of(asset: str) -> str:
    """The host an asset identifier names, with a wildcard reduced to its apex."""
    text = str(asset or "").strip()
    if "://" in text:
        text = urlsplit(text).netloc or text
    text = text.split("/")[0].strip().lower()
    if text.startswith("*."):
        text = text[2:]
    return text


def labels_of(host: str) -> List[str]:
    """The host's own labels, without the public suffix: api.example.com -> api, example."""
    parts = [part for part in str(host or "").lower().split(".") if part]
    return parts[:-1] if len(parts) > 1 else parts


def role_of(host: str) -> Tuple[str, int]:
    """The job a host does, and how much that job is worth for a parameter check.

    Matched against whole labels, never substrings: a substring match reads
    "capital.com" as an API host because "capital" contains "api", which is the
    kind of quiet wrong answer this module exists to avoid.
    """
    labels = labels_of(host)
    for index, (role, needles) in enumerate(ROLES):
        for label in labels:
            for needle in needles:
                if label == needle or label.startswith(needle + "-") or label.endswith("-" + needle):
                    return role, len(ROLES) - index
    return "unknown", 0


def rank_hosts(assets: Iterable[str]) -> List[Dict[str, Any]]:
    """Every in-scope host, most parameter-shaped first, duplicates removed."""
    seen: Dict[str, Dict[str, Any]] = {}
    for asset in assets:
        host = host_of(asset)
        if not host:
            continue
        role, score = role_of(host)
        entry = seen.get(host)
        if entry is None:
            seen[host] = {"host": host, "role": role, "score": score, "assets": [str(asset)]}
        else:
            entry["assets"].append(str(asset))
    return sorted(seen.values(), key=lambda item: (-item["score"], item["host"]))


def _default_fetch(host: str, timeout: int = CDX_TIMEOUT) -> List[str]:
    """Parameterised URLs the Wayback CDX index remembers for a host."""
    import requests

    answer = requests.get(
        CDX_ENDPOINT,
        params={"url": "%s/*" % host, "output": "json", "fl": "original",
                "collapse": "urlkey", "limit": str(CDX_LIMIT),
                "filter": "original:.*\\?.*"},
        timeout=timeout,
    )
    if answer.status_code != 200:
        raise RuntimeError("CDX answered %s" % answer.status_code)
    rows = answer.json()
    if not rows:
        return []
    return [str(row[0]) for row in rows[1:] if row and row[0]]


def parameters_of(urls: Iterable[str]) -> List[str]:
    """The distinct query parameters the archived URLs carry, most common first."""
    counts: Dict[str, int] = {}
    for url in urls:
        query = urlsplit(str(url)).query
        for name, _ in parse_qsl(query, keep_blank_values=True):
            if name:
                counts[name] = counts.get(name, 0) + 1
    return [name for name, _ in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


def surface(assets: Iterable[str], *, fetch: Optional[Callable[[str], List[str]]] = None,
            limit: int = 10) -> Dict[str, Any]:
    """Rank the scope and say, per host, whether there is anything to ask."""
    fetch = fetch or _default_fetch
    ranked = rank_hosts(assets)
    examined: List[Dict[str, Any]] = []
    for entry in ranked[:limit]:
        row = dict(entry)
        try:
            urls = fetch(entry["host"])
        except Exception as exc:  # noqa: BLE001 - the outcome is the point
            row.update(outcome=ARCHIVE_UNAVAILABLE, error="%s: %s" % (type(exc).__name__, exc),
                       parameters=[], example=None,
                       meaning="the archive could not be asked, so this host is unknown, not empty")
            examined.append(row)
            continue
        params = parameters_of(urls)
        if params:
            row.update(outcome=FOUND, parameters=params, example=urls[0],
                       meaning="the archive shows %d parameter(s); a parameter check has something to ask"
                               % len(params))
        else:
            row.update(outcome=NO_ARCHIVE, parameters=[], example=None,
                       meaning="no archived parameterised URL, so this host cannot be reached "
                               "without an account and is not run against")
        examined.append(row)

    reachable = [row for row in examined if row["outcome"] == FOUND]
    unasked = [row for row in ranked[limit:]]
    return {
        "hosts": examined,
        "reachable": reachable,
        "not_examined": [{"host": row["host"], "role": row["role"]} for row in unasked],
        "sentence": _sentence(examined, reachable, unasked),
    }


# A parameter whose name says it carries a destination is where an open redirect
# has something to bite. Everything else is asked the reflected-value question.
REDIRECT_PARAMETERS = ("url", "uri", "next", "redirect", "return", "returnurl",
                       "returnto", "continue", "to", "target", "dest", "destination",
                       "callback", "goto", "out", "link")


def entries_for(result: Dict[str, Any], *, per_host: int = 2) -> List[Dict[str, Any]]:
    """Turn a surface into pipeline entries: which check, which host, which parameter.

    Every host is asked the CORS question, which needs no parameter at all. Each
    of its first `per_host` archived parameters is asked the reflected question,
    and a parameter whose name says it carries a destination is asked the
    redirect question too. Nothing is invented: a host with no archived parameter
    gets the CORS entry and no parameter entry, and the plan says so.
    """
    entries: List[Dict[str, Any]] = []
    for row in result.get("hosts") or []:
        host = row.get("host")
        if not host:
            continue
        entries.append({"tool_id": "cors_misconfig_probe",
                        "endpoint": "/",
                        "parameter": None,
                        "capability": "cors",
                        "host": host,
                        "why": "no parameter and no account needed"})
        for parameter in (row.get("parameters") or [])[:per_host]:
            entries.append({"tool_id": "xss_reflected",
                            "endpoint": row.get("example") or "/",
                            "parameter": parameter,
                            "capability": "xss",
                            "host": host,
                            "why": "the archive shows this parameter taking a value"})
            if str(parameter).lower() in REDIRECT_PARAMETERS:
                entries.append({"tool_id": "open_redirect_advanced_30_bypass_payload",
                                "endpoint": row.get("example") or "/",
                                "parameter": parameter,
                                "capability": "open_redirect",
                                "host": host,
                                "why": "the parameter name says it carries a destination"})
    return entries


def runs_for(result: Dict[str, Any], *, per_host: int = 2) -> List[Dict[str, Any]]:
    """One run per host, because a run is authorised for one host.

    The pipeline refuses a check on a host the run was not authorised for, so a
    surface spanning several hosts becomes several runs rather than one plan that
    mostly gets skipped. Each run carries its own entries and its own reasons.
    """
    runs: List[Dict[str, Any]] = []
    for entry in entries_for(result, per_host=per_host):
        host = entry.get("host")
        run = next((item for item in runs if item["host"] == host), None)
        if run is None:
            run = {"host": host, "entries": [], "reasons": []}
            runs.append(run)
        run["entries"].append(entry)
        if entry.get("why"):
            run["reasons"].append(entry["why"])
    return runs


def _sentence(examined: List[Dict[str, Any]], reachable: List[Dict[str, Any]],
              unasked: List[Dict[str, Any]]) -> str:
    if not examined:
        return "The scope lists no host to ask."
    parts = ["%d of %d host(s) examined carry an archived parameter"
             % (len(reachable), len(examined))]
    if unasked:
        parts.append("%d left unexamined at the limit" % len(unasked))
    empty = [row["host"] for row in examined if row["outcome"] == NO_ARCHIVE]
    if empty:
        parts.append("%d with no archived parameter and not run against" % len(empty))
    unknown = [row["host"] for row in examined if row["outcome"] == ARCHIVE_UNAVAILABLE]
    if unknown:
        parts.append("%d the archive could not answer for" % len(unknown))
    return "; ".join(parts) + "."

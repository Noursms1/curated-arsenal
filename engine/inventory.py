# -*- coding: utf-8 -*-
"""The first run on a program: passive enumeration, then one root request a host.

The shape is the one the policy allows and nothing more:

    discovery     certificate transparency, the Wayback index and the host
                  indexes (engine.sources.ct asks all of them and says which
                  answered), which are third-party reads and not requests to
                  the program
    DNS           a resolution per name, which is a query and not a request
    scope         every name decided against the program's entries and against
                  the exclusions its policy states in prose, one refusal at a
                  time with the policy's own sentence
    rate          one number for the whole estate, computed from the plan and
                  the policy's cap before the first request (engine.estate)
    requests      one GET to "/" per resolving host, in the estate's order,
                  paced by that number, with the program's User-Agent on every
                  one and no redirect followed

Nothing here guesses a path, and nothing here asks a host that was refused: the
scope decision comes before the request, and a refusal is a row in the report,
not a silent drop. A rate-limit signal - a 429, a Retry-After, or a challenge
page - stops the run where it is, and every host after it is recorded as not
tested rather than assumed.

The marketplaces are the policy's own list, in the policy's order with the
researcher's own market first. `amazon.eg` is first because that is the market
this researcher tests in; the rest keep the order the policy prints, so the list
can be checked against the policy line by line.
"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence

from engine import estate, program_scope
from engine.sources import ct, dns_intel, http, states

# The policy's In-Scope Assets list, with amazon.eg moved to the front. The
# country in brackets is the policy's own. Every entry is a retail marketplace
# under the `*.amazon` wildcard the policy states.
MARKETPLACES: Sequence[Dict[str, str]] = (
    {"host": "amazon.eg", "country": "Egypt"},
    {"host": "amazon.com", "country": "United States"},
    {"host": "amazon.co.uk", "country": "UK"},
    {"host": "amazon.in", "country": "India"},
    {"host": "amazon.de", "country": "Germany"},
    {"host": "amazon.fr", "country": "France"},
    {"host": "amazon.co.jp", "country": "Japan"},
    {"host": "amazon.ca", "country": "Canada"},
    {"host": "amazon.cn", "country": "China"},
    {"host": "amazon.it", "country": "Italy"},
    {"host": "amazon.es", "country": "Spain"},
    {"host": "amazon.nl", "country": "Netherlands"},
    {"host": "amazon.ae", "country": "United Arab Emirates"},
    {"host": "amazon.sg", "country": "Singapore"},
    {"host": "amazon.se", "country": "Sweden"},
    {"host": "amazon.sa", "country": "Saudi Arabia"},
    {"host": "amazon.pl", "country": "Poland"},
    {"host": "amazon.com.au", "country": "Australia"},
    {"host": "amazon.com.tr", "country": "Turkey"},
    {"host": "amazon.com.br", "country": "Brazil"},
    {"host": "amazon.com.mx", "country": "Mexico"},
    {"host": "amazon.com.be", "country": "Belgium"},
    {"host": "amazon.co.za", "country": "South Africa"},
    {"host": "amazon.com.ng", "country": "Nigeria"},
    {"host": "amazon.com.co", "country": "Colombia"},
    {"host": "amazon.cl", "country": "Chile"},
)

METHOD = (
    "certificate transparency, the Wayback index and the host indexes for names, DNS for "
    "resolution, the program's scope and its policy's exclusions for what may be asked, and "
    "one GET to the root of each resolving host that passed; no path is guessed, no redirect "
    "is followed, and no scanner runs"
)

TITLE_RE = None  # compiled lazily; a title is a reading of the body, not evidence


def targets(program: Optional[str]) -> List[Dict[str, str]]:
    """The program's first target list: the marketplaces, in order."""
    if str(program or "").strip().lower() != "amazonvrp":
        return []
    return [dict(item) for item in MARKETPLACES]


def _title(body: str) -> Optional[str]:
    global TITLE_RE
    if TITLE_RE is None:
        import re

        TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
    match = TITLE_RE.search(body or "")
    if not match:
        return None
    return " ".join(match.group(1).split())[:160]


def _rate_limited(answer: http.Answer) -> Optional[str]:
    """Why this answer is a stop signal, or None.

    A 429 is the explicit one. A Retry-After is the same statement in a header.
    A challenge page is the automated protection answering instead of the site,
    which is the block the policy warns a wrong User-Agent causes; continuing
    past it is how an address gets blocked for the rest of the day.
    """
    headers = {str(k).lower(): str(v) for k, v in (answer.headers or {}).items()}
    if answer.status == 429:
        return "the host answered 429"
    if "retry-after" in headers:
        return "the host answered with Retry-After: %s" % headers.get("retry-after")
    if answer.state == states.BLOCKED:
        return "the answer was a challenge page, not the site: %s" % (answer.detail or "blocked")
    return None


def run(
    *,
    target: str,
    program: Optional[str],
    profile: Optional[Dict[str, Any]],
    headers: Optional[Dict[str, str]] = None,
    declared_handle: Optional[str] = None,
    deployment_handle: Optional[str] = None,
    max_hosts: int = 20,
    timeout: float = 12.0,
    fetch: Any = None,
    aws_prefixes: Optional[Sequence[str]] = None,
    load_prefixes: Any = None,
    sleep: Any = None,
    clock: Any = None,
) -> Dict[str, Any]:
    """Run the passive inventory for one program and return the report.

    `headers` is the identification the run must carry (engine.program_profiles
    renders it from the program's own requirement). It is applied to every
    request this module makes; a run that reaches a host without it is the
    traffic the policy asks programs not to receive, so the caller refuses
    before calling here rather than passing an empty set.

    `declared_handle` is the handle the owner declares at run start, and
    `deployment_handle` is the one this deployment carries (None reads
    ARSENAL_HACKERONE_HANDLE). A rendered header is not evidence that it names
    the right researcher, so the two are compared here, before the first
    request, and a missing or different value refuses the run by name.

    `fetch` and `load_prefixes` are the two network seams, so a test can run the
    whole chain without a socket. `aws_prefixes` is passed in when the caller
    already has the ranges; None means this module loads them, and a load that
    fails refuses the run.
    """
    from engine import contract

    started = time.monotonic()
    call = fetch or http.fetch
    pause = sleep or time.sleep
    now = clock or (lambda: contract.isoformat(contract.utc_now()))
    identification = dict(headers or {})
    report: Dict[str, Any] = {
        "inventory_version": 1,
        "target": str(target or "").strip().lower().rstrip("."),
        "program": program,
        "marketplaces": targets(program),
        "method": METHOD,
        "identification": sorted(identification),
        "started_at": now(),
        "steps": {},
        "rows": [],
        "requests_sent": 0,
        "stopped": None,
    }
    apex = ct.apex_of(report["target"])

    # The identification is a condition of the run, not a decoration: the policy
    # says a request without its User-Agent may get the account or IP blocked, so
    # a run that was handed no User-Agent refuses here rather than falling back to
    # the client's default. The caller's gate refuses first; this is the same
    # answer at the point where the request would be built.
    if not identification.get("User-Agent"):
        report["stopped"] = (
            "the run carries no User-Agent, and the program's policy names one for every request; "
            "no request was made")
        report["refused_before_start"] = "user_agent_absent"
        report["finished_at"] = now()
        report["duration_ms"] = int((time.monotonic() - started) * 1000)
        report["counts"] = {}
        return report

    # The header names whoever rendered it, and the handle it names has to be the
    # owner's. This deployment carries its own copy; a run that would go out under
    # a different one is refused here, before the first request, rather than
    # corrected silently or sent as somebody else.
    from engine import program_profiles

    agreement = program_profiles.handle_agreement(
        declared_handle,
        deployment_handle if deployment_handle is not None
        else os.environ.get(program_profiles.HANDLE_ENV))
    report["handle_agreement"] = {"ok": agreement["ok"], "reason": agreement["reason"],
                                  "declared": agreement["declared"],
                                  "deployment": agreement["deployment"]}
    if not agreement["ok"]:
        report["stopped"] = (
            "the run cannot identify itself correctly: %s; no request was made" % agreement["message"])
        report["refused_before_start"] = agreement["reason"]
        report["finished_at"] = now()
        report["duration_ms"] = int((time.monotonic() - started) * 1000)
        report["counts"] = {}
        return report

    # 1 -- names, from the passive sources. No request goes to the program here.
    discovery = ct.discover(report["target"], timeout=timeout)
    report["steps"]["discovery"] = {
        "state": discovery.get("state"),
        "sentence": discovery.get("sentence"),
        "apex": discovery.get("apex"),
        "count": discovery.get("count", 0),
        "sources": discovery.get("outcomes") or [],
    }
    names: List[str] = []
    for item in discovery.get("hosts") or []:
        host = str((item or {}).get("host") or "").strip().lower().rstrip(".")
        if host and host not in names:
            names.append(host)
    if report["target"] and report["target"] not in names:
        names.insert(0, report["target"])
    if max_hosts:
        names = names[: int(max_hosts)]

    # 2 -- a resolution per name. A DNS query is not a request to the host.
    dns = dns_intel.resolve(names)
    addresses = {
        str(item.get("host") or ""): list(item.get("addresses") or [])
        for item in dns.get("hosts") or []
    }
    report["steps"]["dns"] = {
        "state": dns.get("state"),
        "sentence": dns.get("sentence"),
        "count": dns.get("count", 0),
        "hosts": [{"host": key, "addresses": value} for key, value in addresses.items()],
    }

    # 3 -- the AWS ranges, before any host is decided: the space is one of the
    # policy's exclusions and a host cannot be checked without it.
    if aws_prefixes is None:
        aws_prefixes, ranges_problem = (load_prefixes or program_scope.load_aws_prefixes)()
    else:
        ranges_problem = None

    # 4 -- scope, one row per name. A refusal is recorded, never dropped.
    rows: List[Dict[str, Any]] = []
    allowed: List[str] = []
    for name in names:
        row: Dict[str, Any] = {"asset": name, "state": "allowed"}
        refused = program_scope.classify_host(name, apex)
        if refused is None and ranges_problem:
            refused = program_scope.refusal(
                "aws_ip_space_unread", program_scope.SENTENCE_AWS_SPACE, name, ranges_problem)
        if refused is None:
            refused = program_scope.classify_address(name, addresses.get(name) or [], aws_prefixes)
        if refused is not None:
            rows.append(refused)
            continue
        if not addresses.get(name):
            row.update(state="no_address",
                       detail="the name did not resolve, so nothing was sent to it")
            rows.append(row)
            continue
        allowed.append(name)
        rows.append(row)

    # 5 -- the estate's number, computed before the first request, from the plan.
    rate = estate.rate_for(profile, len(allowed))
    report["steps"]["rate"] = dict(rate, sentence=estate.sentence(rate))
    report["steps"]["scope"] = {
        "rules": [rule["id"] for rule in program_scope.rules_for(program)],
        "refused": sum(1 for row in rows if row.get("state") == "refused"),
        "allowed": len(allowed),
    }
    if rate.get("problems"):
        report["stopped"] = estate.sentence(rate)
        report["rows"] = rows
        report["finished_at"] = now()
        report["duration_ms"] = int((time.monotonic() - started) * 1000)
        report["counts"] = _counts(rows)
        return report

    interval = float(rate["interval_seconds"] or 0.0)

    # 6 -- one root request per allowed host, at that pace.
    by_asset = {row["asset"]: row for row in rows}
    for index, host in enumerate(allowed):
        if report["stopped"]:
            by_asset[host].update(state="not_tested", detail=report["stopped"])
            continue
        url = "https://%s/" % host
        answer = call(
            url,
            timeout=timeout,
            expect="html",
            retries=0,
            allow_redirects=False,
            headers=dict(identification),
        )
        report["requests_sent"] += 1
        row = by_asset[host]
        row.update(
            state="answered" if answer.ok else (
                states.BLOCKED if answer.state == states.BLOCKED else "no_answer"),
            status=answer.status,
            server=(answer.headers or {}).get("server"),
            location=(answer.headers or {}).get("location"),
            title=_title(answer.body),
            detail=answer.detail,
        )
        if answer.ok or answer.status:
            redirect = program_scope.classify_redirect(row.get("location") or "")
            if redirect is not None:
                # The host is Amazon's; where it points is not. The request is
                # already spent, and it is not followed: the row keeps the host
                # it asked and names the target beside it.
                redirect["requested"] = True
                row.update({key: value for key, value in redirect.items() if key != "asset"})
                row["redirect_target"] = redirect["asset"]
        signal = _rate_limited(answer)
        if signal:
            report["stopped"] = (
                "%s at %s; the run stopped there and every later host was not asked for"
                % (signal, host))
        if interval and index + 1 < len(allowed):
            pause(interval)

    report["rows"] = rows
    report["counts"] = _counts(rows)
    report["finished_at"] = now()
    report["duration_ms"] = int((time.monotonic() - started) * 1000)
    return report


def _counts(rows: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        key = str(row.get("state") or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))

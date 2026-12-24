# -*- coding: utf-8 -*-
"""The recon chain: what can be learned about a target, and what could not be.

One call, five steps, one report:

    1  subdomains   certificate transparency and host indexes, several sources
    2  dns          A, AAAA, CNAME, MX, TXT and NS, and the edge a host sits in
    3  endpoints    paths, hosts, API endpoints and the parameters they take, from
                    the HTML and the bundles
    4  fingerprint  technology, with the version when the site discloses it
    5  asn          the network each address is announced by

Every source reports one of four states (engine.sources.states), so a step can
say "the provider refused", "the provider was never reached" and "the provider
answered and there was nothing" as three different things. Nothing here reports
success for work it did not do.

The report also carries two things a researcher acts on: the tools worth running
and the ones that cannot say anything about an edge-fronted host, because a port
scan of a Cloudflare address reports on Cloudflare; and a test plan that turns
each endpoint and parameter into the tool that can test it, with the check and
the reason, ordered by what is most likely to pay.

Between the endpoint step and the plan, the chain asks each candidate path once
whether it answers - one GET, no payload, no variants - so the plan can rank a
route that exists above a string in a bundle. That is the only request it makes
to something it discovered rather than something it was pointed at, so the
program's own rules are read first and a program that forbids automated testing
gets no request at all.

This module runs nothing and grants nothing. app.py runs the gate and the
tools; this produces the picture the gate and the researcher work from.
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from engine import contract
from engine.sources import asn as asn_source
from engine.sources import archive, cdn, ct, dns_intel, endpoints, fingerprint, http, states, whattotest

RECON_VERSION = "1"
RECON_TOOL_ID = "recon"
RECON_TOOL_VERSION = "1.0.0"

DEFAULT_MAX_HOSTS = 20

# One GET per candidate path, this many per run, this far apart. The caller can
# ask for fewer or for none; it cannot ask for more than endpoints.MAX_ROUTE_CHECKS.
DEFAULT_ROUTE_CHECKS = endpoints.DEFAULT_ROUTE_CHECKS
DEFAULT_ROUTE_DELAY = endpoints.DEFAULT_ROUTE_DELAY

# Networks that are only ever an edge: an address in one of these is not an
# origin. Amazon, Google and Microsoft are not in this set because an EC2,
# Compute Engine or Azure VM is also in them, and calling that an edge would be
# a guess. For those, a header or a CNAME has to say so.
PURE_EDGE_ASNS = frozenset(
    {13335, 209242, 202623, 54113, 20940, 16625, 21342, 32787, 20446, 30148, 19551, 60068, 199524, 13238}
)

AMBIGUOUS_CLOUD = {"Amazon AWS", "Google", "Google Cloud", "Microsoft Azure"}

WAF_PROVIDERS = frozenset(
    {
        "Cloudflare",
        "Cloudflare Bot Management",
        "Akamai",
        "Akamai Bot Manager",
        "Imperva",
        "Sucuri",
        "F5 BIG-IP",
        "DDoS-Guard",
        "Zscaler",
    }
)

# Prefixes worth resolving first when a step found thousands of hosts.
INTERESTING_PREFIXES = (
    "api", "admin", "dev", "staging", "stage", "test", "testing", "qa", "uat", "beta",
    "internal", "intranet", "vpn", "sso", "auth", "login", "id", "account", "portal",
    "dashboard", "git", "gitlab", "jenkins", "ci", "jira", "confluence", "grafana",
    "kibana", "monitor", "metrics", "status", "docs", "support", "help", "mail", "mx",
    "smtp", "imap", "ns", "dns", "cdn", "static", "assets", "media", "upload", "files",
    "db", "database", "sql", "redis", "cache", "queue", "worker", "cron", "scheduler",
    "proxy", "gateway", "gw", "edge", "origin", "backend", "sandbox", "demo", "preview",
    "old", "legacy", "backup", "bak", "tmp", "debug", "trace", "health", "metrics",
)


def host_of(target: str) -> str:
    """Bare host from any accepted target shape."""
    value = (target or "").strip()
    if "://" in value:
        return (urlsplit(value).hostname or "").lower()
    return value.split("/")[0].split(":")[0].lower()


def _label_score(host: str, apex: str, sources: int) -> Tuple[int, int, int, int]:
    """How much a discovered host is worth resolving first.

    Sorted ascending, so the first tuple is the one that sorts first: a name
    that looks like infrastructure before a tenant name, a name that means
    something (api, admin, staging) before one that does not, more sources
    before fewer, and fewer labels before more.
    """
    prefix = host[: -(len(apex) + 1)] if host.endswith("." + apex) else host
    first = prefix.split(".")[0]
    interesting = 0
    for word in INTERESTING_PREFIXES:
        if first == word or first.startswith(word + "-") or first.startswith(word + "_"):
            interesting = 1
            break
    # A name that starts with a digit or a hash is workspace noise: 0.slack.com
    # and 4f2c9a.slack.com are tenants, not infrastructure. They sort last
    # whatever named them, because resolving them spends the budget on tenants.
    noise = 0 if first[:1].isalpha() else 1
    return (noise, -interesting, -sources, prefix.count("."))


def select_hosts(
    hosts: Sequence[Dict[str, Any]], apex: str, target_host: str, limit: int = DEFAULT_MAX_HOSTS
) -> List[str]:
    """The hosts worth resolving, target first, then the most interesting."""
    chosen: List[str] = [target_host] if target_host else []
    ranked = sorted(
        hosts,
        key=lambda item: _label_score(item.get("host", ""), apex, len(item.get("sources") or [])),
    )
    for item in ranked:
        host = item.get("host")
        if host and host not in chosen:
            chosen.append(host)
        if len(chosen) >= limit:
            break
    return chosen[:limit]


def _edge_for(
    dns_hosts: Sequence[Dict[str, Any]],
    records_by_asn: Dict[str, Dict[str, Any]],
    page: Optional[http.Answer],
    target_host: str,
) -> Dict[str, Any]:
    """Name the edge in front of the target, from DNS, headers and ASN.

    Only claims edge-only when something actually says so: a header the edge
    sets, a CNAME into a provider, or an address in a network that is only ever
    an edge. An address in Amazon's network with no header is not claimed as
    CloudFront, because an EC2 instance is also in Amazon's network.
    """
    target_record = next((item for item in dns_hosts if item.get("host") == target_host), None)
    evidence: List[Dict[str, Any]] = []
    cname_edge: List[Dict[str, Any]] = []
    header_edge: List[Dict[str, Any]] = []
    asn_edge: List[Dict[str, Any]] = []
    nameserver_edge: List[Dict[str, Any]] = []

    if target_record:
        for item in target_record.get("edge") or []:
            # dns_intel hands back merged entries, so the kinds are a list. An
            # entry named only by the zone's nameservers says who runs the DNS,
            # not who proxies the traffic: Cloudflare nameservers with no cf-ray
            # mean the address is the origin, and naming it as a CDN would be
            # exactly the claim this report refuses to make.
            kinds = item.get("kinds") or ([item["kind"]] if item.get("kind") else [])
            if kinds and all(kind == "nameserver" for kind in kinds):
                nameserver_edge.append(item)
            else:
                cname_edge.append(item)
    if page is not None and page.headers:
        header_edge = cdn.from_headers(page.headers)
    if target_record:
        for address in target_record.get("addresses") or []:
            record = records_by_asn.get(address)
            if not record:
                continue
            named = cdn.from_asn(record.get("asn"))
            if named:
                named["asn"] = record.get("asn")
                named["prefix"] = record.get("prefix")
                asn_edge.append(named)

    strong = header_edge + cname_edge
    pure = [item for item in asn_edge if int(item.get("asn") or 0) in PURE_EDGE_ASNS]
    edge_only = bool(strong or pure)

    # Only a claim the report stands behind goes in "cdns". An address in a
    # network that is also where ordinary servers live is named in the note and
    # in the evidence, not presented as an edge.
    providers = [item.get("name") for item in cdn.merge(header_edge, cname_edge, pure)]
    if not edge_only:
        providers = []

    ambiguous = [item for item in asn_edge if item.get("name") in AMBIGUOUS_CLOUD]
    note = ""
    if edge_only:
        note = (
            "The target resolves into %s. A check that reaches the address reaches that "
            "provider's edge, so a port scan or a TLS finding describes the edge, not the "
            "origin behind it." % ", ".join(sorted(set(providers)))
        )
    elif ambiguous:
        note = (
            "The target's addresses are in %s, which is also where ordinary servers live. "
            "Nothing in the headers or the DNS says an edge is in front, so this report does "
            "not claim one."
            % ", ".join(sorted({item.get("name") for item in ambiguous}))
        )
    elif target_record and target_record.get("addresses"):
        note = (
            "Nothing in the DNS, the headers or the network says an edge is in front of this "
            "host: the address looks like the host itself."
        )
    elif target_record is None:
        note = "The target host did not resolve, so nothing about an edge could be read."

    waf = sorted({name for name in providers if name in WAF_PROVIDERS})
    return {
        "edge_only": edge_only,
        "cdns": sorted(set(providers)),
        "waf": waf,
        "dns_provider": sorted({item.get("name") for item in nameserver_edge}),
        "evidence": cdn.merge(header_edge, cname_edge, asn_edge, nameserver_edge),
        "note": note,
    }


def _step_dict(step: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    out = {
        "state": step.get("state", states.COULD_NOT_ASK),
        "partial": bool(step.get("partial")),
        "sentence": step.get("sentence", ""),
        "duration_ms": step.get("duration_ms", 0),
        "outcomes": [item.as_dict() if hasattr(item, "as_dict") else item for item in step.get("outcomes") or []],
    }
    if extra:
        out.update(extra)
    return out


def run(
    target: str,
    *,
    program: Optional[str] = None,
    asset_types: Iterable[Any] = (),
    tools: Sequence[Dict[str, Any]] = (),
    max_hosts: int = DEFAULT_MAX_HOSTS,
    timeout: float = 12,
    include_endpoints: bool = True,
    verify_routes: bool = True,
    max_route_checks: int = DEFAULT_ROUTE_CHECKS,
    route_delay: Optional[float] = None,
    policy: Optional[str] = None,
    profile: Optional[Dict[str, Any]] = None,
    allow_attested: bool = False,
    session: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    fetcher: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run the chain and return the report. Never raises for a source failure.

    verify_routes asks each candidate path once whether it answers. It is on by
    default and it is the only request this chain makes to a path it discovered
    rather than to something it was pointed at, so the program's own rules are
    read first: a program that forbids automated testing gets no request at all,
    and the report says which rule stopped it. `policy` is the program's live
    policy text when the caller has it, which is what lets a profile that has
    gone stale be noticed instead of quietly obeyed.

    A program whose rules could not be read at all is its own case: nobody has
    read the rules, so the chain does not ask anything on its own account unless
    the caller attests to the run. When it does, the report says the routes were
    asked as an attested run, so a later reader knows the rules were never read.

    `fetcher` is how the chain makes the requests it makes on its own account. It
    defaults to `engine.sources.http.fetch`. The child passes the declaring one
    (engine.recon_declare), so every request it makes itself is a host the parent
    answered for before the request; a caller in-process passes nothing and keeps
    the plain client.

    `session` is the researcher's own test-account session, already opened and
    checked against this program and this host by the caller. It travels to the
    page fetch, the bundles and every route check, and the report says it was
    used by label only. Whether it may be used is not decided here: a run that
    names a session it cannot use is refused before the chain starts.
    """
    started = time.monotonic()
    began_at = contract.utc_now()
    target_host = host_of(target)
    apex = ct.apex_of(target)

    # 1 -- subdomains
    subdomains = ct.discover(target_host, timeout=timeout)

    # 2 -- dns for the target and the most interesting hosts it found
    chosen = select_hosts(subdomains.get("hosts") or [], apex, target_host, limit=max_hosts)
    dns_step = dns_intel.resolve(chosen)

    # 5 -- asn, for every address the DNS step produced (run before the edge
    # judgement, which needs it)
    addresses: List[str] = []
    for item in dns_step.get("hosts") or []:
        addresses.extend(item.get("addresses") or [])
    asn_step = asn_source.lookup(addresses, timeout=timeout)
    by_address = {record["ip"]: record for record in asn_step.get("records") or []}

    # Before the first request this chain makes to the program's own host - and it
    # is made from inside this process, where no route sees it: the program's own
    # rule, read here. A program that forbids automated testing gets no page, no
    # bundle and no route check, and the report carries the sentence that stopped it.
    # This is the seventh door, and it is the one that looked shut because the route
    # above had already been authorised.
    from engine import program_profiles

    known = profile if profile is not None else program_profiles.get_profile(program)
    posture = _posture(program, known, policy)
    policy_gate: Dict[str, Any] = {
        "status": posture.get("status"),
        "sentence": posture.get("sentence"),
        "decided_by": posture.get("decided_by"),
        "phase": "page fetch",
    }
    # The page fetch and the route checks now answer the same question the same way.
    # A stated prohibition refuses both. A posture nobody has read - no profile, no
    # policy text - refuses both too, unless the run carries the caller's attestation:
    # an unread policy is worse than a silent one, and silence is not permission. The
    # route checks have always worked this way; the page fetch did not, and a screen
    # that showed only the routes would have repeated that overclaim.
    attested_unread = posture.get("status") != "allowed" and bool(allow_attested)
    fetch_forbidden = (posture.get("status") == "blocked"
                       or (posture.get("status") != "allowed" and not allow_attested))
    if fetch_forbidden:
        policy_gate.update(
            verdict="forbidden" if posture.get("status") == "blocked" else "not_stated",
            refused_before="the page fetch",
            reason=("the program states a prohibition" if posture.get("status") == "blocked"
                    else "no policy this run could read, and the run carries no attestation"))
    elif attested_unread:
        policy_gate.update(
            attested=True,
            note=("the program's rules were not read, so the page fetch was made as an "
                  "attested run and nothing in it rests on the program allowing it"))

    # 3 and 4 -- one page fetch, shared by the endpoint and fingerprint steps
    page: Optional[http.Answer] = None
    if target_host and not fetch_forbidden:
        # The program's own required identification replaces what this app would
        # have sent: a program that asked for a header asked for it on every
        # request, and the chain's first request to the target is this one.
        page_headers = dict(http.BROWSER_HEADERS, **{"User-Agent": http.BROWSER_USER_AGENT})
        if headers:
            page_headers.update(headers)
        fetch = fetcher or http.fetch
        page = fetch(
            "https://%s/" % target_host,
            timeout=timeout,
            expect="html",
            retries=0,
            headers=page_headers,
        )
        if not page.ok:
            over_http = fetch(
                "http://%s/" % target_host,
                timeout=timeout,
                expect="html",
                retries=0,
                headers=page_headers,
            )
            if over_http.ok:
                page = over_http

    page_url = (page.final_url or "https://%s/" % target_host) if page is not None else ""
    bundles = endpoints.script_urls(page.body, page_url) if (page is not None and page.ok) else []

    technologies: List[Dict[str, Any]] = []
    fingerprint_outcomes: List[states.SourceOutcome] = []
    if page is not None and page.ok:
        technologies = fingerprint.merge(
            fingerprint.from_headers(page.headers),
            fingerprint.from_cookies(page.cookies),
            fingerprint.from_html(page.body, page_url),
            fingerprint.from_script_paths(bundles),
        )
        fingerprint_outcomes.append(
            states.SourceOutcome(
                id="page",
                label="the site's headers, cookies and HTML",
                step=fingerprint.STEP,
                state=states.ANSWERED,
                detail="%d header(s), %d cookie(s), %d byte(s) of HTML"
                % (len(page.headers or {}), len(page.cookies or []), len(page.body or "")),
                count=len(technologies),
                url=page_url,
                duration_ms=page.duration_ms,
            )
        )
        if not technologies:
            fingerprint_outcomes[0].state = states.EMPTY
            fingerprint_outcomes[0].detail = (
                "the site answered and named no product in its headers, cookies, HTML or script paths"
            )
    else:
        detail = (page.detail if page is not None else "no page was fetched") or "no answer"
        fingerprint_outcomes.append(
            states.SourceOutcome(
                id="page",
                label="the site's headers, cookies and HTML",
                step=fingerprint.STEP,
                state=states.BLOCKED if (page is not None and page.state == states.BLOCKED) else states.COULD_NOT_ASK,
                detail=detail,
                url="https://%s/" % target_host if target_host else "",
                duration_ms=page.duration_ms if page is not None else 0,
            )
        )

    fingerprint_state = states.rollup(fingerprint_outcomes)
    if fingerprint_state == states.ANSWERED:
        disclosed = [item for item in technologies if item.get("version")]
        fingerprint_sentence = "%d technology(ies) named, %d with a disclosed version." % (
            len(technologies),
            len(disclosed),
        )
    elif fingerprint_state == states.EMPTY:
        fingerprint_sentence = (
            "The site answered and disclosed nothing about what it runs: no product header, "
            "no generator meta, no recognisable bundle path."
        )
    else:
        fingerprint_sentence = (
            "The site did not serve a page (%s), so no technology could be identified. "
            "Nothing was identified because nothing was served." % fingerprint_outcomes[0].detail
        )

    if include_endpoints and fetch_forbidden:
        # The endpoint step fetches the page itself when it is given none, so the
        # gate above has to reach this call too - otherwise the chain refuses the
        # page and then asks for it from one function deeper.
        endpoints_step = {
            "state": states.NOT_CHECKED if hasattr(states, "NOT_CHECKED") else "not_checked",
            "sentence": (
                "No page was fetched and no endpoint was extracted, because the program's "
                "rules prohibit automated testing%s."
                % (": \"%s\"" % posture.get("sentence") if posture.get("sentence") else "")),
            "count": 0,
            "endpoints": [],
            "page_url": "",
        }
    elif include_endpoints:
        endpoints_step = endpoints.extract(
            target_host, timeout=timeout, page=page, session=session, fetcher=fetcher
        )
        # An API host answers JSON at its root and links to nothing, so there is
        # no page to read and no endpoint to route a check at. The archive is
        # asked only when extraction found nothing, and what it returns is a set
        # of paths worth one look, not a claim that they answer today.
        if not (endpoints_step.get("endpoints") or []):
            # A host that answers JSON to every path is telling you its surface,
            # and its own API description says it best: paths, methods and
            # parameters as the document states them. That is asked before any
            # archive, because it is the host's own statement about itself.
            spec = endpoints.from_spec(target_host, timeout=timeout, session=session)
            endpoints_step = endpoints.merge_spec(endpoints_step, spec)
        if not (endpoints_step.get("endpoints") or []):
            archived = archive.discover(target_host, timeout=timeout)
            endpoints_step = archive.merge(endpoints_step, archived, target_host)
    else:
        endpoints_step = {
            "endpoints": [],
            "count": 0,
            "outcomes": [],
            "state": states.COULD_NOT_ASK,
            "sentence": "Endpoint extraction was not requested for this run.",
            "duration_ms": 0,
        }

    report: Dict[str, Any] = {
        "recon_version": RECON_VERSION,
        "target": target,
        "host": target_host,
        "apex": apex,
        "program": program,
        "started_at": contract.isoformat(began_at),
        "finished_at": None,
        "duration_ms": 0,
        "steps": {
            "subdomains": _step_dict(
                subdomains,
                {
                    "apex": apex,
                    "count": subdomains.get("count", 0),
                    "hosts": subdomains.get("hosts") or [],
                    "resolved_hosts": chosen,
                },
            ),
            "dns": _step_dict(
                dns_step,
                {
                    "count": dns_step.get("count", 0),
                    "hosts": dns_step.get("hosts") or [],
                },
            ),
            "endpoints": _step_dict(
                endpoints_step,
                {
                    "count": endpoints_step.get("count", 0),
                    "with_parameters": endpoints_step.get("with_parameters", 0),
                    "page_url": endpoints_step.get("page_url", ""),
                    "endpoints": endpoints_step.get("endpoints") or [],
                },
            ),
            "fingerprint": {
                "state": fingerprint_state,
                "partial": states.is_partial(fingerprint_outcomes),
                "sentence": fingerprint_sentence,
                "duration_ms": page.duration_ms if page is not None else 0,
                "outcomes": [item.as_dict() for item in fingerprint_outcomes],
                "technologies": technologies,
            },
            "asn": _step_dict(
                asn_step,
                {
                    "records": asn_step.get("records") or [],
                    "skipped_addresses": asn_step.get("skipped_addresses") or [],
                },
            ),
        },
    }

    # What identification this run sent, by name. The values are the program's
    # own requirement, not a secret, but the names are what a reader needs to
    # check the run against the program's rules.
    report["identification"] = {
        "headers": sorted(str(name) for name in (headers or {})),
        "source": "program" if headers else None,
    }
    report["edge"] = _edge_for(dns_step.get("hosts") or [], by_address, page, target_host)
    # The plan is built twice on purpose: the first pass is what decides which
    # paths are worth spending the cap on, the second carries the answers back
    # into the ranking. Neither pass costs a request.
    preview = whattotest.test_plan(
        report["steps"]["endpoints"],
        tools,
        report["edge"],
        host=target_host,
        apex=apex,
    )
    route_checks = _confirm_routes(
        endpoints_step,
        target_host,
        program=program,
        profile=profile,
        policy=policy,
        verify=bool(verify_routes),
        limit=max_route_checks,
        delay=route_delay,
        timeout=timeout,
        priority=[item.get("endpoint") for item in preview.get("entries") or []],
        allow_attested=bool(allow_attested),
        session=session,
        headers=headers,
        fetcher=fetcher,
    )
    if route_checks.get("state") == "checked":
        endpoints_step["sentence"] = (endpoints_step.get("sentence") or "").strip() + " " + (
            route_checks.get("sentence") or ""
        ).strip()
        endpoints_step["sentence"] = endpoints_step["sentence"].strip()
    report["route_checks"] = route_checks
    report["what_to_test"] = whattotest.plan(report, tools, asset_types)
    report["test_plan"] = whattotest.test_plan(
        report["steps"]["endpoints"],
        tools,
        report["edge"],
        host=target_host,
        apex=apex,
        routes=route_checks,
    )
    report["sources"] = _ledger(report)
    report["summary"] = _summary(report)
    context: List[Dict[str, Any]] = []
    report["findings"] = to_findings(report, context=context)
    report["context"] = context

    report["policy_gate"] = policy_gate
    report["finished_at"] = contract.isoformat(contract.utc_now())
    report["duration_ms"] = int((time.monotonic() - started) * 1000)
    return report


def _posture(
    program: Optional[str],
    profile: Optional[Dict[str, Any]] = None,
    policy: Optional[str] = None,
) -> Dict[str, Any]:
    """What the program's own rules say about a request the chain makes itself.

    The same check the run gate uses, asked about the one class of request this
    chain makes on its own account. A profile decides when the program has one
    and it still matches the live policy; otherwise the policy text decides, and
    when there is no text at all the answer is "unknown", which is not the same
    as "allowed" and is reported as its own reading.
    """
    from engine import program_profiles, program_rules

    known = profile if profile is not None else program_profiles.get_profile(program)
    verdict = program_rules.check(
        policy, None, program_rules.CLASS_AUTOMATED, None, known
    )
    matches = verdict.get("matches") or []
    return {
        "status": verdict.get("status"),
        "reason": verdict.get("reason"),
        "decided_by": verdict.get("decided_by"),
        "profile": verdict.get("profile"),
        "profile_stale": verdict.get("profile_stale"),
        "needs_validation": bool(verdict.get("needs_validation")),
        "sentence": (matches[0].get("sentence") if matches else None),
        "requirement": verdict.get("requirement"),
    }


def _route_delay(profile: Optional[Dict[str, Any]]) -> float:
    """How long to wait between two route checks, from the program's own rate.

    A program that states a rate gets that rate. One that states nothing gets one
    request a second, which is slow enough to be polite and fast enough to finish
    a capped run. The number is only read from a rate the policy states in words;
    anything else falls back to the default rather than guessing.
    """
    from engine import program_profiles

    entry = program_profiles.field_of(profile, "request_rate") or {}
    text = " ".join(str(entry.get(key) or "") for key in ("quote", "note"))
    found = re.search(r"(\d+)\s*(?:requests?|req/s|rps)?\s*(?:per|/|a|each)\s*(second|minute|hour|day)", text, re.I)
    if not found:
        found = re.search(r"(\d+)\s*(?:requests?)\s*(?:per|/)\s*(second|minute|hour|day)", text, re.I)
    if not found:
        return DEFAULT_ROUTE_DELAY
    try:
        count = max(1, int(found.group(1)))
    except (TypeError, ValueError):
        return DEFAULT_ROUTE_DELAY
    unit = found.group(2).lower()
    window = {"second": 1.0, "minute": 60.0, "hour": 3600.0, "day": 86400.0}[unit]
    return max(0.1, round(window / count, 2))


def _confirm_routes(
    endpoints_step: Dict[str, Any],
    host: str,
    *,
    program: Optional[str],
    profile: Optional[Dict[str, Any]],
    policy: Optional[str],
    verify: bool,
    limit: int,
    delay: Optional[float],
    timeout: float,
    priority: Optional[Sequence[str]] = None,
    allow_attested: bool = False,
    fetcher: Any = None,
    session: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Ask the candidate paths whether they answer, if the program allows it.

    Four things can stop it, and each one is reported in its own words: the
    caller turned it off, the run found no endpoint to ask about, the program's
    rules forbid automated requests, or the cap is zero.
    """
    from engine import program_profiles

    known = profile if profile is not None else program_profiles.get_profile(program)
    posture = _posture(program, known, policy)
    if not verify:
        return dict(endpoints.no_route_checks("disabled"), posture=posture)
    if not (endpoints_step.get("endpoints") or []):
        return dict(
            endpoints.no_route_checks(
                "no_candidate_path",
                "No endpoint was found, so no path was asked for.",
            ),
            posture=posture,
        )
    if int(limit) <= 0:
        return dict(endpoints.no_route_checks("disabled"), posture=posture)
    if posture.get("status") == "blocked":
        quote = posture.get("sentence") or ""
        return dict(
            endpoints.no_route_checks(
                "program_forbidden",
                "No path was asked for, because the program's rules prohibit automated "
                "testing%s. The endpoints below are strings the site served, not routes that "
                "were called." % (": \"%s\"" % quote if quote else ""),
            ),
            posture=posture,
        )
    # Nobody has read this program's rules: there is no profile and no policy
    # text the check could read. One GET per discovered path is exactly what a
    # program that has not been read should not get for free, so it waits for the
    # caller to attest the run, and the run says it was attested.
    if posture.get("status") != "allowed" and not allow_attested:
        return dict(
            endpoints.no_route_checks(
                "rules_unread",
                "No path was asked for, because the program's rules were not read: there is "
                "no profile for this program and no policy text this check could read, so "
                "whether automated requests are allowed is unknown. The endpoints below are "
                "strings the site served, not routes that were called. An attested run asks "
                "them anyway and says so.",
            ),
            posture=posture,
            attested=False,
        )
    attested = posture.get("status") != "allowed" and bool(allow_attested)
    wait = _route_delay(known) if delay is None else max(0.0, float(delay))
    summary = endpoints.confirm_paths(
        endpoints_step,
        host=host,
        limit=limit,
        delay=wait,
        timeout=timeout,
        priority=priority,
        fetcher=fetcher,
        session=session,
        headers=headers,
    )
    summary["posture"] = posture
    summary["session"] = _session_note(session)
    summary["attested"] = attested
    if attested:
        summary["sentence"] = (
            summary.get("sentence", "").strip()
            + " These were asked as an attested run: the program's rules were not read, so "
            "nothing in this run rests on the program allowing it."
        ).strip()
    return summary


def _session_note(session: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """What the report may say about the session: its labels, never its material.

    The same shape the run record keeps, so a reader comparing the report with
    the history sees one description of one session rather than two.
    """
    if not session:
        return None
    return {
        "label": session.get("label"),
        "program": session.get("program"),
        "host": session.get("host"),
        "account_owned": bool(session.get("account_owned")),
        "used": True,
    }


def _ledger(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every source in the run, flat, in step order."""
    ledger: List[Dict[str, Any]] = []
    for name in ("subdomains", "dns", "endpoints", "fingerprint", "asn"):
        step = report["steps"].get(name) or {}
        for item in step.get("outcomes") or []:
            ledger.append(item)
    return ledger


def _summary(report: Dict[str, Any]) -> Dict[str, Any]:
    """The counts a reader wants before opening any step."""
    ledger = report.get("sources") or []
    by_state: Dict[str, List[str]] = {}
    for item in ledger:
        by_state.setdefault(item.get("state", states.COULD_NOT_ASK), []).append(item.get("label", ""))
    steps = report.get("steps") or {}
    return {
        "sources_answered": [name for name in by_state.get(states.ANSWERED, [])],
        "sources_empty": [name for name in by_state.get(states.EMPTY, [])],
        "sources_blocked": [name for name in by_state.get(states.BLOCKED, [])],
        "sources_could_not_ask": [name for name in by_state.get(states.COULD_NOT_ASK, [])],
        "steps_incomplete": [
            name for name, step in steps.items() if step.get("state") not in (states.ANSWERED, states.EMPTY)
        ],
        "steps_partial": [name for name, step in steps.items() if step.get("partial")],
        "hosts_found": (steps.get("subdomains") or {}).get("count", 0),
        "hosts_resolved": (steps.get("dns") or {}).get("count", 0),
        "endpoints_found": (steps.get("endpoints") or {}).get("count", 0),
        "endpoints_with_parameters": (steps.get("endpoints") or {}).get("with_parameters", 0),
        "planned_tests": (report.get("test_plan") or {}).get("total_entries", 0),
        "untestable_endpoints": (report.get("test_plan") or {}).get("untestable_total", 0),
        "routes_checked": (report.get("route_checks") or {}).get("attempted", 0),
        "routes_answered": (report.get("route_checks") or {}).get("answered", 0),
        "routes_redirected": (report.get("route_checks") or {}).get("redirected", 0),
        "routes_not_found": (report.get("route_checks") or {}).get("not_found", 0),
        "routes_unchecked_over_cap": (report.get("route_checks") or {}).get("over_cap", 0),
        "technologies_found": len((steps.get("fingerprint") or {}).get("technologies") or []),
        "networks_found": len((steps.get("asn") or {}).get("records") or []),
        "edge_only": bool((report.get("edge") or {}).get("edge_only")),
    }


# --------------------------------------------------------------------------
# the shared finding shape
# --------------------------------------------------------------------------
EVIDENCE_LIMIT = 5
EXCERPT_LIMIT = 1500


def _clip_evidence(items: Iterable[Dict[str, str]]) -> List[Dict[str, str]]:
    """At most five evidence items, each excerpt inside the report's limit."""
    clipped: List[Dict[str, str]] = []
    for item in items or []:
        excerpt = str(item.get("excerpt") or "")
        if len(excerpt) > EXCERPT_LIMIT:
            excerpt = excerpt[: EXCERPT_LIMIT - 3].rstrip() + "..."
        clipped.append(
            {
                "kind": str(item.get("kind") or "output"),
                "label": str(item.get("label") or "")[:200],
                "excerpt": excerpt,
            }
        )
        if len(clipped) >= EVIDENCE_LIMIT:
            break
    return clipped


def _fingerprint(kind: str, target: str, detail: str) -> str:
    """The dedupe key, spelled the way engine/findings.py spells it.

    Lowercased and colon-joined so that the same fact reported by a tool and by
    this chain lands on one id, without this module importing that one.
    """
    parts = [
        str(kind or "finding").strip().lower(),
        str(target or "").strip().lower(),
        str(detail or "").strip().lower(),
    ]
    return ":".join(part for part in parts if part)


def _finding_id(fingerprint: str) -> str:
    """A stable id for a fact, so the same host keeps the same id across runs."""
    return "f_" + hashlib.sha1(fingerprint.encode("utf-8")).hexdigest()[:12]


def _asset_type(target: str) -> str:
    if "://" in (target or ""):
        return "url"
    value = (target or "").strip()
    if value.count(".") == 3 and all(part.isdigit() for part in value.split(".")):
        return "cidr"
    return "exact"


def _finding(
    report: Dict[str, Any],
    *,
    kind: str,
    detail: str,
    title: str,
    severity: str,
    confidence: str,
    checked: str,
    why_it_matters: str,
    remediation: str,
    evidence: List[Dict[str, str]],
    summary: str,
    impact: str,
    source_ids: Sequence[str],
) -> Dict[str, Any]:
    moment = report.get("finished_at") or report.get("started_at")
    fingerprint = _fingerprint(kind, report.get("host") or report.get("target"), detail)
    return {
        "id": _finding_id(fingerprint),
        "fingerprint": fingerprint,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "target": report.get("host") or report.get("target"),
        "asset": {
            "program": report.get("program"),
            "type": _asset_type(report.get("target", "")),
            "value": report.get("target"),
        },
        "tool": {"id": RECON_TOOL_ID, "version": RECON_TOOL_VERSION},
        "sources": [
            {"tool_id": source_id, "tool_version": RECON_VERSION, "reported_at": moment}
            for source_id in source_ids
        ],
        "checked": checked,
        "why_it_matters": why_it_matters,
        "remediation": remediation,
        "evidence": _clip_evidence(evidence),
        "report": {
            "title": title,
            "summary": summary,
            "steps_to_reproduce": checked,
            "impact": impact,
            "remediation": remediation,
        },
        "first_seen": report.get("started_at"),
        "last_seen": moment,
    }


def _context(
    report: Dict[str, Any],
    **kwargs: Any,
) -> Dict[str, Any]:
    """A fact about the target that is context, not a finding.

    Same title, detail and evidence as a finding, and no severity: nobody
    submits "12 hosts were discovered". Keeping them in the findings list made
    the count lie about how much there was to fix.
    """
    kwargs.pop("severity", None)
    item = _finding(report, severity="info", **kwargs)
    item["severity"] = None
    item["context"] = True
    return item


def to_findings(
    report: Dict[str, Any],
    *,
    context: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """The report's findings, in the shared finding shape.

    One finding per step that found something worth acting on, carrying the
    count and the top of the list in its evidence, plus one finding for each host
    that is more than a name: it resolves somewhere the edge does not, or it
    discloses something. At 3900 subdomains anything else floods a report.

    A fact that is context rather than a finding - the host list itself, the CDN
    in front of it, the networks behind it - goes to `context` when the caller
    passes a list, and carries no severity. Three info findings nobody can act
    on made the findings count say six when three of them were background.

    Recon establishes facts, not vulnerabilities, so every finding here is
    severity "info". Confidence is "certain" for something read from a record
    or a header, and "firm" for a string the site served, which is a reference
    rather than a live route.
    """
    steps = report.get("steps") or {}
    edge = report.get("edge") or {}
    findings: List[Dict[str, Any]] = []
    context = context if context is not None else []
    host = report.get("host") or report.get("target")

    subdomains = steps.get("subdomains") or {}
    if subdomains.get("count"):
        answered_outcomes = [
            item for item in subdomains.get("outcomes") or [] if item.get("state") == states.ANSWERED
        ]
        answered = [item.get("label") for item in answered_outcomes]
        answered_ids = [item.get("id") for item in answered_outcomes if item.get("id")]
        context.append(
            _context(
                report,
                kind="subdomain",
                detail="%d hosts under %s" % (subdomains["count"], report.get("apex")),
                title="%d host(s) discovered under %s" % (subdomains["count"], report.get("apex")),
                severity="info",
                confidence="certain",
                checked="certificate transparency and host indexes were queried for %s: %s"
                % (report.get("apex"), ", ".join(answered) or "no source answered"),
                why_it_matters="A wildcard scope is only as wide as the hosts you know about; "
                "each of these is an asset the program covers and a place to look.",
                remediation="Nothing to fix. Feed the host list to the DNS, takeover and "
                "application checks.",
                evidence=[
                    {
                        "kind": "output",
                        "label": "%s listed it" % host_name,
                        "excerpt": ", ".join(item["host"] for item in subdomains["hosts"][:12]),
                    }
                    for host_name in answered[:2]
                ]
                + [
                    {
                        "kind": "output",
                        "label": "hosts",
                        "excerpt": ", ".join(item["host"] for item in subdomains["hosts"][:25]),
                    }
                ],
                summary=subdomains.get("sentence", ""),
                impact="More in-scope surface to review.",
                source_ids=answered_ids,
            )
        )

    if edge.get("cdns"):
        context.append(
            _context(
                report,
                kind="edge_cdn",
                detail=", ".join(edge["cdns"]),
                title="%s is served through %s" % (host, ", ".join(edge["cdns"])),
                severity="info",
                confidence="certain",
                checked="the response headers, the CNAME chain and the ASN of the resolved "
                "addresses were read for %s" % host,
                why_it_matters="Every check that reaches the address reaches the provider's "
                "edge. Port scans, TLS findings and header findings describe the edge, and a "
                "WAF's refusals are not evidence about the application.",
                remediation="Nothing to fix. Choose the checks that read DNS, certificates, "
                "archives or the application itself.",
                evidence=[
                    {
                        "kind": "response",
                        "label": "%s (%s)" % (item["name"], ", ".join(item.get("kinds") or [])),
                        "excerpt": "; ".join(item.get("evidence") or []),
                    }
                    for item in (edge.get("evidence") or [])[:4]
                ],
                summary=edge.get("note", ""),
                impact="A finding from a direct-address check is about the provider.",
                source_ids=["dns", "headers", "asn"],
            )
        )

    for item in (steps.get("fingerprint") or {}).get("technologies") or []:
        if not item.get("version"):
            continue
        findings.append(
            _finding(
                report,
                kind="technology_version",
                detail="%s %s" % (item["name"], item["version"]),
                title="%s %s disclosed" % (item["name"], item["version"]),
                severity="info",
                confidence="certain",
                checked="read from %s" % item.get("source"),
                why_it_matters="A disclosed version names the exact software in use, which is "
                "the starting point for a known-issue check.",
                remediation="Suppress the version in the header or the generator meta, and "
                "keep the component patched.",
                evidence=[
                    {
                        "kind": "line",
                        "label": item.get("source") or "the page",
                        "excerpt": item.get("evidence") or "",
                    }
                ],
                summary="%s is running %s %s, stated by %s."
                % (host, item["name"], item["version"], item.get("source") or "the site"),
                impact="Version disclosure makes targeted testing possible.",
                source_ids=["fingerprint"],
            )
        )

    endpoints_step = steps.get("endpoints") or {}
    api_paths = [e for e in endpoints_step.get("endpoints") or [] if e.get("kind") == "api_endpoint"]
    if api_paths:
        findings.append(
            _finding(
                report,
                kind="endpoint",
                detail="%d API-shaped paths" % len(api_paths),
                title="%d API-shaped path(s) named in %s's own files" % (len(api_paths), host),
                severity="info",
                confidence="firm",
                checked="the HTML and %d JavaScript bundle(s) the site served were read for "
                "paths and hosts" % len({e.get("source_url") for e in api_paths}),
                why_it_matters="A path the front end calls is a route worth requesting. These "
                "are references, not confirmed routes: minified code keeps branches for "
                "features that are switched off.",
                remediation="Nothing to fix. Request each one and confirm it answers.",
                evidence=[
                    {
                        "kind": "path",
                        "label": entry.get("source_url") or "",
                        "excerpt": entry.get("value") or "",
                    }
                    for entry in api_paths[:6]
                ],
                summary="%s" % endpoints_step.get("sentence", ""),
                impact="A named API surface to test, with the file it came from.",
                source_ids=["endpoints"],
            )
        )

    dns_step = steps.get("dns") or {}
    direct = [
        record
        for record in dns_step.get("hosts") or []
        if record.get("state") == states.ANSWERED
        and record.get("addresses")
        and not [item for item in record.get("edge") or [] if item.get("kind") != "nameserver"]
    ]
    if direct:
        findings.append(
            _finding(
                report,
                kind="dns_record",
                detail="%d hosts resolve with no edge named" % len(direct),
                title="%d host(s) resolve without a CDN or WAF named" % len(direct),
                severity="info",
                confidence="certain",
                checked="A, AAAA, CNAME, MX, TXT and NS were queried for %d host(s)"
                % len(dns_step.get("hosts") or []),
                why_it_matters="A host that resolves straight to an address is the closest "
                "thing to the origin this recon can see, and the one place a direct check "
                "describes the target rather than a provider. It is also worth confirming "
                "the address belongs to the program before anything is sent to it.",
                remediation="Nothing to fix. Confirm the address is the program's own before "
                "testing it directly.",
                evidence=[
                    {
                        "kind": "response",
                        "label": record["host"],
                        "excerpt": ", ".join(record["addresses"][:6]),
                    }
                    for record in direct[:6]
                ],
                summary="%d of the %d host(s) resolved have no CDN or WAF named in their "
                "CNAME, nameservers or network: %s."
                % (
                    len(direct),
                    len(dns_step.get("hosts") or []),
                    ", ".join(record["host"] for record in direct[:8]),
                ),
                impact="A direct address for an in-scope host, where a check describes the "
                "host rather than a provider's edge.",
                source_ids=["dns"],
            )
        )

    plan = report.get("test_plan") or {}
    if plan.get("entries"):
        top = plan["entries"][:4]
        findings.append(
            _finding(
                report,
                kind="test_plan",
                detail="%d planned test(s)" % plan.get("total_entries", 0),
                title="%d endpoint parameter(s) ready to test on %s"
                % (plan.get("total_entries", 0), host),
                severity="info",
                confidence="firm",
                checked="the HTML and the JavaScript bundles were read for paths and the "
                "parameters they take, and each was routed to the tool that can test it",
                why_it_matters="This is where recon stops being a list and becomes a test: each "
                "row names an endpoint, a method, a parameter and the check it invites. A row "
                "built on a referenced path or an inferred name is a lead, and the row says which.",
                remediation="Nothing to fix. Run the named tool against the named endpoint.",
                evidence=[
                    {
                        "kind": "path",
                        "label": "%s %s" % (item.get("method"), item.get("endpoint")),
                        "excerpt": "parameter %s (%s, %s) -> %s: %s"
                        % (
                            item.get("parameter") or "none",
                            item.get("parameter_in"),
                            item.get("parameter_confidence"),
                            item.get("tool_id"),
                            item.get("check"),
                        ),
                    }
                    for item in top
                ],
                summary="%d of %d endpoint(s) carry a parameter, and %d of the planned tests rest "
                "on a path that was only referenced rather than fetched."
                % (
                    (steps.get("endpoints") or {}).get("with_parameters", 0),
                    (steps.get("endpoints") or {}).get("count", 0),
                    plan.get("total_entries", 0) - plan.get("confirmed_endpoints", 0),
                ),
                impact="A ranked list of requests to make, each with the tool and the check.",
                source_ids=["endpoints"],
            )
        )

    asn_step = steps.get("asn") or {}
    records = asn_step.get("records") or []
    if records:
        context.append(
            _context(
                report,
                kind="network",
                detail=", ".join(sorted({str(r.get("asn")) for r in records})),
                title="%d network(s) behind %s" % (len({r.get("asn") for r in records}), host),
                severity="info",
                confidence="certain",
                checked="ASN, prefix and holder were looked up for %d address(es) through %s"
                % (len(records), ", ".join(item["label"] for item in asn_step.get("outcomes") or [])),
                why_it_matters="A CIDR entry in a program's scope covers a network, not a "
                "host, and the holder says whether that network is the program's or a "
                "provider's.",
                remediation="Nothing to fix.",
                evidence=[
                    {
                        "kind": "output",
                        "label": "AS%s %s" % (record.get("asn"), record.get("prefix") or ""),
                        "excerpt": "%s (%s) via %s"
                        % (record.get("holder") or "unnamed", record.get("ip"), record.get("source")),
                    }
                    for record in records[:6]
                ],
                summary=asn_step.get("sentence", ""),
                impact="The address ranges in play, and who holds them.",
                source_ids=[item["id"] for item in asn_step.get("outcomes") or [] if item.get("state") == states.ANSWERED],
            )
        )

    return findings

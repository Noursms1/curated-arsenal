# -*- coding: utf-8 -*-
"""The scan pipeline: take a recon run's output and run the checks it maps to.

Recon establishes what is there - hosts, endpoints, parameters - and the
what-to-test map says which tool speaks to each of them. Until now every one of
those tools was a button. This module turns the map into a plan, shows the plan
before anything starts, and runs it under limits a reader can see:

  * the program profile decides first. A profile that forbids automated testing
    refuses the whole pipeline, in the profile's own words, before a request.
  * every check is one tool run with its own timeout.
  * concurrency is bounded and configurable.
  * checks against one host are spaced by the program's rate, so a pipeline
    never turns into a burst.
  * a hard cap on checks per run, and the number over the cap is named, not
    dropped silently.

Nothing here decides scope: the caller authorises the target before it calls,
and every check inherits that authorisation. Nothing here invents an argument
either - a check whose tool needs something the run does not know is skipped
with the reason, because a guessed argument is a request nobody asked for.
"""
from __future__ import annotations

import json
import os
import re
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor
from concurrent.futures import wait as futures_wait

from . import scope as scope_model
from . import hostmatch
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from engine import callbacks as callbacks_model
from engine import findings as findings_model
from engine import controls as controls_model
from engine import authorization as authorization_class
from engine import marked_data as marked_data_class
from engine import intigriti_conduct
from engine import bugcrowd_conduct
from engine import bugcrowd_runtime
from engine import program_profiles
from engine import surface, runner
from engine import validation

STEP = "pipeline"

DEFAULT_MAX_CHECKS = 10
MAX_CHECKS = 40
DEFAULT_WORKERS = 4
MAX_WORKERS = 8
DEFAULT_CHECK_TIMEOUT = 90
DEFAULT_PER_HOST_PER_MINUTE = 4
DEFAULT_MAX_REQUESTS = 60
MAX_REQUESTS = 600

# A connection is not an HTTP request, and a tool that opens sockets has no
# request count to report. Each of these counts as one, and the run says so
# rather than presenting a total that reads complete when it is not.
# Checks that open a socket rather than an HTTP request. Their own count, when
# they report one, is HTTP only - a port scan reports 0 because it sent no HTTP
# request while opening a connection per port - so a reported 0 must never be
# read as "this cost nothing". dns_axfr_tester opens TCP to port 53 the same way.
CONNECTION_ONLY = frozenset({
    "port_scanner", "port_scanner_v41_final", "tcp_connect_scanner",
    "snmp_community_tester", "ipv6_range_port_scanner", "dns_axfr_tester",
})
# Tools that send HTTP but do not report a count yet.
UNCOUNTED = frozenset({"crtsh", "sql_injection_error_based_time_based_boo"})

CONTRACTS_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "tool_contracts.json"
)

# The input names a tool uses for the thing this pipeline knows how to fill. A
# check is built from these; anything else keeps the tool's own default.
TARGET_INPUTS = ("target", "url", "host", "domain", "endpoint", "base_url")
PARAMETER_INPUTS = ("parameter", "param", "param_name", "argument", "field", "name")
METHOD_INPUTS = ("method", "http_method")
# Kinds that take the value as a bare positional argument. "stdin-or-positional"
# is the same argument reached either way, so a run fills it the same way; a
# "prompt" input is read interactively and cannot be filled from an argv at all,
# which is a refusal, not a mapping this module can invent.
POSITIONAL_KINDS = ("positional", "stdin-or-positional")
PROMPT_KINDS = ("prompt", "interactive")


def load_contracts(path: Optional[str] = None) -> Dict[str, Any]:
    """The per-tool input contracts, by tool id. Empty when the file is absent."""
    try:
        with open(path or CONTRACTS_PATH, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return {}
    tools = document.get("tools") if isinstance(document, dict) else None
    return tools if isinstance(tools, dict) else {}


def _inputs(contract: Dict[str, Any]) -> List[Dict[str, Any]]:
    items = contract.get("inputs") if isinstance(contract, dict) else None
    return [item for item in items or [] if isinstance(item, dict)]


def _input_kind(item: Dict[str, Any]) -> str:
    return str(item.get("kind") or "positional").lower()


def _flag_of(item: Dict[str, Any]) -> Optional[str]:
    flags = item.get("flags") or []
    for flag in flags:
        text = str(flag or "").strip()
        if text.startswith("--"):
            return text
    return None


def _looks_like(item: Dict[str, Any], names: Sequence[str]) -> bool:
    name = str(item.get("name") or "").strip().lower().replace("-", "_")
    return name in names


def build_argv(
    tool_id: str,
    url: str,
    *,
    parameter: Optional[str] = None,
    method: Optional[str] = None,
    contracts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The argv for one check, or the reason it cannot be built.

    Returns {"argv": [...], "missing": None} or {"argv": [], "missing": "..."}.
    A positional target is filled with the URL; a flag named for a parameter is
    filled with the parameter; a method flag is filled with the method. Every
    other input keeps the tool's own default, and a required input this run
    cannot fill stops the check instead of guessing.
    """
    tools = contracts if contracts is not None else load_contracts()
    contract = tools.get(tool_id) or {}
    inputs = _inputs(contract)
    if not inputs:
        # No contract: the conservative shape every tool in this catalogue
        # accepts - the target as the only positional argument.
        return {"argv": [url], "missing": None}

    argv: List[str] = []
    filled = {"target": False, "parameter": False, "method": False}
    for item in inputs:
        kind = _input_kind(item)
        name = str(item.get("name") or "")
        required = bool(item.get("required"))
        if kind in POSITIONAL_KINDS:
            if not filled["target"] and _looks_like(item, TARGET_INPUTS):
                argv.append(url)
                filled["target"] = True
            elif not filled["target"] and not required:
                continue
            elif not filled["target"]:
                return {"argv": [], "missing":
                        "needs a value for %s, which this run does not have" % name}
            continue
        flag = _flag_of(item)
        if flag is None:
            continue
        if _looks_like(item, TARGET_INPUTS) and not filled["target"]:
            argv += [flag, url]
            filled["target"] = True
        elif _looks_like(item, PARAMETER_INPUTS) and parameter and not filled["parameter"]:
            argv += [flag, str(parameter)]
            filled["parameter"] = True
        elif _looks_like(item, METHOD_INPUTS) and method and not filled["method"]:
            argv += [flag, str(method).upper()]
            filled["method"] = True
        elif required and item.get("default") is None:
            return {
                "argv": [],
                "missing": "needs --%s, which this run cannot fill" % str(item.get("name") or ""),
            }
    if not filled["target"]:
        return {"argv": [], "missing": _no_target_reason(inputs)}
    return {"argv": argv, "missing": None}


def _no_target_reason(inputs: Sequence[Dict[str, Any]]) -> str:
    """Why no argument of this tool can be the target, in the contract's terms.

    A bare "takes no target argument" reads as a defect in the run. The contract
    says which inputs the tool does take, and that is what a person can act on:
    an interactive prompt cannot be answered by a run, and a flag list that holds
    no target is a tool this run has nothing to give.
    """
    kinds = {str(item.get("kind") or "positional").lower() for item in inputs}
    names = [str(item.get("name") or "").strip() for item in inputs]
    names = [name for name in names if name]
    if kinds and kinds <= set(PROMPT_KINDS):
        asked = names[0] if len(names) == 1 else "its inputs"
        return ("it asks for %s as an interactive prompt, which a run cannot answer, so it "
                "takes no target from the command line" % asked)
    if not names:
        return "it declares no input a run can fill with this target"
    return ("its only inputs are %s, and none of them is the target this run has"
            % ", ".join("--" + name for name in names))


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        return (urlsplit(url).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""


def _same_host(url: str, host: str) -> bool:
    """Whether this URL is on the host the run was authorised for."""
    return _host_of(url) == str(host or "").strip().lower().rstrip(".")


def _url_for(entry: Dict[str, Any], host: str, apex: str) -> str:
    """The URL a check is built on: the endpoint, with its parameter if it has one.

    Endpoints are deduped on path, so an entry that names a parameter arrives
    without a query string. A tool that tests a parameter needs one to test - the
    observed query when the map kept it, otherwise a neutral 1 - or it opens the
    page, finds nothing to send, and reports that it did not complete.
    """
    from urllib.parse import quote

    endpoint = str(entry.get("endpoint") or "").strip()
    value = str(entry.get("value") or "").strip()
    if not endpoint.startswith(("http://", "https://")):
        if not endpoint.startswith("/"):
            endpoint = "/" + endpoint
        endpoint = "https://%s%s" % (host or apex, endpoint)
    parameter = str(entry.get("parameter") or "").strip()
    if parameter and "?" not in endpoint:
        query = value.split("?", 1)[1] if "?" in value else ""
        if query and ("%s=" % parameter) in query:
            endpoint = "%s?%s" % (endpoint, query)
        else:
            endpoint = "%s?%s=1" % (endpoint, quote(parameter))
    return endpoint


def gate_for(profile: Optional[Dict[str, Any]],
             handle: Optional[str] = None,
             attestation: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """What the program's own profile says about automated testing.

    Three things can come out of a profile, and each is the program's own
    statement rather than a reading of it:

    * automated testing forbidden (or not permitted at any rate): a refusal.
    * a required header the run cannot form: a refusal. Testing a program
      without the header it asked for is testing the program asked not to
      receive, and sending the literal placeholder instead is worse.
    * no safe harbour: not a refusal, but recorded, because a run under a
      program that waives nothing carries a risk the run record should name.

    A second source, a second question. Intigriti's code of conduct does not
    forbid automated work: it requires the finding to be one the researcher
    directly discovered, tested and understood, and it requires any use of AI to
    be disclosed. Those are answers only the researcher can give, so an Intigriti
    program's gate asks for them and refuses a run that has none - the same way
    it refuses a program whose policy could not be read, because silence is not
    an answer. The answers travel on the gate and into the run record.

    Bugcrowd asks a third shape of question, and it is the one with a runtime
    half. Its code of conduct requires a human to have reviewed and validated a
    report that a GenAI tool helped write, and its terms require every automated
    tool to stop the moment a target shows performance degradation. So this gate
    carries two things for a Bugcrowd engagement: the review attestation, and the
    stop conditions a runner enforces - a rate and a trigger, not a promise. The
    brief outranks the platform, so a brief that forbids automated tools refuses
    the run before the attestation is even read.
    """
    headers = program_profiles.required_headers(profile, handle=handle)
    verdict = program_profiles.automation_verdict(profile) if profile else None
    gate: Dict[str, Any] = {"status": "unstated", "message": None, "quote": None}
    if verdict is not None:
        gate = {
            "status": verdict.get("status") or "allowed",
            "message": verdict.get("message"),
            "quote": verdict.get("quote"),
            "section": verdict.get("section"),
            "needs_validation": bool(verdict.get("needs_validation")),
            "source": verdict.get("source"),
            "program_name": verdict.get("program_name"),
        }
    gate["required_headers"] = headers["headers"]
    if headers["problems"]:
        gate["header_problems"] = headers["problems"]
        if gate["status"] != "blocked":
            gate.update(
                status="blocked",
                reason="program_header_unreadable",
                message=(
                    "This program requires a request header the run cannot form: %s. "
                    "A run without it is a request the program asked not to receive."
                    % "; ".join(headers["problems"])
                ),
            )
    if intigriti_conduct.is_intigriti(profile):
        conduct = intigriti_conduct.verdict(attestation)
        gate["conduct"] = {
            "status": conduct.get("status"),
            "reason": conduct.get("reason"),
            "message": conduct.get("message"),
            "answers": dict(conduct.get("answers") or {}),
            "disclosure": conduct.get("disclosure"),
            "source": conduct.get("source"),
        }
        # The program's own prohibition outranks the attestation: a run the
        # program forbids is not made permitted by an answer about the finding.
        if conduct.get("status") == intigriti_conduct.BLOCKED and gate["status"] != "blocked":
            gate.update(
                status="blocked",
                reason=conduct.get("reason"),
                message=conduct.get("message"),
            )
    if bugcrowd_conduct.is_bugcrowd(profile):
        # The brief first: Bugcrowd's terms say the program brief supersedes
        # them, so a brief that forbids automated tools outranks both the
        # platform's posture and anything the researcher attested.
        brief = bugcrowd_conduct.brief_verdict(profile)
        conduct = bugcrowd_conduct.verdict(attestation)
        gate["conduct"] = {
            "status": conduct.get("status"),
            "reason": conduct.get("reason"),
            "message": conduct.get("message"),
            "answers": dict(conduct.get("answers") or {}),
            "human_reviewed": conduct.get("human_reviewed"),
            "ai_used": conduct.get("ai_used"),
            "confidentiality_kept": conduct.get("confidentiality_kept"),
            "source": conduct.get("source"),
        }
        # What the run will do about the automation sentence, as numbers and
        # triggers the runner reads. Carried on the gate so a caller sees the
        # stop condition before the first request rather than after it.
        gate["bugcrowd"] = bugcrowd_conduct.stop_conditions(profile=profile)
        if brief is not None:
            gate["brief_rule"] = {
                "reason": brief.get("reason"),
                "message": brief.get("message"),
                "quote": brief.get("quote"),
            }
            gate.update(status="blocked", reason=brief.get("reason"), message=brief.get("message"))
        elif conduct.get("status") == bugcrowd_conduct.BLOCKED and gate["status"] != "blocked":
            gate.update(
                status="blocked",
                reason=conduct.get("reason"),
                message=conduct.get("message"),
            )
    harbour = program_profiles.field_of(profile, "safe_harbour")
    if harbour is not None:
        gate["safe_harbour"] = harbour.get("value")
        if harbour.get("value") is False:
            gate["safe_harbour_note"] = harbour.get("note") or (
                "The program records no safe harbour."
            )
    return gate


def rate_for(
    profile: Optional[Dict[str, Any]], per_host_per_minute: Optional[int]
) -> Dict[str, Any]:
    """Requests per minute per host, and where that number came from.

    A caller who set a rate keeps it: that is the existing behaviour and a
    caller may know something this module does not. A caller who did not gets
    the rate the program published as a number, which is how an Intigriti
    program's own limit applies without anyone passing it. A program that
    published no number leaves this module's default in place, exactly as it was
    before a second source existed.
    """
    stated = program_profiles.stated_rate_per_second(profile) if profile else None
    if per_host_per_minute is not None:
        return {
            "per_minute": max(1, int(per_host_per_minute)),
            "per_second": None,
            "source": "caller",
            "quote": None,
        }
    if stated:
        entry = program_profiles.field_of(profile, "request_rate") or {}
        return {
            "per_minute": max(1, stated * 60),
            "per_second": stated,
            "source": "profile",
            "quote": entry.get("quote"),
            "section": entry.get("section"),
        }
    return {
        "per_minute": DEFAULT_PER_HOST_PER_MINUTE,
        "per_second": None,
        "source": "default",
        "quote": None,
    }


def _rate_sentence(rate: Dict[str, Any]) -> str:
    """The rate as a sentence that says who set it."""
    per_minute = int(rate.get("per_minute") or DEFAULT_PER_HOST_PER_MINUTE)
    source = rate.get("source")
    if source == "profile":
        return (
            "requests to one host are spaced to %d per minute (%s per second), the rate "
            "the program states"
            % (per_minute, rate.get("per_second"))
        )
    if source == "caller":
        return "requests to one host are spaced to %d per minute, the rate this run was given" % per_minute
    return (
        "requests to one host are spaced to %d per minute, this app's default, because "
        "the program states no rate as a number" % per_minute
    )


# The check classes that are not tools: a class is a small, named procedure with
# its own contract, its own refusals, and its own tests. It runs through the same
# plan and the same cap as a tool, so a run calls it rather than a person.
CLASS_MODULES = {
    authorization_class.CLASS_ID: authorization_class,
    marked_data_class.CLASS_ID: marked_data_class,
}


def _class_requests(planned: Dict[str, Any]) -> int:
    """What one class costs, counted from what it says it will ask."""
    probes = planned.get("probes")
    if isinstance(probes, list) and probes:
        return len(probes)
    sweeps = planned.get("sweeps")
    if isinstance(sweeps, list):
        return len(sweeps)
    return 0


def _plan_classes(classes: Optional[Sequence[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Which classes would run, and why one would not.

    A class is planned by its own module (that is where its refusals live); this
    only checks that the class exists on this deployment and counts what it will
    cost, so the run's cap covers it like any other check.
    """
    planned: List[Dict[str, Any]] = []
    for entry in classes or []:
        name = str((entry or {}).get("class") or "")
        module = CLASS_MODULES.get(name)
        if module is None:
            planned.append({
                "class": name,
                "state": "refused",
                "reason": "no such class on this deployment",
                "requests": 0,
            })
            continue
        body = dict(entry.get("planned") or {})
        body.setdefault("class", name)
        planned.append({
            "class": name,
            "state": body.get("state"),
            "reason": body.get("reason"),
            "requests": _class_requests(body),
        })
    return planned


def _default_fetch(url: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """One GET, nothing else. A class never sends a method it did not name."""
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, headers=dict(headers or {}), method="GET")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode("utf-8", "replace")
            return {"status": response.status, "body": body, "bytes": len(body)}
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        return {"status": error.code, "body": body, "bytes": len(body)}
    except Exception as error:  # noqa: BLE001 - an unreachable target is an answer
        return {"status": 0, "body": "", "bytes": 0, "error": type(error).__name__}


def _run_classes(
    entries: Optional[Sequence[Dict[str, Any]]],
    fetch_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run each class through its own module and collect what it produced."""
    out: Dict[str, Any] = {"classes": [], "findings": [], "diagnostics": [], "requests_sent": 0}
    for entry in entries or []:
        name = str((entry or {}).get("class") or "")
        module = CLASS_MODULES.get(name)
        if module is None:
            out["diagnostics"].append({"class": name, "reason": "no such class on this deployment"})
            continue
        planned = dict(entry.get("planned") or {})
        if planned.get("state") == "ready" and planned.get("sessions") and not entry.get("sessions"):
            # The plan verified the sessions; the run was given none. Asking with
            # empty headers would read the anonymous answer as the owner's.
            out["classes"].append({
                "class": name,
                "state": "refused",
                "reason": "the sessions this class was planned with were not supplied at run time",
                "requests_sent": 0,
                "findings": 0,
            })
            continue
        if planned.get("state") != "ready":
            out["classes"].append({
                "class": name,
                "state": planned.get("state") or "refused",
                "reason": planned.get("reason"),
                "requests_sent": 0,
                "findings": 0,
            })
            continue
        result = module.run(planned, fetch_fn or _default_fetch, entry.get("sessions") or {})
        out["classes"].append({
            "class": name,
            "state": result.get("state"),
            "reason": result.get("reason"),
            "requests_sent": int(result.get("requests_sent") or 0),
            "findings": len(result.get("findings") or []),
            "result": result,
        })
        out["requests_sent"] += int(result.get("requests_sent") or 0)
        out["findings"].extend(result.get("findings") or [])
        out["diagnostics"].extend(result.get("diagnostics") or [])
    return out


def plan(
    report: Dict[str, Any],
    tools: Sequence[Dict[str, Any]],
    *,
    profile: Optional[Dict[str, Any]] = None,
    attestation: Optional[Dict[str, Any]] = None,
    max_checks: int = DEFAULT_MAX_CHECKS,
    workers: int = DEFAULT_WORKERS,
    check_timeout: int = DEFAULT_CHECK_TIMEOUT,
    per_host_per_minute: Optional[int] = None,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    contracts: Optional[Dict[str, Any]] = None,
    detection_only: bool = True,
    script_for: Optional[Any] = None,
    classes: Optional[Sequence[Dict[str, Any]]] = None,
    allow_unstated_posture: bool = False,
    eligibility: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """What the pipeline would run, and why, before it runs anything.

    The map decides the pair (tool, endpoint): this function does not choose a
    tool for a job the map already answered. A check the map wants and the
    contracts cannot fill is named with its reason rather than dropped.

    The rate is the caller's when the caller set one, otherwise the rate the
    program published as a number, otherwise this module's default. Which of the
    three applied is in `rate`, so a plan never presents a default as if the
    program had asked for it.
    """
    gate = gate_for(profile, attestation=attestation)
    cap = max(0, min(int(max_checks), MAX_CHECKS))
    workers = max(1, min(int(workers), MAX_WORKERS))
    request_cap = max(0, min(int(max_requests), MAX_REQUESTS))
    rate = rate_for(profile, per_host_per_minute)
    limits = {
        "max_checks": cap,
        "workers": workers,
        "check_timeout_seconds": int(check_timeout),
        "per_host_per_minute": rate["per_minute"],
        "max_requests": request_cap,
    }
    host = str(report.get("host") or report.get("target") or "")
    apex = str(report.get("apex") or host)
    test_plan = report.get("test_plan") or {}
    entries = [item for item in test_plan.get("entries") or [] if isinstance(item, dict)]

    # No map entries but a scope: the surface decides. Ranking the whole asset
    # list beats starting at a homepage that five programs in a row proved empty,
    # and every host it names carries its own reason into the plan.
    surface_result: Optional[Dict[str, Any]] = None
    if not entries and report.get("assets"):
        surface_result = surface.surface(
            report.get("assets") or [],
            fetch=report.get("surface_fetch"),
            limit=int(report.get("surface_limit") or 10),
        )
        entries = surface.entries_for(surface_result)

    result: Dict[str, Any] = {
        "step": STEP,
        "gate": gate,
        # The account question, decided by `engine.scan_eligibility` and carried on the
        # plan. It is not answered here: the eligibility record needs the platform's own
        # program record, its scope and the time they were read, and this function has
        # none of them. A plan built without a decision is refused by `run()`, so the
        # absence cannot read as a permission.
        "eligibility": eligibility if isinstance(eligibility, dict) else None,
        # The profile the gate decided under, kept so the run's own validation
        # stage asks the program the same question the plan did. A stage that
        # re-read the rules from somewhere else could disagree with the gate that
        # let the run start.
        "profile": profile,
        # The operator's explicit consent to run where the posture was never read.
        # The validation stage asks the same question the gate did, so it needs the
        # same answer rather than a second one invented for it.
        "allow_unstated_posture": bool(allow_unstated_posture),
        "limits": limits,
        "rate": rate,
        "headers": dict(gate.get("required_headers") or {}),
        "checks": [],
        "skipped": [],
        "planned": 0,
        "over_cap": 0,
        "state": "ready",
        "reason": None,
        "sentence": "",
    }
    if surface_result is not None:
        result["surface"] = surface_result
    if gate["status"] == "blocked":
        result.update(
            state="refused",
            reason=gate.get("reason") or "program_forbidden",
            # The profile's own words, not a paraphrase of them.
            sentence=gate.get("message") or "This program's rules forbid automated testing.",
        )
        return result
    if not entries:
        result.update(
            state="nothing_to_run",
            reason="no_mapped_check",
            sentence=(
                "Recon mapped no check for this target, so the pipeline has nothing to run."
                if not report.get("test_plan")
                else "The map listed no endpoint a catalogue tool can test, so the pipeline has "
                "nothing to run."
            ),
        )
        return result

    decision = result.get("eligibility") or {}
    if decision.get("verdict") != "allowed":
        # Policy first, then the account. A program whose policy permits a scan is not
        # therefore a program this account may scan now: the submission state, the asset
        # type and the verification of every field are a second question, decided in one
        # place (`engine.scan_eligibility`) and answered here. No decision is `unknown`,
        # and unknown does not run.
        result.update(
            state="refused",
            reason=decision.get("reason") or "eligibility_not_decided",
            sentence=decision.get("note") or (
                "No eligibility decision was supplied for this run, so the run does not "
                "start: a program's policy is not evidence that this account may scan it "
                "now."),
        )
        return result

    contracts_by_id = contracts if contracts is not None else load_contracts()
    # A blind check is proved by something calling back, not by a response. The
    # plan names the host a check may use, and the run settles it afterwards.
    if any(str(entry.get("capability") or "") in callbacks_model.BLIND_CAPABILITIES
           for entry in entries):
        result["callback_host"] = callbacks_model.oast.callback_host() if callbacks_model.available() else None
    by_id = {str(tool.get("id")): tool for tool in tools or [] if tool.get("id")}
    seen: set = set()
    for entry in entries:
        tool_id = str(entry.get("tool_id") or "")
        tool = by_id.get(tool_id)
        endpoint = str(entry.get("endpoint") or "")
        parameter = entry.get("parameter") or None
        key = (tool_id, endpoint, parameter or "")
        if key in seen:
            continue
        seen.add(key)
        if tool is None or tool.get("deprecated"):
            result["skipped"].append(
                {
                    "tool_id": tool_id,
                    "endpoint": endpoint,
                    "parameter": parameter,
                    "why_not": "the tool the map names is not in the live catalogue",
                }
            )
            continue
        shape = tool_shape(tool_id, script_for)
        if detection_only and shape["writes"] is not False:
            # A run that says detection and proof only never sends a request that
            # writes. The map can route anything; this is what refuses it before
            # the run, not after 97 POSTs have already gone out.
            result["skipped"].append(
                {
                    "tool_id": tool_id,
                    "endpoint": endpoint,
                    "parameter": parameter,
                    "why_not": (
                        "%s can send POST, PUT, PATCH or DELETE, and this run is detection and "
                        "proof only" % (tool.get("name") or tool_id)
                        if shape["writes"] else
                        "it could not be established that %s never writes to the target, and this "
                        "run is detection and proof only" % (tool.get("name") or tool_id)
                    ),
                }
            )
            continue
        if request_cap and shape["counts"] is not True:
            # A capped run has to know what a check costs before it starts it. A
            # tool that does not report its own request count cannot be paid for.
            result["skipped"].append(
                {
                    "tool_id": tool_id,
                    "endpoint": endpoint,
                    "parameter": parameter,
                    "why_not": (
                        "%s does not report how many requests it sends, so this run cannot know "
                        "what it costs and does not plan it" % (tool.get("name") or tool_id)
                    ),
                }
            )
            continue
        url = _url_for(entry, host, apex)
        if host and not _same_host(url, host):
            # The gate authorised one target. A path the map picked up on another
            # host - a CDN, an asset host - is a different asset with its own
            # scope entry, and this run has no authority to ask it anything.
            result["skipped"].append(
                {
                    "tool_id": tool_id,
                    "endpoint": endpoint,
                    "parameter": parameter,
                    "why_not": "it is on %s, not on %s, the host this run was authorised for"
                               % (_host_of(url) or "another host", host),
                }
            )
            continue
        built = build_argv(
            tool_id, url, parameter=parameter, method=entry.get("method"),
            contracts=contracts_by_id,
        )
        if built["missing"]:
            result["skipped"].append(
                {
                    "tool_id": tool_id,
                    "endpoint": endpoint,
                    "parameter": parameter,
                    "why_not": "%s %s" % (tool.get("name") or tool_id, built["missing"]),
                }
            )
            continue
        if len(result["checks"]) >= cap:
            result["over_cap"] += 1
            continue
        result["checks"].append(
            {
                "check_id": "%s:%s" % (tool_id, endpoint or "/"),
                "tool_id": tool_id,
                "tool_name": tool.get("name") or tool_id,
                "capability": entry.get("capability"),
                "method": str(entry.get("method") or "GET").upper(),
                "url": url,
                "endpoint": endpoint,
                "parameter": parameter,
                "parameter_in": entry.get("parameter_in"),
                "check": entry.get("check"),
                "why": entry.get("why"),
                "argv": built["argv"],
                "host": host,
                "blind": str(entry.get("capability") or "") in callbacks_model.BLIND_CAPABILITIES,
            }
        )
    result["planned"] = len(result["checks"])
    if not result["checks"]:
        result.update(
            state="nothing_to_run",
            reason="no_runnable_check",
            sentence=(
                "The map named %d check(s) and none of them can be built from what this run "
                "knows, so the pipeline has nothing to run." % len(result["skipped"])
            ),
        )
        return result
    sentences = [
        "%d check(s) would run, at most %d at a time, each with a %d-second timeout"
        % (result["planned"], workers, int(check_timeout)),
        "the run stops at %d requests" % request_cap,
        _rate_sentence(rate),
    ]
    if gate.get("required_headers"):
        # Name and value, not just the name: what the run says it sends has to be
        # what the tool actually sends, down to the value.
        sentences.append(
            "every request carries the header(s) this program requires: %s"
            % ", ".join(
                "%s: %s" % (name, value)
                for name, value in sorted(gate["required_headers"].items())
            )
        )
    if gate.get("safe_harbour") is False:
        sentences.append("the program records no safe harbour for testing it authorises")
    if result["over_cap"]:
        sentences.append(
            "%d more were left out because they are over this run's cap of %d" % (result["over_cap"], cap)
        )
    if gate["status"] == "unstated":
        sentences.append(
            "the program's rules were not read for automated testing, so this runs on the "
            "caller's authority and the run says so"
        )
    elif gate.get("needs_validation"):
        sentences.append(
            "the program allows automated testing but closes findings that were not validated"
        )
    sentences.append(
        "a request is one HTTP request as the tool counted it, and a check that opens "
        "sockets or does not count yet counts as one"
    )
    result["sentence"] = "; ".join(sentences) + "."
    result["classes"] = _plan_classes(classes)
    if result["classes"]:
        result["sentence"] += (
            " %d named class(es) run beside the tools: %s."
            % (
                len(result["classes"]),
                ", ".join(
                    "%s (%s)" % (item["class"], item.get("state") or "planned")
                    for item in result["classes"]
                ),
            )
        )
    return result


def requests_of(tool_id: str, parsed: Any) -> Dict[str, Any]:
    """How many requests one check sent, and how that number was arrived at.

    A tool that counts says so in `requests_sent`, redirects and retries
    included. A check that opens sockets sends no HTTP request, and a tool that
    does not count yet cannot say: both count as one, and the run records which
    is which so the total never reads more complete than it is.
    """
    reported = None
    if isinstance(parsed, dict):
        value = parsed.get("requests_sent")
        if isinstance(value, int) and value >= 0:
            reported = value
    if tool_id in CONNECTION_ONLY:
        # A socket scanner cannot be free. Its own count is HTTP, and it opens a
        # connection per port on top of that, so the floor is one and the higher
        # of the two is what the cap pays.
        counted = max(1, reported or 0)
        return {
            "requests": counted,
            "counted": "connection_reported" if reported else "one_connection",
            "note": ("opens a socket per attempt; its own count of %d is HTTP only"
                     % reported if reported is not None else
                     "opens sockets and reported no HTTP count"),
        }
    if reported is not None:
        return {"requests": reported, "counted": "reported"}
    if tool_id in UNCOUNTED:
        return {"requests": 1, "counted": "one_uncounted"}
    return {"requests": 1, "counted": "one_unreported"}


def _diagnostic(check: Dict[str, Any], result: Dict[str, Any], reason: str) -> Dict[str, Any]:
    return {
        "tool_id": check["tool_id"],
        "endpoint": check["endpoint"],
        "parameter": check.get("parameter"),
        "message": reason,
        "status": result.get("status") or "not_checked",
    }


def _watch_for(planned: Dict[str, Any]) -> Optional[Any]:
    """The availability watch a run carries, or None when the program is not Bugcrowd.

    Only a Bugcrowd engagement has the sentence that makes a stop condition part
    of the rules. For every other program the watch is absent rather than idle,
    so nothing in this run's record claims a check it did not make.
    """
    gate = planned.get("gate") or {}
    block = gate.get("bugcrowd") if isinstance(gate.get("bugcrowd"), dict) else None
    if not block:
        return None
    conditions = [item for item in block.get("stop_conditions") or []
                  if isinstance(item, dict) and item.get("id") == "degradation"]
    if not conditions:
        return None
    return bugcrowd_runtime.AvailabilityWatch(
        threshold=bugcrowd_runtime.threshold_for({"runtime": {"stop_conditions": conditions}}),
        config={"runtime": {"stop_conditions": conditions}},
    )


def run(
    planned: Dict[str, Any],
    *,
    approved_hosts: Optional[Sequence[str]] = None,
    target: str = "",
    asset: Optional[Dict[str, Any]] = None,
    runner_fn: Any = None,
    script_for: Any = None,
    sleeper: Any = None,
    now: Any = None,
    class_runs: Optional[Sequence[Dict[str, Any]]] = None,
    fetch_fn: Optional[Any] = None,
    validation_send: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run a plan and merge every result into findings, diagnostics and context.

    A check that could not run is a diagnostic, never a clean result. A check
    that found something contributes findings in the shared shape. The counts
    at the top are the run's: how many were asked for, how many ran, how many
    could not, and what came back.
    """
    if planned.get("state") != "ready":
        return {
            "state": planned.get("state"),
            "reason": planned.get("reason"),
            "sentence": planned.get("sentence"),
            "gate": planned.get("gate"),
            "limits": planned.get("limits"),
            "rate": planned.get("rate"),
            "headers": planned.get("headers") or {},
            "findings": [],
            "diagnostics": [],
            "context": [],
            "callbacks": callbacks_model.summarise([]),
            "results": [],
            "attempted": 0,
            "ran": 0,
            "could_not_run": 0,
            "classes": _run_classes(class_runs, fetch_fn)["classes"],
        }

    eligibility_decision = planned.get("eligibility")
    if not isinstance(eligibility_decision, dict) or eligibility_decision.get("verdict") != "allowed":
        # A plan carries the eligibility decision it was made under, and a plan without
        # one is a plan whose account question was never asked. That is `unknown`, and
        # unknown does not run: the alternative is a caller that builds the plan by hand
        # and skips the gate by leaving a key out.
        return {
            "state": "refused",
            "reason": (eligibility_decision or {}).get("reason") if isinstance(eligibility_decision, dict)
                      else "eligibility_not_decided",
            "sentence": (eligibility_decision or {}).get("note") if isinstance(eligibility_decision, dict)
                        else ("No eligibility decision was supplied for this run, so the run "
                              "does not start."),
            "gate": planned.get("gate"),
            "eligibility": eligibility_decision if isinstance(eligibility_decision, dict) else None,
            "limits": planned.get("limits"),
            "rate": planned.get("rate"),
            "headers": planned.get("headers") or {},
            "findings": [],
            "diagnostics": [],
            "context": [],
            "callbacks": callbacks_model.summarise([]),
            "results": [],
            "attempted": 0,
            "ran": 0,
            "could_not_run": 0,
            "classes": _run_classes(class_runs, fetch_fn)["classes"],
        }

    limits = planned.get("limits") or {}
    workers = int(limits.get("workers") or DEFAULT_WORKERS)
    timeout = int(limits.get("check_timeout_seconds") or DEFAULT_CHECK_TIMEOUT)
    per_minute = int(limits.get("per_host_per_minute") or DEFAULT_PER_HOST_PER_MINUTE)
    gap = 60.0 / per_minute if per_minute > 0 else 0.0
    run_tool = runner_fn or runner.run_tool
    resolve_script = script_for or _script_path
    wait = sleeper or time.sleep
    stamp = now or _now_iso
    # A Bugcrowd run carries its stop condition with it: the sentence in the
    # platform's terms is about the target's health during the run, so it is
    # enforced during the run rather than attested before it.
    watch = _watch_for(planned)
    halted: Optional[Dict[str, Any]] = None

    checks = list(planned.get("checks") or [])
    started = time.monotonic()

    # Per-host spacing: a host's checks are handed out one gap apart, and the
    # gap is paid before the request rather than after, so the last check never
    # sends one request more than the rate allows.
    by_host: Dict[str, List[Dict[str, Any]]] = {}
    for check in checks:
        by_host.setdefault(check.get("host") or "", []).append(check)
    ordered: List[Dict[str, Any]] = []
    for host_checks in by_host.values():
        for index, check in enumerate(host_checks):
            check["_ready_at"] = started + index * gap
            ordered.append(check)
    ordered.sort(key=lambda item: item["_ready_at"])

    def one(check: Dict[str, Any]) -> Dict[str, Any]:
        delay = check.get("_ready_at", 0) - time.monotonic()
        if delay > 0:
            wait(delay)
        from . import ops as ops_model

        try:
            ops_model.require(check.get("tool_id"))
        except ops_model.OpsDenied as denied:
            return {
                "check": check,
                "result": {"status": "error", "error_code": "ops_not_allowed"},
                "reason": str(denied),
            }
        script = resolve_script(check["tool_id"])
        if not script:
            return {
                "check": check,
                "result": {"status": "not_checked", "error_code": "tool_file_missing"},
                "reason": "the tool's script is not on this deployment",
            }
        # The hosts this check is allowed to reach, read from its own arguments, and
        # handed to the child so the guard there refuses any other host by name. A
        # plan that names one host and a tool that follows a redirect to another is
        # the case this closes: the plan's own checks ran before the tool started,
        # and the guard is what holds during it.
        allowed, outside = scope_hosts_for(check.get("argv"), approved_hosts)
        if outside:
            # A host in the plan and not in the approval is refused before anything
            # starts, and the sentence names it: this is the check the route's own
            # authorisation is supposed to be, carried into the run.
            return {
                "check": check,
                "result": {
                    "status": "error",
                    "error_code": "scope_not_approved",
                    "message": "This check names %s, which is not in the scope this run was "
                               "approved for." % ", ".join(outside),
                },
                "reason": "outside the approved scope: %s" % ", ".join(outside),
            }
        outcome = run_tool(script, check["argv"], timeout=timeout,
                           scope_hosts=allowed,
                           **_tool_extras(planned))
        return {"check": check, "result": outcome, "reason": None}

    request_cap = int(limits.get("max_requests") or DEFAULT_MAX_REQUESTS)
    outcomes: List[Dict[str, Any]] = []
    requests_total = 0
    counted = {"reported": 0, "one_connection": 0, "one_uncounted": 0, "one_unreported": 0}
    left_over: List[Dict[str, Any]] = []
    # A check is started only when the cap can pay for it. What it will send is
    # not known until it says so, so the estimate is the most that tool has sent
    # in this run, and one request for a tool that has not run yet. A tool that
    # cannot report its count counts as one, and the run says which is which.
    # A check already running is never recalled, so the only overshoot left is
    # the check that crossed the cap, and the sentence names it.
    seen_requests: Dict[str, int] = {}

    def estimate_for(tool_id: str) -> int:
        return max(1, int(seen_requests.get(tool_id) or 1))

    def affordable(tool_id: str) -> bool:
        return not request_cap or requests_total + estimate_for(tool_id) <= request_cap

    with ThreadPoolExecutor(max_workers=workers) as pool:
        in_flight: Dict[Any, Dict[str, Any]] = {}
        index = 0
        while index < len(ordered) or in_flight:
            while index < len(ordered) and len(in_flight) < workers:
                if halted is not None:
                    # The target showed strain: no further automated check is
                    # started in this run, which is what the terms require.
                    break
                check = ordered[index]
                if not affordable(check["tool_id"]):
                    break
                # A tool that has not run in this run has no measured cost, and
                # its own traffic is the only overshoot that cannot be bounded
                # from outside. One of those at a time, so the cap is crossed by
                # at most one check's worth rather than by a whole batch.
                if check["tool_id"] not in seen_requests and any(
                        item["tool_id"] not in seen_requests for item in in_flight.values()):
                    break
                in_flight[pool.submit(one, check)] = check
                index += 1
            if not in_flight:
                # Nothing in flight and nothing affordable: the cap is spent, or
                # the run was suspended and what is left stays suspended.
                if halted is None:
                    left_over = ordered[index:]
                break
            done, _ = futures_wait(list(in_flight), return_when=FIRST_COMPLETED)
            for future in done:
                in_flight.pop(future, None)
                outcome = future.result()
                outcomes.append(outcome)
                result = outcome.get("result") or {}
                counted_here = requests_of(
                    outcome["check"]["tool_id"], _parse(result.get("stdout"))
                )
                requests_total += counted_here["requests"]
                counted[counted_here["counted"]] = counted.get(counted_here["counted"], 0) + 1
                seen_requests[outcome["check"]["tool_id"]] = max(
                    int(seen_requests.get(outcome["check"]["tool_id"]) or 0),
                    counted_here["requests"],
                )
                outcome["requests"] = counted_here
                if watch is not None:
                    tripped = watch.note(
                        str(outcome["check"].get("host") or ""), outcome,
                        requests_so_far=requests_total)
                    if tripped is not None and halted is None:
                        halted = tripped
            if halted is not None:
                left_over = ordered[index:]
                index = len(ordered)
                continue
            if request_cap and requests_total >= request_cap:
                left_over = ordered[index:]
                index = len(ordered)

    findings: List[Dict[str, Any]] = []
    diagnostics: List[Dict[str, Any]] = []
    context: List[Dict[str, Any]] = []
    results: List[Dict[str, Any]] = []
    for outcome in outcomes:
        check = outcome["check"]
        result = outcome["result"] or {}
        if outcome["reason"]:
            diagnostics.append(_diagnostic(check, result, outcome["reason"]))
            results.append({"check_id": check["check_id"], "status": "not_checked",
                            "reason": outcome["reason"]})
            continue
        parsed = _parse(result.get("stdout"))
        status = _status_of(result, parsed)
        produced = findings_model.from_tool_output(
            {"id": check["tool_id"], "version": check.get("tool_version") or ""},
            check["url"],
            parsed,
            asset=asset,
            seen_at=stamp(),
        )
        block = result.get("callback")
        if isinstance(block, dict):
            # The tool said what it sent; the runner asked whether it came back.
            # One proven callback is one finding, of the kind the tool named.
            proven_finding = findings_model.from_callback(
                block,
                {"id": check["tool_id"], "version": check.get("tool_version") or ""},
                check["url"],
                asset=asset,
                seen_at=stamp(),
            )
            if proven_finding is not None:
                produced = list(produced) + [proven_finding]
        findings.extend(produced)
        if status != "ok" and not produced:
            diagnostics.append(
                _diagnostic(check, result, _reason_of(result, parsed) or "the tool did not complete")
            )
        if status == "ok" and not produced and not _says_empty(parsed):
            context.append(
                {
                    "title": "%s ran against %s and reported nothing"
                    % (check["tool_name"], check["endpoint"] or check["url"]),
                    "summary": "the tool completed and its output carried no finding",
                    "severity": None,
                    "context": True,
                    "evidence": [
                        {"kind": "output", "label": "check", "excerpt": str(check.get("check") or "")}
                    ],
                }
            )
        # What the tool said about its own work is kept with the check: a run that
        # found nothing has to be able to say whether the payload was encoded, or
        # filtered, or simply never reflected. Without this the record holds a
        # count and a status, and a negative result cannot be read.
        said = {}
        if isinstance(parsed, dict):
            for key in ("summary", "status", "results", "diagnostics"):
                if key in parsed:
                    said[key] = parsed[key]
        results.append(
            {
                "check_id": check["check_id"],
                "tool_id": check["tool_id"],
                "endpoint": check["endpoint"],
                "parameter": check.get("parameter"),
                "status": status,
                "findings": len(produced),
                "duration_ms": result.get("duration_ms", 0),
                "exit_code": result.get("exit_code"),
                "tool_said": _compact(said),
            }
        )
    # A clean result is only a result if the check works. Every check that ran is
    # pointed at its own control target, and a check with no control leaves its
    # silence unproven rather than counting it as a pass.
    ran_tools = [str(item.get("tool_id")) for item in results
                 if item.get("status") in ("ok", "partial") and item.get("tool_id")]
    control_summary = (controls_model.summarise(ran_tools) if ran_tools
                       else {"checks": {}, "proven": [], "unproven": [], "failed": [],
                             "sentence": "No check ran, so no control was needed."})
    for item in results:
        tool_id = str(item.get("tool_id") or "")
        state = (control_summary["checks"].get(tool_id) or {}).get(
            "state", controls_model.UNPROVEN)
        item["control"] = state
        if item.get("status") in ("ok", "partial") and not item.get("findings"):
            item["reading"] = ("clean" if state == controls_model.PROVEN else "unproven")

    callback_items = callbacks_model.from_tool_results(
        [outcome["result"] for outcome in outcomes]
    )
    class_outcome = _run_classes(class_runs, fetch_fn)
    if class_outcome["findings"]:
        findings = list(findings) + class_outcome["findings"]
    if class_outcome["diagnostics"]:
        diagnostics = list(diagnostics) + class_outcome["diagnostics"]
    # Validation is a stage of the run, not a step somebody remembers afterwards:
    # a finding that leaves a run without a state is a candidate presented as a
    # result. It sits here, after every finding is collected and before the run
    # closes, so its requests are the run's requests - the same policy gate, the
    # same per-host rate, and the same request cap.
    findings, validation_summary = _validation_stage(
        planned,
        findings,
        requests_sent=requests_total,
        request_cap=request_cap,
        halted=halted,
        send=validation_send,
        sleeper=wait,
    )
    ran = sum(1 for item in results if item.get("status") in ("ok", "partial"))
    return {
        "step": STEP,
        "state": "ran",
        "reason": None,
        "gate": planned.get("gate"),
        "limits": limits,
        "rate": planned.get("rate"),
        "headers": planned.get("headers") or {},
        "sentence": (
            "%d check(s) ran, %d could not run, and they produced %d finding(s). "
            "%d request(s) were sent against a cap of %d - counted as each tool counted them, "
            "with a check that opens sockets or does not count yet counted as one"
            % (ran, len(diagnostics), len(findings), requests_total, request_cap)
            + (
                "; a check is only started when the cap can pay for it, and the check that "
                "crossed it sent %d" % (requests_total - request_cap)
                if request_cap and requests_total > request_cap else ""
            )
            + (
                "; %d check(s) were not started because the cap was reached" % len(left_over)
                if left_over and halted is None else ""
            )
            + (
                "; %d check(s) were suspended because the target showed strain (%s)"
                % (len(left_over), halted.get("signal")) if halted is not None else ""
            )
            + " "
            + control_summary["sentence"]
            + (" " + validation_summary["summary"] if validation_summary else "")
        ),
        "attempted": len(checks),
        "ran": ran,
        "could_not_run": len(diagnostics),
        "control": control_summary,
        "validation": validation_summary,
        "requests": {
            "sent": requests_total,
            "cap": request_cap,
            "over_cap": max(0, requests_total - request_cap) if request_cap else 0,
            "counted": counted,
            "left_over_checks": len(left_over),
        },
        "findings": findings,
        "diagnostics": diagnostics,
        "context": context,
        "callbacks": callbacks_model.summarise(callback_items),
        "results": results,
        "classes": class_outcome["classes"],
        "class_requests_sent": class_outcome["requests_sent"],
        # What the run did about the automation sentence, whether or not it
        # tripped: a run that says nothing about the stop condition it carried
        # is a run that cannot show it honoured one.
        "runtime": watch.state() if watch is not None else None,
        "suspended_checks": len(left_over) if halted is not None else 0,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def _validation_stage(
    planned: Dict[str, Any],
    findings: List[Dict[str, Any]],
    *,
    requests_sent: int = 0,
    request_cap: int = 0,
    halted: Optional[Dict[str, Any]] = None,
    send: Optional[Any] = None,
    sleeper: Optional[Any] = None,
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Confirm each finding by re-issuing its own request, inside the run.

    The requests this sends are the run's, so every limit the run was planned
    under applies to them and nothing here is allowed to widen one:

    * the policy gate: the profile the plan decided under is passed on, so a
      program that forbids automated testing gets no validation request at all
      and every finding says why;
    * the rate: one request a second is this module's floor, and the run's own
      per-host rate is the ceiling when it is slower than that;
    * the cap: what the run has left of its request budget, never a fresh one.
      A run that spent its budget validating has nothing left to spend;
    * the stop condition: a run suspended because the target showed strain does
      not send anything further, so every finding is left unvalidated with the
      reason rather than a request the platform's terms forbid.

    Returns the findings with their states and the summary, or (findings, None)
    when there was nothing to confirm.
    """
    if not findings:
        return findings, None
    limits = planned.get("limits") or {}
    per_minute = int(limits.get("per_host_per_minute") or 0)
    rate = max(validation.DEFAULT_RATE_SECONDS, 60.0 / per_minute if per_minute else 0.0)
    if request_cap:
        remaining = max(0, int(request_cap) - int(requests_sent))
    else:
        remaining = validation.DEFAULT_MAX_REQUESTS
    if halted is not None:
        signal = str((halted or {}).get("signal") or "the target showed strain")
        reason = ("The run was suspended because %s, so no validation request was sent."
                  % signal)

        def refuse(_request: Dict[str, Any]) -> Dict[str, Any]:
            return {"refused": True, "reason": reason}

        send = refuse
    validated, summary = validation.validate_findings(
        findings,
        policy=None,
        profile=planned.get("profile"),
        headers=planned.get("headers") or {},
        send=send,
        rate_seconds=rate,
        max_requests=remaining,
        sleep=sleeper or time.sleep,
        allow_unstated=bool(planned.get("allow_unstated_posture")),
    )
    summary["stage"] = "run"
    summary["request_budget"] = remaining
    if halted is not None:
        # Nothing was sent, so the count says nothing was sent. The module counts a
        # refused send as a spent slot, which is the right reading for a target
        # that answered badly and the wrong one for a run that never asked.
        summary["requests_used"] = 0
        summary["suspended"] = str((halted or {}).get("signal") or "")
    summary["summary"] = validation.summary_line(summary)
    return validated, summary


WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
_WRITE_CALL = re.compile(
    r"\.\s*(post|put|patch|delete)\s*\(|method\s*=\s*[\"'](POST|PUT|PATCH|DELETE)[\"']",
    re.IGNORECASE,
)
# A method literal inside a list or tuple is how a fuzzer names the methods it
# will send: `methods = ['GET', 'POST', 'PUT', 'DELETE']`. The write-call regex
# above never sees that, and neither does `requests.request(expr, ...)` whose
# method is a variable rather than the literal "GET". Both are traffic that can
# write to a target, so a strict plan has to refuse them.
_WRITE_LITERAL = re.compile(r"[\"'](POST|PUT|PATCH|DELETE)[\"']", re.IGNORECASE)
_COUNTS_REQUESTS = "count_requests("
_REQUEST_CALL = re.compile(r"\.\s*(get|post|put|patch|delete|request|head)\s*\(", re.IGNORECASE)
_LOOP = re.compile(r"^\s*(for|while)\s+", re.MULTILINE)

_SHAPE_CACHE: Dict[str, Dict[str, Any]] = {}


def tool_shape(tool_id: str, script_for: Optional[Any] = None) -> Dict[str, Any]:
    """What a tool can send, and whether it reports how much it sent.

    Neither fact is in the contract, so both are read from the tool's own source:
    a call to post/put/patch/delete, or a method literal, means it can write to
    the target; a call to count_requests means its output says how many requests
    it made. A tool whose source cannot be read is unknown on both, and a strict
    plan refuses an unknown rather than guessing.
    """
    cached = _SHAPE_CACHE.get(tool_id)
    if cached is not None:
        return cached
    path = (script_for(tool_id) if script_for else None) or _script_path(tool_id)
    shape: Dict[str, Any] = {"writes": None, "counts": None, "reason": None}
    if not path:
        # No script, no traffic: a tool that is not on this deployment cannot run
        # at all, and the run says so when it tries. Judging its shape here would
        # refuse a check for a reason that is not about what it sends.
        shape.update(writes=False, counts=True,
                     reason="its script is not on this deployment, so it cannot run")
        _SHAPE_CACHE[tool_id] = shape
        return shape
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            source = handle.read()
    except OSError as exc:
        if not os.path.exists(path):
            shape.update(writes=False, counts=True,
                         reason="its script is not on this deployment, so it cannot run")
        else:
            shape["reason"] = "its script could not be read (%s)" % type(exc).__name__
        _SHAPE_CACHE[tool_id] = shape
        return shape
    shape["writes"] = bool(_WRITE_CALL.search(source) or _WRITE_LITERAL.search(source))
    if shape["writes"]:
        # Which signal fired, so a refused check can say what it saw rather than
        # that it decided something.
        for name, pattern in (
            ("write_call", _WRITE_CALL),
            ("write_method_literal", _WRITE_LITERAL),
        ):
            match = pattern.search(source)
            if match:
                shape["write_signal"] = name
                shape["write_evidence"] = match.group(0)[:120]
                break
    calls = len(_REQUEST_CALL.findall(source))
    loops = bool(_LOOP.search(source))
    shape["request_calls"] = calls
    shape["loops"] = loops
    # A tool that reports its own count can always be paid for. One that never
    # touches the network costs nothing. One that makes a single request and has
    # no loop cannot send more than one, so the run pays one and says so. Anything
    # else - a request inside a loop, with no count - is unbounded and refused.
    if _COUNTS_REQUESTS in source:
        shape["counts"] = True
    elif calls == 0:
        shape["counts"] = True
        shape["sends"] = 0
    elif calls == 1 and not loops:
        shape["counts"] = True
        shape["sends"] = 1
    else:
        shape["counts"] = False
    _SHAPE_CACHE[tool_id] = shape
    return shape


def _script_path(tool_id: str) -> Optional[str]:
    base = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "scripts"
    )
    path = os.path.join(base, "%s.py" % tool_id)
    return path if os.path.isfile(path) else None


def _compact(value: Any, limit: int = 40) -> Any:
    """A tool's own output, cut to what a reader needs and no bigger."""
    if isinstance(value, dict):
        return {key: _compact(item, limit) for key, item in list(value.items())[:12]}
    if isinstance(value, list):
        return [_compact(item, limit) for item in value[:limit]]
    if isinstance(value, str):
        return value[:400]
    return value


def _parse(stdout: Optional[str]) -> Any:
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _status_of(result: Dict[str, Any], parsed: Any) -> str:
    status = str(result.get("status") or "")
    if result.get("timed_out"):
        return "not_checked"
    if isinstance(parsed, dict):
        own = str(parsed.get("status") or "").strip().lower()
        if own in ("error", "failed", "timeout", "not_checked"):
            return "not_checked"
        if own == "partial":
            return "partial"
        if parsed.get("error"):
            return "not_checked"
    if status in ("ok", "partial", "not_checked"):
        return status
    return "not_checked"


def _reason_of(result: Dict[str, Any], parsed: Any) -> Optional[str]:
    if result.get("timed_out"):
        return "the check timed out"
    if result.get("missing_dependency"):
        return "the tool needs a dependency this deployment does not have: %s" % result["missing_dependency"]
    if result.get("message"):
        return str(result["message"])
    if isinstance(parsed, dict) and parsed.get("error"):
        return str(parsed["error"])
    if result.get("stderr"):
        return str(result["stderr"]).strip().splitlines()[-1][:300] if str(result["stderr"]).strip() else None
    return None


def _says_empty(parsed: Any) -> bool:
    """True when the tool itself said it checked and found nothing."""
    if not isinstance(parsed, dict):
        return False
    for key in ("findings", "results", "items", "entries"):
        value = parsed.get(key)
        if isinstance(value, list) and not value:
            return True
    return False


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def scope_hosts_for(argv: Optional[Sequence[str]],
                    approved: Optional[Sequence[str]] = None) -> Tuple[List[str], List[str]]:
    """The hosts this check may reach, and the ones it names that were not approved.

    The arguments are a request, not an authorisation. What the child's guard allows is
    the intersection of what the check names and what the route was granted: a target
    in the plan and not in the approval is refused by name before the tool starts, and
    a host the tool discovers or a redirect it follows is refused inside the run. With
    no approval at all nothing is allowed, because a run with no approval is a run
    nobody authorised.
    """
    approved_list = [str(host).strip() for host in (approved or []) if str(host).strip()]
    allowed: List[str] = []
    outside: List[str] = []
    for token in argv or []:
        try:
            host = scope_model.extract_host(str(token))
        except Exception:  # noqa: BLE001 - a token that is not a host is not one
            host = None
        if not host:
            continue
        # The same matcher the scope check and the guard read, so a check naming a host
        # under a wildcard zone the route was approved for is allowed here for the same
        # reason a connection to it would be allowed there.
        if hostmatch.matches_any(approved_list, host):
            if host not in allowed:
                allowed.append(host)
        elif host not in outside:
            outside.append(host)
    return allowed, outside


def _tool_extras(planned: Dict[str, Any]) -> Dict[str, Any]:
    """Extra runner arguments a plan carries, and nothing when it carries none.

    A run against a program that requires headers passes them here, so the tool
    sends them; a plan with no headers calls the runner exactly as it always
    did, which keeps a caller's own runner function working unchanged.
    """
    extras: Dict[str, Any] = {}
    headers = planned.get("headers")
    if isinstance(headers, dict) and headers:
        extras["program_headers"] = dict(headers)
    return extras

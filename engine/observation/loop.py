# -*- coding: utf-8 -*-
"""One read-only replay that either observes the effect or refuses with a reason.

This is the smallest loop the product can honestly stand on: a researcher says
"this request shows the effect", and Arsenal sends that one request again, under
the program's own ceilings, and records what came back.

What it does, in order, and nothing else:

1. **Admissibility first.** The target has to match the program's scope, the
   class has to be one the policy does not exclude, automated testing has to be
   permitted rather than merely not forbidden, the identification requirement has
   to be met, and a rate ceiling has to exist. Any of those failing is a refusal
   with a named reason and nothing sent.
2. **One request, read-only.** GET, HEAD or OPTIONS. A reproduction that would
   change the target is refused before it runs - the ceiling in engine.proof is
   read-only, minimum effect, no bulk data, no persistence, no escalation, and
   this loop can only honour the first of those if it never sends anything else.
3. **Paced under the ceiling.** The wait is measured and recorded, so a run that
   went too fast is visible rather than remembered.
4. **Recorded.** The request and the response with their hashes, the checks that
   allowed it, the timing, the count, and - when nothing was sent - the reason.
5. **Judged.** The observation is read against the reproduction's own matcher.
   An observation that does not appear is ``cannot_determine``, not a clean
   target. A contradiction is only a contradiction when the reproduction said in
   advance what would contradict it.

What it does not do: it does not choose a target, decide policy, or turn a
missing observation into a negative. Those are the caller's, the profile's and
the verdict's jobs respectively.
"""

from __future__ import annotations

import datetime
import os
import time
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from engine import class_library
from engine import redact
from engine import scope as scope_model
from engine.observation import (admissibility, canonical, claims, classes,
                                evidence as evidence_model, pins as pins_model, reasons,
                                runs, snapshots)

SCHEMA = "arsenal-reproduction/1"
TOOL_ID = "observation-loop"
TOOL_VERSION = "1"

READ_ONLY = ("GET", "HEAD", "OPTIONS")
MATCHERS = ("body_contains", "header_contains", "status_is", "header_absent")
BODY_CAP = 20000
DEFAULT_TIMEOUT = 15.0
LOOPBACK = ("127.0.0.1", "localhost", "::1")
SECRET_HEADERS = ("authorization", "cookie", "proxy-authorization", "x-api-key")


class ReproductionInvalid(ValueError):
    """This reproduction cannot be run by a read-only loop, and says why."""


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")


def _matcher(value: Any, where: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ReproductionInvalid("%s is a matcher: {kind, value}" % where)
    kind = value.get("kind")
    if kind not in MATCHERS:
        raise ReproductionInvalid("%s is one of %s" % (where, ", ".join(MATCHERS)))
    if kind == "status_is":
        if not isinstance(value.get("value"), int):
            raise ReproductionInvalid("%s with status_is needs an integer status" % where)
    elif not isinstance(value.get("value"), str) or not value["value"]:
        raise ReproductionInvalid("%s with %s needs a string to look for" % (where, kind))
    return {"kind": kind, "value": value["value"]}


def reproduction(*, submission_id: str, program: str, target: str, class_id: str,
                 claim: str, observed_when: Dict[str, Any],
                 contradicted_when: Optional[Dict[str, Any]] = None,
                 method: str = "GET", headers: Optional[Dict[str, str]] = None,
                 body: Optional[str] = None) -> Dict[str, Any]:
    """The researcher's claim as something a machine can replay, checked before it is stored."""
    if not submission_id or not program:
        raise ReproductionInvalid("a reproduction names its submission and its program")
    if not isinstance(target, str) or not target:
        raise ReproductionInvalid("a reproduction names the target it was made against")
    method = (method or "GET").upper()
    if method not in READ_ONLY:
        raise ReproductionInvalid(
            "effect_not_read_only: this loop sends %s only, and %s can change the target"
            % ("/".join(READ_ONLY), method))
    if body:
        raise ReproductionInvalid(
            "effect_not_read_only: a reproduction with a body is not a read")
    parts = urlsplit(target)
    host = (parts.hostname or "").lower()
    if not host:
        raise ReproductionInvalid("the target is not a URL with a host")
    if parts.scheme == "http" and host not in LOOPBACK:
        raise ReproductionInvalid("a target that is not loopback is https")
    if parts.scheme not in ("http", "https"):
        raise ReproductionInvalid("the target is an http(s) URL")
    if class_library.by_id(class_id) is None:
        raise ReproductionInvalid("class_unknown: %r is not in the class library" % (class_id,))
    observed = _matcher(observed_when, "observed_when")
    evidence_rule = classes.check(class_id, observed["kind"])
    if not evidence_rule["ok"]:
        raise ReproductionInvalid("%s: %s" % (evidence_rule["reason"], evidence_rule["sentence"]))
    record = {
        "schema": SCHEMA,
        "submission_id": submission_id,
        "program": program,
        "target": target,
        "method": method,
        "headers": {str(k): str(v) for k, v in (headers or {}).items()},
        "class_id": class_id,
        "claim": claim,
        "observed_when": observed,
        "contradicted_when": (_matcher(contradicted_when, "contradicted_when")
                              if contradicted_when else None),
    }
    record["reproduction_id"] = canonical.digest(record)
    return record


def _excluded(profile: Optional[Dict[str, Any]], entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The program's own sentence excluding this class, when it has one."""
    name = (entry.get("name") or entry.get("id") or "").lower()
    if not name:
        return None
    for row in (profile or {}).get("ineligible") or []:
        quote = (row or {}).get("quote") or ""
        if name and name in quote.lower():
            return {"quote": quote, "section": (row or {}).get("section")}
    return None


def _identification(profile: Optional[Dict[str, Any]], declared: Optional[str],
                    alias: Optional[str]) -> Dict[str, Any]:
    """Whether the program's identification requirement is met, unmet, or not stated."""
    field = (profile or {}).get("identification")
    entries = field if isinstance(field, list) else [field] if isinstance(field, dict) else []
    stated = [row for row in entries if (row or {}).get("state") == "stated"]
    if not stated:
        return {"state": "not_required", "header": None, "quote": None}
    quote = " ".join(str((row or {}).get("quote") or "") for row in stated)
    if not declared or not alias:
        return {"state": "unmet", "header": declared, "quote": quote,
                "detail": "the program states an identification requirement and none was supplied"}
    if declared.lower() not in quote.lower():
        return {"state": "unmet", "header": declared, "quote": quote,
                "detail": "the header %r is not the one the policy names" % declared}
    return {"state": "applied", "header": declared, "value": alias, "quote": quote}


def plan(rep: Dict[str, Any], *, profile: Optional[Dict[str, Any]] = None,
         assets: Iterable[Any] = (), out_of_scope: Iterable[Any] = (),
         rate_limit_per_minute: Optional[int] = None,
         declared_header: Optional[str] = None,
         alias: Optional[str] = None,
         class_entry: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Everything the program's rules allow, decided before a packet is built."""
    host = (urlsplit(rep["target"]).hostname or "").lower()

    def blocked(record: Dict[str, Any], **extra: Any) -> Dict[str, Any]:
        return {"admissibility": record, "request": None, "identification": None,
                "rate": None, "scope": extra.get("scope")}

    out = scope_model.parse_assets(list(out_of_scope or []))
    if out and scope_model.first_match(out, host):
        return blocked(admissibility.ineligible(
            "out_of_scope", detail="%s is named out of scope" % host))

    entries = scope_model.parse_assets(list(assets or []))
    if not entries:
        return blocked(admissibility.refused("scope_unknown"))
    match = scope_model.first_match(entries, host)
    if match is None:
        return blocked(admissibility.ineligible("out_of_scope", detail="%s matched no entry" % host))

    entry = class_entry or class_library.by_id(rep["class_id"])
    if entry is None:
        return blocked(admissibility.refused("class_unknown"))
    exclusion = _excluded(profile, entry)
    if exclusion:
        return blocked(admissibility.ineligible(
            "class_ineligible", rule="ineligible", quote=exclusion["quote"],
            section=exclusion["section"], class_id=rep["class_id"]))

    automation = ((profile or {}).get("automation") or {}).get("state")
    if automation == "forbidden":
        return blocked(admissibility.refused("automation_forbidden"))
    if automation == "needs_validation":
        return blocked(admissibility.refused("automation_needs_validation"))
    if automation != "allowed":
        return blocked(admissibility.refused("automation_not_stated"))

    identification = _identification(profile, declared_header, alias)
    if identification["state"] == "unmet":
        return blocked(admissibility.refused("identification_unmet",
                                             detail=identification["detail"]))

    if not isinstance(rate_limit_per_minute, int) or rate_limit_per_minute < 1:
        return blocked(admissibility.refused("rate_ceiling_unknown"))

    headers = dict(rep.get("headers") or {})
    if identification["state"] == "applied":
        headers[identification["header"]] = identification["value"]

    return {
        "admissibility": admissibility.eligible(
            scope=match.label, automation=automation, class_id=rep["class_id"],
            identification=identification["state"], rate_per_minute=rate_limit_per_minute),
        "request": {"method": rep["method"], "url": rep["target"], "headers": headers,
                    "body": None},
        "identification": identification,
        "rate": {"per_minute": rate_limit_per_minute,
                 "interval_seconds": 60.0 / float(rate_limit_per_minute)},
        "scope": {"entry": match.label, "kind": match.kind},
    }


def _http_send(request: Dict[str, Any], timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    import requests

    response = requests.request(request["method"], request["url"],
                                headers=request.get("headers") or None,
                                allow_redirects=False, timeout=timeout)
    body = (response.content or b"")[:BODY_CAP]
    return {"status": response.status_code, "headers": dict(response.headers), "body": body}


def _redact(request: Dict[str, Any], response: Dict[str, Any]) -> Dict[str, Any]:
    """The request and the excerpt as they will be stored, with what was masked named."""
    redactions: List[Dict[str, Any]] = []
    headers = dict(request.get("headers") or {})
    for name in list(headers):
        if name.lower() in SECRET_HEADERS:
            headers[name] = "<redacted>"
            redactions.append({"where": "request.headers.%s" % name.lower(),
                               "masker": "header"})
    url = request.get("url") or ""
    cleaned_url = redact.redact_document(url)
    if cleaned_url.get("removals"):
        url = cleaned_url["text"]
        redactions.append({"where": "request.url", "masker": "document",
                           "count": len(cleaned_url["removals"])})
    excerpt = ""
    body = response.get("body") or b""
    if body:
        text = body.decode("utf-8", "replace")
        cleaned = redact.redact_document(text)
        excerpt = cleaned["text"]
        if cleaned.get("removals"):
            redactions.append({"where": "response.body_excerpt", "masker": "document",
                               "count": len(cleaned["removals"])})
    return {"request": {"method": request.get("method"), "url": url, "headers": headers,
                        "body": request.get("body"), "redacted": bool(redactions)},
            "excerpt": excerpt, "redactions": redactions}


def execute(planned: Dict[str, Any], *, submission_id: str,
            send: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
            sleep: Callable[[float], None] = time.sleep,
            timeout: float = DEFAULT_TIMEOUT,
            on_response: Optional[Callable[[Dict[str, Any]], None]] = None,
            at: Optional[str] = None) -> Dict[str, Any]:
    """Send the one request, or record the refusal, and never anything else."""
    at = at or _now()
    checks = {
        "admissibility": planned["admissibility"],
        "identification": planned.get("identification"),
        "rate": planned.get("rate"),
        "scope": planned.get("scope"),
    }
    tool = {"id": TOOL_ID, "version": TOOL_VERSION,
            "script_sha256": pins_model.file_version(os.path.abspath(__file__))}
    if planned.get("request") is None:
        record = planned["admissibility"]
        return runs.build(
            submission_id=submission_id, tool=tool, checks=checks, status=runs.REFUSED,
            refusal=runs.refusal(record.get("reason") or "no_run", record.get("detail")),
            timing={"at": at}, request_count=0)

    request = planned["request"]
    interval = float((planned.get("rate") or {}).get("interval_seconds") or 0.0)
    waited = 0.0
    if interval > 0:
        sleep(interval)
        waited = interval
    started = time.monotonic()
    started_at = _now()
    try:
        response = (send or _http_send)(request)
    except Exception as exc:  # a failed exchange is a recorded outcome
        return runs.build(
            submission_id=submission_id, tool=tool, checks=checks, status=runs.FAILED,
            request={"method": request["method"], "url": request["url"],
                     "headers": request["headers"], "body": None},
            refusal=runs.refusal("request_failed", str(exc)[:300]),
            timing={"started_at": started_at, "finished_at": _now(),
                    "waited_seconds": waited},
            request_count=0)
    finished = time.monotonic()
    if on_response is not None:
        on_response(response)
    cleaned = _redact(request, response)
    return runs.build(
        submission_id=submission_id, tool=tool, checks=checks, status=runs.COMPLETED,
        request=cleaned["request"],
        response={"status": response.get("status"), "headers": response.get("headers"),
                  "body": response.get("body"), "body_excerpt": cleaned["excerpt"]},
        timing={"started_at": started_at, "finished_at": _now(),
                "duration_ms": int(round((finished - started) * 1000)),
                "waited_seconds": waited},
        request_count=1, redactions=cleaned["redactions"])


def _matches(matcher: Optional[Dict[str, Any]], run: Dict[str, Any]) -> bool:
    if not matcher:
        return False
    response = run.get("response") or {}
    kind = matcher.get("kind")
    value = matcher.get("value")
    if kind == "status_is":
        return response.get("status") == value
    if kind == "body_contains":
        return str(value) in str(response.get("body_excerpt") or "")
    if kind == "header_absent":
        return str(value).lower() not in {name.lower()
                                          for name in (response.get("headers") or {})}
    if kind == "header_contains":
        haystack = " ".join("%s: %s" % (name, header)
                            for name, header in (response.get("headers") or {}).items())
        return str(value) in haystack
    return False


def judge(run: Dict[str, Any], rep: Dict[str, Any],
          control_run: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """What this run showed, read against the reproduction's own matchers."""
    if run.get("status") != runs.COMPLETED:
        reason = (run.get("refusal") or {}).get("reason") or "run_failed"
        return {"outcome": claims.ABSENT, "claim": rep["claim"],
                "detail": reasons.sentence(reason), "reason": reason}
    if _matches(rep.get("observed_when"), run):
        if classes.needs_control(rep.get("class_id")):
            if control_run is None:
                return {"outcome": claims.ABSENT, "claim": rep["claim"],
                        "detail": reasons.sentence("control_absent"),
                        "reason": "control_absent"}
            if control_run.get("status") != runs.COMPLETED:
                return {"outcome": claims.ABSENT, "claim": rep["claim"],
                        "detail": reasons.sentence("control_refused"),
                        "reason": "control_refused"}
            if _matches(rep.get("observed_when"), control_run):
                return {"outcome": claims.ABSENT, "claim": rep["claim"],
                        "detail": reasons.sentence("control_matched"),
                        "reason": "control_matched"}
            return {"outcome": claims.OBSERVED, "claim": rep["claim"],
                    "detail": "the response carries what the reproduction said it would, "
                              "and the control does not",
                    "run_id": run.get("run_id"), "control_run_id": control_run.get("run_id")}
        return {"outcome": claims.OBSERVED, "claim": rep["claim"],
                "detail": "the response carries what the reproduction said it would",
                "run_id": run.get("run_id")}
    if rep.get("contradicted_when") and _matches(rep["contradicted_when"], run):
        return {
            "outcome": claims.CONTRADICTED,
            "claim": rep["claim"],
            "detail": "the response contradicts the claim by the reproduction's own rule",
            "contradiction": {
                "detail": "the reproduction's contradicted_when matched",
                "matcher": rep["contradicted_when"],
                "status": (run.get("response") or {}).get("status"),
                "run_id": run.get("run_id"),
            },
        }
    return {"outcome": claims.ABSENT, "claim": rep["claim"],
            "detail": reasons.sentence("observation_absent"),
            "reason": "observation_absent"}


def observe(rep: Dict[str, Any], *, previous: Dict[str, Any],
            profile: Optional[Dict[str, Any]], assets: Iterable[Any],
            policy_text: str, policy_source: str, scope_source: str, reader: str,
            out_of_scope: Iterable[Any] = (),
            rate_limit_per_minute: Optional[int] = None,
            declared_header: Optional[str] = None, alias: Optional[str] = None,
            send: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
            sleep: Callable[[float], None] = time.sleep,
            at: Optional[str] = None,
            artefacts: Iterable[str] = (),
            store: Optional[evidence_model.Store] = None,
            control: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The loop end to end: pins, plan, one request, one verdict revision."""
    at = at or _now()
    policy_blob = snapshots.blob(policy_text)
    policy_snapshot = snapshots.snapshot(
        policy_blob, program=rep["program"], source=policy_source, read_at=at,
        reader=reader)
    scope_snapshot = snapshots.scope_snapshot(
        list(assets or []), program=rep["program"], source=scope_source, read_at=at,
        reader=reader, pages_read=1, complete=True, out_of_scope=list(out_of_scope or []))

    planned = plan(rep, profile=profile, assets=assets, out_of_scope=out_of_scope,
                   rate_limit_per_minute=rate_limit_per_minute,
                   declared_header=declared_header, alias=alias)
    captured: Dict[str, Any] = {}

    def capture(response: Dict[str, Any]) -> None:
        if store is None:
            return
        body = response.get("body") or b""
        if not body:
            return
        captured["record"] = store.put(
            bytes(body), kind="response_body", submission_id=rep["submission_id"],
            media_type=(response.get("headers") or {}).get("content-type")
            or "application/octet-stream")

    run = execute(planned, submission_id=rep["submission_id"], send=send, sleep=sleep,
                  at=at, on_response=capture)
    control_run = None
    if control is not None:
        control_planned = plan(control, profile=profile, assets=assets,
                               out_of_scope=out_of_scope,
                               rate_limit_per_minute=rate_limit_per_minute,
                               declared_header=declared_header, alias=alias)
        control_run = execute(control_planned, submission_id=rep["submission_id"],
                              send=send, sleep=sleep, at=at)
    held = []
    if captured.get("record"):
        captured["record"] = store.attach(captured["record"]["evidence_id"], run["run_id"])
        held.append(captured["record"]["evidence_id"])

    run_ids = [run["run_id"]] + ([control_run["run_id"]] if control_run else [])
    evidence = pins_model.evidence_set(run_ids, list(artefacts) + held)
    profile_pin = (canonical.digest({"profile": profile}) if profile is not None
                   else pins_model.profile_version(rep["program"]))
    pin_set = pins_model.require(pins_model.collect(
        entry=rep["program"], profile=profile_pin, evidence=evidence,
        policy_blob=policy_blob["hash"], policy_snapshot=policy_snapshot["snapshot_id"],
        scope_snapshot=scope_snapshot["snapshot_id"]))
    observation = judge(run, rep, control_run)
    verdict = claims.revise(
        previous, observation=observation, run=run, pins=pin_set, at=at,
        engine_version=pin_set["engine_version"],
        admissibility=planned["admissibility"])
    return {"run": run, "observation": observation, "verdict": verdict,
            "admissibility": planned["admissibility"], "pins": pin_set,
            "policy_snapshot": policy_snapshot, "scope_snapshot": scope_snapshot,
            "evidence": captured.get("record"), "control_run": control_run}

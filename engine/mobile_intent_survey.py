# -*- coding: utf-8 -*-
"""Survey a package's exported surface from an unprivileged app, one intent each.

The question stage four asks is whether an exported component is *reachable*, and
reachability is not a manifest fact: a component can be exported and still refuse
an unprivileged caller with a permission, and a component that answers can answer
with nothing worth having. So the survey does one thing per component - send the
most ordinary intent a third-party app could send - and records what came back.

Three rules shape it, and each one is a refusal class rather than a comment:

* **One intent per component, and none of them malformed.** No loops over a
  component, no mutated extras, no fuzzing. Grab's policy closes crashes from
  malformed intents outright, so a survey that crashes the target has produced a
  closed finding and a bad-faith test in the same move. A crash stops the survey
  (`class_closed = "crash_only"`), names the component, and does not continue.
* **No network.** The test is local IPC on one device; nothing the target does
  needs to reach its own servers. The driver cuts the device's network before the
  survey, verifies egress fails, and stamps every record with the mode it ran
  under. A survey that cannot prove the cut refuses (`network_not_cut`) rather
  than reporting results whose provenance is unknown.
* **No authenticated session.** The app sits on its login wall; a component only
  reachable after sign-in is out of scope for this pass. Every record carries
  `session: "no_session"` and, for an activity, the foreground activity after the
  send, so a bounce to the login screen is recorded as a bounce rather than read
  as a reachable component.

The split between this module and `harness/intent` is deliberate: the app sends
the intent (it has to be an unprivileged app, not the adb shell user) and the
driver decides. Ranking and the stop rule live here because they can be tested
against canned responses with no device, which is the only way to know they
classify correctly before a device is involved.

Declared limits: a receiver is sent a plain broadcast, which has no result channel
(an ordered broadcast would be a different intent); a provider is queried at its
bare authority, so a provider that only answers on a specific path reports an
empty cursor; and the harness reads a cursor's shape, not its values - the finding
is that a column called `email` is populated for an unprivileged caller, not the
contents of the row.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time

# The order components are surveyed in, and it is not the manifest's order.
# Providers and services are where data crosses a process boundary; activities
# follow because they are the most common exported surface but usually just show
# UI; receivers go last because a broadcast into a broken receiver is the classic
# crash, and a crash ends the survey. Doing the crash-prone kind last buys the
# most records before the stop rule fires.
KIND_ORDER = ("provider", "service", "activity", "receiver")

# The outcome vocabulary, shared with the harness's JSON so the two cannot drift
# into two spellings for one result.
OUTCOMES = (
    "started",           # activity accepted the intent
    "started_with_result",  # activity accepted it and returned a result inside the wait
    "bound",             # service accepted the binding and returned a binder
    "bound_no_callback", # bound, but no callback inside the wait
    "null_binding",      # service accepted the binding and returned no binder
    "sent",              # broadcast accepted; a plain broadcast has no result
    "queried",           # provider answered a query
    "query_null",        # provider returned a null cursor
    "refused",           # SecurityException, or a bind the platform refused
    "not_found",         # no such component for this caller
    "threw",             # anything else the caller could observe
    "crash",             # the target died during this component's intent
    "harness_error",     # the harness itself could not run the request
)

REACHABLE = ("started", "started_with_result", "bound", "null_binding", "sent",
             "queried", "query_null")

REFUSALS = (
    "adb_absent",
    "device_not_ready",
    "target_not_installed",
    "harness_not_installed",
    "network_not_cut",
    "no_exported_components",
    "package_not_found",
    # A probe asked to judge a finding it was not given a readable one for. It is
    # refused before the device is touched, because a judgement of nothing is not
    # a judgement.
    "finding_unreadable",
    # A declared-link pass reads the declaration from the build. Refused before the
    # device is touched, for the same reason as the line above: with no build there
    # is nothing to ask the device about.
    "declared_without_apk",
    # The build could not be read, so the declared surface is unknown rather than
    # empty. The reader's own class and message travel in the detail.
    "apk_unreadable",
)

# The proof stage's own refusals live in engine/mobile_proof.py: environment_modified,
# requires_victim_install, access_without_boundary and human_decision_missing. They
# are asked of a finding, not of a run, which is why they are not in the list above:
# a run can finish cleanly and still produce nothing that may be reported.

# Column and field names that say a row carries something an unprivileged app
# should not have. Deliberately a list of nouns, not a scoring model: the reason
# printed beside a candidate quotes the names that matched, so a reader can
# disagree with the ranking without reading this module.
SENSITIVE_HINTS = (
    "email", "mail", "phone", "msisdn", "token", "auth", "session", "cookie",
    "password", "passwd", "secret", "apikey", "api_key", "key", "user",
    "account", "profile", "address", "payment", "card", "wallet", "balance",
    "order", "booking", "trip", "ride", "message", "chat", "contact", "location",
    "lat", "lng", "gps", "device", "imei", "imsi", "adid", "push", "fcm",
    "receipt", "invoice", "driver", "passenger", "nric", "dob", "birth",
    "history", "credential", "otp", "pin",
)

# Names that are in every cursor and mean nothing on their own.
GENERIC_COLUMNS = ("id", "_id", "rowid", "_rowid_", "uuid", "name", "type",
                   "value", "data", "time", "date", "count", "status")

# The most declared links one component's pass will send. Small on purpose: a
# manifest can declare a dozen paths under one host, and a record of forty rows
# of the same screen is not more evidence than a record of eight. Links past the
# cap are listed in the record with their action and data, not dropped, so the
# cap is visible to a reader rather than being the shape of the result.
MAX_DECLARED = 8

# The most screen bytes one run will keep. A capture of the sample's screen is
# about 540 KB, so this is roughly seven screens: enough for a handful of declared
# links, and a bound rather than an open tap. It is applied where the record is
# written, not where the files are copied to the repository, because a record that
# names a screen nobody kept is a dangling reference and the point of the budget is
# to stop that happening rather than to trim it afterwards.
SCREEN_BUDGET_BYTES = 4 * 1024 * 1024

# A declared link the run did not send, with the reason beside it. It never comes
# from the harness - the harness only answers for intents it was given - and it is
# deliberately not in REACHABLE, so a link nobody could send cannot read as a pass.
NOT_ATTEMPTED = "not_attempted"


def normalise_components(dump):
    """The harness's component list, reduced to the fields the survey uses."""
    if not isinstance(dump, dict):
        raise ValueError("component dump is not an object")
    raw = dump.get("components")
    if not isinstance(raw, list):
        raise ValueError("component dump has no components list")
    out = []
    for item in raw:
        if not isinstance(item, dict) or not item.get("name") or not item.get("kind"):
            continue
        if item.get("kind") not in KIND_ORDER:
            continue
        if item.get("enabled") is False:
            continue
        out.append({
            "kind": item["kind"],
            "name": item["name"],
            "exported": bool(item.get("exported")),
            "permission": item.get("permission") or None,
            "authority": item.get("authority") or None,
            "read_permission": item.get("readPermission") or None,
            "grant_uri_permissions": bool(item.get("grantUriPermissions")),
            "process": item.get("process") or None,
        })
    return out


def exported_only(components):
    return [c for c in components if c["exported"]]


def order_components(components):
    def key(c):
        return (KIND_ORDER.index(c["kind"]), c["name"])
    return sorted(components, key=key)


def build_intent(component, marker=None):
    """The most ordinary intent a third-party app could send to this component.

    No action, no data, no extras for activities, services and receivers: a bare
    component intent is the minimal well-formed intent, and anything more would be
    an invented requirement the component never asked for. A provider is the
    exception by nature - there is no intent to send - so the ordinary access is a
    query at the authority the manifest declares.
    """
    kind = component["kind"]
    intent = {
        "kind": kind,
        "component": component["name"],
        "action": None,
        "data": None,
        "extras": {},
        "marker": None,
    }
    if kind == "provider":
        authority = component.get("authority")
        if not authority:
            return None
        intent["data"] = "content://%s" % authority
    if marker:
        # A provider takes no intent and no extras, so there is nothing to mark:
        # its evidence is the shape of the cursor it answers with. Every other
        # kind carries the marker in the one extra the intent has.
        if kind != "provider":
            intent["extras"] = {"pct_marker": marker}
            intent["marker"] = marker
    return intent


def probe_intent(component, action=None, data=None, extras=None):
    """A named component and a caller-specified intent, for the probe mode."""
    intent = build_intent(component) or {
        "kind": component["kind"],
        "component": component["name"],
        "action": None,
        "data": None,
        "extras": {},
    }
    if action:
        intent["action"] = action
    if data:
        intent["data"] = data
    if extras:
        intent["extras"] = dict(extras)
    return intent


def package_reader():
    """data/scripts/_apk_package.py, with its own directory on the path.

    The Android surface tools already read a manifest, a DEX and a signing block,
    and a second reader here would let two answers about one file drift. So the
    declaration is read by that module and not by a copy of it. Imported where it
    is used, the way proof_module() is, because this file runs as a script.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    scripts = os.path.join(root, "data", "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import _apk_package

    return _apk_package


def absolute_name(package, name):
    """A manifest component name as the package manager reports it."""
    if not name:
        return name
    if name.startswith("."):
        return (package or "") + name
    if "." not in name:
        return "%s.%s" % (package or "", name)
    return name


def declared_intents(apk_path, package=None, component=None, max_links=MAX_DECLARED):
    """The intents and deep links the manifest says a component answers.

    The device is the wrong place to ask this question. The package manager
    reports exported, permission, authority and launch mode, and no intent filter
    at all, so a survey driven by the device can only send the intent a person
    thought of. The declaration is in the delivered copy, and the run then asks
    the device whether it is true - which is the whole difference between a
    candidate and an observation.

    One link per action and data pair, deduplicated, because a manifest that
    repeats a path under two filters declares one reachable URI. A filter with no
    `<data>` element yields one link carrying its action and no data, which is how
    an activity that only answers an action is reached. A data element written as
    a resource reference renders as no URI and is kept as an action-only link
    rather than guessed at.

    `component` is a full name or a suffix of one, matched the same way probe mode
    matches its component, so the caller can name `.share.ShareReceiverActivity`.
    """
    reader = package_reader()
    record = reader.read_package(apk_path)
    manifest = record.get("manifest") or {}
    resolved_package = package or manifest.get("package")
    links = []
    seen = set()
    matched = []
    for item in manifest.get("components") or []:
        name = absolute_name(resolved_package, item.get("name"))
        if component and name != component and not name.endswith(component):
            continue
        matched.append(name)
        for index, intent_filter in enumerate(item.get("filters") or []):
            actions = intent_filter.get("actions") or []
            categories = intent_filter.get("categories") or []
            data_elements = intent_filter.get("data") or []
            if data_elements:
                candidates = [{"action": actions[0] if actions else None,
                               "data": reader.render_uri(element)} for element in data_elements]
            else:
                candidates = [{"action": actions[0] if actions else None, "data": None}]
            for candidate in candidates:
                key = (candidate["action"], candidate["data"])
                if key in seen:
                    continue
                seen.add(key)
                links.append({
                    "component": name,
                    "kind": item.get("kind"),
                    "filter": index,
                    "action": candidate["action"],
                    "data": candidate["data"],
                    "categories": categories,
                    "declared_exported": bool(item.get("exported")),
                    "declared_permission": item.get("permission"),
                })
    return {
        "component": matched,
        "package": resolved_package,
        "links": links[:max_links],
        "total": len(links),
        "cap": max_links,
        "beyond_cap": links[max_links:],
        "apk": {"path": apk_path, "sha256": (record.get("apk") or {}).get("sha256")},
    }


def not_attempted(link, reason):
    """A declared link that was not sent, recorded as a result and not as a pass."""
    return {
        "component": link.get("component"),
        "kind": link.get("kind"),
        "declared": {"filter": link.get("filter"), "action": link.get("action"),
                     "data": link.get("data"), "categories": link.get("categories")},
        "intent": None,
        "outcome": NOT_ATTEMPTED,
        "detail": reason,
        "response": None,
        "marker": None,
        "marker_hits": [],
        "clean_negative": False,
        "session": "no_session",
    }


def proof_module():
    """engine/mobile_proof.py, with the repository root on the path.

    This module is run as a script (`python3 engine/mobile_intent_survey.py`), so
    the repository root is not on sys.path the way it is for an import from the
    app. Adding it here rather than at import time keeps the script's own imports
    as they were and makes the one dependency explicit where it is used.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)
    from engine import mobile_proof

    return mobile_proof


class FindingUnreadable(Exception):
    pass


def load_finding(path):
    """The finding record a probe was asked to judge, or a refusal saying why not."""
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            record = json.load(handle)
    except (OSError, ValueError) as exc:
        raise FindingUnreadable("%s: %s" % (path, exc))
    if not isinstance(record, dict):
        raise FindingUnreadable("%s: a finding record is a JSON object, not %s"
                                % (path, type(record).__name__))
    return record


def marker_for(index, salt):
    """A value that cannot occur naturally, unique per component per run."""
    return "PCTMARK-%02d-%s" % (index, salt)


# Lines that mention the marker because the harness wrote the intent down, not
# because anything carried it. Without this filter every component "leaks" its own
# marker back through the harness's log line, which is the most convincing kind of
# wrong answer: it looks like a flow and it is a copy of the question.
SELF_REFERENTIAL = ("PctIntentHarness", "HARNESS_RESULT", "HARNESS_LIST",
                    "HARNESS_WROTE", "HARNESS_DONE")


def find_marker(marker, response, logtext="", dump_text="", file_paths=None):
    """Everywhere the marker was found after the intent, with the evidence.

    Four places, and each answers a different question: the result is what the
    component handed straight back; logcat is what the app logged about it; the
    system dump is an intent or a component record that carried it (which is how a
    forwarded data URI shows up); a file is where it was written down.

    One blind spot, stated rather than papered over: an intent the target starts
    with the marker only inside an extra is not visible to an unprivileged
    observer on API 30, because the system dump prints intent extras as
    "(has extras)" without their values. Closing that needs instrumentation, which
    the programs that admit this test close outright.
    """
    if not marker:
        return []
    hits = []

    def add(where, evidence):
        if len(hits) < 10:
            hits.append({"where": where, "evidence": str(evidence).strip()[:400]})

    if isinstance(response, dict):
        back = response.get("data_back")
        if back and marker in json.dumps(back, default=str):
            add("result", json.dumps(back, default=str)[:400])
    for line in (logtext or "").splitlines():
        if marker not in line:
            continue
        if any(mark in line for mark in SELF_REFERENTIAL):
            continue
        add("logcat", line)
    for line in (dump_text or "").splitlines():
        if marker in line:
            add("system_dump", line)
    for path in file_paths or []:
        add("file", path)
    return hits


def sensitive_names(names):
    hits = []
    for name in names or []:
        low = str(name).lower()
        if low in GENERIC_COLUMNS or len(low) < 3:
            continue
        for hint in SENSITIVE_HINTS:
            if hint in low:
                hits.append(name)
                break
    return hits


def classify(response):
    """What the harness's record means, in the vocabulary above."""
    if not isinstance(response, dict):
        return "harness_error", "no response object"
    if response.get("op") == "error":
        return "harness_error", str(response.get("detail") or response.get("error") or "")
    outcome = response.get("outcome")
    if outcome not in OUTCOMES:
        return "harness_error", "unknown outcome %r" % (outcome,)
    return outcome, str(response.get("detail") or "")


def _provider_reason(response):
    back = response.get("data_back") or {}
    columns = back.get("columns") or []
    rows = back.get("row_count")
    filled = back.get("columns_with_values") or []
    hot = sensitive_names(columns)
    parts = []
    if rows:
        parts.append("%s row(s)" % rows)
    else:
        parts.append("no rows")
    if columns:
        parts.append("%s column(s)" % len(columns))
    if hot:
        parts.append("named: " + ", ".join(hot[:8]))
    if filled:
        hot_filled = [c for c in filled if c in hot]
        if hot_filled:
            parts.append("populated: " + ", ".join(hot_filled[:8]))
    return "cursor at the bare authority: " + "; ".join(parts)


def _base_score(record, outcome, response):
    if outcome == "queried":
        back = response.get("data_back") or {}
        columns = back.get("columns") or []
        rows = back.get("row_count") or 0
        hot = sensitive_names(columns)
        hot_filled = [c for c in (back.get("columns_with_values") or []) if c in hot]
        base = 80 if rows else 55
        if hot_filled:
            base += 20
        elif hot:
            base += 10
        if rows and not columns:
            base -= 20
        return base, _provider_reason(response)
    if outcome == "query_null":
        return 45, "the provider answered with a null cursor, which is a schema answer without rows"
    if outcome == "bound":
        return 40, "the service accepted the binding: %s" % (response.get("detail") or "binder returned")
    if outcome == "bound_no_callback":
        return 30, "the service accepted the binding and did not call back inside the wait"
    if outcome == "null_binding":
        return 28, "the service accepted the binding and returned no binder"
    if outcome == "started_with_result":
        return 35, "the activity started and returned a result: %s" % (
            json.dumps(response.get("data_back") or {}, default=str)[:200])
    if outcome == "started":
        fg = record.get("foreground_after") or ""
        if fg and record.get("component") and record["component"] in fg:
            return 25, "the activity started and stayed in the foreground"
        if fg:
            return 15, "the activity started but the foreground afterwards was %s" % fg
        return 20, "the activity started (no foreground reading)"
    if outcome == "sent":
        return 12, "the broadcast was accepted; a plain broadcast carries no result"
    if outcome == "refused":
        return 8, "refused: %s" % (response.get("detail") or "no detail")
    if outcome == "not_found":
        return 5, "the platform reports no such component for this caller"
    if outcome == "threw":
        return 3, "the send threw: %s" % (response.get("detail") or "no detail")
    return 0, "no result"


def score(record):
    """How much this record looks like data an unprivileged app should not have.

    The bands are ordered by what came back, not by whether anything answered:
    every Android app has components that answer. A provider that returns rows
    with credential-shaped column names is the top of the list; a service that
    hands back a binder is a channel rather than a leak; an activity that starts
    is the ordinary case and scores low; a refusal is recorded but is not a
    candidate, because an unprivileged app that is refused has not reached
    anything.

    A marker that came back out anywhere lifts a record by one band, because that
    is the difference between "the component answered" and "the value this app
    sent travelled somewhere else" - and the second is the thing a report cites.
    """
    outcome = record.get("outcome")
    response = record.get("response") or {}
    base, reason = _base_score(record, outcome, response)
    hits = record.get("marker_hits") or []
    if hits:
        base += 30
        places = ", ".join(sorted({str(h.get("where")) for h in hits}))
        reason = reason + "; the marker came back out in " + places
    return base, reason


def rank(records):
    """Candidates worth a closer probe, ordered by what came back.

    A crash is not ranked: it ended the survey and belongs to the closed class,
    not to the list of things to look at next.
    """
    scored = []
    for record in records:
        if record.get("outcome") == "crash":
            continue
        value, reason = score(record)
        scored.append({
            "component": record.get("component"),
            "kind": record.get("kind"),
            "outcome": record.get("outcome"),
            "score": value,
            "reason": reason,
        })
    scored.sort(key=lambda r: (-r["score"], KIND_ORDER.index(r["kind"]), r["component"] or ""))
    return scored


def run_survey(components, send, observe, max_components=120, on_record=None,
               marker=False, marker_salt=None, trace=None):
    """Send one intent to each component, stopping at the first crash.

    `send(component, intent) -> response` and `observe() -> {"alive": bool,
    "crash_lines": [...], "foreground": str}` are injected, which is what lets the
    whole rule be tested against canned responses with no device and no adb.
    `trace(marker, response) -> hits` is injected the same way, so the marker
    plumbing is testable without a device too.

    A crash is the target process dying, or a line arriving in the crash buffer,
    during that component's intent. Both signals are used because either one alone
    misses a case: a native crash can land in the buffer after the process is gone,
    and a process killed without a crash line is still gone.
    """
    ordered = order_components(components)
    planned = ordered[:max_components]
    skipped = [c["name"] for c in ordered[max_components:]]
    salt = marker_salt if marker_salt is not None else os.urandom(3).hex()
    records = []
    stopped = None
    consecutive_errors = 0

    for index, component in enumerate(planned):
        # A provider takes no intent and no extras, so there is nothing to mark:
        # its evidence is the shape of the cursor it answers with.
        current_marker = marker_for(index, salt) if (marker and component["kind"] != "provider") else None
        intent = build_intent(component, marker=current_marker)
        if intent is None:
            records.append({
                "index": index,
                "kind": component["kind"],
                "component": component["name"],
                "exported": component["exported"],
                "permission": component["permission"],
                "intent": None,
                "outcome": "harness_error",
                "detail": "no authority recorded for this provider",
                "response": None,
                "session": "no_session",
            })
            continue
        before = observe() or {}
        response = send(component, intent)
        after = observe() or {}
        outcome, detail = classify(response)
        crashed = bool(after.get("crash_lines")) or (
            bool(before.get("alive")) and not bool(after.get("alive"))
        )
        hits = trace(current_marker, response) if (trace and current_marker) else []
        record = {
            "index": index,
            "kind": component["kind"],
            "component": component["name"],
            "exported": component["exported"],
            "permission": component["permission"],
            "intent": intent,
            "outcome": "crash" if crashed else outcome,
            "detail": detail,
            "response": response,
            "marker": current_marker,
            "marker_hits": hits,
            "clean_negative": bool(current_marker and not hits and not crashed),
            "foreground_after": after.get("foreground"),
            "target_alive_before": bool(before.get("alive")),
            "target_alive_after": bool(after.get("alive")),
            "crash_lines": (after.get("crash_lines") or [])[:5],
            "session": "no_session",
        }
        records.append(record)
        if on_record is not None:
            on_record(record)
        if crashed:
            stopped = component["name"]
            break
        if record["outcome"] == "harness_error":
            consecutive_errors += 1
            if consecutive_errors >= 3:
                stopped = "harness_error:%s" % component["name"]
                break
        else:
            consecutive_errors = 0

    return {
        "records": records,
        "surveyed": len(records),
        "planned": len(planned),
        "skipped_for_cap": skipped,
        "max_components": max_components,
        "marker": marker,
        "marker_salt": salt if marker else None,
        "stopped_on": stopped,
        "stopped_on_crash": stopped if (stopped and not str(stopped).startswith("harness_error")) else None,
        "class_closed": "crash_only" if (stopped and not str(stopped).startswith("harness_error")) else None,
    }


def summarise(records):
    counts = {}
    for record in records:
        counts[record["outcome"]] = counts.get(record["outcome"], 0) + 1
    reachable = [r for r in records if r["outcome"] in REACHABLE]
    refused = [r for r in records if r["outcome"] == "refused"]
    return {
        "components_surveyed": len(records),
        "reachable": len(reachable),
        "refused": len(refused),
        "by_outcome": counts,
    }


def render_table(records):
    lines = [
        "| # | kind | component | outcome | marker | what came back |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for record in records:
        detail = (record.get("detail") or "").replace("|", "\\|").replace("\n", " ")
        if len(detail) > 140:
            detail = detail[:137] + "..."
        hits = record.get("marker_hits") or []
        if record.get("marker") and hits:
            marker = "out: " + ", ".join(sorted({str(h.get("where")) for h in hits}))
        elif record.get("marker"):
            marker = "clean"
        else:
            marker = "-"
        lines.append("| %s | %s | `%s` | %s | %s | %s |" % (
            record.get("index"), record.get("kind"), record.get("component"),
            record.get("outcome"), marker, detail))
    return "\n".join(lines)


def render_ranked(ranked, limit=15):
    lines = []
    for position, item in enumerate(ranked[:limit], start=1):
        lines.append("%d. `%s` (%s, %s) - %s" % (
            position, item["component"], item["kind"], item["outcome"], item["reason"]))
    return "\n".join(lines)


# --- the device ------------------------------------------------------------
#
# Everything below this line talks to adb and is not covered by the offline
# tests: the tests drive run_survey with canned responses, and the adb path is
# exercised by the CI job, which is the only place a device exists.


class Device(object):
    def __init__(self, adb="adb", serial=None, timeout=120):
        self.adb = adb
        self.serial = serial
        self.timeout = timeout

    def _argv(self, args):
        argv = [self.adb]
        if self.serial:
            argv += ["-s", self.serial]
        return argv + list(args)

    def run(self, args, timeout=None):
        proc = subprocess.run(
            self._argv(args),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=timeout or self.timeout,
        )
        return proc.returncode, proc.stdout.decode("utf-8", "replace")

    def shell(self, command, timeout=None):
        rc, out = self.run(["shell", command], timeout=timeout)
        return rc, out.replace("\r", "")

    def shell_text(self, command, timeout=None):
        return self.shell(command, timeout=timeout)[1].strip()

    def wait_for_boot(self, deadline_s=300):
        end = time.time() + deadline_s
        while time.time() < end:
            if self.shell_text("getprop sys.boot_completed") == "1":
                return True
            time.sleep(2)
        return False

    def installed(self, package):
        rc, out = self.shell("pm list packages %s" % shlex.quote(package))
        return ("package:%s" % package) in out

    def install(self, apk):
        rc, out = self.run(["install", "-r", apk], timeout=900)
        return rc, out

    def pidof(self, package):
        rc, out = self.shell("pidof %s" % shlex.quote(package))
        return out.strip()

    def screenshot(self, path):
        proc = subprocess.run(
            self._argv(["exec-out", "screencap", "-p"]),
            stdout=open(path, "wb"), stderr=subprocess.PIPE, timeout=120,
        )
        return proc.returncode == 0 and os.path.getsize(path) > 0

    def crash_lines(self):
        rc, out = self.shell("logcat -b crash -d -v brief")
        lines = [line for line in out.splitlines() if line.strip()]
        # The buffer's own header lines are not crashes.
        return [line for line in lines if not line.startswith("---------")]

    def logcat(self, timeout=120):
        rc, out = self.shell("logcat -d -v threadtime", timeout=timeout)
        return out

    def clear_logs(self):
        self.shell("logcat -c; logcat -b crash -c")

    def observe(self, package):
        """One round trip: alive, crash buffer, and what is in the foreground."""
        script = (
            "echo ALIVE; pidof %s; "
            "echo CRASH; logcat -b crash -d -v brief; "
            "echo FOCUS; dumpsys activity activities | grep -m1 mResumedActivity"
        ) % shlex.quote(package)
        rc, out = self.shell(script)
        alive = ""
        crash = []
        focus = ""
        section = None
        for line in out.splitlines():
            if line.strip() == "ALIVE":
                section = "alive"
                continue
            if line.strip() == "CRASH":
                section = "crash"
                continue
            if line.strip() == "FOCUS":
                section = "focus"
                continue
            if section == "alive" and line.strip():
                alive = line.strip()
            elif section == "crash" and line.strip() and not line.startswith("---"):
                crash.append(line.strip())
            elif section == "focus" and line.strip():
                # Only a real resumed-activity line is a foreground reading. A
                # dumpsys that failed part way through says so on its own line,
                # and recording that as "the activity in the foreground" would put
                # a broken pipe where a component name belongs.
                if "mResumedActivity" in line or "ActivityRecord{" in line:
                    focus = line.strip()
        return {"alive": bool(alive), "crash_lines": crash, "foreground": focus}

    def cut_network(self, mode):
        """Cut the device off, and say how. Returns the evidence of the cut."""
        evidence = []
        if mode == "loopback":
            rc, out = self.run(["root"])
            evidence.append("adb root: rc=%s %s" % (rc, out.strip().splitlines()[-1] if out.strip() else ""))
            time.sleep(2)
            self.run(["wait-for-device"])
            rules = (
                "iptables -F OUTPUT; "
                "iptables -A OUTPUT -o lo -j ACCEPT; "
                "iptables -A OUTPUT -j DROP; "
                "iptables -S OUTPUT"
            )
            rc, out = self.shell(rules)
            evidence.append("iptables: rc=%s" % rc)
            evidence.append(out.strip())
            return evidence
        commands = [
            "settings put global airplane_mode_on 1",
            "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state true",
            "svc wifi disable",
            "svc data disable",
        ]
        for command in commands:
            rc, out = self.shell(command)
            evidence.append("%s -> rc=%s %s" % (command, rc, out.strip()[:120]))
        time.sleep(3)
        evidence.append("airplane_mode_on=%s" % self.shell_text("settings get global airplane_mode_on"))
        return evidence

    def verify_cut(self):
        """Does egress actually fail? A cut that is not proved is not a cut."""
        probes = []
        ok = True
        for target in ("1.1.1.1", "grab.com", "www.google.com"):
            rc, out = self.shell("ping -c 1 -W 2 %s" % target, timeout=40)
            reached = rc == 0
            probes.append({"probe": "ping %s" % target, "reached": reached,
                           "output": out.strip()[:300]})
            if reached:
                ok = False
        # A TCP connect through the shell is a second opinion on the same fact:
        # ping is ICMP and can be filtered while TCP is not.
        rc, out = self.shell("echo | toybox nc -w 3 1.1.1.1 443 >/dev/null 2>&1; echo rc=$?", timeout=40)
        probes.append({"probe": "nc 1.1.1.1:443", "reached": "rc=0" in out, "output": out.strip()[:200]})
        if "rc=0" in out:
            ok = False
        return ok, probes


class HarnessError(Exception):
    pass


def harness_path(harness_package, name):
    return "/sdcard/Android/data/%s/files/%s" % (harness_package, name)


def stop_harness(device, harness_package, deadline_s=3.0):
    """Force-stop the harness and wait until its process is actually gone."""
    device.shell("am force-stop %s" % harness_package)
    end = time.time() + deadline_s
    while time.time() < end:
        if not device.pidof(harness_package):
            return True
        time.sleep(0.1)
    return False


def run_harness(device, harness_package, extras, result_file, timeout_s=40):
    """Launch the harness once and read back the file it wrote.

    The harness does its work on a background thread and finishes when it is
    done, so `am start -W` returning means the activity was created, not that the
    intent was sent. The result is therefore polled for rather than assumed.
    """
    path = harness_path(harness_package, result_file)
    # A fresh process per component. A target activity that takes the foreground
    # leaves the harness stopped behind it in the same task, and the platform then
    # answers `am start` with "intent has been delivered to currently running
    # top-most instance": the op never runs. Force-stop alone is not enough either,
    # because the stop is asynchronous - starting 29 ms later raced the cleanup and
    # hit the same path - so the process is waited for and the task is cleared.
    stop_harness(device, harness_package)
    device.shell("rm -f %s" % path)
    # A nonce per call, because the harness writes the same two file names every
    # time: without it a read that lands before this op has written sees the last
    # component's answer and reports it as this one's.
    nonce = os.urandom(6).hex()
    extras = dict(extras)
    extras["nonce"] = nonce
    # No `-W`: it waits for the launch to be reported, and it sat for 60 seconds on
    # an activity that had already written its answer and finished. The file is
    # what says the work is done, and it is polled for below, so waiting on the
    # launcher as well only adds a way to hang.
    command = "am start -n %s/.HarnessActivity --activity-clear-task" % harness_package
    for key, value in extras.items():
        if value is None:
            continue
        command += " --es %s %s" % (key, shlex.quote(str(value)))
    out = ""
    for attempt in (1, 2):
        try:
            rc, out = device.shell(command, timeout=60)
        except subprocess.TimeoutExpired:
            raise HarnessError("am start did not return within 60s for %s"
                               % (extras.get("component") or extras.get("op")))
        if "delivered to currently running top-most instance" not in out:
            break
        # The platform took the short path and never created the activity. Once
        # more, with the process properly gone first.
        stop_harness(device, harness_package)
        time.sleep(0.5)
    if "Error:" in out or "does not exist" in out:
        raise HarnessError("harness did not start: %s" % out.strip()[:400])
    # Two read paths, and the provider is the first because it does not depend on
    # where the file landed: the harness writes an internal copy and an external
    # one, and a device where external storage is not ready yet would otherwise
    # look like a harness that wrote nothing. `content read` goes through the
    # harness's own read-only provider and works for the shell user as well.
    uri = "content://%s.results/%s" % (harness_package, result_file)
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        for read in ("content read --uri %s" % uri, "cat %s" % path):
            rc, body = device.shell(read)
            body = body.strip()
            if body.startswith("{"):
                try:
                    parsed = json.loads(body)
                except ValueError:
                    parsed = None
                if parsed is not None and parsed.get("nonce") == nonce:
                    return parsed
        time.sleep(0.25)
    tail = device.shell_text("logcat -d -v brief | grep -iE 'intentharness|AndroidRuntime' | tail -20")
    raise HarnessError(
        "harness wrote no %s within %ss (am start said: %s) (logcat: %s)"
        % (result_file, timeout_s, out.strip()[:200], tail[:800] or "nothing matching"))


def list_components(device, harness_package, target):
    dump = run_harness(device, harness_package, {"op": "list", "target": target}, "components.json")
    if dump.get("op") == "error":
        raise HarnessError("list failed: %s" % dump.get("detail"))
    return dump


def send_intent(device, harness_package, intent, target):
    extras = {"op": "send", "target": target, "kind": intent["kind"],
              "component": intent["component"]}
    if intent.get("action"):
        extras["action"] = intent["action"]
    if intent.get("data"):
        extras["data"] = intent["data"]
    if intent.get("extras"):
        extras["extras"] = ",".join("%s=%s" % (k, v) for k, v in intent["extras"].items())
    try:
        return run_harness(device, harness_package, extras, "result.json")
    except HarnessError as exc:
        # One wedged component is that component's result, not the end of the
        # survey. The record says the harness did not answer, which is different
        # from the component refusing, and the next component is still tried.
        return {"op": "send", "outcome": "harness_error",
                "detail": "the harness did not answer: %s" % exc,
                "component": intent["component"], "kind": intent["kind"],
                "intent": intent}


# The views the shell can read and the harness cannot. adb runs as the shell user,
# which holds android.permission.DUMP, so the platform will show it things an
# ordinary app is not allowed to see. Which of these actually carries a marker is
# an empirical question, so the driver reads all of them and records the answer
# per component instead of assuming.
DUMP_VIEWS = (
    ("activities", "dumpsys activity activities"),
    ("intents", "dumpsys activity intents"),
    ("broadcasts", "dumpsys activity broadcasts"),
    ("services", "dumpsys activity services"),
)

# The log tags raised for the observer probe, and reverted afterwards so the rest
# of the survey is not run against a verbose system.
VERBOSE_TAGS = ("ActivityTaskManager", "ActivityManager")


def shell_views(device, marker, timeout=90):
    """Each shell-visible view, reduced to the lines that carry the marker."""
    views = {}
    for name, command in DUMP_VIEWS:
        rc, out = device.shell(
            "%s 2>&1 | grep -F %s" % (command, shlex.quote(marker)), timeout=timeout)
        views[name] = out.strip()
    return views


def flatten_views(views):
    """The views as one searchable text, each line tagged with the view it came from."""
    lines = []
    for name, text in (views or {}).items():
        for line in str(text).splitlines():
            if line.strip():
                lines.append("[%s] %s" % (name, line.strip()))
    return "\n".join(lines)


NETWORK_FAILURES = re.compile(
    r"Unable to resolve host|UnknownHostException|ENETUNREACH|Network is unreachable|"
    r"ECONNREFUSED|ConnectException|SocketTimeoutException|ETIMEDOUT|"
    r"No address associated with hostname|EAI_AGAIN|Could not connect",
    re.I,
)


def outbound_attempts(logtext, pids, limit=40):
    """What the target tried to reach while it could not reach anything.

    This is the second proof that the network was cut: the app's own code says it
    tried and failed. It is also the first thing a reader wants to know about what
    an app does on launch, which is why it is kept rather than discarded as noise.
    """
    hits = []
    for line in logtext.splitlines():
        if not NETWORK_FAILURES.search(line):
            continue
        if pids and not any((" %s " % pid) in line for pid in pids):
            continue
        hits.append(line.strip()[:300])
        if len(hits) >= limit:
            break
    return hits


def target_lines(logtext, pids, limit=400):
    """The log lines that belong to the target's own processes.

    The whole-device log is kept beside this, because a line the app's own process
    did not write can still be about it. But a reader looking for what the app did
    should not have to find it among the system's own noise, and until now that
    was the only log the probe kept.
    """
    if not pids:
        return []
    out = []
    for line in logtext.splitlines():
        if any((" %s " % pid) in line for pid in pids):
            out.append(line)
            if len(out) >= limit:
                break
    return out


def target_attempts(logtext, pids, limit=40):
    """What the target tried and failed to reach, and nothing when it was not running.

    `outbound_attempts` matches every line when it is given no pid. That is right
    for the survey, which accumulates the target's pids across components, and
    wrong for one probe: with no process to attribute a line to, the device's own
    network noise would be recorded as the app's.
    """
    if not pids:
        return []
    return outbound_attempts(logtext, pids, limit)


def external_dirs(package):
    """The app's own directories the shell user can read.

    `/data/data/<package>` is not one of them: it needs `run-as`, which needs a
    debuggable build, and a store build is not debuggable. Naming the limit here
    is cheaper than a reader assuming the private directory was looked at.
    """
    return ["/sdcard/Android/data/%s" % package, "/sdcard/Android/media/%s" % package]


def file_count(device, package):
    """How many files the app's external directories hold, as the shell sees them.

    A count rather than a listing: it is the cheap side of "did anything change".
    A shell that could not answer gives None, because zero files and an unreadable
    directory are different facts and a zero would report the second as the first.
    """
    dirs = " ".join(shlex.quote(path) for path in external_dirs(package))
    rc, out = device.shell("find %s -type f 2>/dev/null | wc -l" % dirs, timeout=90)
    last = out.strip().splitlines()[-1].strip() if out.strip() else ""
    try:
        return int(last)
    except ValueError:
        return None


def files_touched(device, package, reference, limit=200):
    """Files under the app's external directories written after the reference file.

    `-newer` against a file the shell touches on the device immediately before the
    first send, so the comparison is on the device's own clock and not the host's.
    Paths only: the size and the hash of each file are a different question.
    """
    dirs = " ".join(shlex.quote(path) for path in external_dirs(package))
    out = device.shell_text(
        "find %s -type f -newer %s 2>/dev/null | head -%d"
        % (dirs, shlex.quote(reference), limit), timeout=90)
    return [line.strip() for line in out.splitlines() if line.strip()]


def filesystem_change(before_count, after_count, touched, package=None, reference=None,
                      private_note=None):
    """What the run left behind under the app's own external directories."""
    delta = None
    if isinstance(before_count, int) and isinstance(after_count, int):
        delta = after_count - before_count
    return {
        "dirs": external_dirs(package) if package else [],
        "before_count": before_count,
        "after_count": after_count,
        "delta": delta,
        "touched": list(touched or []),
        "reference": reference,
        "method": ("the file count under the app's external directories before and after the "
                   "run, and the files written during it, found by `-newer` against a "
                   "reference file the shell touched on the device immediately before the "
                   "first send"),
        "private_dir": private_note,
    }


def _safe(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")[-90:]


def _write_json(path, payload):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=1, sort_keys=False)
        handle.write("\n")


def survey_device(device, args, out_dir):
    """The whole device-side run: install, cut, list, survey, write evidence."""
    os.makedirs(out_dir, exist_ok=True)
    evidence_dir = os.path.join(out_dir, "evidence")
    components_dir = os.path.join(evidence_dir, "components")
    shots_dir = os.path.join(evidence_dir, "screens")
    for path in (evidence_dir, components_dir, shots_dir):
        os.makedirs(path, exist_ok=True)

    report = {
        "target": args.target,
        "harness": args.harness_package,
        "device": {},
        "network": {},
        "artifacts": {},
        "records": [],
        "ranked": [],
        "summary": {},
        "stopped_on_crash": None,
        "class_closed": None,
        "refusal": None,
    }

    if not device.wait_for_boot():
        report["refusal"] = {"class": "device_not_ready", "detail": "sys.boot_completed never reached 1"}
        return report, 2

    report["device"] = {
        "api": device.shell_text("getprop ro.build.version.sdk"),
        "release": device.shell_text("getprop ro.build.version.release"),
        "abi": device.shell_text("getprop ro.product.cpu.abi"),
        "model": device.shell_text("ro.product.model"),
        "qemu": device.shell_text("getprop ro.kernel.qemu"),
        "build_type": device.shell_text("getprop ro.build.type"),
    }

    if args.apk:
        rc, out = device.install(args.apk)
        report["artifacts"]["target_install"] = out.strip()[:2000]
        if rc != 0 or not device.installed(args.target):
            report["refusal"] = {"class": "target_not_installed", "detail": out.strip()[:2000]}
            return report, 2
    elif not device.installed(args.target):
        report["refusal"] = {"class": "target_not_installed",
                             "detail": "%s is not installed on this device" % args.target}
        return report, 2

    shots = []
    shot = os.path.join(shots_dir, "01-target-installed.png")
    if device.screenshot(shot):
        shots.append(shot)

    if args.harness_apk:
        rc, out = device.install(args.harness_apk)
        report["artifacts"]["harness_install"] = out.strip()[:2000]
    if not device.installed(args.harness_package):
        report["refusal"] = {"class": "harness_not_installed",
                             "detail": "%s is not installed" % args.harness_package}
        return report, 2

    # Cut the network, and prove it. The first mode is airplane plus the radios;
    # if egress still works, the interface-level block is tried before any result
    # is produced, because a result whose network state is unknown is not evidence.
    mode = args.mode
    cut_evidence = device.cut_network(mode)
    cut_ok, probes = device.verify_cut()
    if not cut_ok and mode != "loopback":
        mode = "loopback"
        cut_evidence += device.cut_network(mode)
        cut_ok, probes2 = device.verify_cut()
        probes += probes2
    report["network"] = {"mode": mode, "verified": cut_ok,
                         "evidence": cut_evidence, "probes": probes}
    if not cut_ok:
        report["refusal"] = {"class": "network_not_cut",
                             "detail": "egress still worked after both cut modes"}
        return report, 2

    shot = os.path.join(shots_dir, "02-before-survey.png")
    if device.screenshot(shot):
        shots.append(shot)

    dump = list_components(device, args.harness_package, args.target)
    _write_json(os.path.join(out_dir, "components.json"), dump)
    kinds = tuple(k.strip() for k in str(args.kinds).split(",") if k.strip())
    components = [c for c in exported_only(normalise_components(dump)) if c["kind"] in kinds]
    report["package"] = dump.get("package") or {}
    report["kinds"] = list(kinds)
    report["declared_components"] = len(dump.get("components") or [])
    report["exported_components"] = len(components)
    if not components:
        report["refusal"] = {"class": "no_exported_components",
                             "detail": "the package manager reports no exported component"}
        return report, 2

    combined_log = os.path.join(evidence_dir, "logcat.txt")
    open(combined_log, "w", encoding="utf-8").close()
    pids = set()
    state = {"first_response_taken": False, "counter": 2}

    logs_by_marker = {}

    def send(component, intent):
        device.clear_logs()
        response = send_intent(device, args.harness_package, intent, args.target)
        logtext = device.logcat()
        marker = intent.get("marker")
        if marker:
            logs_by_marker[marker] = logtext
        response["_logcat"] = logtext
        pid = device.pidof(args.target)
        if pid:
            for one in pid.split():
                pids.add(one)
        return response

    def trace(marker, response):
        """Where the marker turned up after the intent, and the exact evidence."""
        logtext = logs_by_marker.pop(marker, "")
        dump = flatten_views(shell_views(device, marker))
        files = device.shell_text(
            "grep -rl -F %s /sdcard/Android/data/%s /sdcard/Android/media/%s 2>/dev/null | head -20"
            % (shlex.quote(marker), args.target, args.target), timeout=90)
        return find_marker(marker, response, logtext, dump,
                           [line for line in files.splitlines() if line.strip()])

    def observe():
        return device.observe(args.target)

    def on_record(record):
        response = record.get("response") or {}
        logtext = response.pop("_logcat", "") if isinstance(response, dict) else ""
        record["network_mode"] = mode
        with open(combined_log, "a", encoding="utf-8") as handle:
            handle.write("\n=== %02d %s %s (%s)\n" % (
                record["index"], record["kind"], record["component"], record["outcome"]))
            handle.write(logtext)
        name = "%02d-%s-%s.json" % (record["index"], record["kind"], _safe(record["component"]))
        if record["outcome"] in REACHABLE and not state["first_response_taken"]:
            state["first_response_taken"] = True
            state["counter"] += 1
            shot = os.path.join(shots_dir, "%02d-first-response-%s-%s.png" % (
                state["counter"], record["kind"], _safe(record["component"])))
            if device.screenshot(shot):
                record["screenshot"] = os.path.basename(shot)
                shots.append(shot)
        if record["outcome"] == "crash":
            state["counter"] += 1
            shot = os.path.join(shots_dir, "%02d-crash-%s-%s.png" % (
                state["counter"], record["kind"], _safe(record["component"])))
            if device.screenshot(shot):
                record["screenshot"] = os.path.basename(shot)
                shots.append(shot)
        _write_json(os.path.join(components_dir, name), {
            "component": record["component"],
            "kind": record["kind"],
            "outcome": record["outcome"],
            "intent": record["intent"],
            "response": response,
            "foreground_after": record.get("foreground_after"),
            "target_alive_before": record.get("target_alive_before"),
            "target_alive_after": record.get("target_alive_after"),
            "crash_lines": record.get("crash_lines"),
            "network_mode": mode,
            "session": "no_session",
            "logcat": logtext.splitlines()[:400],
        })

    result = run_survey(components, send, observe,
                        max_components=args.max_components, on_record=on_record,
                        marker=args.marker, trace=trace)
    report.update(result)
    report["ranked"] = rank(result["records"])
    report["summary"] = summarise(result["records"])
    report["outbound_attempts"] = outbound_attempts(open(combined_log, encoding="utf-8").read(), pids)
    report["target_pids"] = sorted(pids)

    shot = os.path.join(shots_dir, "99-after-survey.png")
    if device.screenshot(shot):
        shots.append(shot)
    report["screenshots"] = [os.path.relpath(p, out_dir) for p in shots]
    report["artifacts"]["logcat"] = os.path.relpath(combined_log, out_dir)
    report["artifacts"]["components_dir"] = os.path.relpath(components_dir, out_dir)
    if getattr(args, "program", None):
        proof = proof_module()
        report["policy_context"] = proof.policy_context(args.program, proof.load_stages())
    return report, 0


def observer_probe(device, args, out_dir):
    """One intent, one marker, and the question of who can see it.

    The harness is the wrong observer for a value that travels: it is an ordinary
    app and holds no permission. adb is a better one, because the shell user holds
    android.permission.DUMP. So this sends a single intent whose marker lives only
    in an extra - no data URI, nothing in the action - and then asks the shell's
    own views whether that value is visible anywhere. If it is, the blind spot the
    survey documents is closed by moving the observer and nothing else changes. If
    it is not, the probe says so with the evidence, and the survey keeps the data
    URI as its carrier.

    The log tags are raised for this one send and reverted afterwards, so the rest
    of the survey does not run against a verbose system.
    """
    os.makedirs(out_dir, exist_ok=True)
    record = {"op": "observer_probe", "target": args.target, "marker": None,
              "component": None, "extras_visible_in_shell": None, "hits": [],
              "views": {}, "log_lines": 0, "verbose": list(VERBOSE_TAGS),
              "reverted": False, "note": ""}
    if not device.wait_for_boot():
        record["note"] = "device did not boot"
        return record, 2
    if not device.installed(args.target) or not device.installed(args.harness_package):
        record["note"] = "target or harness not installed"
        return record, 2

    dump = list_components(device, args.harness_package, args.target)
    kinds = tuple(k.strip() for k in str(args.kinds).split(",") if k.strip())
    components = [c for c in exported_only(normalise_components(dump)) if c["kind"] in kinds]
    activities = [c for c in components if c["kind"] == "activity"]
    chosen = activities[0] if activities else (components[0] if components else None)
    if chosen is None:
        record["note"] = "no exported component to probe"
        return record, 2

    marker = marker_for(99, os.urandom(3).hex())
    intent = build_intent(chosen)
    intent["extras"] = {"pct_marker": marker}
    intent["marker"] = marker
    record.update({"marker": marker, "component": chosen["name"], "kind": chosen["kind"],
                   "intent": intent})

    for tag in VERBOSE_TAGS:
        device.shell("setprop log.tag.%s VERBOSE" % tag)
    device.clear_logs()
    try:
        response = send_intent(device, args.harness_package, intent, args.target)
    except HarnessError as exc:
        response = {"op": "error", "detail": str(exc)}
    logtext = device.logcat()
    views = shell_views(device, marker)
    for tag in VERBOSE_TAGS:
        device.shell("setprop log.tag.%s INFO" % tag)
    record["reverted"] = True

    hits = find_marker(marker, response, logtext, flatten_views(views), [])
    record["hits"] = hits
    record["response"] = response
    record["views"] = {name: len(text.splitlines()) for name, text in views.items()}
    record["log_lines"] = len(logtext.splitlines())
    record["extras_visible_in_shell"] = bool(hits) if response.get("op") != "error" else None
    if response.get("op") == "error":
        record["note"] = "the intent was not sent, so nothing is concluded"
    elif hits:
        record["note"] = ("the shell sees the marker that lived only in an extra, so the "
                          "survey's trace can be read from the shell and the extras blind "
                          "spot is closed")
    else:
        record["note"] = ("no shell view carried a marker that lived only in an extra: "
                          "an extra-only flow stays invisible without instrumentation, "
                          "which is why the marker also goes into the data URI")
    _write_json(os.path.join(out_dir, "observer-probe.json"), record)
    return record, 0


def probe_device(device, args, out_dir):
    """One named component, the intent a caller names, and the links the app declares.

    Two records come out of one pass. `probe` is the caller's intent, unchanged in
    shape: the intent a person chose, sent and observed. `probe.declared` is every
    intent and deep link the manifest declares for that component, each sent the
    same way, so the pack's behaviour evidence is the app's declared surface and
    not one intent somebody typed on a command line.

    A declared link whose component the device reports as not exported is recorded
    as `not_attempted` with the reason, not dropped and not counted as a pass. A
    component that is exported but guarded by a permission is still sent: the
    platform refusing an unprivileged caller is an observation, and a better one
    than a note saying we did not try.
    """
    os.makedirs(out_dir, exist_ok=True)
    try:
        finding = load_finding(args.finding) if getattr(args, "program", None) else {}
    except FindingUnreadable as exc:
        return {"refusal": {"class": "finding_unreadable", "detail": str(exc)}}, 2
    if getattr(args, "declared", False) and not args.apk:
        return {"refusal": {"class": "declared_without_apk",
                            "detail": "the declared links are read from the build, so "
                                      "--declared needs --apk"}}, 2
    if not device.wait_for_boot():
        return {"refusal": {"class": "device_not_ready", "detail": "no boot"}}, 2
    if not device.installed(args.target):
        return {"refusal": {"class": "target_not_installed",
                            "detail": args.target}}, 2
    if not device.installed(args.harness_package):
        return {"refusal": {"class": "harness_not_installed",
                            "detail": args.harness_package}}, 2

    dump = list_components(device, args.harness_package, args.target)
    components = normalise_components(dump)
    chosen = None
    for component in components:
        if component["name"] == args.probe or component["name"].endswith(args.probe):
            chosen = component
            break
    if chosen is None:
        return {"refusal": {"class": "package_not_found",
                            "detail": "no component named %s in %s" % (args.probe, args.target)}}, 2

    # Read the declaration before the device is cut and before anything is sent: a
    # build that cannot be read is a refusal that costs no device time, and a
    # declared surface that was never read is unknown rather than empty.
    declared = None
    if getattr(args, "declared", False):
        try:
            declared = declared_intents(args.apk, args.target, chosen["name"],
                                        max_links=getattr(args, "declared_max", MAX_DECLARED))
        except Exception as exc:  # the reader's own Refusal carries the class and message
            return {"refusal": {"class": "apk_unreadable",
                                "detail": "%s: %s" % (type(exc).__name__, exc)}}, 2

    extras = {}
    if args.probe_extras:
        for pair in args.probe_extras.split(","):
            if "=" in pair:
                key, value = pair.split("=", 1)
                extras[key.strip()] = value
    marker = marker_for(0, os.urandom(3).hex()) if args.marker else None
    intent = probe_intent(chosen, action=args.probe_action, data=args.probe_data, extras=extras)
    if marker and chosen["kind"] != "provider":
        intent["extras"] = dict(intent["extras"], pct_marker=marker)
        # The keys the route itself reads get the marker as their value: the value
        # is the only thing this probe supplies, and it is what is being traced.
        # Every key here comes from the app's own code, never from us.
        for key in [k.strip() for k in str(args.marker_in_extras or "").split(",") if k.strip()]:
            intent["extras"][key] = marker
        intent["marker"] = marker

    mode = args.mode
    cut_evidence = device.cut_network(mode)
    cut_ok, probes = device.verify_cut()
    if not cut_ok and mode != "loopback":
        mode = "loopback"
        cut_evidence += device.cut_network(mode)
        cut_ok, probes2 = device.verify_cut()
        probes += probes2
    if not cut_ok:
        return {"refusal": {"class": "network_not_cut", "detail": "egress still worked"}}, 2

    network = {"mode": mode, "verified": cut_ok, "evidence": cut_evidence, "probes": probes}

    # The filesystem's own before-picture, and the reference the after-picture is
    # measured against. Both taken before the first send, on the device's clock.
    before_files = file_count(device, args.target)
    reference = "/data/local/tmp/pct-run-%s.ref" % os.urandom(4).hex()
    device.shell("rm -f %s; touch %s" % (reference, reference))

    record = probe_once(device, args, chosen, intent, marker, network)

    if declared is not None:
        by_name = dict((component["name"], component) for component in components)
        records = []
        # One allowance for the whole run, shared by every declared link, so a
        # manifest with many links cannot multiply the screens a single run adds
        # to the record and, through it, to the repository.
        screen_budget = [0]
        for index, link in enumerate(declared["links"]):
            target_component = by_name.get(link["component"])
            if target_component is None:
                records.append(not_attempted(
                    link, "the device reports no component by this name, so there was "
                          "nothing to send it to"))
                continue
            if not target_component["exported"]:
                records.append(not_attempted(
                    link, "the component is not exported, so another app cannot send it"))
                continue
            link_marker = marker_for(index + 1, os.urandom(3).hex()) if args.marker else None
            link_intent = probe_intent(target_component, action=link["action"], data=link["data"])
            if link_marker and target_component["kind"] != "provider":
                link_intent["extras"] = {"pct_marker": link_marker}
                link_intent["marker"] = link_marker
            link_record = probe_once(device, args, target_component, link_intent,
                                     link_marker, network, out_dir=out_dir,
                                     label="declared-%02d" % index, screenshots=True,
                                     screen_budget=screen_budget,
                                     screen_artifact=getattr(args, "screens_artifact", None))
            link_record["declared"] = {
                "filter": link["filter"], "action": link["action"],
                "data": link["data"], "categories": link["categories"],
            }
            records.append(link_record)
        declared["records"] = records
        record["declared"] = declared
        record["screens"] = screens_block(getattr(args, "screens_artifact", None),
                                         getattr(args, "screens_expiry", None))

    after_files = file_count(device, args.target)
    touched = files_touched(device, args.target, reference)
    device.shell("rm -f %s" % reference)
    debuggable = bool((dump.get("package") or {}).get("debuggable"))
    record["filesystem"] = filesystem_change(
        before_files, after_files, touched, args.target, reference,
        private_note=("not read: /data/data/%s needs `run-as` and this pass does not use it%s"
                      % (args.target, "" if debuggable else
                         ", and this build is not debuggable")))

    if getattr(args, "program", None):
        record["proof"] = proof_module().judge(args.program, finding)
    _write_json(os.path.join(out_dir, "probe.json"), record)
    return record, 0


def _file_sha256(path):
    """The hash of the capture as it was written, not of the screen it shows.

    A size cannot tell a copy that turns up after the artifact expired from a
    different picture of the same length; a hash can, which is why the entry carries
    one. It covers the bytes on disk when the capture finished.
    """
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def capture_screen(device, out_dir, label, at, budget=None, artifact=None):
    """One screen, taken and recorded - or recorded as not taken.

    `device.screenshot` answers whether it wrote bytes, and that answer is the
    only thing that decides whether the record names a capture at all. A capture
    that failed, wrote nothing, or raised is an entry with `captured: false` and
    the reason: a record with no screenshot entry would be a record nobody can tell
    from one where the screen was not asked for.

    The entry points at the picture rather than carrying it. `artifact` is the name
    the run's evidence is uploaded under, and `artifact_path` is the capture's own
    path inside it; the run URL is already in the record's `source.run`, so the two
    together find the image without repeating a URL in every capture. No runner
    path is recorded: a path on a machine that has been torn down reads as something
    a reader could open, and it is not.

    `budget` is one run's allowance in bytes, a one-item list so every capture in
    the run shares it. A capture taken after the allowance is spent is recorded as
    not taken, with the budget named, and no file is written - so the cap can never
    leave a record pointing at a screen that was not kept.
    """
    if budget is not None and budget[0] >= SCREEN_BUDGET_BYTES:
        return {"at": at, "captured": False,
                "reason": "the run's screen budget of %d bytes is spent" % SCREEN_BUDGET_BYTES}
    directory = os.path.join(out_dir, "evidence", "screens")
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "%s-%s.png" % (_safe(label), at))
    try:
        captured = bool(device.screenshot(path))
    except Exception as exc:  # a wedged adb is a fact about the capture, not the run
        return {"at": at, "captured": False,
                "reason": "the capture raised %s: %s" % (type(exc).__name__, exc)}
    if not captured or not os.path.isfile(path) or os.path.getsize(path) == 0:
        return {"at": at, "captured": False, "reason": "screencap wrote no bytes"}
    size = os.path.getsize(path)
    if budget is not None:
        budget[0] += size
    return {"at": at, "captured": True, "artifact": artifact,
            "artifact_path": os.path.relpath(path, out_dir), "bytes": size,
            "sha256": _file_sha256(path)}


def screens_block(artifact, expires=None):
    """What a reader needs to find the captures, and what happens when they are gone.

    Written into the record rather than only into a report, because the pointer is
    part of the evidence: an artifact is deleted after the retention period GitHub
    sets for the repository, and a record that does not say so would leave a reader
    concluding the picture is missing when it was simply never kept here.
    """
    return {
        "artifact": artifact,
        "where": ("the captures are in the run artifact named here, under the "
                  "artifact_path each capture records; the run is named in source.run"),
        "expiry": ("GitHub deletes a run's artifacts after the retention period the "
                   "repository sets, so this pointer will one day point at nothing"),
        "expires_on": expires or "unknown: the repository's artifact retention was not read",
        "stands_without_it": ("when the artifact is gone the capture entries still state "
                              "which screens were taken, at which point and how large they "
                              "were, and no verdict in the pack rests on the image"),
        "in_repository": False,
    }


def probe_once(device, args, component, intent, marker, network, out_dir=None,
               label=None, screenshots=False, screen_budget=None, screen_artifact=None):
    """One intent, sent and observed, with everything the device will say about it.

    The record is the shape the probe has always written, so the declared links
    and the caller's intent are read the same way by whoever reads either. Two
    additions ride along for both: the log filtered to the target's own processes,
    and the outbound attempts read from it. The whole-device log stays beside them
    - a line another process wrote can still be about the app - but it was the only
    log there was, and it mostly was not the app's.

    With `screenshots`, the screen is captured twice: immediately after the send,
    and again after the two-second settle. Both entries live in this record, beside
    the result this send returned, so which screen belongs to which value is the
    record's own structure rather than a second document somebody has to join. The
    caller's own intent is not captured: its record keeps the shape the pack reads.
    """
    device.clear_logs()
    before = device.observe(args.target)
    response = send_intent(device, args.harness_package, intent, args.target)
    screens = []
    if screenshots:
        screens.append(capture_screen(device, out_dir, label, "01-after-send",
                                      screen_budget, screen_artifact))
    logtext = device.logcat()
    pids = [pid for pid in device.pidof(args.target).split() if pid]
    dump = flatten_views(shell_views(device, marker)) if marker else ""
    files = device.shell_text(
        "grep -rl -F %s /sdcard/Android/data/%s /sdcard/Android/media/%s 2>/dev/null | head -20"
        % (shlex.quote(marker), args.target, args.target), timeout=90) if marker else ""
    hits = find_marker(marker, response, logtext, dump,
                       [line for line in files.splitlines() if line.strip()]) if marker else []
    after = device.observe(args.target)
    # A second look two seconds later. The router starts another activity rather
    # than answering, so the foreground right after the send can be the router
    # itself while the screen it chose is still coming up; without this, "the app
    # stayed on the router" and "the router had not finished routing yet" would be
    # the same record.
    time.sleep(2)
    after_late = device.observe(args.target)
    if screenshots:
        screens.append(capture_screen(device, out_dir, label, "02-after-2s",
                                      screen_budget, screen_artifact))
    outcome, detail = classify(response)
    crashed = bool(after.get("crash_lines")) or (before["alive"] and not after["alive"])
    record = {
        "component": component["name"],
        "kind": component["kind"],
        "exported": component["exported"],
        "intent": intent,
        "outcome": "crash" if crashed else outcome,
        "detail": detail,
        "response": response,
        "foreground_after": after.get("foreground"),
        "foreground_after_2s": after_late.get("foreground"),
        "target_alive_before": before["alive"],
        "target_alive_after": after["alive"],
        "crash_lines": after.get("crash_lines")[:5],
        "marker": marker,
        "marker_hits": hits,
        "clean_negative": bool(marker and not hits),
        "network_mode": network["mode"],
        "network": network,
        "session": "no_session",
        "target_pids": pids,
        "logcat": logtext.splitlines()[:400],
        "logcat_target": target_lines(logtext, pids)[:400],
        "outbound_attempts": target_attempts(logtext, pids),
        "outbound_attempts_scope": ("the target's own processes" if pids else
                                    "no target process was running, so nothing is attributed to it"),
    }
    if screenshots:
        record["screenshots"] = screens
    return record


def _cell(value, limit=300):
    """One table cell: no pipes, no newlines, and a bound on length."""
    text = str(value if value is not None else "")
    text = text.replace("|", "\\|").replace("\n", " ")
    return text[:limit]


def render_probe(report):
    """The probe as a reader reads it: one component, its declared links, the log.

    Rendered separately from the survey because the two answer different
    questions and a probe rendered as a survey printed `package None` over an
    empty component table: the shape of the record is the probe's, and the page a
    person reads should say what the probe found.
    """
    lines = ["### Probe: `%s` (%s)" % (report.get("component"), report.get("kind")), ""]
    if report.get("refusal"):
        lines.append("**Refused: `%s`** - %s" % (
            report["refusal"]["class"], report["refusal"].get("detail", "")))
        return "\n".join(lines)
    network = report.get("network") or {}
    intent = report.get("intent") or {}
    response = report.get("response") or {}
    lines.append("| fact | value |")
    lines.append("| --- | --- |")
    lines.append("| exported | %s |" % ("yes" if report.get("exported") else "no"))
    lines.append("| intent | action `%s`, data `%s` |" % (
        _cell(intent.get("action")), _cell(intent.get("data"))))
    lines.append("| outcome | `%s`%s |" % (
        _cell(report.get("outcome")),
        (" - " + _cell(report.get("detail"))) if report.get("detail") else ""))
    lines.append("| what came back | `%s` |" % _cell(
        json.dumps(response.get("data_back"), default=str), 240))
    lines.append("| foreground after | `%s` |" % _cell(report.get("foreground_after")))
    lines.append("| target pids | %s |" % (", ".join(report.get("target_pids") or []) or "none"))
    lines.append("| network | mode `%s`, egress blocked: %s |" % (
        network.get("mode"), "yes" if network.get("verified") else "NO"))
    lines.append("")

    declared = report.get("declared")
    if declared is not None:
        lines.append("### Declared links: %s of %s sent (cap %s)" % (
            len([r for r in declared.get("records") or []
                 if r.get("outcome") != NOT_ATTEMPTED]),
            declared.get("total"), declared.get("cap")))
        lines.append("")
        lines.append("Read from `%s` (sha256 `%s`) for `%s`. A link the device would not "
                     "let an unprivileged app send is a row here with its reason, not a "
                     "missing row." % (
                         _cell((declared.get("apk") or {}).get("path"), 120),
                         _cell((declared.get("apk") or {}).get("sha256"), 70),
                         _cell(", ".join(declared.get("component") or []), 200)))
        lines.append("")
        lines.append("| # | action | data | outcome | what came back | foreground after | screen |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for index, record in enumerate(declared.get("records") or []):
            link = record.get("declared") or {}
            back = (record.get("response") or {}).get("data_back")
            screens = record.get("screenshots") or []
            taken = [shot for shot in screens if shot.get("captured")]
            if taken:
                screen = ", ".join("`%s:%s`" % (_cell(shot.get("artifact"), 40),
                                                _cell(shot.get("artifact_path"), 80))
                                   for shot in taken)
            elif screens:
                screen = "not captured: %s" % _cell(screens[0].get("reason"), 80)
            else:
                screen = "not captured"
            lines.append("| %d | `%s` | `%s` | `%s` | `%s` | `%s` | %s |" % (
                index, _cell(link.get("action")), _cell(link.get("data")),
                _cell(record.get("outcome")), _cell(json.dumps(back, default=str), 160),
                _cell(record.get("foreground_after"), 160), screen))
        if any(record.get("screenshots") for record in declared.get("records") or []):
            lines.append("")
            lines.append("Each screen is captured inside the record that carries the answer "
                         "beside it, so a value and the screen that produced it are one "
                         "record and not two documents to join.")
        beyond = declared.get("beyond_cap") or []
        if beyond:
            lines.append("")
            lines.append("Past the cap of %s, not sent: %s" % (
                declared.get("cap"),
                ", ".join("`%s`" % _cell(link.get("data") or link.get("action"), 80)
                          for link in beyond)))
        lines.append("")

    hits = report.get("marker_hits") or []
    lines.append("### Marker `%s`" % report.get("marker"))
    lines.append("")
    if hits:
        for hit in hits[:10]:
            lines.append("- %s: `%s`" % (hit.get("where"), _cell(hit.get("evidence"), 200)))
    else:
        lines.append("clean negative: the marker was not found outside the component that "
                     "received it")
    attempts = report.get("outbound_attempts") or []
    lines.append("")
    lines.append("### Outbound attempts by the target while offline (%d)" % len(attempts))
    lines.append("")
    lines.append("Scope: %s." % (report.get("outbound_attempts_scope") or "not recorded"))
    lines.append("")
    lines.append("```")
    lines.extend(attempts[:15] if attempts else ["(none captured)"])
    lines.append("```")
    filesystem = report.get("filesystem")
    if filesystem:
        lines.append("")
        lines.append("### Files under the app's external directories (%s -> %s, delta %s)" % (
            filesystem.get("before_count"), filesystem.get("after_count"),
            filesystem.get("delta")))
        lines.append("")
        touched = filesystem.get("touched") or []
        lines.append("```")
        lines.extend(touched[:15] if touched else ["(no file was written during the run)"])
        lines.append("```")
        lines.append("")
        lines.append("Method: %s. Private directory: %s." % (
            filesystem.get("method"), filesystem.get("private_dir")))
    if report.get("proof"):
        lines.append("")
        lines.append(proof_module().render(report["proof"]))
    return "\n".join(lines)


def render_markdown(report):
    if report.get("op") == "observer_probe":
        lines = ["### Observer probe: does the shell see an extra-only marker?", ""]
        lines.append("| fact | value |")
        lines.append("| --- | --- |")
        lines.append("| component | `%s` |" % report.get("component"))
        lines.append("| marker | `%s` |" % report.get("marker"))
        lines.append("| marker carried in | an extra only (no data URI, no action) |")
        lines.append("| extras visible to the shell | %s |" % report.get("extras_visible_in_shell"))
        lines.append("| verbose tags, then reverted | %s |" % ", ".join(report.get("verbose") or []))
        lines.append("")
        lines.append(str(report.get("note")))
        hits = report.get("hits") or []
        if hits:
            lines.append("")
            lines.append("```")
            for hit in hits[:10]:
                lines.append("%s: %s" % (hit.get("where"), hit.get("evidence")))
            lines.append("```")
        return "\n".join(lines)
    if report.get("component") and "intent" in report:
        return render_probe(report)
    lines = []
    lines.append("### Exported surface survey: `%s`" % report.get("target"))
    lines.append("")
    if report.get("refusal"):
        lines.append("**Refused: `%s`** - %s" % (
            report["refusal"]["class"], report["refusal"].get("detail", "")))
        return "\n".join(lines)
    network = report.get("network") or {}
    lines.append("| fact | value |")
    lines.append("| --- | --- |")
    lines.append("| package | `%s` %s (versionCode %s) |" % (
        report.get("target"), (report.get("package") or {}).get("versionName", "?"),
        (report.get("package") or {}).get("versionCode", "?")))
    lines.append("| device | api %s / %s, %s, ro.kernel.qemu=%s |" % (
        (report.get("device") or {}).get("api"), (report.get("device") or {}).get("release"),
        (report.get("device") or {}).get("abi"), (report.get("device") or {}).get("qemu")))
    lines.append("| network | mode `%s`, egress blocked: %s |" % (
        network.get("mode"), "yes" if network.get("verified") else "NO"))
    lines.append("| exported components | %s of %s declared |" % (
        report.get("exported_components"), report.get("declared_components")))
    lines.append("| surveyed | %s |" % report.get("surveyed"))
    summary = report.get("summary") or {}
    lines.append("| reachable | %s |" % summary.get("reachable"))
    lines.append("| refused | %s |" % summary.get("refused"))
    if report.get("stopped_on_crash"):
        lines.append("| **stopped on crash** | `%s` (the crash-only class is closed here) |"
                     % report["stopped_on_crash"])
    lines.append("")
    lines.append(render_table(report.get("records") or []))
    lines.append("")
    lines.append("### Ranked candidates")
    lines.append("")
    lines.append("A candidate is reachability, not a finding: until a boundary is recorded "
                 "and a human chain is written down beside it, the proof stage refuses it "
                 "as `access_without_boundary` or `human_decision_missing` "
                 "(engine/mobile_proof.py).")
    lines.append("")
    ranked = report.get("ranked") or []
    lines.append(render_ranked(ranked) if ranked else "(nothing to rank)")
    records = report.get("records") or []
    marked = [r for r in records if r.get("marker")]
    flowed = [r for r in marked if r.get("marker_hits")]
    lines.append("")
    lines.append("### Marker evidence")
    lines.append("")
    lines.append("markers sent: %s, came back out: %s, clean negatives: %s"
                 % (len(marked), len(flowed), len(marked) - len(flowed)))
    lines.append("")
    for record in flowed:
        lines.append("- `%s` (%s) marker `%s`" % (
            record.get("component"), record.get("kind"), record.get("marker")))
        for hit in record.get("marker_hits")[:4]:
            lines.append("  - %s: `%s`" % (hit.get("where"), str(hit.get("evidence"))[:200]))
    if not flowed:
        lines.append("(no marker was found outside the component that received it)")
    attempts = report.get("outbound_attempts") or []
    lines.append("")
    lines.append("### Outbound attempts by the target while offline (%d)" % len(attempts))
    lines.append("")
    lines.append("```")
    lines.extend(attempts[:15] if attempts else ["(none captured)"])
    lines.append("```")
    if report.get("proof"):
        lines.append("")
        lines.append(proof_module().render(report["proof"]))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--adb", default=os.environ.get("ADB", "adb"))
    parser.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL"))
    parser.add_argument("--target", required=True)
    parser.add_argument("--apk", default=None, help="target APK to install first")
    parser.add_argument("--harness-apk", default=None)
    parser.add_argument("--harness-package", default="com.pct.intentharness")
    parser.add_argument("--out", required=True)
    parser.add_argument("--mode", default="offline", choices=("offline", "loopback"))
    parser.add_argument("--max-components", type=int, default=120)
    parser.add_argument("--kinds", default=",".join(KIND_ORDER),
                        help="component kinds to survey, comma separated (default: all)")
    parser.add_argument("--no-marker", dest="marker", action="store_false",
                        help="send no marker value (default: every intent carries one)")
    parser.set_defaults(marker=True)
    parser.add_argument("--observer-probe", action="store_true",
                        help="ask whether the shell sees a marker that lives only in an extra")
    parser.add_argument("--probe", default=None,
                        help="component name (or its unique suffix) to send one intent to")
    parser.add_argument("--probe-action", default=None)
    parser.add_argument("--probe-data", default=None)
    parser.add_argument("--probe-extras", default=None, help='k=v,k2=v2')
    parser.add_argument("--marker-in-extras", default=None,
                        help="comma separated extra keys whose value becomes the marker")
    parser.add_argument("--declared", action="store_true",
                        help="also send every intent and deep link the manifest declares for "
                             "the probed component (needs --apk)")
    parser.add_argument("--declared-max", type=int, default=MAX_DECLARED,
                        help="the most declared links to send for one component (default %d)"
                             % MAX_DECLARED)
    parser.add_argument("--screens-artifact", default=None,
                        help="the name this run's evidence is uploaded under; a capture "
                             "points at it instead of carrying the picture")
    parser.add_argument("--screens-expiry", default=None,
                        help="the date the artifact expires, computed by whoever read the "
                             "repository's retention; omitted means it was not read and the "
                             "record says so")
    parser.add_argument("--program", default=None,
                        help="program handle: attach its policy, quoted, and judge a "
                             "probe's finding against the proof stage's four bounds")
    parser.add_argument("--finding", default=None,
                        help="path to the finding record to judge (probe mode with --program)")
    args = parser.parse_args(argv)

    device = Device(adb=args.adb, serial=args.serial)
    try:
        if args.observer_probe:
            report, code = observer_probe(device, args, args.out)
        elif args.probe:
            report, code = probe_device(device, args, args.out)
        else:
            report, code = survey_device(device, args, args.out)
    except (HarnessError, subprocess.TimeoutExpired) as exc:
        report = {"target": args.target, "refusal": {"class": "harness_error", "detail": str(exc)}}
        code = 2
        # A refusal with no log is a refusal nobody can diagnose. The device's log
        # is kept beside the report even when there is no survey to go with it.
        try:
            os.makedirs(os.path.join(args.out, "evidence"), exist_ok=True)
            with open(os.path.join(args.out, "evidence", "logcat-failure.txt"), "w",
                      encoding="utf-8") as handle:
                handle.write(device.logcat() or "")
        except Exception:
            pass

    _write_json(os.path.join(args.out, "survey.json"), report)
    markdown = render_markdown(report)
    with open(os.path.join(args.out, "survey.md"), "w", encoding="utf-8") as handle:
        handle.write(markdown + "\n")
    print(markdown)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write("\n" + markdown + "\n")
    if report.get("refusal"):
        print("REFUSED: %s - %s" % (report["refusal"]["class"], report["refusal"].get("detail")))
    return code


if __name__ == "__main__":
    sys.exit(main())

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
import shutil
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
            "enabled": item.get("enabled") is not False,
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
        # Epoch timestamps, so a line can be placed inside the window the send
        # defines without guessing a year or a timezone from "MM-DD HH:MM:SS.mmm";
        # and named buffers, because `logcat -d` alone does not say which buffers it
        # read and a record that cannot say where it looked cannot be checked.
        rc, out = self.shell(
            "logcat -d %s -v epoch" % " ".join("-b %s" % name for name in LOG_BUFFERS),
            timeout=timeout)
        return out

    def now(self, timeout=30):
        """The device's own clock, as epoch seconds, or None when it will not say.

        Sub-second first, because the window is tightest that way; whole seconds when
        the device's `date` will not do fractions, which some toybox builds will not.
        A whole-second bound is still a bound, and the window records which it got.
        """
        for command in ("date +%s.%N", "date +%s"):
            text = self.shell_text(command, timeout=timeout)
            try:
                return float(text)
            except (TypeError, ValueError):
                continue
        return None

    def clear_logs(self):
        # The same buffers that will be read, so the window starts empty in each.
        self.shell("%s; logcat -b crash -c"
                   % "; ".join("logcat -b %s -c" % name for name in LOG_BUFFERS))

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


def run_harness(device, harness_package, extras, result_file, timeout_s=40,
                capture=None):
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
    # The activity record can be finished and dropped within a second of the launch,
    # so the system's own account of who started it is read here - the moment `am
    # start` returns - rather than after the result file has been polled for.
    if capture is not None:
        capture.update(calling_from_dumpsys(
            device, extras.get("component") or "",
            expect_uid=package_uid(device, harness_package),
            taken_at=device.now()))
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


def send_intent(device, harness_package, intent, target, capture=None):
    extras = {"op": "send", "target": target, "kind": intent["kind"],
              "component": intent["component"]}
    if intent.get("action"):
        extras["action"] = intent["action"]
    if intent.get("data"):
        extras["data"] = intent["data"]
    if intent.get("extras"):
        extras["extras"] = ",".join("%s=%s" % (k, v) for k, v in intent["extras"].items())
    try:
        return run_harness(device, harness_package, extras, "result.json",
                           capture=capture)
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


def package_uid(device, package):
    """The UID the platform gave this package, or None when it would not say.

    `pm list packages -U` is the platform's own answer and needs no root. None is a
    fact too: a caller whose UID nobody read is not a caller whose identity was
    observed, and the record leaves the field out rather than filling it in.
    """
    rc, out = device.shell("pm list packages -U %s" % shlex.quote(package))
    for line in out.splitlines():
        if package in line and "uid:" in line:
            return line.split("uid:", 1)[1].strip()
    return None


def resolve_apksigner(named=None):
    """The apksigner this run will use, as a path, and why when there is none.

    An explicit path is a fact the record can carry; an exported PATH is an
    assumption about the environment that happens to hold in the shell that set it.
    The harness build script puts build-tools on its own PATH and reads its
    certificates there, and a caller that relies on that instead of passing the path
    finds no apksigner at all - which is how a run records a null certificate while
    the tool was present on the runner the whole time.
    """
    if named:
        if os.path.isfile(named) and os.access(named, os.X_OK):
            return named, None
        return None, "the apksigner named does not exist or is not executable: %s" % named
    found = shutil.which("apksigner")
    if found:
        return found, None
    return None, ("no apksigner: none was named and none is on PATH, so the two "
                  "certificates were not read")


def certificate_fingerprint(apk, apksigner=None):
    """The signing certificate's SHA-256, read by apksigner, and why when it is not.

    The evidence for "a different application" is the certificate, not the script
    that generated a key: two packages signed by different certificates are two
    applications, whatever built them.
    """
    tool, why = resolve_apksigner(apksigner)
    if not tool:
        return None, why
    try:
        proc = subprocess.run([tool, "verify", "--print-certs", apk],
                              capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "%s could not be run: %s" % (tool, exc)
    for line in proc.stdout.splitlines():
        if "SHA-256 digest" in line:
            # apksigner prints "Signer #1: certificate SHA-256 digest: <hex>", so the
            # last colon is the one that ends the label. Splitting on the first kept
            # "certificate SHA-256 digest: <hex>" as the value, which is not a digest a
            # reader can compare against a pin without knowing this parser's habits.
            return line.rsplit(":", 1)[1].strip(), None
    return None, "apksigner printed no certificate digest (rc=%s)" % proc.returncode


# The buffers the probe reads and clears, named in the record beside the window.
LOG_BUFFERS = ("main", "system")


def _epoch_of(line):
    """The epoch timestamp a `logcat -v epoch` line starts with, or None."""
    head = line.split(None, 1)[0] if line.strip() else ""
    try:
        return float(head)
    except (TypeError, ValueError):
        return None


def log_window(logtext, started, ended, slack=1.0):
    """The log lines the send itself bounds, and the bounds that were searched.

    A counted slice is blind: it cannot say whether the line it was looking for fell
    outside it. This window is defined by the device's clock around the send, so the
    record can say exactly where it looked - which line of the buffer, which range of
    time - and carry a hash of what it found there. An empty window is then a finding
    with a location rather than a silence.
    """
    lines = (logtext or "").splitlines()
    picked = []
    first_index = last_index = None
    for index, line in enumerate(lines):
        moment = _epoch_of(line)
        if moment is None:
            continue
        if started is not None and ended is not None:
            if not (started - slack <= moment <= ended + slack):
                continue
        picked.append(line)
        if first_index is None:
            first_index = index
        last_index = index
    window = {
        "source": "logcat -d -v epoch",
        "buffers": list(LOG_BUFFERS),
        "started_at": started,
        "ended_at": ended,
        "slack_seconds": slack,
        "buffer_lines": len(lines),
        "first_line_index": first_index,
        "last_line_index": last_index,
        "lines": len(picked),
        "sha256": hashlib.sha256("\n".join(picked).encode("utf-8")).hexdigest()
                  if picked else None,
    }
    return picked, window


def activity_start(window_lines, component, window):
    """Android's own line about who started the activity, inside the searched window.

    ActivityTaskManager logs "START u0 {...} from uid N" and system_server writes it,
    not the caller. The result carries the line when it is there, and when it is not
    the record carries the window it searched instead of an empty list.
    """
    # The record names the component in full ("pkg.Class"), the log in the platform's
    # form ("pkg/.Class"); the class is what both carry.
    short = component.rsplit(".", 1)[-1] if component else ""
    found = [line.strip() for line in window_lines
             if "START u0" in line
             and ((component and component in line) or (short and short in line))]
    return {
        "found": bool(found),
        "lines": found,
        "searched_for": ("ActivityTaskManager START naming %s" % component),
        "window": window,
    }


def package_for_uid(device, uid):
    """The package PackageManager gives this UID, or None when it gives none.

    `pm list packages -U` prints every package with its UID, so the mapping from a
    number the system reported to the application it belongs to comes from the system
    too. Nothing here reads the caller's own claim about itself.
    """
    if not uid:
        return None
    rc, out = device.shell("pm list packages -U")
    for line in (out or "").splitlines():
        if "uid:%s" % uid in line:
            name = line.split("package:", 1)[-1].split()[0]
            return name
    return None


def process_name(device, pid):
    """What the system says this pid is, by name, or None when it will not say.

    A log line's tag is a string any process can write. What makes a line the
    platform's own is the process that wrote it, so the pid the line carries is
    resolved against `ps` rather than trusted from the tag.
    """
    if not pid:
        return None
    for command in ("ps -A -o PID,NAME", "ps -A"):
        rc, out = device.shell(command)
        for line in (out or "").splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0].strip() == str(pid):
                return fields[-1].strip()
    return None


def caller_chain_from_logcat(device, component, window_lines, window):
    """One chain for the caller's identity, out of Android's own two answers.

    ActivityTaskManager's START line names the calling uid, and PackageManager maps
    that uid to a package. Both are the system's statements, so the chain is complete
    without the caller saying anything about itself - and when either half is missing
    the chain says which, rather than leaving a null that reads like a fact.
    """
    start = activity_start(window_lines, component, window)
    chain = {"present": False, "line": None, "uid": None, "package": None,
             "resolved_by": "pm list packages -U", "searched_for": start["searched_for"],
             "window": window, "unobserved": None}
    if not start["found"]:
        chain["unobserved"] = ("no ActivityTaskManager START line naming %s in the "
                               "window the send bounds" % component)
        return chain
    line = start["lines"][0]
    chain["line"] = line
    match = re.search(r"from uid (\d+)", line)
    if not match:
        chain["unobserved"] = "the START line names no calling uid"
        return chain
    chain["uid"] = match.group(1)
    chain["package"] = package_for_uid(device, chain["uid"])
    # Who wrote the line: the epoch format is "ts pid tid level tag: body", so the
    # second and third fields are the writer's process and thread.
    fields = line.split()
    chain["writer_pid"] = fields[1] if len(fields) > 1 else None
    chain["writer_tid"] = fields[2] if len(fields) > 2 else None
    chain["writer_process"] = process_name(device, chain["writer_pid"])
    chain["writer_is_system"] = chain["writer_process"] == "system_server"
    if not chain["package"]:
        chain["unobserved"] = ("PackageManager does not map uid %s to a package"
                               % chain["uid"])
        return chain
    if not chain["writer_is_system"]:
        chain["unobserved"] = ("the START line was written by %s (pid %s), not by "
                               "system_server, so the line is a claim by its writer and "
                               "not the platform's statement"
                               % (chain["writer_process"] or "an unresolved process",
                                  chain["writer_pid"]))
        return chain
    chain["present"] = True
    return chain


def capture_delta(sent_at, taken_at):
    """How far the dumpsys capture sat from the send, in seconds.

    `taken_at` alone does not say whether the record was read a moment after the
    intent or long after it, and the activity record can be dropped in between. The
    number that answers it is the difference, so it is recorded as its own field.
    """
    if sent_at is None or taken_at is None:
        return None
    return round(taken_at - sent_at, 3)


# The commands that can carry the activity record, tried in this order: the recent
# list is cheap and keeps finished activities, the stack shows what is current, and the
# full dump is the last resort. Each attempt is recorded, so a reader sees where it was
# looked for and what each place said.
DUMPSYS_COMMANDS = ("dumpsys activity recents",
                    "dumpsys activity activities",
                    "dumpsys activity")


def calling_from_dumpsys(device, component, expect_uid, taken_at=None, timeout=90,
                         commands=DUMPSYS_COMMANDS):
    """ActivityManager's record of who started this activity, if it has one.

    A record is this send's record only when it names the component *and* the caller is
    the uid the send came from. `dumpsys activity recents` carries an entry for the app
    being launched, and reading that as the receipt of the intent is how a chain comes
    back `found` naming the launcher. A record whose calling uid is a different one is a
    contradiction: it is recorded with both sides named, the search continues, and it is
    never accepted as the answer.

    The parsed values are bare (`u0a152`), the line they came from is kept verbatim in
    `raw`, and `authoritative` says which of the two a reader should compare against.
    """
    block = {"component": component, "expect_uid": expect_uid,
             "source": None, "taken_at": taken_at, "raw": [], "uid": None,
             "package": None, "mCallingUid": None, "mCallingPackage": None,
             "authoritative": "uid and package (parsed); raw holds the line verbatim",
             "present": False, "unobserved": None, "attempts": [],
             "contradictions": []}
    if not expect_uid:
        for command in commands:
            rc, out = device.shell(command, timeout=timeout)
            block["attempts"].append({
                "command": command, "found": False,
                "unobserved": ("no uid was expected for this send, so a record naming any "
                               "caller could not be told from this one")})
        block["refusal"] = {
            "class": "no_expected_uid",
            "detail": ("the uid this send came from was not read, so no dumpsys record can "
                       "be accepted as its record")}
        block["unobserved"] = describe_dumpsys_absence(block, component, None)
        return block
    short = component.rsplit(".", 1)[-1] if component else ""
    for command in commands:
        rc, out = device.shell(command, timeout=timeout)
        attempt = {"command": command, "found": False, "unobserved": None}
        block["attempts"].append(attempt)
        lines = (out or "").splitlines()
        for index, line in enumerate(lines):
            if not ((component and component in line) or (short and short in line)):
                continue
            found_uid = found_package = None
            raw = [line.strip()]
            for near in lines[index:index + 40]:
                uid_match = re.search(r"mCallingUid=(\S+)", near)
                package_match = re.search(r"mCallingPackage=(\S+)", near)
                if uid_match and found_uid is None:
                    found_uid = uid_match.group(1)
                    raw.append(near.strip())
                if package_match and found_package is None:
                    found_package = package_match.group(1)
                    if near.strip() not in raw:
                        raw.append(near.strip())
            if not (found_uid and found_package):
                attempt["unobserved"] = ("%s names %s but carries %s"
                                         % (command, component,
                                            "no mCallingUid" if not found_uid
                                            else "no mCallingPackage"))
                continue
            if expect_uid and found_uid != str(expect_uid):
                # Not this send: the record names a different caller. Recorded, not used.
                block["contradictions"].append({
                    "command": command, "uid": found_uid, "package": found_package,
                    "raw": raw,
                    "why": ("the record names %s as the caller, and this send came from "
                            "uid %s, so it is not the receipt of this intent"
                            % (found_uid, expect_uid)),
                })
                attempt["unobserved"] = ("names %s with calling uid %s, not %s"
                                         % (component, found_uid, expect_uid))
                continue
            attempt["found"] = True
            block.update({"source": command, "uid": found_uid, "package": found_package,
                          "mCallingUid": found_uid, "mCallingPackage": found_package,
                          "raw": raw, "present": True})
            return block
        if attempt["unobserved"] is None:
            # With no component named there is nothing to have looked for, and
            # "no line naming None" would name a component that does not exist.
            attempt["unobserved"] = (
                "no line naming %s in %s" % (component, command) if component
                else "no line naming the component in %s" % command)
    if block["uid"] is None:
        # Written only over a block that found nothing: a uid the system gave is a
        # fact, and a sentence about its absence would replace it with a nothing that
        # reads like one.
        block["unobserved"] = describe_dumpsys_absence(
            block, component, expect_uid,
            uid_source="the package manager" if expect_uid else None)
    return block


def describe_dumpsys_absence(block, component, uid, uid_source=None):
    """The sentence a reader meets when no dumpsys record carried this send's caller.

    Three things it has to get right. It names the uid the send came from - the one the
    logcat chain carries - because rendering `None` there tells a reader nothing about
    what was being looked for; it names which machine read that uid, because a number
    inside a sentence about dumpsys is otherwise read as a dumpsys reading; and it leads
    with the informative result, because a command that named the component but carried
    no calling uid says more than commands that never saw the component at all.

    It names the component only when the component is known. "no record naming None"
    names a component that does not exist, which is worse than saying none was named.

    A read that had no expected uid leads with that, because it is the reason no record
    could be accepted: the absence of the uid this send came from is a refusal, not a
    wildcard, and the sentence has to say so where a reader meets it.
    """
    attempts = (block or {}).get("attempts") or []
    informative = None
    supporting = []
    for attempt in attempts:
        text = attempt.get("unobserved")
        if not text:
            continue
        if ("carries no mCallingUid" in text or "carries no mCallingPackage" in text
                or "no uid was expected for this send" in text):
            if informative is None:
                informative = text
            else:
                supporting.append(text)
        else:
            supporting.append(text)
    subject = ("no record naming %s" % component if component
               else "no ActivityManager record of the caller")
    if uid and uid_source:
        who = "uid %s, from %s" % (uid, uid_source)
    elif uid:
        who = "uid %s" % uid
    else:
        who = "a uid no chain recorded"
    sentence = "%s carried the calling uid this send came from (%s)" % (subject, who)
    if informative:
        sentence += ": %s" % informative
    else:
        sentence += " in any command tried"
    if supporting:
        sentence += "; also " + "; ".join(supporting)
    return sentence


def chains_with_agreement(logcat_chain, dumpsys_chain, component=None, known_uid=None):
    """The two chains, plus what the system says when they name different callers.

    One chain complete and the other complete but naming someone else is not a chain
    that can carry a claim: it is a contradiction, and it is recorded as one so that no
    reader - and no rule - has to infer it from two fields sitting side by side.

    An absent dumpsys chain is re-rendered here, where the log line's uid is known, so
    the sentence carries the uid this send came from instead of the uid read before the
    launch - which is empty on a device where that read comes back empty. When the log
    line carries no uid, the one PackageManager gave before the launch stands in: a uid
    that was known is not unknown for want of a log line.
    """
    chains = {"logcat": logcat_chain, "dumpsys": dumpsys_chain, "disagree": None}
    left = (logcat_chain or {}).get("uid")
    right = (dumpsys_chain or {}).get("uid")
    if dumpsys_chain is not None and not dumpsys_chain.get("present"):
        uid = left or known_uid
        if left:
            source = "the logcat chain"
        elif known_uid:
            source = "the package manager"
        else:
            source = None
        dumpsys_chain["unobserved"] = describe_dumpsys_absence(
            dumpsys_chain, component, uid, uid_source=source)
    if left and right and str(left) != str(right):
        chains["disagree"] = {
            "logcat_uid": left, "dumpsys_uid": right,
            "logcat_package": (logcat_chain or {}).get("package"),
            "dumpsys_package": (dumpsys_chain or {}).get("package"),
            "why": ("the log line names uid %s and ActivityManager's record names uid %s, "
                    "so the two chains do not describe the same caller and neither "
                    "stands as the caller" % (left, right)),
        }
    return chains


def caller_block(device, args, response, chains=None):
    """Who sent the intent: the facts, and the fields nobody could read.

    The claim this serves is that an unrelated application reached the component, so
    the record has to show which application it was, that it is not the target, that
    it is not a shell or root, and that the two are signed differently. Every value
    here is read from the device or from the APK on disk. A value that could not be
    read is absent and named in `unobserved` with the reason - never defaulted,
    because a defaulted caller is the anonymous caller this exists to replace.
    """
    harness = getattr(args, "harness_package", None)
    target = args.target
    reported = (response or {}).get("harness") or {}
    self_reported_uid = reported.get("uid")
    self_reported_package = reported.get("package")
    # The platform's answer, always, and never a fallback. A UID the harness wrote
    # about itself is the harness's claim; only PackageManager's number is the
    # system's. Keeping both lets a disagreement be seen for what it is.
    harness_uid = package_uid(device, harness)
    target_uid = package_uid(device, target)
    block = {
        "harness_package": harness,
        "harness_uid": harness_uid,
        "harness_self_reported_uid": self_reported_uid,
        "harness_self_reported_package": self_reported_package,
        "target_package": target,
        "target_uid": target_uid,
    }
    if harness_uid and self_reported_uid:
        block["harness_uid_agrees"] = harness_uid == self_reported_uid
    if harness and self_reported_package:
        block["harness_package_agrees"] = harness == self_reported_package
    unobserved = []
    for field in ("harness_uid", "target_uid"):
        if block.get(field) is None:
            unobserved.append("%s: the device did not report it" % field)
    if self_reported_uid is None:
        unobserved.append("harness_self_reported_uid: the harness's result carried none")
    apksigner = getattr(args, "apksigner", None)
    block["apksigner"] = resolve_apksigner(apksigner)[0]
    harness_cert, harness_why = (None, "no harness APK was named")
    if getattr(args, "harness_apk", None):
        harness_cert, harness_why = certificate_fingerprint(args.harness_apk, apksigner)
    target_cert, target_why = (None, "no target APK was named")
    if getattr(args, "apk", None):
        target_cert, target_why = certificate_fingerprint(args.apk, apksigner)
    block["harness_certificate_sha256"] = harness_cert
    block["target_certificate_sha256"] = target_cert
    for field, why in (("harness_certificate_sha256", harness_why),
                       ("target_certificate_sha256", target_why)):
        if block.get(field) is None:
            unobserved.append("%s: %s" % (field, why))
    if harness_uid and target_uid:
        block["uids_differ"] = harness_uid != target_uid
    if harness_cert and target_cert:
        block["certificates_differ"] = harness_cert != target_cert
    if harness_uid:
        block["harness_uid_is_application"] = harness_uid not in ("0", "1000", "2000")
    # A gap one level down is a gap here too: an empty list above a populated one
    # reads as "no gaps", which is the failure this whole record exists to prevent.
    for name in ("logcat", "dumpsys"):
        chain = (chains or {}).get(name) or {}
        if chain.get("unobserved"):
            unobserved.append("probe.caller_chains.%s: %s" % (name, chain["unobserved"]))
    disagreement = (chains or {}).get("disagree")
    if disagreement:
        unobserved.append("probe.caller_chains.disagree: %s" % disagreement["why"])
    block["unobserved"] = unobserved
    return block


def calling_at_send_end(device, component, expect_uid, answered_at, sent_at=None,
                        captured=None):
    """ActivityManager's record, read with the uid PackageManager gives the harness.

    The fallback is not a second, weaker read. The send-time read is given the
    harness's uid so that a record naming another caller is a contradiction; when that
    read comes back empty and the record is taken again here, the same uid is passed,
    because a uid that was known at launch is not unknown a moment later. Without it the
    launcher's record is accepted as this send's record - which is the dry run of
    25 Dec 2026, where the chain came back naming u0a152.
    """
    if captured and captured.get("source"):
        taken = captured.get("taken_at")
        same_send = (
            taken is not None and sent_at is not None
            and sent_at - 0.001 <= taken <= answered_at + 1.0
            and captured.get("component") == component
            and str(captured.get("uid")) == str(expect_uid))
        if same_send:
            return captured
    block = calling_from_dumpsys(device, component, expect_uid=expect_uid,
                                 taken_at=answered_at)
    block["taken_at"] = answered_at
    block["bound_to"] = {"sent_at": sent_at, "answered_at": answered_at}
    return block


def probe_device(device, args, out_dir):
    """One named component and one caller-specified intent, captured in full."""
    os.makedirs(out_dir, exist_ok=True)
    try:
        finding = load_finding(args.finding) if getattr(args, "program", None) else {}
    except FindingUnreadable as exc:
        return {"refusal": {"class": "finding_unreadable", "detail": str(exc)}}, 2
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

    device.clear_logs()
    before = device.observe(args.target)
    sent_at = device.now()
    captured = {}
    response = send_intent(device, args.harness_package, intent, args.target,
                           capture=captured)
    answered_at = device.now()
    # The dumpsys is taken inside the send, the moment `am start` returns; this is
    # only the fallback for a path that did not reach it.
    # One read of PackageManager's answer, used by both caller reads: the one inside the
    # send and the fallback, so the two cannot disagree about who the send came from.
    harness_uid = package_uid(device, args.harness_package)
    calling = calling_at_send_end(device, chosen["name"], harness_uid, answered_at,
                                  sent_at, captured)
    calling["capture_delta_seconds"] = capture_delta(sent_at, calling.get("taken_at"))
    logtext = device.logcat()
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
    outcome, detail = classify(response)
    crashed = bool(after.get("crash_lines")) or (before["alive"] and not after["alive"])
    # The log the record carries is the part the send bounds, not a counted slice.
    window_lines, window = log_window(logtext, sent_at, answered_at)
    logcat_chain = caller_chain_from_logcat(device, chosen["name"], window_lines, window)
    if len(window_lines) > 2000:
        window["capped_from_lines"] = len(window_lines)
        window_lines = window_lines[-2000:]
        window["lines_kept"] = len(window_lines)
    record = {
        # What this record is, stated rather than inferred.
        "record_type": "probe",
        # What this capture is: a dry run proves the capture can see, the counted run
        # is the evidence. The pack takes the counted run and leaves a dry run out.
        "kind": "dry_run" if getattr(args, "dry_run", False) else "evidence",
        "component": chosen["name"],
        "kind": chosen["kind"],
        "exported": chosen["exported"],
        "enabled": chosen.get("enabled"),
        "permission": chosen.get("permission"),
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
        "network_mode": mode,
        "network": {"mode": mode, "verified": cut_ok, "evidence": cut_evidence, "probes": probes},
        "session": "no_session",
        # Bounded by the send rather than by a count, so the record says where it
        # looked: the window's bounds, its place in the buffer, and a hash of what it
        # held. A counted slice could not tell "not in the log" from "not in the part
        # of the log I kept".
        "logcat": window_lines,
        "log_window": window,
        # Two chains to the same fact, each with its own presence or absence: the
        # system's log line plus PackageManager, and the system's activity record.
        # A reader can see one complete and the other not without reading prose.
        "caller_chains": chains_with_agreement(logcat_chain, calling,
                                               component=chosen["name"],
                                               known_uid=harness_uid),
    }
    # Who called, and on what: the two blocks a claim about another application
    # rests on. Read here rather than in the pack, because this is where the device
    # and the APKs are.
    record["caller"] = caller_block(device, args, record.get("response"),
                                    chains=record.get("caller_chains"))
    record["device"] = {
        "api": device.shell_text("getprop ro.build.version.sdk"),
        "release": device.shell_text("getprop ro.build.version.release"),
        "fingerprint": device.shell_text("getprop ro.build.fingerprint"),
    }
    if getattr(args, "program", None):
        record["proof"] = proof_module().judge(args.program, finding)
    _write_json(os.path.join(out_dir, "probe.json"), record)
    return record, 0


def is_probe_report(report):
    """Whether this record says it came from a probe run.

    The record states its own type. Inferring it from which keys are present put the probe
    whose caller could not be read - the one case this work exists for - back on the
    survey table.
    """
    return (report or {}).get("record_type") == "probe"


NOT_MEASURED_IN_PROBE = "not measured in probe mode"


def probe_table_rows(report):
    """The survey table's rows for a probe run, each value from where the probe wrote it.

    A probe does not measure a declared surface: it addresses one named component and
    records what came back. A cell it did not measure says so in words, because a None
    in a table is read as a fact about the app rather than as a value nobody read.
    """
    caller = report.get("caller") or {}
    component = report.get("component") or ""
    package = caller.get("target_package") or (
        component.split("/")[0] if "/" in component else None)
    device = report.get("device") or {}
    outcome = report.get("outcome")
    if outcome in ("started", "started_with_result", "bound", "bound_no_callback",
                   "sent", "queried"):
        reachable = "yes (outcome: %s)" % outcome
    elif outcome:
        reachable = "no (outcome: %s)" % outcome
    else:
        reachable = NOT_MEASURED_IN_PROBE
    exported = report.get("exported")
    if exported is True:
        exported_cell = ("the component the probe addressed is exported; declared "
                         "total %s" % NOT_MEASURED_IN_PROBE)
    elif exported is False:
        exported_cell = ("the component the probe addressed is not exported; declared "
                         "total %s" % NOT_MEASURED_IN_PROBE)
    else:
        exported_cell = NOT_MEASURED_IN_PROBE
    # What the record carries, and only what it does not carry is named as unmeasured.
    device_cell = "api %s / %s" % (device.get("api") or NOT_MEASURED_IN_PROBE,
                                   device.get("release") or NOT_MEASURED_IN_PROBE)
    if device.get("fingerprint"):
        device_cell += ", fingerprint `%s`" % device["fingerprint"]
    carried = []
    if device.get("abi"):
        carried.append("abi %s" % device["abi"])
    if device.get("qemu") not in (None, ""):
        carried.append("ro.kernel.qemu=%s" % device["qemu"])
    if carried:
        device_cell += ", " + ", ".join(carried)
    absent = [name for name, value in (("abi", device.get("abi")),
                                       ("ro.kernel.qemu", device.get("qemu")))
              if value in (None, "")]
    if absent:
        device_cell += " (%s %s)" % (" and ".join(absent), NOT_MEASURED_IN_PROBE)
    network = report.get("network") or {}
    if network.get("mode"):
        if "verified" in network:
            egress = "yes" if network.get("verified") else "NO"
        else:
            egress = NOT_MEASURED_IN_PROBE
        network_cell = "mode `%s`, egress blocked: %s" % (network["mode"], egress)
    else:
        network_cell = NOT_MEASURED_IN_PROBE
    return [
        ("component", "`%s`" % (component or "not named by the probe")),
        ("package", "`%s` (versionCode %s)"
         % (package or "not named by the probe", NOT_MEASURED_IN_PROBE)),
        ("device", device_cell),
        ("network", network_cell),
        ("exported components", exported_cell),
        # One component, when one was named. With no component the probe surveyed
        # nothing, and a constant 1 would claim a survey that did not happen.
        ("surveyed", "1 (the component the probe addressed)" if component
         else NOT_MEASURED_IN_PROBE),
        ("reachable", reachable),
        ("refused", NOT_MEASURED_IN_PROBE),
    ]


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
    probe = is_probe_report(report)
    lines = []
    if probe:
        # The probe record has no `target`: it names the component it addressed, and
        # that is the subject of this page. A page that says `None` here is describing
        # a survey that did not run.
        lines.append("### Exported surface survey (probe mode): `%s`"
                     % report.get("component"))
    else:
        lines.append("### Exported surface survey: `%s`" % report.get("target"))
    lines.append("")
    if report.get("refusal"):
        lines.append("**Refused: `%s`** - %s" % (
            report["refusal"]["class"], report["refusal"].get("detail", "")))
        return "\n".join(lines)
    network = report.get("network") or {}
    lines.append("| fact | value |")
    lines.append("| --- | --- |")
    if probe:
        for fact, value in probe_table_rows(report):
            lines.append("| %s | %s |" % (fact, value))
    else:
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
    if probe:
        # A probe sends one marker, if any, and records whether it came back. Counting
        # `records` here said "markers sent: 0" on a run that sent one.
        sent = 1 if report.get("marker") else 0
        hit_lines = report.get("marker_hits") or []
        came_back = ("yes (%d hit line%s)" % (len(hit_lines), "" if len(hit_lines) == 1 else "s")
                     if hit_lines else "no")
        lines.append("markers sent: %s, came back out: %s, clean negatives: %s"
                     % (sent, came_back, 0 if hit_lines else sent))
    else:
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
    # Named explicitly rather than found on PATH: the runner that builds the harness
    # exports build-tools in its own process, and a probe run from another script
    # inherits none of it. The path is written into the caller block, so a reader can
    # see which binary read the certificates.
    parser.add_argument("--dry-run", action="store_true",
                        help="prove the capture with this run; it is recorded as a dry "
                             "run and never enters the pack")
    parser.add_argument("--apksigner", default=None,
                        help="path to the SDK's apksigner; without it the certificates "
                             "are not read and the run cannot carry a caller claim")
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

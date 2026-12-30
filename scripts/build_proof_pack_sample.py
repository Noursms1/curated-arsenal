# -*- coding: utf-8 -*-
"""Build the proof pack for the synthetic case, from the run that produced it.

Three things come together here and none of them is a verdict:

* the **APK** the customer sent, read by the tools this repository already ships
  (`apk_surface`, `android_manifest_audit`, `apk_deeplink_map`), each run through
  `engine/runner.py` the way the app runs it and each carrying the verdict
  `engine/verdict.py` gives it;
* the **local run** (`cases/proof-pack-sample/local-run/observation.json`), written
  by the emulator job in `.github/workflows/proof-pack-sample.yml`, which sent one
  ordinary intent from a zero-permission harness and recorded what came back with
  the hash of the build it came back from;
* the **customer's files**, hashed at intake and checked against that record on
  every build, so a file that changed after it was received is caught here rather
  than quoted as if it were the file that was sent.

`engine/proof_pack.py` computes every verdict from the tags on those links. This
script maps recorded evidence onto links and claims, and writes no verdict.

Where the pipeline cannot produce a link, the link is `missing` and the pack says
so. It is never filled in by hand.

Usage:
    python3 scripts/build_proof_pack_sample.py             # write the pack
    python3 scripts/build_proof_pack_sample.py --check      # compare, write nothing
    python3 scripts/build_proof_pack_sample.py --intake     # record the supplied files
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import ai_assistance  # noqa: E402
from engine import container  # noqa: E402
from engine import findings as findings_model  # noqa: E402
from engine import program_rules  # noqa: E402
from engine import proof_pack  # noqa: E402
from engine import redact  # noqa: E402
from engine import registry as registry_model  # noqa: E402
from engine import net_guard, runner  # noqa: E402
from engine import verdict as run_verdict  # noqa: E402

CASE_DIR = os.path.join(ROOT, "cases", "proof-pack-sample")
INPUTS = os.path.join(CASE_DIR, "inputs")
EVIDENCE = os.path.join(INPUTS, "evidence")
LOCAL_RUN = os.path.join(CASE_DIR, "local-run", "observation.json")
OUT = os.path.join(CASE_DIR, "out")
SCRIPTS = os.path.join(ROOT, "data", "scripts")
DATA = os.path.join(ROOT, "data")

APK_NAME = "northwind-tickets-4.2.1.apk"
TOKEN = "NW-DEMO-TOKEN-0001"


def _perspective():
    """The argument layer the pack is written with.

    One loader call, and the same one on the write path and the check path: a pack that
    rendered with a perspective when it was written and without one when it was checked
    would fail a check for a reason that is not the pack.
    """
    from engine import perspective

    return perspective.load(perspective.DEFAULT_ID)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# The pipeline: one tool, one run, one verdict
# --------------------------------------------------------------------------

def _version_of(tool_id: str) -> str:
    return registry_model.Registry(DATA).version_of({"id": tool_id}) or "unknown"


def run_tool(tool_id: str, argv, target: str) -> dict:
    """Run one tool the way the app does, and keep what the run was worth."""
    script = os.path.join(SCRIPTS, tool_id + ".py")
    started = time.monotonic()
    result = runner.run_tool(script, argv, scope_hosts=[], scope_list_name=net_guard.TARGET_LIST)
    elapsed = time.monotonic() - started
    try:
        parsed = json.loads(result.get("stdout") or "")
    except ValueError:
        parsed = None
    now = _now()
    version = _version_of(tool_id)
    rows = findings_model.from_tool_output(
        {"id": tool_id, "version": version}, target, parsed, seen_at=now)
    rows = container.attach_pairs(
        rows, scan_id="pp-sample", tool_id=tool_id, tool_version=version, captured_at=now)
    payload = {
        "status": result.get("status"),
        "parsed": parsed,
        "findings": rows,
        "diagnostics": (parsed or {}).get("diagnostics") if isinstance(parsed, dict) else None,
        "requests_sent": (parsed or {}).get("requests_sent") if isinstance(parsed, dict) else None,
        "files_examined": (parsed or {}).get("files_examined") if isinstance(parsed, dict) else None,
        "bytes_examined": (parsed or {}).get("bytes_examined") if isinstance(parsed, dict) else None,
        "stdout_truncated": result.get("stdout_truncated"),
        "stderr_truncated": result.get("stderr_truncated"),
    }
    block = run_verdict.decide(payload, script_path=script, surface=target)
    return {
        "tool": tool_id,
        "version": version,
        "status": result.get("status"),
        "verdict": block["verdict"],
        "reason": block["reason"],
        "limits": block.get("limits"),
        "requests_sent": payload["requests_sent"],
        "files_examined": payload["files_examined"],
        "seconds": elapsed,
        "parsed": parsed,
        "findings": rows,
    }


def machine():
    """Where this process is measuring, recorded at measurement time.

    A number is not evidence until it says which machine produced it. `runner` is the
    workflow's own machine, which is the only one a record from a workflow run can be
    compared against; anything else is a workstation, named so a reader can see whose.

    The name comes from the environment or the kernel, never from a socket: a pack
    builder that has to reach the network to learn its own name cannot run in a sandbox,
    and does not need to.
    """
    # The class, not the hostname: what a reader can act on is whether a number came
    # from the run's own machine, and a hostname in the artefact is what made the
    # committed pack reproducible only on the machine that produced it.
    return "runner" if os.environ.get("GITHUB_ACTIONS") else "workstation"


def record_machine(observation):
    """Which machine the record the pack describes came from.

    A record whose `source.run` is a workflow run came from a runner. When that cannot
    be established the answer is `unknown`, and a phase measured anywhere else is then
    not printed - the safe direction, because an unknown origin matches nothing.
    """
    run = ((observation or {}).get("source") or {}).get("run") or ""
    return "runner" if "/actions/runs/" in run else "unknown"


def phases_for_record(phases, origin):
    """Keep a phase's seconds only when the record carries them, on its own machine.

    A timing this process measured describes this process, not the run, and a page that
    prints it puts a foreign number inside an evidence artefact - and makes the page
    differ depending on which machine rebuilt it, which is worse: a render that varies
    by builder is a transcript, not a render. So a phase prints its seconds only when
    the number came from the record and the record came from the same machine the phase
    is attributed to. Everything else keeps its measurement in the record as
    `measured_elsewhere_seconds`, says only that it was not measured on the record's
    machine, and stays out of the total.
    """
    for phase in phases:
        if phase.get("seconds") is None:
            continue
        if phase.get("from_record") and phase.get("machine") == origin:
            continue
        phase["measured_elsewhere_seconds"] = phase.pop("seconds")
        phase["why"] = "not measured on the record's machine"
        phase["seconds"] = None
    return phases


def _run_block(run: dict, caller_gaps=None) -> dict:
    block = {"verdict": run["verdict"], "reason": run["reason"]}
    if caller_gaps is not None:
        block["caller_gaps"] = caller_gaps
    return block


# --------------------------------------------------------------------------
# The customer's files: intake and redaction
# --------------------------------------------------------------------------

def supplied_files(case_dir: str = CASE_DIR) -> list:
    evidence = os.path.join(case_dir, "inputs", "evidence")
    names = []
    for name in sorted(os.listdir(evidence)):
        path = os.path.join(evidence, name)
        if os.path.isfile(path):
            names.append({"name": name, "path": path})
    names.append({"name": "policy.md", "path": os.path.join(case_dir, "inputs", "policy.md")})
    return names


def record_intake(case_dir: str = CASE_DIR) -> dict:
    """Hash every supplied file once, and keep the record beside them.

    The time is the customer's own `received_at` from their claims file, not the
    time this build happened to run: the record is of when the files arrived, and
    a rebuild does not change that.
    """
    stated = json.loads(_read(os.path.join(case_dir, "inputs", "claims.json")))
    record = proof_pack.intake_record(supplied_files(case_dir),
                                      received_at=stated.get("received_at") or _now())
    path = os.path.join(case_dir, "inputs", "intake.json")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, indent=1) + "\n")
    return record


def load_intake(case_dir: str = CASE_DIR) -> dict:
    path = os.path.join(case_dir, "inputs", "intake.json")
    if not os.path.isfile(path):
        return {"files": []}
    return json.loads(_read(path))


def redact_evidence(case_dir: str, intake: dict) -> dict:
    """Redact what the customer sent, keep a redacted copy, log every removal."""
    items = []
    kept_dir = os.path.join(case_dir, "out", "evidence")
    os.makedirs(kept_dir, exist_ok=True)
    for entry in supplied_files(case_dir):
        name, path = entry["name"], entry["path"]
        if name == "policy.md" or name.endswith(".png"):
            items.append({
                "name": name,
                "path": os.path.relpath(path, case_dir),
                "sha256_supplied": proof_pack.digest(path),
                "sha256_kept": proof_pack.digest(path),
                "removals": [],
                "note": ("This file is an image. Nothing was removed from it, and nothing "
                         "in it is verified." if name.endswith(".png") else
                         "This document is quoted in full. It is the document the pack "
                         "quotes, and it is the customer's."),
            })
            continue
        supplied = _read(path)
        result = redact.redact_document(
            supplied, keep_values=[TOKEN],
            keep_why=("the value the claim is about: a constant compiled into the sample "
                      "build, not a credential, and removing it would remove the subject"))
        kept_path = os.path.join(kept_dir, name)
        with open(kept_path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(result["text"])
        items.append({
            "name": name,
            "path": os.path.relpath(kept_path, case_dir),
            "sha256_supplied": _sha256_text(supplied),
            "sha256_kept": _sha256_text(result["text"]),
            "removals": result["removals"],
            "kept": result["kept"],
        })
    return {"items": items}


def _kept_lines(redaction: dict, case_dir: str, name: str):
    for item in redaction["items"]:
        if item["name"] == name:
            path = os.path.join(case_dir, item["path"])
            if path.endswith(".txt"):
                return _read(path).split("\n")
    return []


def _line_of(lines, needle):
    for number, text in enumerate(lines, start=1):
        if needle in text:
            return number, text.strip()
    return None, ""


# --------------------------------------------------------------------------
# The policy
# --------------------------------------------------------------------------

def build_policy(intake: dict, case_dir: str = CASE_DIR) -> dict:
    """The customer's document, quoted where it speaks and silent where it does not.

    The quote comes from `engine/program_rules.py`, the module that already answers
    "does this program's own text permit this class of work". Where it finds no
    sentence, the pack records silence: an absence of a prohibition is not a
    permission, and this product does not read it as one.
    """
    path = os.path.join(case_dir, "inputs", "policy.md")
    text = _read(path)
    sections = []
    for stage, tool_class in (("analyse", "offline"), ("produce", "automated")):
        decision = program_rules.check(text, tool=tool_class)
        if decision["status"] == "blocked":
            match = (decision.get("matches") or [{}])[0]
            sections.append({
                "stage": stage,
                "class": tool_class,
                "state": "quoted",
                "quote": match.get("sentence"),
                "rule": match.get("id"),
            })
        else:
            sections.append({"stage": stage, "class": tool_class, "state": "silent",
                             "quote": None})
    return {
        "document": {"name": "policy.md", "sha256": _sha256_text(text)},
        "sections": sections,
    }


# --------------------------------------------------------------------------
# Links
# --------------------------------------------------------------------------

def _manifest_node(audit: dict, component: str) -> dict:
    for kind, body in (audit.get("components") or {}).items():
        for row in body.get("exported") or []:
            if row.get("name") == component:
                return dict(row, kind=kind)
    return {}


def _detail_of(run: dict, needle: str) -> str:
    for row in run.get("findings") or []:
        if needle in (row.get("title") or ""):
            return row.get("detail") or row.get("checked") or ""
    return ""


def member_search(apk_path: str, literal: str) -> dict:
    """Search every member of the container for a literal, without a parser."""
    wanted = literal.encode("utf-8")
    hits = []
    with zipfile.ZipFile(apk_path) as archive:
        names = archive.namelist()
        for name in names:
            if wanted in archive.read(name):
                hits.append(name)
    return {"members_searched": names, "hits": hits}


def build_links(runs: dict, truth: dict, redaction: dict, intake: dict,
                observation: dict, case_dir: str = CASE_DIR) -> list:
    audit_run = runs["android_manifest_audit"]
    surface_run = runs["apk_surface"]
    audit = audit_run["parsed"] or {}
    surface = surface_run["parsed"] or {}
    apk_sha = surface.get("apk_sha256") or truth["sha256"]
    node = _manifest_node(audit, ".share.ShareReceiverActivity")
    resolution = audit.get("exported_resolution") or {}
    package = surface.get("target") or truth["package"]

    items = []

    def add(**kwargs):
        items.append(proof_pack.link(**kwargs))

    add(
        id="L1",
        kind="manifest export state, two readers",
        tag=proof_pack.RECOMPUTED,
        source="android_manifest_audit and apk_surface, on the delivered copy",
        locator="AndroidManifest.xml: <activity android:name=\".share.ShareReceiverActivity\">",
        shows=("the component declares an intent filter for android.intent.action.SEND and no "
               "android:exported, on a targetSdk %s build where the platform exports it; no "
               "android:permission guards it, and two readers of the same container agree "
               "(basis %s)"
               % (resolution.get("target_sdk"), node.get("exported_basis") or "not reported")),
        excerpt=_detail_of(audit_run, "ShareReceiverActivity")[:400],
        sha256=apk_sha,
        run=_run_block(audit_run),
    )

    probe = (observation or {}).get("probe") or {}
    observed_sha = ((observation or {}).get("apk") or {}).get("sha256")
    response = probe.get("response") or {}
    back = (response.get("data_back") or {}) if isinstance(response, dict) else {}
    extras = (back.get("extras") or response.get("extras") or {}) if isinstance(response, dict) else {}
    device = (observation or {}).get("device") or {}
    # Which of the nine caller facts this record leaves out, computed from the record
    # rather than asserted here. The pack refuses the claim on this list, so a builder
    # that stopped carrying it could not promote C-1 by leaving the link out.
    caller_gaps = proof_pack.caller_gaps(observation)
    if not observation:
        add(
            id="L2", kind="the harness run", tag=proof_pack.MISSING,
            source="no local run was recorded",
            shows=("no run of this build is recorded against it, so nothing here says what "
                   "the activity answers when another app starts it"),
        )
    elif not observed_sha:
        add(
            id="L2", kind="the harness run", tag=proof_pack.MISSING,
            source="local-run observation with no build hash",
            shows=("the run record does not name the build it ran against, so it cannot be "
                   "bound to the file in this pack"),
            excerpt="outcome: %s" % (probe.get("outcome") or "not recorded"),
        )
    elif observed_sha != apk_sha:
        add(
            id="L2", kind="the harness run", tag=proof_pack.CONTRADICTED,
            source="local-run observation",
            shows=("the run was made against a different build: it names %s, and the file in "
                   "this pack hashes to %s" % (observed_sha, apk_sha)),
        )
    elif probe.get("refusal") or probe.get("outcome") not in ("started",
                                                             "started_with_result"):
        add(
            id="L2", kind="the harness run", tag=proof_pack.CONTRADICTED,
            source="engine/mobile_intent_survey.py on an emulator, %s" % (observation.get("source") or {}).get("run"),
            locator="local-run/observation.json",
            shows=("the harness sent one ordinary SEND intent and the activity did not "
                   "answer it: %s" % (probe.get("outcome")
                                      or (probe.get("refusal") or {}).get("class")
                                      or "no outcome recorded")),
            sha256=apk_sha,
        )
    else:
        add(
            id="L2", kind="the harness run",
            tag=proof_pack.OBSERVED,
            source="engine/mobile_intent_survey.py on an emulator, %s" % (observation.get("source") or {}).get("run"),
            locator="local-run/observation.json",
            shows=("a harness declaring no permissions sent one SEND intent and the activity "
                   "answered %s with token=%s and account=%s; the run names this build's "
                   "hash and the device it ran on (API %s)"
                   % (probe.get("outcome"), extras.get("token"), extras.get("account"),
                      device.get("api"))),
            excerpt="; ".join("%s=%s" % (key, value) for key, value in extras.items()) or None,
            sha256=apk_sha,
            run={"caller_gaps": caller_gaps},
        )

    search = truth["search"]
    add(
        id="L3",
        kind="byte search over every member",
        tag=proof_pack.RECOMPUTED,
        source="the container's own members",
        locator=", ".join(search["members_searched"]),
        shows=("the token the harness received, %s, is byte-identical to a string literal in "
               "%s, so it is compiled into the build and is the same in every install"
               % (TOKEN, ", ".join(search["hits"]) or "no member")),
        excerpt="searched %d members for %s: %s"
                % (len(search["members_searched"]), TOKEN,
                   ", ".join(search["hits"]) or "no hit"),
        sha256=apk_sha,
        run=_run_block(surface_run),
    )

    # The caller loop is read off the record rather than asserted: a run carrying all
    # nine caller facts lifts it, and one that leaves any of them out names which. A
    # record with no caller at all is the common case today, and it is a missing loop
    # rather than a failed run - reachability is real, and it is not this claim.
    caller = ((observation or {}).get("probe") or {}).get("caller") or {}
    dumpsys = (((observation or {}).get("probe") or {}).get("caller_chains") or {}).get("dumpsys") or {}
    if caller_gaps:
        add(
            id="L9",
            kind="the caller's identity",
            tag=proof_pack.MISSING,
            source="the local-run record, which names the device and the build but not the caller",
            locator="local-run/observation.json",
            shows=("the caller's identity is not recorded, so nothing in this pack says the "
                   "intent came from a different app, under a different UID, outside the "
                   "target's process, on the Android version the run names. Exported, and a "
                   "run that answered it, is reachability; it is not proof that any app on "
                   "the device can do it. Missing: %s" % "; ".join(caller_gaps)),
        )
    else:
        add(
            id="L9",
            kind="the caller's identity",
            tag=proof_pack.OBSERVED,
            source="the caller block the run recorded, read from the device and the two APKs",
            locator="local-run/observation.json",
            shows=("the run names the caller: %s ran as UID %s, the target %s runs as UID %s, "
                   "the two certificates are %s and %s and differ, and neither UID is a "
                   "shell, root or the instrumentation UID. Android's own record says the "
                   "activity was started by %s as UID %s (%s)"
                   % (caller.get("harness_package"), caller.get("harness_uid"),
                      caller.get("target_package"), caller.get("target_uid"),
                      caller.get("harness_certificate_sha256"),
                      caller.get("target_certificate_sha256"),
                      dumpsys.get("package"), dumpsys.get("uid"), dumpsys.get("source"))),
            sha256=apk_sha,
        )

    source_path = os.path.join(case_dir, "app", "src", "com", "northwind", "tickets",
                               "share", "ShareReceiverActivity.java")
    source_lines = _read(source_path).splitlines()

    def _src(number):
        return source_lines[number - 1].strip()

    field_line = next(n for n, line in enumerate(source_lines, 1)
                      if "DEMO_TOKEN =" in line)
    method_start = next(n for n, line in enumerate(source_lines, 1)
                        if "void onCreate" in line)
    method_end = next(n for n in range(method_start, len(source_lines) + 1)
                      if source_lines[n - 1].strip() == "}")
    method_body = [_src(n) for n in range(method_start, method_end)]

    add(
        id="L10",
        kind="where the static final field sits",
        tag=proof_pack.QUOTED_SOURCE,
        source="the build's own source: app/src/com/northwind/tickets/share/ShareReceiverActivity.java",
        locator="ShareReceiverActivity.java:%d" % field_line,
        shows=("the value the activity answers with is a class constant, declared once and "
               "not assigned anywhere: %s" % _src(field_line)),
        excerpt=_src(field_line),
    )

    add(
        id="L11",
        kind="the onCreate path",
        tag=proof_pack.QUOTED_SOURCE,
        source="the build's own source: the activity's onCreate",
        locator="ShareReceiverActivity.java:%d-%d" % (method_start, method_end),
        shows=("the method that answers the intent puts that constant into the result and "
               "sets account to the literal none, with no branch on a signed-in account: %s"
               % " ".join(method_body)),
        excerpt=" ".join(method_body),
    )

    signed_record = json.loads(_read(os.path.join(case_dir, "signed.json")))
    signed_file = signed_record.get("signed") or {}
    unsigned_file = signed_record.get("unsigned") or {}

    add(
        id="L12",
        kind="the record that binds the delivered file to a commit",
        tag=proof_pack.QUOTED_SOURCE,
        source="cases/proof-pack-sample/signed.json",
        locator="signed.json",
        shows=("the signed file in this pack, %s (%s bytes), is recorded as the signed output "
               "of the unsigned build %s, built at commit %s, signed with the certificate "
               "sha256 %s, and the signing is recorded as done outside CI (%s)"
               % (signed_file.get("name"), signed_file.get("bytes"),
                  unsigned_file.get("sha256"), signed_record.get("source_commit"),
                  signed_record.get("certificate_sha256"),
                  signed_record.get("signed_outside_ci"))),
        excerpt="source_commit=%s unsigned=%s certificate_sha256=%s" % (
            signed_record.get("source_commit"), unsigned_file.get("sha256"),
            signed_record.get("certificate_sha256")),
    )

    add(
        id="L13",
        kind="how that binding is checked, and what the check does not reach",
        tag=proof_pack.RECOMPUTED,
        source="the delivered container, compared with signed.json",
        locator="sample.apk against signed.json",
        shows=("two comparisons Arsenal recomputes: the delivered file's sha256 equals "
               "signed.sha256 (%s), and the signature certificate the readers read out of "
               "the delivered file is the certificate signed.json names (%s). That makes "
               "this file the signed output recorded, signed by that key. It does not make "
               "the unsigned build the output of that commit: nothing here rebuilds the "
               "commit"
               % (apk_sha, signed_record.get("certificate_sha256"))),
        sha256=apk_sha,
    )

    add(
        id="L6",
        kind="the claim's assumption, against the evidence",
        tag=proof_pack.CONTRADICTED,
        source="L2 and L3",
        inputs=["L2", "L3"],
        shows=("the claim needs the returned value to be a session token issued to the "
               "signed-in user. The run that received it carried no account (account=%s) and "
               "was answered anyway, and the value is a compiled constant (L3), so it is not "
               "issued per user and cannot be one user's session"
               % (extras.get("account") or "absent")),
    )

    # The customer's own files, checked against the record made at intake.
    def client_link(link_id, name, kind, shows, **extra):
        path = os.path.join(case_dir, "inputs", "evidence", name)
        problem = proof_pack.intake_problem(name, path, intake)
        if problem:
            add(id=link_id, kind=kind, tag=proof_pack.CONTRADICTED, source="intake",
                shows="%s. %s" % (shows, problem))
            return
        add(id=link_id, kind=kind, tag=proof_pack.CLIENT, shows=shows,
            source="%s as supplied, redacted" % name, **extra)

    report_lines = _kept_lines(redaction, case_dir, "report.txt")
    number, text = _line_of(report_lines, "FINDING 1")
    client_link(
        "L4", "report.txt", "the customer's report, supplied",
        "the customer's report states the claim: the returned token is the signed-in "
        "user's session token, and they read another rider's ticket history with it",
        locator="report.txt:%s" % number, excerpt=text[:300],
    )

    log_lines = _kept_lines(redaction, case_dir, "logcat.txt")
    number, text = _line_of(log_lines, "result extras")
    client_link(
        "L5", "logcat.txt", "the customer's device log, supplied",
        "the customer's log shows the same token coming back from the same component, and "
        "their own follow-up call made with it",
        locator="logcat.txt:%s" % number, excerpt=text[:300],
    )

    shot = os.path.join(case_dir, "inputs", "evidence", "screenshot.png")
    client_link(
        "L7", "screenshot.png", "a screenshot, supplied",
        "a screenshot of the harness screen showing token=%s" % TOKEN,
        locator="screenshot.png",
        sha256=proof_pack.digest(shot) if os.path.isfile(shot) else None,
    )

    add(
        id="L8",
        kind="the bindings a screenshot would need",
        tag=proof_pack.MISSING,
        source="nothing was supplied",
        shows=("no raw intent, no build hash and no version are attached to the screenshot, "
               "so nothing ties the screen to this build or to a run Arsenal can repeat"),
    )
    return items


# --------------------------------------------------------------------------
# Claims
# --------------------------------------------------------------------------

def build_claims() -> list:
    stated = json.loads(_read(os.path.join(INPUTS, "claims.json")))
    by_id = {row["id"]: row for row in stated["claims"]}

    chains = {
        "C-1": ["L1", "L2", "L9"],
        "C-2": ["L1", "L2", "L4", "L6", "L10", "L11", "L12", "L13"],
        "C-3": ["L7", "L5", "L8"],
    }
    context = {"C-1": ["L3"], "C-2": ["L5", "L7"], "C-3": []}
    would_change = {
        # C-1's missing loop is the caller, and a run that records it is something the
        # customer can send. Saying "nothing would change it" beside a named absent loop
        # was the pack contradicting itself two lines apart.
        "C-1": ("a run that records its own caller: the harness's package name and the UID "
                "it ran as, both signing certificates, the target's UID, the component's "
                "enabled state and whether android:permission guards it, the Android version "
                "with the API level, the build's hash and the raw result. Arsenal can make "
                "that run; until one exists, the claim rests on Android's general rule and "
                "on reachability, not on anything observed about who called"),
        "C-2": ("a token that differs between two accounts and is rejected once the account "
                "is signed out, captured with the raw intent and the build's hash. The "
                "value this build returns is the same constant for every caller"),
        "C-3": ("the raw intent and the device log from the run that produced the "
                "screenshot, with the APK hash and the version, so the same intent can be "
                "replayed against the build in this pack"),
    }
    steps = {
        "C-1": [
            {"does": ("Read the component in the manifest of the delivered copy: an intent "
                      "filter and no android:exported on a targetSdk 30 build."),
             "using": ["L1"]},
            {"does": ("Install the build and a harness that declares no permissions, then "
                      "send one ordinary SEND intent from the harness and read the result."),
             "using": ["L2"]},
        ],
        "C-2": [
            {"does": ("Compare the value the harness received with the string literals in "
                      "the build."),
             "using": ["L2", "L3"]},
            {"does": ("Repeat the intent with no account signed in and compare the value."),
             "using": ["L2"]},
        ],
        "C-3": [
            {"does": "Read the screenshot the customer supplied.", "using": ["L7"]},
            {"does": ("Check whether any raw intent, build hash or version came with it."),
             "using": ["L8"]},
        ],
    }
    notes = {
        "C-1": [],
        "C-2": [("The build returns the same value to a caller with no account, so what the "
                 "customer has shown is reachability. Reachability is a real property of "
                 "this build and the first finding says so; it is not an account takeover.")],
        "C-3": [("Nothing here contradicts the screenshot. What is missing is what would tie "
                 "it to this build, and that is a different thing from it being false.")],
    }

    claims = []
    for claim_id in ("C-1", "C-2", "C-3"):
        row = by_id[claim_id]
        claims.append(proof_pack.claim(
            id=claim_id,
            statement=row["statement"],
            claim_class=row.get("class"),
            chain=chains[claim_id],
            context=context[claim_id],
            would_change=would_change[claim_id],
            steps=steps[claim_id],
            notes=notes[claim_id],
            # C-1 says what another application can do to this build. That rests on a
            # run whose caller was observed, not on Android's general rule, so the pack
            # refuses it while any of the nine caller facts is absent.
            requires="unrelated_caller" if claim_id == "C-1" else None,
        ))
    return claims


# --------------------------------------------------------------------------
# The pack
# --------------------------------------------------------------------------

def build_pack(case_dir: str = CASE_DIR, generated_at: str = None) -> dict:
    started = time.monotonic()
    inputs = os.path.join(case_dir, "inputs")
    apk_path = os.path.join(case_dir, "sample.apk")
    observation_path = os.path.join(case_dir, "local-run", "observation.json")

    if not os.path.isfile(apk_path):
        raise SystemExit("no sample.apk in %s: the emulator job writes it, and the pack is "
                         "about the build that ran" % case_dir)

    stated = json.loads(_read(os.path.join(inputs, "claims.json")))
    intake_started = time.monotonic()
    intake = load_intake(case_dir)
    proof_pack.intake_record(supplied_files(case_dir), received_at=_now())
    intake_seconds = time.monotonic() - intake_started

    sandbox = runner.work_dir()
    sandbox_apk = os.path.join(sandbox, APK_NAME)
    shutil.copyfile(apk_path, sandbox_apk)

    runs = {
        "apk_surface": run_tool("apk_surface",
                                ["--apk", APK_NAME, "--json", "--no-full-document"],
                                stated["asset"].split()[0]),
        "android_manifest_audit": run_tool("android_manifest_audit", [APK_NAME],
                                           stated["asset"].split()[0]),
        "apk_deeplink_map": run_tool("apk_deeplink_map", ["--apk", APK_NAME, "--json"],
                                     stated["asset"].split()[0]),
    }
    pipeline_seconds = sum(run["seconds"] for run in runs.values())

    observation = {}
    if os.path.isfile(observation_path):
        observation = json.loads(_read(observation_path))
    kind_problem = proof_pack.record_kind_problem(observation)
    if kind_problem:
        raise SystemExit("the record cannot be the pack's evidence: %s" % kind_problem)
    apk_sha = proof_pack.digest(apk_path)
    truth = {"sha256": apk_sha, "package": stated["asset"].split()[0],
             "search": member_search(apk_path, TOKEN)}

    redaction = redact_evidence(case_dir, intake)
    links = build_links(runs, truth, redaction, intake, observation, case_dir)
    claims = build_claims()

    surface_run = runs["apk_surface"]["parsed"] or {}
    audit_run = runs["android_manifest_audit"]["parsed"] or {}
    link_run = runs["apk_deeplink_map"]["parsed"] or {}

    signer = json.loads(_read(os.path.join(case_dir, "signer.json")))
    artefact = {
        "name": APK_NAME,
        "sha256": apk_sha,
        "bytes": os.path.getsize(apk_path),
        "package": surface_run.get("target") or truth["package"],
        "tag": proof_pack.CLIENT,
        "members": (surface_run.get("results") or {}).get("entries") or [],
        "signature_note": ("signed by the case's one test key, %s, which is not the "
                           "vendor's" % signer["sha256"]),
        "identity_note": ("the build is what the customer says it is: the signature is the "
                          "sample's own test key, and Arsenal did not obtain the file from "
                          "the vendor"),
        "no_modification": ("Nothing in this pipeline modifies or re-signs a build. The "
                            "bytes and the signature in this pack are the ones the local "
                            "run installed."),
    }

    detections = []
    for run in runs.values():
        for row in ((run.get("parsed") or {}).get("findings") or []):
            detections.append({
                "tool": run["tool"],
                "kind": row.get("kind"),
                "title": row.get("title"),
                "severity": row.get("severity"),
                "detail": row.get("detail") or row.get("checked"),
            })

    gaps = [
        {"needs": "the vendor's build identity",
         "why_missing": ("the APK is signed with the case's own test-only key, not the "
                         "vendor's, so nothing ties it to the vendor's published build"),
         "owner": "customer",
         "settles": "a vendor-signed build, or the hash the vendor published for this version"},
        {"needs": "a policy sentence covering static analysis of a supplied build",
         "why_missing": ("the document does not address reading a build you were sent, and "
                         "silence is recorded rather than read as permission"),
         "owner": "customer",
         "settles": ("a policy sentence that covers static analysis of a build, or the "
                     "program's written approval")},
        {"needs": "the researcher attestation",
         "why_missing": ("the attestation that the work was directly discovered, tested and "
                         "understood is the customer's to make"),
         "owner": "customer",
         "settles": "the customer completes the attestation block before submitting"},
    ]
    for finding in proof_pack.judge(claims[2], links)["chain"]:
        if finding["tag"] == proof_pack.MISSING:
            gaps.append({"needs": finding["id"],
                         "finding": "C-3",
                         "why_missing": finding["shows"],
                         "owner": "customer",
                         "settles": "the raw intent, the build hash and the version, "
                                    "attached to the screenshot"})

    generated = generated_at or (observation.get("produced_at") if observation else None) or _now()
    ai = ai_assistance.record(
        used=True,
        when=generated,
        how=("an AI assistant wrote the code that assembles this pack and the prose it "
             "prints. It did not read the evidence and decide anything: every verdict, hash, "
             "policy quote and redaction entry here is computed by the code from the "
             "recorded links"),
        validated_by=("the pipeline's own layers: engine/verdict.py for each tool run, "
                      "engine/proof_pack.py for each verdict, and the tests that fail when "
                      "either is handed the answer instead of computing it"),
        attestation=None,
    )

    build_seconds = time.monotonic() - started
    local_seconds = (observation.get("probe_seconds")
                     if isinstance(observation.get("probe_seconds"), (int, float)) else None)
    here = machine()
    origin = record_machine(observation)
    phases = [
        {"phase": "intake (hash the supplied files)", "seconds": intake_seconds,
         "machine": here},
        {"phase": "local run (one intent from the harness on an emulator)",
         "seconds": local_seconds,
         # The one phase whose number the record carries, measured by its own run.
         "machine": origin,
         "from_record": True,
         "why": None if local_seconds is not None else
                "the run record carries no measured duration"},
        {"phase": "pipeline run (three readers over the build)", "seconds": pipeline_seconds,
         "machine": here},
        {"phase": "pack assembly and verdicts", "seconds": build_seconds, "machine": here},
        {"phase": "human review", "seconds": None,
         "why": "no reviewer is attached to this build, so it is not measured rather than "
                "recorded as zero"},
        {"phase": "communication", "seconds": None,
         "why": "this build does not send the pack anywhere; delivery is the customer's "
                "channel"},
    ]
    phases = phases_for_record(phases, origin)
    total = sum(phase["seconds"] for phase in phases if phase.get("seconds") is not None)

    pack = proof_pack.pack(
        case={
            "id": "pp-northwind-tickets-4-2-1",
            "title": "Northwind Tickets 4.2.1, three claims from a mobile testing company",
            "customer": stated["customer"],
            "program": stated["program"],
            "synthetic": True,
            "notes": [
                "Synthetic case: the app, the policy and the customer's evidence were written "
                "for this sample, and the package id is under .example.",
                "Arsenal sent no request to any host, installed nothing on the customer's "
                "device and ran nothing against their target. The runs below record zero "
                "requests.",
            ],
        },
        artefact=artefact,
        surface=_surface(audit_run, link_run),
        policy=build_policy(intake, case_dir),
        coverage=proof_pack.vrt_coverage(ROOT),
        claims=claims,
        links=links,
        runs=[{key: run[key] for key in
               ("tool", "version", "verdict", "reason", "limits", "requests_sent",
                "files_examined")}
              for run in runs.values()],
        intake=intake,
        local_run={
            "url": (observation.get("source") or {}).get("run"),
            "commit": (observation.get("source") or {}).get("commit"),
            "apk_sha256": (observation.get("apk") or {}).get("sha256"),
            "produced_at": observation.get("produced_at"),
            "device": observation.get("device"),
        },
        detections=detections,
        redaction=redaction,
        ai=ai,
        time={"phases": phases, "total_seconds": total, "origin": origin},
        gaps=gaps,
        generated_at=generated,
    )
    return pack


def _surface(audit: dict, links: dict) -> dict:
    components = []
    for kind, body in (audit.get("components") or {}).items():
        for row in body.get("exported") or []:
            components.append({
                "kind": kind,
                "name": row.get("name"),
                "declared": ("not declared" if row.get("declared_exported") is None
                             else row.get("declared_exported")),
                "effective": row.get("effective_exported"),
                "basis": row.get("exported_basis"),
                "permission": row.get("permission"),
            })
    deep_links = [{
        "uri": link.get("uri"),
        "component": link.get("component"),
        "reachable": "reachable by any app" if link.get("reachable") else "not reachable",
    } for link in ((links.get("results") or {}).get("links") or [])]
    counts = []
    for kind, body in (audit.get("components") or {}).items():
        exported = body.get("effectively_exported") or 0
        unexported = body.get("explicitly_unexported") or 0
        if exported or unexported:
            counts.append("%s: %s exported, %s declared not exported"
                          % (kind, exported, unexported))
    return {
        "components": components,
        "counts": ("The manifest declares: " + "; ".join(counts) + "."
                   if counts else None),
        "deep_links": deep_links,
        "note": ("Export state is resolved for the platform, not for the attribute: a "
                 "component with an intent filter and no android:exported is exported on a "
                 "targetSdk below 31."),
    }


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def write(pack: dict, case_dir: str = CASE_DIR) -> dict:
    out = os.path.join(case_dir, "out")
    os.makedirs(out, exist_ok=True)
    json_path = os.path.join(out, "proof-pack.json")
    md_path = os.path.join(out, "proof-pack.md")
    with open(json_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(pack, indent=1) + "\n")
    # The formatting phase is measured by rendering once, then rendered again with
    # its own measurement in it. The alternative is a time record that omits the
    # step it is measuring.
    started = time.monotonic()
    proof_pack.render(pack, _perspective())
    formatting = phases_for_record(
        [{"phase": "formatting (render the pack)",
          "seconds": time.monotonic() - started, "machine": machine()}],
        (pack.get("time") or {}).get("origin") or "unknown")
    pack["time"]["phases"].extend(formatting)
    pack["time"]["total_seconds"] = sum(p["seconds"] for p in pack["time"]["phases"]
                                        if p.get("seconds") is not None)
    rendered = proof_pack.render(pack, _perspective())
    with open(md_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(rendered)
    return {"json": json_path, "markdown": md_path}


def _render_for_check(pack: dict) -> str:
    """Render the way write() does, on a copy, so the phase list matches.

    write() measures the render itself and renders a second time with that
    measurement in it. A check that rendered once would compare a document with a
    row missing, and blame the committed file for it.
    """
    copy = json.loads(json.dumps(pack))
    started = time.monotonic()
    proof_pack.render(copy, _perspective())
    formatting = phases_for_record(
        [{"phase": "formatting (render the pack)",
          "seconds": time.monotonic() - started, "machine": machine()}],
        (copy.get("time") or {}).get("origin") or "unknown")
    copy["time"]["phases"].extend(formatting)
    copy["time"]["total_seconds"] = sum(phase["seconds"] for phase in copy["time"]["phases"]
                                        if phase.get("seconds") is not None)
    return proof_pack.render(copy, _perspective())


def _normalised_markdown(text: str) -> str:
    """The rendered pack with the two things a rebuild cannot reproduce neutralised.

    The clock - the AI record's timestamp and the produced-at line - and the measured
    seconds in the time section. Neutralised rather than deleted: a section that
    loses its numbers entirely is still a difference, which is the point of keeping
    the shape.
    """
    text = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", "<when>", text)
    start = text.find("## Time this pack took")
    if start != -1:
        end = text.find("\n## ", start + 1)
        end = len(text) if end == -1 else end
        section = re.sub(r"\b\d+\.\d{3}\b", "<seconds>", text[start:end])
        text = text[:start] + section + text[end:]
    return text


def _first_difference(left: str, right: str):
    """The first line that differs, as (number, left line, right line)."""
    left_lines, right_lines = left.splitlines(), right.splitlines()
    for number, (a, b) in enumerate(zip(left_lines, right_lines), start=1):
        if a != b:
            return number, a, b
    if len(left_lines) != len(right_lines):
        number = min(len(left_lines), len(right_lines)) + 1
        return (number,
                left_lines[number - 1] if number <= len(left_lines) else "(no line)",
                right_lines[number - 1] if number <= len(right_lines) else "(no line)")
    return None


def _normalised(pack: dict) -> dict:
    """The pack without what a rebuild cannot reproduce: the clock and the timings."""
    copy = json.loads(json.dumps(pack))
    copy["generated_at"] = None
    copy["time"] = None
    if isinstance(copy.get("ai"), dict):
        copy["ai"]["when"] = None
    return copy


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="build the pack and compare it with the committed one")
    parser.add_argument("--against", metavar="DIR", default=None,
                        help="compare with the copies in DIR instead of the case's out/")
    parser.add_argument("--intake", action="store_true",
                        help="record the hashes of the supplied files, and stop")
    args = parser.parse_args(argv)

    if args.intake:
        record = record_intake()
        print("recorded %d supplied file(s) at %s" % (len(record["files"]),
                                                      record["received_at"]))
        return 0

    pack = build_pack()
    if args.check:
        against = args.against or OUT
        committed = os.path.join(against, "proof-pack.json")
        rendered = os.path.join(against, "proof-pack.md")
        if not os.path.isfile(committed):
            print("no committed pack to compare with")
            return 1
        stored = json.loads(_read(committed))
        now, before = _normalised(pack), _normalised(stored)
        if now != before:
            differing = [key for key in sorted(set(now) | set(before))
                         if now.get(key) != before.get(key)]
            print("the committed pack is not what the pipeline produces now: "
                  "%s differs" % os.path.basename(committed))
            print("  keys that differ: %s" % ", ".join(differing))
            return 1
        # The markdown is the artefact a customer reads, and the one the door renders
        # at request time. Comparing only the JSON let the document drift while CI
        # stayed green, which is a false assurance in the product's own repository.
        if not os.path.isfile(rendered):
            print("no committed markdown to compare with: %s is missing"
                  % os.path.basename(rendered))
            return 1
        fresh = _normalised_markdown(_render_for_check(pack))
        shipped = _normalised_markdown(_read(rendered))
        if fresh != shipped:
            difference = _first_difference(shipped, fresh)
            print("the committed markdown is not what the pipeline renders now: "
                  "%s differs" % os.path.basename(rendered))
            if difference:
                number, theirs, ours = difference
                print("  line %d, committed: %s" % (number, theirs.strip()[:200]))
                print("  line %d, rendered:  %s" % (number, ours.strip()[:200]))
            return 1
        print("the committed pack and its markdown are what the pipeline produces")
        return 0
    written = write(pack)
    print("wrote %s" % os.path.relpath(written["markdown"], ROOT))
    print("wrote %s" % os.path.relpath(written["json"], ROOT))
    for finding in pack["findings"]:
        print("%s %s (%s)" % (finding["id"], finding["verdict"], finding["tag"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

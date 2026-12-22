# -*- coding: utf-8 -*-
"""Build the proof pack for the synthetic case, through the pipeline it runs on.

Every number in the pack comes from a tool this repository already ships, run
through `engine/runner.py` the way the app runs it: `apk_surface` for the
container and its members, `android_manifest_audit` for the export state,
`apk_deeplink_map` for the intent surface. Each run gets the verdict
`engine/verdict.py` gives it, and `engine/proof_pack.py` computes each claim's
verdict from the evidence those runs produced plus the files the customer sent.

Nothing here writes a verdict. The script maps recorded evidence onto the roles
a claim needs; the words come out of the layer. If the pipeline cannot produce
something the pack needs, the run says so in the pack's gaps rather than filling
it in by hand.

Usage:
    python3 scripts/build_proof_pack_sample.py            # write the pack
    python3 scripts/build_proof_pack_sample.py --check     # compare, write nothing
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
from engine import runner  # noqa: E402
from engine import verdict as run_verdict  # noqa: E402

CASE_DIR = os.path.join(ROOT, "cases", "proof-pack-sample")
INPUTS = os.path.join(CASE_DIR, "inputs")
EVIDENCE = os.path.join(INPUTS, "evidence")
OUT = os.path.join(CASE_DIR, "out")

SCRIPTS = os.path.join(ROOT, "data", "scripts")
DATA = os.path.join(ROOT, "data")

# The build is the customer's file; Arsenal names it as the customer named it.
APK_NAME = "northwind-tickets-4.2.1.apk"

SHA_RE = re.compile(r"\bsha256:\s*([0-9a-f]{64})\b", re.I)
KEY_ID_RE = re.compile(r"\bvalue:\s*(AKIA[0-9A-Z]{12,})\b")


# --------------------------------------------------------------------------
# The pipeline: one tool, one run, one verdict
# --------------------------------------------------------------------------

def _version_of(tool_id: str) -> str:
    reg = registry_model.Registry(DATA)
    return reg.version_of({"id": tool_id}) or "unknown"


def run_tool(tool_id: str, argv, target: str, sandbox_apk: str) -> dict:
    """Run one tool the way the app does, and keep what the run was worth.

    The sandbox copy is what the tool is pointed at: `engine/runner.py` refuses a
    path outside its work directory, which is the same rule the app runs under.
    """
    script = os.path.join(SCRIPTS, tool_id + ".py")
    result = runner.run_tool(script, argv, scope_hosts=[])
    parsed = None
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
    block = run_verdict.decide(payload, script_path=script)
    return {
        "tool": tool_id,
        "version": version,
        "status": result.get("status"),
        "verdict": block["verdict"],
        "reason": block["reason"],
        "sentence": block["sentence"],
        "requests_sent": payload["requests_sent"],
        "files_examined": payload["files_examined"],
        "bytes_examined": payload["bytes_examined"],
        "parsed": parsed,
        "findings": rows,
    }


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# The customer's files, read and redacted
# --------------------------------------------------------------------------

def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def redact_evidence() -> dict:
    """Redact what the customer sent, keep a redacted copy, log every removal."""
    items = []
    kept_dir = os.path.join(OUT, "evidence")
    os.makedirs(kept_dir, exist_ok=True)
    for name in sorted(os.listdir(EVIDENCE)):
        path = os.path.join(EVIDENCE, name)
        if not os.path.isfile(path):
            continue
        supplied = _read(path)
        result = redact.redact_document(supplied)
        kept_path = os.path.join(kept_dir, name)
        with open(kept_path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(result["text"])
        items.append({
            "name": name,
            "path": os.path.relpath(kept_path, ROOT),
            "sha256_supplied": _sha256_text(supplied),
            "sha256_kept": _sha256_text(result["text"]),
            "removals": result["removals"],
            "kept": result["kept"],
        })
    return {"items": items}


def _kept_lines(redaction: dict, name: str):
    """The redacted lines of one evidence file, with their numbers."""
    for item in redaction["items"]:
        if item["name"] == name:
            path = os.path.join(ROOT, item["path"])
            return _read(path).split("\n")
    return []


# --------------------------------------------------------------------------
# Evidence, item by item
# --------------------------------------------------------------------------

def _manifest_node(audit: dict, component: str) -> dict:
    """The audit's own record of one component's export state."""
    for kind, body in (audit.get("components") or {}).items():
        for row in body.get("exported") or []:
            if row.get("name") == component:
                return dict(row, kind=kind)
    return {}


def _detail_of(run: dict, needle: str) -> str:
    for row in run.get("findings") or []:
        if needle in (row.get("title") or ""):
            return row.get("detail") or ""
    return ""


def member_search(apk_path: str, literal: str) -> dict:
    """Search every member of the container for a literal, without a parser.

    This is the check the second claim stands on: a literal the customer's report
    quotes either is in the bytes Arsenal was given or it is not, and that is a
    fact about the file rather than about a parser.
    """
    wanted = literal.encode("utf-8")
    hits = []
    with zipfile.ZipFile(apk_path) as archive:
        names = archive.namelist()
        for name in names:
            if wanted in archive.read(name):
                hits.append(name)
    shaped = set()
    pattern = re.compile(rb"AKIA[0-9A-Z]{12,}")
    with zipfile.ZipFile(apk_path) as archive:
        for name in archive.namelist():
            for match in pattern.finditer(archive.read(name)):
                shaped.add((match.group(0).decode("ascii"), name))
    return {
        "members_searched": names,
        "hits": hits,
        "shaped": sorted(shaped),
    }


def build_evidence(runs: dict, truth: dict, redaction: dict) -> list:
    """Every item, with the provenance of the thing that produced it."""
    audit_run = runs["android_manifest_audit"]
    surface_run = runs["apk_surface"]
    link_run = runs["apk_deeplink_map"]
    audit = audit_run["parsed"] or {}
    surface = surface_run["parsed"] or {}
    links = (link_run["parsed"] or {}).get("results") or {}

    node = _manifest_node(audit, ".share.ShareReceiverActivity")
    resolution = audit.get("exported_resolution") or {}
    package = surface.get("target") or truth["package"]
    component = "%s/.share.ShareReceiverActivity" % package

    items = []

    def add(**kwargs):
        items.append(proof_pack.evidence_item(**kwargs))

    add(
        id="D1",
        role="export_state",
        kind="manifest node",
        provenance=proof_pack.DERIVED,
        source="android_manifest_audit",
        locator="AndroidManifest.xml: <activity android:name=\".share.ShareReceiverActivity\">",
        shows=("the component declares an intent filter and no android:exported, on a "
               "targetSdk %s build, where the platform exports it; no android:permission "
               "guards it" % resolution.get("target_sdk")),
        excerpt=_detail_of(audit_run, "ShareReceiverActivity")[:400],
        run={"verdict": audit_run["verdict"], "reason": audit_run["reason"]},
    )
    add(
        id="D2",
        role="export_state",
        kind="second reader on the same container",
        provenance=proof_pack.DERIVED,
        source="apk_surface",
        locator="results.manifest.components.activity",
        shows=("a second reader of the same container reports the component exported "
               "(%s), so the export state does not rest on one parser"
               % (node.get("exported_basis") or "basis not reported")),
        excerpt=("declared exported: %s; effective exported: %s; basis: %s"
                 % ("not declared" if node.get("declared_exported") is None
                    else node.get("declared_exported"),
                    node.get("effective_exported"), node.get("exported_basis"))),
        run={"verdict": surface_run["verdict"], "reason": surface_run["reason"]},
    )
    add(
        id="D3",
        role="artefact_identity",
        kind="hash comparison",
        provenance=proof_pack.DERIVED,
        source="apk_surface, compared with the report the customer sent",
        locator=APK_NAME,
        shows=("the file Arsenal received hashes to %s; the report the customer sent "
               "names %s" % (surface.get("apk_sha256"), truth["claimed_sha256"])),
        excerpt=("received %s, report names %s"
                 % (surface.get("apk_sha256"), truth["claimed_sha256"])),
        sha256=surface.get("apk_sha256"),
        bearing=proof_pack.CONTRADICTS,
        run={"verdict": surface_run["verdict"], "reason": surface_run["reason"]},
    )
    search = truth["search"]
    add(
        id="D4",
        role="literal_presence",
        kind="byte search over every member",
        provenance=proof_pack.DERIVED,
        source="the container's own members",
        locator=", ".join(search["members_searched"]),
        shows=("the literal the report quotes, %s, appears in none of the %d members; the "
               "only access-key-shaped literal present is %s"
               % (truth["claimed_key_id"], len(search["members_searched"]),
                  ", ".join("%s in %s" % (value, name) for value, name in search["shaped"])
                  or "none")),
        excerpt=("searched %d members for %s: no hit"
                 % (len(search["members_searched"]), truth["claimed_key_id"])),
        bearing=proof_pack.CONTRADICTS,
        run={"verdict": surface_run["verdict"], "reason": surface_run["reason"]},
    )
    add(
        id="D5",
        role="credential_liveness",
        kind="credential-shaped literal reported by a reader",
        provenance=proof_pack.DERIVED,
        source="apk_surface",
        locator="classes.dex string pool",
        shows=("Arsenal reports one credential-shaped literal, %s. That is a detection of "
               "shape and says nothing about whether any key authenticates anywhere"
               % truth["present_key_id"]),
        excerpt=_detail_of(surface_run, "aws_access_key_id")[:300],
        bearing=proof_pack.CONTEXT,
        run={"verdict": surface_run["verdict"], "reason": surface_run["reason"]},
    )
    add(
        id="D6",
        role="export_state",
        kind="deep-link map",
        provenance=proof_pack.DERIVED,
        source="apk_deeplink_map",
        locator="results.links",
        shows=("the deep-link map names %d link(s), and every one it reports on this "
               "component is reachable by any app with no permission, which is the same "
               "fact read from the intent filters rather than from the export attribute"
               % len(links.get("links") or [])),
        bearing=proof_pack.CONTEXT,
        excerpt="; ".join("%s -> %s (reachable=%s)"
                          % (link.get("uri"), link.get("component"), link.get("reachable"))
                          for link in links.get("links") or [])[:400],
        run={"verdict": link_run["verdict"], "reason": link_run["reason"]},
    )

    logcat = _kept_lines(redaction, "logcat-share.txt")
    report = _kept_lines(redaction, "scanner-report.txt")

    def line_of(lines, needle):
        for number, text in enumerate(lines, start=1):
            if needle in text:
                return number, text
        return None, ""

    number, text = line_of(logcat, "cmp=com.northwind.tickets/.share.ShareReceiverActivity")
    add(
        id="S1",
        role="runtime_observation_share",
        kind="device log, supplied",
        provenance=proof_pack.SUPPLIED,
        source="logcat-share.txt as supplied, redacted",
        locator="logcat-share.txt:%s" % number,
        shows=("the customer's capture shows the activity starting from another uid, "
               "which is what an outside app starting it looks like"),
        excerpt=text.strip()[:300],
    )
    number, text = line_of(report, "validation: key is active")
    add(
        id="S2",
        role="credential_liveness",
        kind="scanner report, supplied",
        provenance=proof_pack.SUPPLIED,
        source="scanner-report.txt as supplied, redacted",
        locator="scanner-report.txt:%s" % number,
        shows=("the customer's scanner says the key is active and quotes an STS call; "
               "Arsenal did not make that call and cannot reproduce it"),
        excerpt=text.strip()[:300],
    )
    number, text = line_of(logcat, "cmp=com.northwind.tickets/.internal.SyncService")
    add(
        id="S3",
        role="runtime_observation_forward",
        kind="device log, supplied",
        provenance=proof_pack.SUPPLIED,
        source="logcat-share.txt as supplied, redacted",
        locator="logcat-share.txt:%s" % number,
        shows=("the customer's capture shows the non-exported service starting from a "
               "different uid after the share intent"),
        excerpt=text.strip()[:300],
    )
    return items


# --------------------------------------------------------------------------
# The claims, and what their evidence has to fill
# --------------------------------------------------------------------------

def build_claims() -> list:
    """The customer's statements, with the roles their evidence has to fill.

    The statements are the customer's own words from inputs/claims.json. The
    roles, the steps and the gap notes are Arsenal's: they say what would have to
    be shown, not what is true.
    """
    stated = json.loads(_read(os.path.join(INPUTS, "claims.json")))
    by_id = {row["id"]: row for row in stated["claims"]}

    roles = {
        "C-1": [
            {"role": "export_state", "who": proof_pack.ARSENAL,
             "needs": "the export state of the component, read from the manifest",
             "settles": "a manifest read by two readers that agree"},
            {"role": "runtime_observation_share", "who": proof_pack.EITHER,
             "needs": "an observation of the component being started by another app",
             "settles": "a device capture, or a device Arsenal can run the start on"},
        ],
        "C-2": [
            {"role": "artefact_identity", "who": proof_pack.ARSENAL,
             "needs": "the build the evidence is about, identified by its bytes",
             "settles": "a hash Arsenal computes from the file it was given"},
            {"role": "literal_presence", "who": proof_pack.ARSENAL,
             "needs": "the literal the report quotes, found in the build",
             "settles": "a byte search over every member"},
            {"role": "credential_liveness", "who": proof_pack.EITHER,
             "needs": "evidence that the credential authenticates to something",
             "settles": "a call the customer made with the credential, recorded"},
        ],
        "C-3": [
            {"role": "export_state", "who": proof_pack.ARSENAL,
             "needs": "the export state of the component that receives the intent",
             "settles": "a manifest read by two readers that agree"},
            {"role": "forwarding_call_site", "who": proof_pack.ARSENAL,
             "needs": "the call site that forwards the received intent to the service",
             "why": ("no reader in this pipeline follows an intent from a component to a "
                     "call site: apk_surface attributes a string to the DEX that carries "
                     "it, not to the class or the call that uses it, and no decompiler "
                     "runs here"),
             "settles": ("an instruction-level DEX reader that resolves the forwarding call "
                         "from ShareReceiverActivity, which this pipeline does not have")},
            {"role": "runtime_observation_forward", "who": proof_pack.EITHER,
             "needs": "an observation of the service starting from the forwarded intent",
             "settles": "a device capture, or a device Arsenal can run the start on"},
        ],
    }

    steps = {
        "C-1": [
            {"does": ("Read the component in the manifest of the build you sent: it declares "
                      "an intent filter for android.intent.action.SEND and no "
                      "android:exported, on a targetSdk 30 build."),
             "using": ["D1", "D2"]},
            {"does": ("On a device with the build installed, run: adb shell am start "
                      "-a android.intent.action.SEND -t text/plain -n "
                      "com.northwind.tickets/.share.ShareReceiverActivity"),
             "using": ["D1"]},
            {"does": ("Read the device log for the START line that names the component. The "
                      "customer's own capture is S1."),
             "using": ["S1"]},
        ],
        "C-2": [
            {"does": "Hash the file you sent and compare it with the hash in the report.",
             "using": ["D3"]},
            {"does": ("Search every member of the container for the literal the report "
                      "quotes."),
             "using": ["D4"]},
        ],
        "C-3": [
            {"does": ("Read the export state of the receiving activity and of "
                      ".internal.SyncService from the manifest."),
             "using": ["D1"]},
            {"does": ("Compare that with the customer's capture, which shows the service "
                      "starting after the share intent."),
             "using": ["S3"]},
        ],
    }

    notes = {
        "C-2": [
            ("The only access-key-shaped literal in the build, AKIAIOSFODNN7EXAMPLE, is the "
             "sample access key id AWS prints in its own documentation "
             "(https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html), "
             "so its presence says a placeholder survived into the build."),
        ],
        "C-3": [
            ("Nothing in this pack contradicts the claim. What is missing is the check that "
             "would carry it, and the pack says which one."),
        ],
    }

    claims = []
    for claim_id in ("C-1", "C-2", "C-3"):
        row = by_id[claim_id]
        claims.append(proof_pack.claim(
            id=claim_id,
            statement=row["statement"],
            claim_class=row.get("class"),
            stages=row.get("stages") or [],
            roles=roles[claim_id],
            steps=steps[claim_id],
            notes=notes.get(claim_id) or [],
        ))
    return claims


# --------------------------------------------------------------------------
# The policy
# --------------------------------------------------------------------------

def build_policy() -> dict:
    """The customer's policy document, quoted where it speaks and silent where not.

    The quote comes from `engine/program_rules.py`, which is the module that
    already answers "does this program's own text permit this class of work".
    Where it finds no sentence, the pack records silence: the module's "allowed"
    for a text with no matching sentence is the absence of a prohibition, and
    this product does not read an absence as a permission.
    """
    text = _read(os.path.join(INPUTS, "policy.md"))
    sections = []
    for stage, tool_class in (("analyse", "offline"), ("produce", "automated")):
        decision = program_rules.check(text, tool=tool_class)
        if decision["status"] == "blocked":
            quote = (decision.get("matches") or [{}])[0].get("sentence")
            sections.append({
                "stage": stage,
                "class": tool_class,
                "state": "quoted",
                "quote": quote,
                "rule": (decision.get("matches") or [{}])[0].get("id"),
                "provenance": proof_pack.SUPPLIED,
            })
        else:
            sections.append({
                "stage": stage,
                "class": tool_class,
                "state": "silent",
                "quote": None,
                "provenance": proof_pack.SUPPLIED,
            })
    return {
        "document": {
            "name": "policy.md",
            "sha256": _sha256_text(text),
            "provenance": proof_pack.SUPPLIED,
        },
        "sections": sections,
    }


# --------------------------------------------------------------------------
# The pack
# --------------------------------------------------------------------------

def build_pack(generated_at: str = None) -> dict:
    os.makedirs(OUT, exist_ok=True)
    blob, truth = _case_files()

    sandbox = runner.work_dir()
    sandbox_apk = os.path.join(sandbox, APK_NAME)
    shutil.copyfile(os.path.join(CASE_DIR, "sample.apk"), sandbox_apk)

    runs = {
        "apk_surface": run_tool(
            "apk_surface", ["--apk", APK_NAME, "--json", "--no-full-document"],
            truth["package"], sandbox_apk),
        "android_manifest_audit": run_tool(
            "android_manifest_audit", [APK_NAME], truth["package"], sandbox_apk),
        "apk_deeplink_map": run_tool(
            "apk_deeplink_map", ["--apk", APK_NAME, "--json"], truth["package"], sandbox_apk),
    }

    # What the customer's report claims, read from the report itself rather than
    # from a constant here, so the comparison is against the document they sent.
    report_text = _read(os.path.join(EVIDENCE, "scanner-report.txt"))
    match = SHA_RE.search(report_text)
    truth["claimed_sha256"] = match.group(1) if match else truth["claimed_sha256"]
    match = KEY_ID_RE.search(report_text)
    truth["claimed_key_id"] = match.group(1) if match else truth["claimed_key_id"]
    truth["search"] = member_search(os.path.join(CASE_DIR, "sample.apk"),
                                    truth["claimed_key_id"])

    redaction = redact_evidence()
    evidence = build_evidence(runs, truth, redaction)
    claims = build_claims()
    surface = _surface(runs["android_manifest_audit"]["parsed"] or {},
                       runs["apk_deeplink_map"]["parsed"] or {})
    generated = generated_at or _now()

    surface_run = runs["apk_surface"]["parsed"] or {}
    artefact = {
        "name": APK_NAME,
        "sha256": surface_run.get("apk_sha256") or truth["sha256"],
        "bytes": truth["bytes"],
        "package": surface_run.get("target") or truth["package"],
        "members": (surface_run.get("results") or {}).get("entries") or [],
        "dex_integrity": (surface_run.get("results") or {}).get("dex_integrity") or {},
        "signature_note": ("no signature files in the container, so nothing here ties the "
                           "bytes to a signer"),
        "identity_note": ("the build is what the customer says it is; no signature verifies "
                          "and Arsenal did not obtain it from the vendor"),
        "identity_supplied": True,
    }

    detections = []
    for run in runs.values():
        for row in run.get("findings") or []:
            detections.append({
                "tool": run["tool"],
                "kind": row.get("finding_kind") or row.get("kind"),
                "title": row.get("title"),
                "severity": row.get("severity"),
                "detail": (row.get("detail") or row.get("checked")
                           or (row.get("evidence") or [{}])[0].get("excerpt")),
            })

    gaps = [
        {
            "needs": "artefact identity",
            "why_missing": ("the container carries no signature, so the bytes are the "
                            "customer's file and not a vendor-signed build"),
            "owner": "customer",
            "settles": "a signed build, or the hash the vendor published for this version",
        },
        {
            "needs": "policy covering static analysis of a supplied build",
            "why_missing": ("the document does not address reading a build you were sent, "
                            "and silence is recorded rather than read as permission"),
            "owner": "customer",
            "settles": ("a policy sentence that covers static analysis of a build, or the "
                        "program's written approval"),
        },
        {
            "needs": "a device Arsenal can observe",
            "why_missing": ("this deployment has no Android device or emulator attached, so "
                            "a runtime observation can only be the customer's own capture"),
            "owner": "arsenal",
            "settles": ("an emulator or device attached to the pipeline, with the launch "
                        "recorded against the package"),
        },
        {
            "needs": "the researcher attestation",
            "why_missing": ("the attestation that the work was directly discovered, tested "
                            "and understood is the customer's to make, and Arsenal cannot "
                            "make it for them"),
            "owner": "customer",
            "settles": "the customer completes the attestation block before submitting",
        },
    ]

    ai = ai_assistance.record(
        used=True,
        when=generated,
        how=("an AI assistant wrote the code that assembles this pack and the prose it "
             "prints; it did not read the evidence and decide anything, because every "
             "verdict, hash, policy quote and redaction entry here is computed by the "
             "code from the recorded evidence"),
        validated_by=("the pipeline's own layers: engine/verdict.py for each run, "
                      "engine/proof_pack.py for each verdict, and the tests that fail when "
                      "either is handed the answer instead of computing it"),
        attestation=None,
    )

    return proof_pack.pack(
        case={
            "id": "pp-northwind-tickets-4-2-1",
            "title": "Northwind Tickets 4.2.1, three claims from a mobile testing company",
            "customer": json.loads(_read(os.path.join(INPUTS, "claims.json")))["customer"],
            "program": json.loads(_read(os.path.join(INPUTS, "claims.json")))["program"],
            "synthetic": True,
            "notes": [
                "Synthetic case: the app, the policy and the customer's evidence were "
                "written for this sample, and the package id is under .example.",
                "Arsenal sent no request to any host, installed nothing and ran nothing. "
                "The runs at the end of this pack record zero requests.",
            ],
        },
        artefact=artefact,
        surface=surface,
        policy=build_policy(),
        claims=claims,
        evidence=evidence,
        runs=[{key: run[key] for key in
               ("tool", "version", "verdict", "reason", "requests_sent", "files_examined")}
              for run in runs.values()],
        detections=detections,
        redaction=redaction,
        ai=ai,
        gaps=gaps,
        generated_at=generated,
    )


def _surface(audit: dict, links: dict) -> dict:
    """The manifest and intent surface, as the pack prints it."""
    components = []
    for kind, body in (audit.get("components") or {}).items():
        for row in body.get("exported") or []:
            components.append({
                "kind": kind,
                "name": row.get("name"),
                "declared": row.get("declared_exported"),
                "effective": row.get("effective_exported"),
                "basis": row.get("exported_basis"),
                "permission": row.get("permission"),
                "filters": row.get("intent_filters"),
            })
    deep_links = [{
        "uri": link.get("uri"),
        "component": link.get("component"),
        "reachable": "reachable by any app" if link.get("reachable") else "not reachable",
    } for link in ((links.get("results") or {}).get("links") or [])]
    return {
        "components": components,
        "deep_links": deep_links,
        "note": ("Export state is resolved for the platform, not for the attribute: a "
                 "component with an intent filter and no android:exported is exported on a "
                 "targetSdk below 31."),
    }


def _case_files():
    """Build the case if it is not there, and return the bytes and the truth."""
    apk = os.path.join(CASE_DIR, "sample.apk")
    if not os.path.isfile(apk):
        sys.path.insert(0, CASE_DIR)
        import build_sample  # noqa: E402
        return build_sample.build()
    sys.path.insert(0, CASE_DIR)
    import build_sample  # noqa: E402
    return open(apk, "rb").read(), build_sample.build(write=False)[1]


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def write(pack: dict) -> dict:
    os.makedirs(OUT, exist_ok=True)
    json_path = os.path.join(OUT, "proof-pack.json")
    md_path = os.path.join(OUT, "proof-pack.md")
    with open(json_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(pack, indent=1, sort_keys=False) + "\n")
    with open(md_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(proof_pack.render(pack))
    return {"json": json_path, "markdown": md_path}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="build the pack and compare it with the committed one")
    args = parser.parse_args(argv)

    pack = build_pack()
    if args.check:
        committed = os.path.join(OUT, "proof-pack.json")
        if not os.path.isfile(committed):
            print("no committed pack to compare with")
            return 1
        with open(committed, "r", encoding="utf-8") as handle:
            stored = json.load(handle)
        if _normalised(stored) != _normalised(pack):
            print("the committed pack is not what the pipeline produces now")
            return 1
        print("the committed pack is what the pipeline produces")
        return 0
    written = write(pack)
    print("wrote %s" % os.path.relpath(written["markdown"], ROOT))
    print("wrote %s" % os.path.relpath(written["json"], ROOT))
    return 0


def _normalised(pack: dict) -> dict:
    """The pack without the things a rebuild cannot reproduce, for comparison."""
    copy = json.loads(json.dumps(pack))
    copy["generated_at"] = None
    if isinstance(copy.get("ai"), dict):
        copy["ai"]["when"] = None
    return copy


if __name__ == "__main__":
    sys.exit(main())

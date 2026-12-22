#!/usr/bin/env python3
# CATEGORY: Build
# -*- coding: utf-8 -*-
"""Read one Android package with the tools a package needs, inside a closed container.

Three readers, each answering a question the stdlib walk cannot:

  dex_surface  androguard - the manifest as Android reads it (every component,
               exported or not, the permission that guards it and the filters it
               answers), the DEX tables, the credential-shaped literals with the
               DEX they sit in, and the certificate the package carries;
  manifest     apktool - the decoded manifest as XML, the resource table, and the
               config files a hunt reads: the network security config, the backup
               rules, the file-provider paths;
  decompile    jadx - what the code does with what it receives: endpoints, WebView
               configuration, JavaScript bridges, intent extras read, crypto calls.

They run in `curated-arsenal/security-lab-deep`: the package read-only at
/target/<name>, /out a bounded tmpfs mounted noexec, no network, a read-only
root, every capability dropped, no new privileges, 4 GB of memory, 512 pids, and
a wall clock per reader clamped at 900 seconds.

What this tool refuses, and says so by name:

  * a reader outside the three is `unknown_reader`, before a container exists;
  * a question this image cannot answer is `tool_absent` and names the tool that
    would answer it - apksigner for a verified signature, aapt2 for resolved
    resources, yara for secrets outside a DEX, a dataflow engine for whether an
    exported component is exploitable, the first image's ELF readers for native
    libraries. A report that is short because a tool was missing must not read
    like a report that is short because there was nothing to find;
  * no container runtime is `no_container_runtime` and nothing is read on the
    host, because a fallback is the boundary gone.

What a finding here is, and is not: an exported component with no permission is
reachable by any app on the device, which is a fact about the manifest; whether
reaching it does anything harmful needs the flow, which this image does not
compute. Every finding carries that in `why_it_matters` rather than leaving it to
be assumed.

Usage:
    python security_lab_deep.py --reader dex_surface --apk ./package.apk [--json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name; the engine is found from the repository root.
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import _contract  # noqa: E402

# It reads a package and sends nothing: the reading is the evidence.
_contract.count_requests()
_contract.count_reads()

from engine import security_lab_deep as deep  # noqa: E402

TOOL = "security_lab_deep"

DANGEROUS_PERMISSIONS = (
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.READ_CONTACTS", "android.permission.READ_CALL_LOG",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.QUERY_ALL_PACKAGES", "android.permission.BIND_ACCESSIBILITY_SERVICE",
)

SEVERITY_BY_SHAPE = {
    "private_key_header": "high", "aws_access_key_id": "high", "stripe_key": "high",
    "slack_token": "high", "google_api_key": "medium", "google_oauth_client": "low",
    "jwt": "medium", "bearer_literal": "medium",
}


def _hash_and_count(path):
    """The package's sha256, and the bytes this process read to compute it."""
    digest = hashlib.sha256()
    read = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            read += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), read


def _component_findings(summary, package_sha):
    findings = []
    components = (summary or {}).get("components") or {}
    for item in components.get("items") or []:
        exported = item.get("exported")
        filters = item.get("intent_filters") or []
        guard = item.get("permission") or item.get("read_permission") or item.get("write_permission")
        # An explicit exported="false" is closed whatever filters it carries. A
        # component with a filter and no flag is exported on the API levels this
        # package targets, so the absent flag is reported as absent, not guessed.
        if exported is False:
            continue
        if exported is None and not filters:
            continue
        if guard:
            continue
        actions = sorted({action for entry in filters for action in (entry.get("actions") or [])
                          if action})
        findings.append(_contract.finding(
            title="%s exported with no permission: %s" % (item.get("tag"), item.get("name")),
            severity="medium",
            confidence="firm" if exported is True else "tentative",
            kind="android_exposed_component",
            detail=("the manifest declares %s %s %s and no android:permission guards it; "
                    "actions: %s" % (
                        item.get("tag"), item.get("name"),
                        "exported=\"true\"" if exported is True
                        else "with an intent filter and no exported flag",
                        ", ".join(actions[:6]) or "none declared")),
            checked="read the manifest AXML inside the container from %s" % package_sha,
            evidence_items=[_contract.evidence("manifest_component", item.get("name") or "",
                                               json.dumps({"exported": exported,
                                                           "actions": actions[:6]}))],
            why_it_matters=("any app on the device can send this component an intent; that is "
                            "reachability, not exploitability - whether what it does with the "
                            "intent is harmful needs the dataflow this image does not compute"),
            remediation="set android:exported=\"false\" unless another app must reach it, and guard it with a signature permission when one must.",
        ))
    return findings


def _secret_findings(summary, package_sha):
    findings = []
    dex = (summary or {}).get("dex") or {}
    packages = {row.get("dex"): row.get("top_packages") or [] for row in dex.get("per_dex") or []}
    for item in dex.get("literals") or []:
        shape = item.get("shape")
        findings.append(_contract.finding(
            title="%s-shaped literal in DEX %s" % (shape, item.get("dex")),
            severity=SEVERITY_BY_SHAPE.get(shape, "medium"),
            confidence="tentative",
            kind="hardcoded_secret",
            detail=("a %s-shaped literal is in the string pool of DEX %s, whose largest "
                    "packages are %s: %s" % (
                        shape, item.get("dex"),
                        ", ".join((packages.get(item.get("dex")) or [])[:3]) or "unknown",
                        item.get("literal"))),
            checked="read the DEX string pools inside the container from %s" % package_sha,
            evidence_items=[_contract.evidence("dex_string", shape, item.get("literal") or "")],
            why_it_matters=("a literal in a string pool is a shape, not a live credential; the DEX "
                            "it sits in is what separates the app's own code from a bundled SDK, "
                            "and a public SDK key is not a secret"),
            remediation="if the literal is a live credential, rotate it and fetch it at run time; if it is an SDK key, confirm which project it belongs to before reporting it.",
        ))
    return findings


def _build_findings(summary, package_sha):
    findings = []
    manifest = (summary or {}).get("manifest") or {}
    insecure = []
    if str(manifest.get("debuggable") or "").lower() == "true":
        insecure.append("android:debuggable=\"true\"")
    if str(manifest.get("allow_backup") or "").lower() == "true":
        insecure.append("android:allowBackup=\"true\"")
    if str(manifest.get("uses_cleartext") or "").lower() == "true":
        insecure.append("android:usesCleartextTraffic=\"true\"")
    if insecure:
        findings.append(_contract.finding(
            title="the build declares %s" % ", ".join(insecure),
            severity="medium",
            confidence="firm",
            kind="android_insecure_build",
            detail="the decoded manifest declares %s" % ", ".join(insecure),
            checked="read the decoded manifest inside the container from %s" % package_sha,
            evidence_items=[_contract.evidence("manifest_attribute", name.split("=")[0],
                                               name.split("=")[-1]) for name in insecure],
            why_it_matters=("a debuggable build lets a debugger attach, and a backup that is "
                            "allowed lets an app with the backup permission take the app's data"),
            remediation="turn both off in the release build; a cleartext allowance belongs in a network security config, scoped to the hosts that need it.",
        ))
    return findings


def _permission_findings(summary, package_sha):
    findings = []
    components = (summary or {}).get("components") or {}
    declared = (summary or {}).get("permissions") or []
    dangerous = [name for name in declared if name in DANGEROUS_PERMISSIONS]
    if not dangerous:
        return findings
    findings.append(_contract.finding(
        title="%d dangerous permissions declared" % len(dangerous),
        severity="low",
        confidence="firm",
        kind="android_dangerous_permission",
        detail="the manifest declares: %s" % ", ".join(sorted(dangerous)),
        checked="read the manifest inside the container from %s" % package_sha,
        evidence_items=[_contract.evidence("permission", name, "declared") for name in sorted(dangerous)],
        why_it_matters="each one reaches something the person using the app would expect to be asked about",
        remediation="none for the analyst: this is context for what a component can do once reached.",
    ))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Read one Android package with the allow-listed deep readers, in a closed container.")
    parser.add_argument("--reader", required=True,
                        help="one of: %s (absent, and refused by name: %s)"
                             % (", ".join(deep.readers()), ", ".join(deep.absent_readers())))
    parser.add_argument("--apk", required=True, help="the package to read")
    parser.add_argument("--timeout", type=int, default=None,
                        help="wall clock in seconds, clamped to the reader's own")
    parser.add_argument("--json", action="store_true", help="print the whole document as JSON")
    args = parser.parse_args(argv)

    path = os.path.abspath(args.apk)
    if not os.path.isfile(path):
        return _emit(_contract.not_checked(
            tool=TOOL, target=path,
            reason="not a file on this host: %s" % path, check="read"), args.json)

    package_sha, read_bytes = _hash_and_count(path)
    document = deep.run_reader(args.reader, path, timeout=args.timeout)

    if document.get("status") != "ok":
        refusal = (document.get("refusal") or {})
        # A refusal is a result: it says the answer cannot be given and why. It is
        # never a clean package, and the class is the first thing a reader sees.
        return _emit(_contract.not_checked(
            tool=TOOL, target=path,
            reason="%s: %s" % (refusal.get("class") or "refused", refusal.get("detail") or ""),
            check=refusal.get("class") or "read",
            results={"reader": args.reader, "refusal": refusal,
                     "package": {"sha256": package_sha, "size": read_bytes},
                     "questions": deep.questions()}), args.json)

    summary = deep.summary_of(document)
    if summary is None:
        return _emit(_contract.not_checked(
            tool=TOOL, target=path,
            reason="the reader exited 0 but printed no JSON summary, so nothing was read",
            check="read",
            results={"reader": args.reader, "stdout_head": (document.get("stdout") or "")[:400]}),
            args.json)

    findings = []
    if args.reader == "dex_surface":
        findings.extend(_component_findings(summary, package_sha))
        findings.extend(_secret_findings(summary, package_sha))
        findings.extend(_permission_findings(summary, package_sha))
    elif args.reader == "manifest":
        findings.extend(_build_findings(summary, package_sha))

    payload = _contract.report(
        tool=TOOL,
        target=path,
        status="completed",
        summary=None,
        findings=findings,
        results={
            "reader": args.reader,
            "package": {"sha256": package_sha, "size": read_bytes},
            "questions": deep.questions(),
            "summary": summary,
            "container": document.get("containment"),
            "image": document.get("image"),
            "image_id": document.get("image_id"),
            "truncated": document.get("truncated", False),
            "duration_ms": document.get("duration_ms"),
        },
        extra={
            # What this run was able to answer, and what it could not: the gap is
            # part of the report, not something a reader has to notice.
            "answered": sorted([question for question, rows in deep.QUESTIONS.items()
                                if args.reader in rows]),
            "not_answered": sorted(
                [question for question, rows in deep.QUESTIONS.items()
                 if args.reader not in rows]),
            "absent_readers": {name: row for name, row in deep.ABSENT.items()},
            "evidence_source": "the file itself: %d bytes read from %s, and no request sent"
                               % (read_bytes, package_sha),
        },
    )
    return _emit(payload, args.json)


def _emit(payload, as_json):
    if as_json:
        print(json.dumps(payload, indent=1))
        return 0 if payload.get("status") == "completed" else 2
    print(payload.get("summary") or "")
    for finding in payload.get("findings") or []:
        print("- [%s] %s" % (finding.get("severity"), finding.get("title")))
    for note in payload.get("diagnostics") or []:
        print("! %s: %s" % (note.get("check"), note.get("message")))
    return 0 if payload.get("status") == "completed" else 2


if __name__ == "__main__":
    sys.exit(main())

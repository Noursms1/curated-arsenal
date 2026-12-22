# -*- coding: utf-8 -*-
"""Diff two builds of the same package by what changed where a hunt starts.

This is not a file diff. Two builds of an app differ in thousands of bytes and
almost none of them matter. What decides where a hunt begins is narrow: a
component that became reachable by an unprivileged app, an intent filter that
added a way in, a permission the app now holds, a deep link that did not exist,
a native library that arrived, a signing identity that changed, and an SDK level
that changed what "exported" even means.

The ranking is the point. A component that is newly exported with no permission
guard and a new filter is the highest-value signal this tool can produce, and the
summary says it in that order instead of leaving it in a table for the reader to
notice.

**A baseline is what makes this useful.** Most programs have no previous build
here yet, so the first run has nothing to compare against. Point the tool at a
store - `--baseline-store DIR` - and the first run records the surface of that
build and says so; the second run reads the record and produces the delta. A
record is also written by `--record-out FILE`, and a comparison can be made
directly with `--previous OLD.apk` or `--baseline RECORD.json`.

The package is read by `_apk_package`, which uses `android_manifest_audit` for
the manifest, `apk_surface` for the DEX and `apk_provenance` for the signing
certificates - the readers this catalogue already had. Nothing is installed,
executed or sent; zero network requests and one local file per side.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile

import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))
import _contract  # noqa: E402
import _apk_package as package_reader  # noqa: E402

__version__ = "1.0.0"

TOOL_ID = "apk_version_diff"
RECORD_SUFFIX = ".json"

SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _refuse(kind, detail):
    print(json.dumps({"tool": TOOL_ID, "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


# ---------------------------------------------------------------------------
# Reading a component's reach
# ---------------------------------------------------------------------------

def reachable(component):
    """Whether an unprivileged app on the device can start this component."""
    return bool(component.get("exported")) and not component.get("permission") \
        and component.get("enabled", True)


def _component_map(record):
    return {(item["kind"], item["name"]): item for item in record.get("components") or []}


def _describe(component):
    """A component as a person reads it, from a record entry or a delta entry."""
    return "%s %s" % (component.get("kind"), component.get("name") or component.get("component"))


def _why_newly_reachable(previous, current):
    reasons = []
    if not previous.get("exported") and current.get("exported"):
        reasons.append("became exported (%s)" % current.get("exported_basis"))
    if previous.get("permission") and not current.get("permission"):
        reasons.append("its guard was removed (%s)" % previous.get("permission"))
    if not previous.get("enabled", True) and current.get("enabled", True):
        reasons.append("it was disabled in the previous build and is enabled now")
    if previous.get("permission") and current.get("permission") != previous.get("permission"):
        reasons.append("its permission changed from %s to %s"
                       % (previous.get("permission"), current.get("permission")))
    return "; ".join(reasons) or "it is reachable now and was not before"


def _signing_key(record):
    signing = record.get("signing") or {}
    return (tuple(signing.get("schemes") or []),
            tuple(sorted(item.get("sha256") or "" for item in signing.get("signers") or [])))


# ---------------------------------------------------------------------------
# The delta
# ---------------------------------------------------------------------------

def diff(previous, current):
    """What changed between two surface records, ranked by new reach."""
    previous_components = _component_map(previous)
    current_components = _component_map(current)
    previous_keys = set(previous_components)
    current_keys = set(current_components)

    added = [current_components[key] for key in sorted(current_keys - previous_keys)]
    removed = [previous_components[key] for key in sorted(previous_keys - current_keys)]

    newly_reachable = []
    no_longer_reachable = []
    filter_changes = []
    for key in sorted(previous_keys & current_keys):
        before, after = previous_components[key], current_components[key]
        before_reach, after_reach = reachable(before), reachable(after)

        added_actions = sorted(set(after.get("actions") or []) - set(before.get("actions") or []))
        removed_actions = sorted(set(before.get("actions") or []) - set(after.get("actions") or []))
        added_links = sorted(set(after.get("deeplinks") or []) - set(before.get("deeplinks") or []))
        removed_links = sorted(set(before.get("deeplinks") or []) - set(after.get("deeplinks") or []))
        if added_actions or removed_actions or added_links or removed_links:
            filter_changes.append({
                "component": after.get("name"),
                "kind": after.get("kind"),
                "actions_added": added_actions,
                "actions_removed": removed_actions,
                "deeplinks_added": added_links,
                "deeplinks_removed": removed_links,
                "new_way_in": bool(after_reach and (added_actions or added_links)),
            })

        entry_points = ["action %s" % action for action in added_actions]
        entry_points += ["deep link %s" % link for link in added_links]
        if after_reach and not before_reach:
            newly_reachable.append({
                "component": after.get("name"),
                "kind": after.get("kind"),
                "why": _why_newly_reachable(before, after),
                "permission": after.get("permission"),
                "reachable_by": "any app on the device" if not after.get("permission") else after.get("permission"),
                "new_entry_points": entry_points,
            })
        elif before_reach and not after_reach:
            no_longer_reachable.append({
                "component": after.get("name"),
                "kind": after.get("kind"),
                "why": ("no longer exported" if before.get("exported") and not after.get("exported")
                        else "a permission now guards it" if after.get("permission")
                        else "it is disabled now"),
            })

    permissions_added = sorted(set(current.get("permissions") or []) - set(previous.get("permissions") or []))
    permissions_removed = sorted(set(previous.get("permissions") or []) - set(current.get("permissions") or []))
    deeplinks_added = sorted(set(current.get("deeplinks") or []) - set(previous.get("deeplinks") or []))
    deeplinks_removed = sorted(set(previous.get("deeplinks") or []) - set(current.get("deeplinks") or []))
    libraries_added = sorted(set(current.get("native_libraries") or []) - set(previous.get("native_libraries") or []))
    libraries_removed = sorted(set(previous.get("native_libraries") or []) - set(current.get("native_libraries") or []))

    previous_signing, current_signing = _signing_key(previous), _signing_key(current)
    signing_changed = {
        "changed": previous_signing != current_signing,
        "previous": {"schemes": previous_signing[0], "signers": list(previous_signing[1])},
        "current": {"schemes": current_signing[0], "signers": list(current_signing[1])},
        "why": ("a different certificate signs this build" if previous_signing[1] != current_signing[1]
                else "the same signer, a different set of schemes" if previous_signing[0] != current_signing[0]
                else "no change"),
    }

    previous_sdk = (previous.get("min_sdk"), previous.get("target_sdk"))
    current_sdk = (current.get("min_sdk"), current.get("target_sdk"))
    sdk_changed = {
        "changed": previous_sdk != current_sdk,
        "previous": {"min_sdk": previous_sdk[0], "target_sdk": previous_sdk[1]},
        "current": {"min_sdk": current_sdk[0], "target_sdk": current_sdk[1]},
        "exported_semantics_changed": _exported_semantics_changed(previous_sdk[1], current_sdk[1]),
    }

    reachable_now = {item["name"] for item in current_components.values() if reachable(item)}
    ranked = []
    for item in newly_reachable:
        score = 100 if (not item["permission"] and item["new_entry_points"]) else (85 if not item["permission"] else 45)
        ranked.append({
            "score": score,
            "signal": "component_newly_reachable",
            "component": item["component"],
            "why": item["why"] + ("" if not item["new_entry_points"]
                                  else "; it also gained %s" % ", ".join(item["new_entry_points"])),
        })
    for change in filter_changes:
        for link in change["deeplinks_added"]:
            if change["component"] in reachable_now:
                ranked.append({"score": 75, "signal": "new_deeplink_on_a_reachable_component",
                               "component": change["component"], "why": "new deep link %s" % link})
    for link in deeplinks_added:
        owner = next((item for item in current_components.values() if link in (item.get("deeplinks") or [])), None)
        if owner and owner["name"] not in reachable_now:
            ranked.append({"score": 35, "signal": "new_deeplink_on_a_component_no_app_can_reach",
                           "component": owner["name"], "why": "new deep link %s" % link})
    if signing_changed["changed"]:
        ranked.append({"score": 60, "signal": "signing_identity_changed", "component": None,
                       "why": signing_changed["why"]})
    for permission in permissions_added:
        ranked.append({"score": 30, "signal": "permission_added", "component": None,
                       "why": "the build now requests %s" % permission})
    if sdk_changed["exported_semantics_changed"]:
        ranked.append({"score": 25, "signal": "exported_semantics_changed", "component": None,
                       "why": "targetSdk %s -> %s changes whether an intent filter exports a component"
                              % (sdk_changed["previous"]["target_sdk"], sdk_changed["current"]["target_sdk"])})
    for library in libraries_added:
        ranked.append({"score": 10, "signal": "native_library_added", "component": None,
                       "why": "new native library %s" % library})
    for item in added:
        if reachable(item):
            ranked.append({"score": 55, "signal": "new_component_that_is_reachable",
                           "component": item["name"],
                           "why": "a component that did not exist in the previous build and any app can reach"})
    ranked.sort(key=lambda item: (-item["score"], item.get("component") or "", item["signal"]))

    empty = not any((newly_reachable, no_longer_reachable, filter_changes, permissions_added,
                     permissions_removed, deeplinks_added, deeplinks_removed, libraries_added,
                     libraries_removed, added, removed, signing_changed["changed"], sdk_changed["changed"]))

    delta = {
        "empty": empty,
        "newly_reachable": newly_reachable,
        "no_longer_reachable": no_longer_reachable,
        "components_added": [{"kind": item["kind"], "name": item["name"],
                              "reachable": reachable(item)} for item in added],
        "components_removed": [{"kind": item["kind"], "name": item["name"]} for item in removed],
        "intent_filter_changes": filter_changes,
        "permissions_added": permissions_added,
        "permissions_removed": permissions_removed,
        "deeplinks_added": deeplinks_added,
        "deeplinks_removed": deeplinks_removed,
        "native_libraries_added": libraries_added,
        "native_libraries_removed": libraries_removed,
        "signing_changed": signing_changed,
        "sdk_changed": sdk_changed,
        "ranked": ranked,
    }
    delta["headline"] = headline(delta, previous, current)
    return delta


def _exported_semantics_changed(previous_target, current_target):
    """Whether the SDK move changes what an intent filter means for export."""
    threshold = package_reader.EXPORTED_ATTRIBUTE_REQUIRED_SDK
    before = previous_target is None or previous_target < threshold
    after = current_target is None or current_target < threshold
    return before != after


def headline(delta, previous, current):
    """The one line that names the highest-value signal first."""
    if delta["newly_reachable"]:
        first = delta["newly_reachable"][0]
        rest = len(delta["newly_reachable"]) - 1
        line = ("%d component(s) newly reachable by an unprivileged app - %s (%s, %s%s)"
                % (len(delta["newly_reachable"]), _describe(first), first["why"],
                   first["reachable_by"],
                   "" if not first["new_entry_points"]
                   else ", and it gained " + ", ".join(first["new_entry_points"])))
        if rest:
            line += "; plus %d more" % rest
        return line + "."
    new_links = [item for item in delta["ranked"] if item["signal"] == "new_deeplink_on_a_reachable_component"]
    if new_links:
        return ("no component became exported, but %d new deep link(s) land on components any app "
                "can already reach - %s."
                % (len(new_links),
                   ", ".join(sorted({item["why"].replace("new deep link ", "") for item in new_links}))[:300]))
    if delta["empty"]:
        return "no change in the attack surface - same components, same export states, same links."
    parts = []
    if delta["permissions_added"]:
        parts.append("%d new permission(s)" % len(delta["permissions_added"]))
    if delta["native_libraries_added"]:
        parts.append("%d new native library(ies)" % len(delta["native_libraries_added"]))
    if delta["signing_changed"]["changed"]:
        parts.append("a different signing identity")
    if delta["sdk_changed"]["changed"]:
        parts.append("SDK %s -> %s" % (delta["sdk_changed"]["previous"]["target_sdk"],
                                       delta["sdk_changed"]["current"]["target_sdk"]))
    if delta["no_longer_reachable"]:
        parts.append("%d component(s) no longer reachable" % len(delta["no_longer_reachable"]))
    if delta["components_removed"]:
        parts.append("%d component(s) removed" % len(delta["components_removed"]))
    return "no new reach - %s." % (", ".join(parts) or "changes that do not add an entry point")


def findings_from(delta, current):
    findings = []
    for item in delta["newly_reachable"]:
        findings.append(_contract.finding(
            title="%s is reachable by an unprivileged app in this build" % _describe(item),
            severity="high" if not item["permission"] else "medium",
            kind="android_exposed_component",
            detail="%s: %s" % (_describe(item), item["why"]),
            checked="compared the previous build's surface record with this build's, component by component",
            evidence_items=[_contract.evidence(
                "manifest", "previous -> current",
                "%s; reachable by %s%s" % (item["why"], item["reachable_by"],
                                           "" if not item["new_entry_points"]
                                           else "; gained " + ", ".join(item["new_entry_points"])))],
            why_it_matters=("a component that answers an intent from any app is an entry point that "
                            "needs no session and no installed privilege"),
            remediation="require a permission on the component, or stop exporting it.",
        ))
    covered = {item["component"] for item in delta["newly_reachable"]}
    for item in delta["ranked"]:
        if item["signal"] != "new_deeplink_on_a_reachable_component" or item["component"] in covered:
            continue
        findings.append(_contract.finding(
            title="%s: %s" % (item["component"], item["why"]),
            severity="medium",
            kind="android_exposed_component",
            detail="%s is already reachable by any app and this build adds an entry point to it: %s"
                   % (item["component"], item["why"]),
            checked="compared the declared links of a component both builds carry",
            why_it_matters="a new URI on a reachable component is a new way to drive it from another app",
        ))
    if delta["signing_changed"]["changed"]:
        findings.append(_contract.finding(
            title="the signing identity changed between the two builds",
            severity="medium",
            kind="apk_signing_identity_changed",
            detail=delta["signing_changed"]["why"],
            checked="parsed and fingerprinted the certificate each scheme carries in both builds",
            evidence_items=[_contract.evidence(
                "signing", "previous -> current",
                "%s -> %s" % (delta["signing_changed"]["previous"]["signers"],
                              delta["signing_changed"]["current"]["signers"]))],
            why_it_matters=("a build signed by a different certificate is not the same publisher's "
                            "build, and a comparison across it describes two different apps"),
        ))
    if delta["sdk_changed"]["exported_semantics_changed"]:
        findings.append(_contract.finding(
            title="the targetSdk change alters what an intent filter exports",
            severity="low",
            kind="android_insecure_build",
            detail=("targetSdk %s -> %s: before 31 an intent filter exported a component with no "
                    "android:exported attribute, and from 31 the attribute is required, so the same "
                    "manifest means a different thing on either side"
                    % (delta["sdk_changed"]["previous"]["target_sdk"],
                       delta["sdk_changed"]["current"]["target_sdk"])),
            checked="compared minSdk and targetSdk and the export basis of every component",
        ))
    return findings


# ---------------------------------------------------------------------------
# The baseline store
# ---------------------------------------------------------------------------

def _store_path(store, record):
    name = SAFE_NAME.sub("-", record.get("package") or "package")
    return os.path.join(store, name + RECORD_SUFFIX)


def write_record(path, record):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=directory, prefix=".record-", suffix=".json")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(record, stream, indent=1, sort_keys=True)
            stream.write("\n")
        os.replace(temporary, path)
    except OSError:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------

def build_report(args):
    _contract.count_reads()
    package = package_reader.read_package(args.apk)
    current = package_reader.surface_record(package)

    previous = None
    source = None
    store_path = None
    if args.previous:
        previous = package_reader.surface_record(package_reader.read_package(args.previous))
        source = "previous_apk"
    elif args.baseline:
        previous = package_reader.read_record(args.baseline)
        source = "baseline_file"
    elif args.baseline_store:
        store_path = _store_path(args.baseline_store, current)
        if os.path.isfile(store_path):
            previous = package_reader.read_record(store_path)
            source = "baseline_store"

    delta = diff(previous, current) if previous is not None else None
    baseline = {"recorded": False, "path": None, "first_run": False}
    if args.baseline_store:
        write_record(store_path, current)
        baseline = {"recorded": True, "path": store_path, "first_run": previous is None}
    if args.record_out:
        write_record(args.record_out, current)
        baseline["record_out"] = args.record_out

    counts = {
        "components": len(current["components"]),
        "exported": sum(1 for item in current["components"] if item["exported"]),
        "reachable": sum(1 for item in current["components"] if reachable(item)),
        "deeplinks": len(current["deeplinks"]),
        "schemes": len({link.split("://", 1)[0] for link in current["deeplinks"] if "://" in link}),
        "permissions": len(current["permissions"]),
        "native_libraries": len(current["native_libraries"]),
    }
    label = "%s %s" % (current["package"] or args.apk,
                       current["version_name"] or current["version_code"] or "")
    label = label.strip()

    if delta is not None:
        summary = "%s vs %s: %s" % (label, previous.get("version_name") or previous.get("version_code") or "the previous build",
                                    delta["headline"])
        findings = findings_from(delta, current)
        status = "completed"
    elif baseline["recorded"]:
        summary = ("%s: baseline recorded, no previous version to compare - %d component(s), %d "
                   "effectively exported, %d reachable by any app, %d deep link(s) over %d scheme(s). "
                   "The next run against this store produces the delta."
                   % (label, counts["components"], counts["exported"], counts["reachable"],
                      counts["deeplinks"], counts["schemes"]))
        findings = []
        status = "completed"
    else:
        summary = ("%s: no previous version given, so there is nothing to compare - the surface is "
                   "%d component(s), %d effectively exported, %d reachable by any app, %d deep link(s) "
                   "over %d scheme(s). Pass --previous, --baseline or --baseline-store to get a delta."
                   % (label, counts["components"], counts["exported"], counts["reachable"],
                      counts["deeplinks"], counts["schemes"]))
        findings = []
        status = "completed"

    results = {
        "apk": current["apk"],
        "package": current["package"],
        "version_code": current["version_code"],
        "version_name": current["version_name"],
        "counts": counts,
        "previous": ({"package": previous.get("package"),
                      "version_code": previous.get("version_code"),
                      "version_name": previous.get("version_name"),
                      "apk_sha256": (previous.get("apk") or {}).get("sha256"),
                      "source": source} if previous is not None else None),
        "baseline": baseline,
        "delta": delta,
        "record": current,
    }
    if delta is None:
        results["note"] = ("a baseline is what makes this tool useful: the first run records what the "
                           "package looks like, and the second run reports what changed")
    payload = _contract.report(
        tool=TOOL_ID,
        target=current["package"] or args.apk,
        status=status,
        summary=summary,
        findings=findings,
        results=results,
        diagnostics=package["diagnostics"],
    )
    payload["version"] = __version__
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apk", required=True, help="the build being read; a local .apk file")
    parser.add_argument("--previous", help="the earlier build, as a local .apk file")
    parser.add_argument("--baseline", help="a surface record written by an earlier run")
    parser.add_argument("--baseline-store", help="a directory that holds one record per package; "
                                                "read when present, written after the run")
    parser.add_argument("--record-out", help="write this build's surface record to this file")
    parser.add_argument("--json", action="store_true", help="print the JSON report (the default shape)")
    args = parser.parse_args(argv)
    try:
        payload = build_report(args)
    except package_reader.Refusal as refusal:
        return _refuse(refusal.kind, refusal.detail)
    print(json.dumps(payload, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

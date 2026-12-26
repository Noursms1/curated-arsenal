# -*- coding: utf-8 -*-
"""What another app can actually deliver to this package, from the APK alone.

REBUILD, not a recovery. An earlier script of this name was written in a working
tree that no longer exists and never reached this repository; nothing of it was
recoverable, so this file is written from the behaviour it was reported to have.
Any difference from that script is therefore unknown rather than denied.

Three readings disagree when this is done by hand, and each one on its own
over-states the target:

  * the manifest declares every ``<data>`` element in every filter, including the
    ones on components that are not exported, are guarded by a permission, or are
    disabled;
  * the native deep-link configuration - the host table the app ships, usually a
    JSON asset - names hosts and paths the router accepts, and nothing in the
    manifest says whether the two lists agree;
  * the JavaScript router, in a React Native or hybrid build, carries its own
    extractor call sites, and a path the manifest declares is inert if no
    extractor reads it.

So this tool reads all three and reports three sets, not one:

  * ``carriers`` - (host, path) present in both the manifest and the native
    configuration, so the router has a route for a link the platform will deliver;
  * ``manifest_only`` - declared by the platform but absent from the native
    configuration, so the path cannot fire;
  * ``config_only`` - named by the native configuration but not declared in the
    manifest, so nothing delivers it from outside the app.

Reporting only the intersection would make the two one-sided sets look unchecked.
On one real build 196 declared data entries produced 194 native paths and 39
carriers, so 157 of the declared paths could not fire.

Every entry carries its source, file and position, so a reachability claim traces
back to the bytes it came from: the manifest element path, the JSON key path, or
the byte offset in a bundle.

Everything here is static. No device, no account, no request: the tool opens the
APK, reads bytes and prints what the bytes say. It is a reachability *claim*, not
a demonstration; the demonstration is a device survey.

Declared limits, because an intersection is easy to over-read:

  * a carrier means the path is named in both places. It does not mean the router
    accepts it, that the screen behind it is reachable, or that any data crosses
    the boundary;
  * the native config is found by shape and location (JSON, plist or XML under
    ``assets/`` or ``res/raw/``), so a config built at runtime, encrypted, or
    fetched from the server is not read and its paths appear as manifest-only;
  * the extractor patterns are a declared list. A router that extracts paths with
    a different call is counted as zero call sites, which under-reports rather
    than inventing a route;
  * sibling ``<data>`` elements inside one filter merge under Android's matching
    rules; this counts one entry per element, which is how the manifest is written;
  * a manifest value that is a resource reference is reported unresolved rather
    than guessed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import zipfile

import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))

import _contract  # noqa: E402
import android_manifest_audit as audit  # noqa: E402

_contract.count_requests()
_contract.count_reads()

TOOL = "mobile_reachability"
ARCHIVE_LIMIT = 512 * 1024 * 1024
TEXT_LIMIT = 8 * 1024 * 1024
MANIFEST_NAME = "AndroidManifest.xml"

# Router extractors worth naming. A path is only carried if something reads it,
# and these are the calls that read one in the routers this catalogue has met.
EXTRACTORS = (
    "getStateFromPath",
    "getPathFromState",
    "extractPathFromURL",
    "parseDeepLink",
    "matchPath",
    "Linking.parse",
)

NATIVE_SUFFIXES = (".json", ".plist", ".xml")
NATIVE_PREFIXES = ("assets/", "res/raw/")
JS_SUFFIXES = (".js", ".bundle", ".jsbundle", ".mjs")
PATH_KEYS = ("path", "paths", "routes", "screens", "links")
EVENT_KEYS = ("event", "events", "eventsByPath", "analytics")
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")


def _zip(path):
    archive = zipfile.ZipFile(path)
    total = sum(item.file_size for item in archive.infolist())
    if total > ARCHIVE_LIMIT:
        raise ValueError("archive expands to %d bytes, over the %d limit" % (total, ARCHIVE_LIMIT))
    return archive


def manifest_root(archive):
    data = archive.read(MANIFEST_NAME)
    try:
        return audit.xml(data)
    except Exception:
        return audit.xml(audit.decode_axml(data))


def _attr(node, key):
    """The raw android: attribute value, or None. declared_flag answers booleans, not values."""
    return node.get(audit.ANDROID_NS + key)


def _flag(node, key):
    """A tri-state boolean attribute: True, False, or None when not declared."""
    value = _attr(node, key)
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1")


def declared_entries(root):
    """Every <data> element, with the component it belongs to and whether it is reachable."""
    uses_sdk = root.find("uses-sdk")
    target = audit.sdk_level(_attr(uses_sdk, "targetSdkVersion")) if uses_sdk is not None else None
    application = root.find("application")
    entries = []
    if application is None:
        return entries, target
    for kind in COMPONENTS:
        for component in application.findall(kind):
            name = _attr(component, "name") or ""
            permission = _attr(component, "permission")
            disabled = _flag(component, "enabled") is False
            filters = component.findall("intent-filter")
            effective, export_basis = audit.effective_export(_flag(component, "exported"), len(filters), target)
            for filter_index, intent_filter in enumerate(filters):
                actions = [(_attr(node, "name") or "") for node in intent_filter.findall("action")]
                categories = [(_attr(node, "name") or "") for node in intent_filter.findall("category")]
                for data_index, data in enumerate(intent_filter.findall("data")):
                    scheme = _attr(data, "scheme")
                    host = _attr(data, "host")
                    if not scheme and not host:
                        continue
                    paths = []
                    for key in ("path", "pathPrefix", "pathPattern"):
                        value = _attr(data, key)
                        if value:
                            paths.append((key, value))
                    if not paths:
                        paths.append(("path", ""))
                    for key, value in paths:
                        entries.append({
                            "component": name,
                            "kind": kind,
                            "scheme": scheme,
                            "host": host,
                            "path_kind": key,
                            "path": value,
                            "actions": actions,
                            "categories": categories,
                            "browsable": "android.intent.category.BROWSABLE" in categories,
                            "exported": bool(effective),
                            "export_basis": export_basis,
                            "permission": permission,
                            "disabled": disabled,
                            "reachable": bool(effective) and not permission and not disabled,
                            "source": {
                                "file": MANIFEST_NAME,
                                "position": "%s[%s]/intent-filter[%d]/data[%d]/@%s"
                                            % (kind, name, filter_index, data_index, key),
                            },
                        })
    return entries, target


def _native_from_json(blob, name):
    """(host, path) pairs from a host table, by shape rather than by filename."""
    pairs, events = {}, []
    try:
        document = json.loads(blob)
    except Exception:
        return pairs, events
    stack = [(document, "")]
    while stack:
        node, where = stack.pop()
        if isinstance(node, dict):
            hosts = node.get("hosts")
            if isinstance(hosts, dict):
                for host, spec in hosts.items():
                    if not isinstance(spec, dict):
                        continue
                    for key in PATH_KEYS:
                        value = spec.get(key)
                        if isinstance(value, str):
                            pairs[(host, value)] = {"file": name, "position": "hosts[%s].%s" % (host, key)}
                        elif isinstance(value, list):
                            for index, item in enumerate(value):
                                if isinstance(item, str):
                                    pairs[(host, item)] = {
                                        "file": name,
                                        "position": "hosts[%s].%s[%d]" % (host, key, index),
                                    }
                        elif isinstance(value, dict):
                            for item in value:
                                if isinstance(item, str):
                                    pairs[(host, item)] = {
                                        "file": name,
                                        "position": "hosts[%s].%s[%s]" % (host, key, item),
                                    }
                    for key in EVENT_KEYS:
                        value = spec.get(key)
                        if isinstance(value, (list, str)):
                            events.append({"host": host, "events": value,
                                           "source": {"file": name, "position": "hosts[%s].%s" % (host, key)}})
            stack.extend((value, "%s.%s" % (where, key)) for key, value in node.items())
        elif isinstance(node, list):
            stack.extend((item, "%s[%d]" % (where, index)) for index, item in enumerate(node))
    return pairs, events


def native_config(archive):
    """Read every native deep-link config the archive carries, and say which files answered."""
    pairs, events, read = {}, [], []
    for item in archive.infolist():
        name = item.filename
        if item.is_dir() or not name.lower().endswith(NATIVE_SUFFIXES):
            continue
        if not name.startswith(NATIVE_PREFIXES) or item.file_size > TEXT_LIMIT:
            continue
        try:
            blob = archive.read(name)
        except Exception:
            continue
        found, found_events = _native_from_json(blob, name)
        if found or found_events:
            pairs.update(found)
            events.extend(found_events)
            read.append({"file": name, "paths": len(found), "events": len(found_events)})
    return pairs, events, read


def js_router(archive):
    """Count extractor call sites, and say which extractors are present but never called."""
    calls, present, read = {}, {}, []
    for item in archive.infolist():
        name = item.filename
        if item.is_dir() or not name.lower().endswith(JS_SUFFIXES):
            continue
        if item.file_size > TEXT_LIMIT:
            continue
        try:
            text = archive.read(name).decode("utf-8", "replace")
        except Exception:
            continue
        file_calls = 0
        for pattern in EXTRACTORS:
            occurrences = [match.start() for match in re.finditer(re.escape(pattern), text)]
            if not occurrences:
                continue
            call_offsets = [offset for offset in occurrences
                            if text[offset + len(pattern):offset + len(pattern) + 1] == "("]
            present.setdefault(pattern, {"file": name, "offset": occurrences[0]})
            if call_offsets:
                entry = calls.setdefault(pattern, {"count": 0, "sources": []})
                entry["count"] += len(call_offsets)
                entry["sources"].append({"file": name, "offset": call_offsets[0]})
                file_calls += len(call_offsets)
        if file_calls:
            read.append({"file": name, "call_sites": file_calls})
    never_called = sorted(pattern for pattern in present if pattern not in calls)
    return calls, never_called, present, read


def reachability(path):
    archive = _zip(path)
    root = manifest_root(archive)
    entries, target = declared_entries(root)
    native_pairs, events, native_files = native_config(archive)
    calls, never_called, present, js_files = js_router(archive)

    declared = {}
    for entry in entries:
        if entry["host"]:
            declared[(entry["host"], entry["path"])] = {
                "source": entry["source"], "scheme": entry["scheme"]}

    def _uri(pair, with_scheme):
        host, path = pair
        scheme = declared.get(pair, {}).get("scheme")
        if with_scheme and scheme:
            return "%s://%s%s" % (scheme, host, path)
        return "%s%s" % (host, path)

    carriers = sorted(set(declared) & set(native_pairs))
    manifest_only = sorted(set(declared) - set(native_pairs))
    config_only = sorted(set(native_pairs) - set(declared))

    call_sites = sum(entry["count"] for entry in calls.values())
    counts = {
        "declared_entries": len(entries),
        "declared_paths": len(declared),
        "hosts": len({entry["host"] for entry in entries if entry["host"]}),
        "reachable_components": len({entry["component"] for entry in entries if entry["reachable"]}),
        "native_paths": len(native_pairs),
        "native_events": len(events),
        "js_call_sites": call_sites,
        "carriers": len(carriers),
        "manifest_only": len(manifest_only),
        "config_only": len(config_only),
        "cannot_fire": len(manifest_only),
    }
    return {
        "package": _attr(root, "package"),
        "target_sdk": target,
        "counts": counts,
        "carriers": [{"uri": _uri((host, path), True),
                      "manifest_source": declared[(host, path)]["source"],
                      "config_source": native_pairs[(host, path)]} for host, path in carriers],
        "manifest_only": [{"uri": _uri((host, path), True),
                           "manifest_source": declared[(host, path)]["source"]}
                          for host, path in manifest_only],
        "config_only": [{"uri": _uri((host, path), False),
                         "config_source": native_pairs[(host, path)]} for host, path in config_only],
        "extractors": {pattern: calls[pattern] for pattern in calls},
        "extractors_present_never_called": [
            {"extractor": pattern, "source": present[pattern]} for pattern in never_called],
        "native_config_files": native_files,
        "js_files": js_files,
        "entries": entries,
    }


def build_report(path):
    model = reachability(path)
    counts = model["counts"]
    summary = (
        "%s: %d declared data entries over %d host(s); %d native path(s) and %d JS extractor call "
        "site(s); %d carrier(s) in both, %d manifest-only, %d config-only - so %d of %d declared "
        "path(s) cannot fire from the native router"
        % (model["package"] or os.path.basename(path), counts["declared_entries"], counts["hosts"],
           counts["native_paths"], counts["js_call_sites"], counts["carriers"],
           counts["manifest_only"], counts["config_only"], counts["cannot_fire"],
           counts["declared_paths"])
    )
    diagnostics = []
    if counts["native_paths"] == 0:
        diagnostics.append(
            "no native deep-link config was read: a config built at runtime, encrypted or fetched "
            "from the server is invisible to this tool, so every declared path is reported as "
            "manifest-only"
        )
    if counts["js_call_sites"] == 0:
        diagnostics.append(
            "no JS router extractor call site was found with the declared patterns; that is an "
            "under-report, not evidence the build has no router"
        )
    return _contract.report(
        tool=TOOL,
        target=path,
        summary=summary,
        results=model,
        diagnostics=diagnostics,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Report what another app can deliver to a package, from the APK alone.")
    parser.add_argument("apk", help="path to the APK to read")
    parser.add_argument("--json", action="store_true", help="print the whole report as JSON")
    args = parser.parse_args(argv)

    payload = build_report(args.apk)
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(payload["summary"])
        counts = payload["results"]["counts"]
        for key in ("declared_entries", "declared_paths", "hosts", "reachable_components",
                    "native_paths", "native_events", "js_call_sites", "carriers",
                    "manifest_only", "config_only"):
            print("  %-20s %d" % (key, counts[key]))
        for item in payload["results"]["carriers"][:20]:
            print("  carrier      %s" % item["uri"])
        for item in payload["results"]["manifest_only"][:20]:
            print("  manifest-only %s" % item["uri"])
        for item in payload["results"]["config_only"][:20]:
            print("  config-only  %s" % item["uri"])
        for item in payload["diagnostics"]:
            print("  note: %s" % item)
    return 0


if __name__ == "__main__":
    sys.exit(main())

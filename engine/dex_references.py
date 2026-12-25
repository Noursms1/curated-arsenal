# -*- coding: utf-8 -*-
"""Targeted DEX cross-references and a bounded call path around manifest entry points.

This is not decompilation. The DEX reader already resolves the string, type, field and
method tables and every invoke's reference index, so two questions can be answered
without reconstructing source:

  * who references a class - which methods name it in an invoke or a field access, so a
    reader can see where an entry point is reached from;
  * what an entry point reaches, followed only through calls the DEX resolves inside the
    same package set, to a stated depth, until it lands on an API family a claim cares
    about.

Both answers are weaker than they look, and the report says how. A cross-reference is
not a call: a method that names a class in a `new-instance` may never run, and one that
invokes it may be dead code. A path that stops at reflection, at a native method, at a
depth cut-off or at an interface whose implementation is chosen at runtime is a boundary
of this reading, not an absence in the app. The limits block records each one with a
count, so "we did not follow it" can never be read as "it is not there".
"""
from __future__ import annotations

import importlib.util
import io
import os
import sys
import zipfile

# The reader this module builds on. It is the registered tool, imported rather than
# copied: two DEX readers would drift, and the one the reports quote is this one.
#
# It is loaded by file path and bound to a name of this module's own, because the
# repository carries two files called dex_code.py: the tool at data/scripts/dex_code.py
# and a 324-byte shim at scripts/dex_code.py that runs the tool through runpy. Importing
# the bare name resolves against whatever happens to be ahead on sys.path, and a test
# session that puts scripts/ first silently got the shim, which has none of the tool's
# functions. That is a defect in the import, not in the order: a name two files share is
# an ambiguity, and inserting at position 0 only wins the race until the next insertion.
_TOOL_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "data", "scripts", "dex_code.py")


def _load_tool(path, name="_arsenal_registered_dex_code"):
    """The registered tool, read from its own file and bound to a private name."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dex_code = _load_tool(_TOOL_PATH)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_KINDS = ("activity", "activity-alias", "service", "receiver", "provider")

# The families a claim is usually about. A path is reported when it reaches one of
# these; everything else is traversal, not a finding.
SINK_FAMILIES = (
    ("process_execution", ("Ljava/lang/Runtime;", "Ljava/lang/ProcessBuilder;")),
    ("dynamic_code_loading", ("Ldalvik/system/DexClassLoader;",
                              "Ldalvik/system/PathClassLoader;",
                              "Ldalvik/system/InMemoryDexClassLoader;")),
    ("reflection", ("Ljava/lang/reflect/Method;", "Ljava/lang/reflect/Field;",
                    "Ljava/lang/Class;")),
    ("cryptography", ("Ljava/security/MessageDigest;", "Ljavax/crypto/Cipher;")),
    ("network", ("Lokhttp3/OkHttpClient;", "Ljava/net/HttpURLConnection;",
                 "Ljava/net/Socket;")),
    # A WebView bridge is an entry point of its own: what the page can call.
    ("webview_bridge", ("Landroid/webkit/WebView;",)),
)

REFLECTIVE_CALLS = ("forName", "loadClass", "getMethod", "getDeclaredMethod", "invoke",
                    "newInstance")


def descriptor(name, package=None):
    """The DEX descriptor for a manifest component name."""
    if not name:
        return None
    if name.startswith("."):
        name = (package or "") + name
    elif "." not in name and package:
        name = package + "." + name
    return "L%s;" % name.replace(".", "/")


def _read_manifest_root(archive):
    """The manifest element, decoded by the tool that already decodes both forms."""
    import android_manifest_audit as audit

    data = archive.read("AndroidManifest.xml")
    return audit.xml(data)


def entry_points(root):
    """Every component the manifest declares, with the descriptor it compiles to."""
    package = root.get("package")
    application = root.find("application")
    points = []
    if application is None:
        return points
    for kind in COMPONENT_KINDS:
        for node in application.findall(kind):
            name = node.get(ANDROID_NS + "name")
            if not name:
                continue
            exported = node.get(ANDROID_NS + "exported")
            points.append({
                "kind": kind,
                "name": name,
                "descriptor": descriptor(name, package),
                "exported": None if exported is None else exported.strip().lower() == "true",
                "target": node.get(ANDROID_NS + "targetActivity"),
            })
    return points


def read_apk(path):
    """The DEXes of one APK, parsed by the same reader the reports quote."""
    with open(path, "rb") as handle:
        blob = handle.read()
    archive = zipfile.ZipFile(io.BytesIO(blob))
    names = archive.namelist()
    root = _read_manifest_root(archive)
    dexes = []
    for name in sorted((n for n in names if dex_code.DEX_NAME.match(n)),
                       key=lambda n: (len(n), n)):
        dexes.append(dex_code.parse_dex(name, archive.read(name)))
    return {"root": root, "dexes": dexes, "dex_names": sorted(
        n for n in names if dex_code.DEX_NAME.match(n))}


def build_index(dexes):
    """Every method with code, its calls, and the reverse map a reference question needs.

    A method is keyed by (class descriptor, method name, returns). Calls are kept as
    (owner, name, returns) triples so an edge can be followed only when the owner is a
    class this reading actually holds code for.
    """
    methods = {}
    referenced_by = {}
    without_code = []
    native = []
    for dex in dexes:
        for klass in dex["classes"]:
            for method in klass["methods"]:
                key = (klass["descriptor"], method["name"], method["proto"]["returns"])
                if method["access_flags"] & 0x0100:
                    native.append({"class": klass["descriptor"], "method": method["name"]})
                if not method["code"]:
                    without_code.append({"class": klass["descriptor"],
                                         "method": method["name"]})
                    continue
                resolved = dex_code._resolve(dex, method["code"])
                calls = [(call["owner"], call["name"], call["returns"])
                         for call in resolved["calls"]]
                methods[key] = {"calls": calls, "fields": resolved["fields"],
                                "types": resolved["types"], "dex": dex["name"]}
                for owner, name, returns in calls:
                    referenced_by.setdefault(owner, []).append(
                        {"class": klass["descriptor"], "method": method["name"],
                         "member": name, "dex": dex["name"]})
                for field in resolved["fields"]:
                    referenced_by.setdefault(field["owner"], []).append(
                        {"class": klass["descriptor"], "method": method["name"],
                         "member": field["name"], "dex": dex["name"]})
    by_class = {}
    for key, record in methods.items():
        by_class.setdefault(key[0], []).append(key)
    return {"methods": methods, "by_class": by_class, "referenced_by": referenced_by,
            "without_code": without_code, "native": native}


def resolve_entry(index, point):
    """The class in this reading that is this component, and how it was matched.

    A manifest name and a class descriptor usually agree. When they do not - a manifest
    package that differs from the class package, a renamed component - the simple class
    name is tried and the match is reported as such, because a component reported as
    "not in this reading" when it is right there under another package is the failure
    this reading exists to avoid.
    """
    if point["descriptor"] in index["by_class"]:
        return point["descriptor"], "descriptor"
    simple = point["descriptor"].rstrip(";").rsplit("/", 1)[-1]
    for klass in index["by_class"]:
        if klass.rstrip(";").rsplit("/", 1)[-1] == simple:
            return klass, "simple_name"
    return None, None


def _family_of(owner, name):
    for family, owners in SINK_FAMILIES:
        if owner in owners:
            return family
    return None


def paths_from(index, start_descriptor, max_depth=3, max_paths=40):
    """Calls reachable from one entry point class, up to max_depth internal hops.

    Only calls whose owner this reading holds code for are followed; a call into the
    platform or into a library is a sink when it is in a family and a boundary otherwise.
    """
    internal = set(index["by_class"])
    queue = [(start_descriptor, (start_descriptor,), 0)]
    seen = set()
    sinks = []
    boundaries = []
    frontier = 0
    while queue and len(sinks) < max_paths:
        klass, path, depth = queue.pop(0)
        if (klass, depth) in seen:
            continue
        seen.add((klass, depth))
        for key in index["by_class"].get(klass, []):
            owner, name, _returns = key
            record = index["methods"][key]
            for call_owner, call_name, _ in record["calls"]:
                family = _family_of(call_owner, call_name)
                step = "%s.%s" % (klass.rsplit("/", 1)[-1].rstrip(";"), name)
                if family:
                    sinks.append({"family": family, "via": step,
                                  "callee": "%s->%s" % (call_owner, call_name),
                                  "depth": depth + 1, "path": list(path)})
                elif call_owner in internal and depth + 1 <= max_depth:
                    queue.append((call_owner, path + (call_owner,), depth + 1))
                elif call_owner not in internal:
                    boundaries.append({"via": step, "callee": "%s->%s" % (call_owner, call_name),
                                       "why": "the owner is not a class this reading holds"})
                else:
                    frontier += 1
    return {"sinks": sinks, "boundaries": boundaries, "frontier_not_followed": frontier}


def analyse_apk(path, max_depth=3):
    """The report: entry points, who references them, what they reach, and the limits."""
    apk = read_apk(path)
    index = build_index(apk["dexes"])
    package = apk["root"].get("package")
    points = entry_points(apk["root"])
    report_points = []
    for point in points:
        klass, matched_by = resolve_entry(index, point)
        found = klass is not None
        walk = (paths_from(index, klass, max_depth=max_depth) if found
                else {"sinks": [], "boundaries": [], "frontier_not_followed": 0})
        inbound_all = index["referenced_by"].get(klass, []) if found else []
        inbound = [entry for entry in inbound_all if entry["class"] != klass]
        reflective = [entry for entry in index["referenced_by"].get("Ljava/lang/Class;", [])
                      if entry["member"] in REFLECTIVE_CALLS]
        report_points.append({
            "kind": point["kind"],
            "name": point["name"],
            "descriptor": point["descriptor"],
            "resolved_descriptor": klass,
            "matched_by": matched_by,
            "exported": point["exported"],
            "code_in_this_reading": found,
            "referenced_by": inbound[:20],
            "referenced_by_count": len(inbound),
            "self_references": len(inbound_all) - len(inbound),
            "sinks": walk["sinks"],
            "boundaries": walk["boundaries"][:20],
            "frontier_not_followed": walk["frontier_not_followed"],
            "reflective_calls_in_app": len(reflective),
        })
    return {
        "apk": os.path.basename(path),
        "package": package,
        "dex_names": apk["dex_names"],
        "entry_points": report_points,
        "counts": {
            "entry_points": len(report_points),
            "entry_points_with_code": sum(1 for p in report_points
                                          if p["code_in_this_reading"]),
            "methods_with_code": len(index["methods"]),
            "methods_without_code": len(index["without_code"]),
            "native_methods": len(index["native"]),
            "classes_referenced": len(index["referenced_by"]),
        },
        "limits": {
            "cross_reference_is_not_a_call": (
                "a method that names a class may never run; the reference says the class "
                "is named there, not that it executes"),
            "virtual_dispatch": (
                "a call is attributed to the owner the DEX names; an interface method is "
                "not resolved to the implementation chosen at runtime"),
            "reflective_boundary": (
                "Class.forName / loadClass / Method.invoke are reported as the reflection "
                "family and the path stops there; what they load is not followed"),
            "native_and_codeless": (
                "%d methods carry no code and %d are native, so a path through them stops"
                % (len(index["without_code"]), len(index["native"]))),
            "depth": "paths are followed to %d internal hops" % max_depth,
            "dex_coverage": "read %s" % ", ".join(apk["dex_names"]),
            "manifest": "components come from the manifest; a component absent from the "
                        "DEX is reported as not in this reading, not as missing",
            # His rule, kept where a reader of the report will meet it: nothing here
            # reads a trace a client supplied, so nothing here can present one as
            # observed behaviour.
            "supplied_traces": "no client-supplied hook trace is read or quoted; this "
                               "reading is the DEX in the container and nothing else",
        },
    }

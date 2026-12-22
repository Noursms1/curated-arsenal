# -*- coding: utf-8 -*-
"""Map every deep link an APK declares, and resolve who handles it.

A deep link is an entry point that needs no exploit: another app sends a URI and
the target opens a screen. The question a hunt starts from is not "does it have
deep links" but "which of these can I drive, and what does the screen behind it
accept". So this tool answers four things for every link the manifest declares:

  * the URI, as declared - scheme, host, port, path, pathPrefix, pathPattern;
  * the component that receives it, and whether an unprivileged app can reach
    that component (exported, not disabled, and not behind a permission);
  * the routing strings the DEX reveals for that scheme - the link templates the
    app builds itself, the query keys it puts in them, the values it enumerates
    for those keys, and the classes whose names match those values;
  * the shape of each link so a later run can be compared with it.

The manifest is read by `android_manifest_audit`'s compiled-XML decoder, the DEX
by `apk_surface`'s header and string-pool reader, and both come through
`_apk_package`, which is the one reading this catalogue's Android tools share.

Declared limits, because a routing list is easy to over-read:

  * a string is attributed to the DEX that carries it, not to the component that
    uses it: that needs the instruction stream, which this tool does not read;
  * the keys and values are what the pool holds. A value in the list is a value
    the app names, not proof the router accepts it, and a key absent from the
    list may still be read at runtime;
  * sibling `<data>` elements inside one filter merge under Android's matching
    rules; this reports one link per element, which is how the manifest is
    written, and says so rather than guessing the merged form;
  * a manifest value written as a resource reference is reported unresolved.

Zero network requests and one local file. Nothing is installed, executed or sent.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))
import _contract  # noqa: E402
import _apk_package as package_reader  # noqa: E402

__version__ = "1.0.0"

TOOL_ID = "apk_deeplink_map"

MAX_TEMPLATES = 40
MAX_KEYS = 25
MAX_VALUES = 25
MAX_SCREENS = 25
MAX_UPPERS_PER_DEX = 20000

SCHEME_IN_STRING = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]{1,31})://")
QUERY_KEY = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_]{0,40})=")
ASSIGNED = re.compile(r"(?:^|[?&\s;,])([A-Za-z_][A-Za-z0-9_]{0,40})=([A-Za-z0-9_.\-]{1,64})")
UPPER_TOKEN = re.compile(r"^[A-Z][A-Z0-9_]{2,39}$")
CLASS_NAME = re.compile(r"^L([A-Za-z0-9_$/]+);$")


def _refuse(kind, detail):
    print(json.dumps({"tool": TOOL_ID, "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def _simple_name(descriptor):
    """`Lcom/grab/x/PaymentHistoryActivity;` -> `PaymentHistoryActivity`."""
    match = CLASS_NAME.match(descriptor or "")
    if not match:
        return None
    return match.group(1).rsplit("/", 1)[-1]


def _normalise(text):
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


class Pool:
    """One pass over every DEX string pool, indexed by what a routing lookup asks."""

    def __init__(self, dexes):
        self.schemes = {}
        self.by_host = {}
        self.keys = {}
        self.upper_by_dex = {}
        self.classes = []
        self.strings_seen = 0
        for dex in dexes:
            name = dex["name"]
            uppers = []
            for text in dex.get("strings") or []:
                self.strings_seen += 1
                scheme = SCHEME_IN_STRING.match(text)
                if scheme:
                    key = scheme.group(1).lower()
                    entry = self.schemes.setdefault(key, {"templates": [], "dexes": set()})
                    if len(entry["templates"]) < 400:
                        entry["templates"].append(text)
                    entry["dexes"].add(name)
                    host = re.split(r"[/?#]", text[len(key) + 3:], 1)[0]
                    if host:
                        bucket = self.by_host.setdefault(host, [])
                        if len(bucket) < 200:
                            bucket.append(text)
                if "=" in text:
                    for match in ASSIGNED.finditer(text):
                        values = self.keys.setdefault(match.group(1), set())
                        # A key like "id" or "type" is assigned a different value in
                        # thousands of strings; the set is a sample a reader can use,
                        # not a census, and an unbounded one is a memory leak.
                        if len(values) < MAX_VALUES * 4:
                            values.add(match.group(2))
                if UPPER_TOKEN.match(text) and len(uppers) < MAX_UPPERS_PER_DEX:
                    uppers.append(text)
            self.upper_by_dex[name] = uppers
            for descriptor in dex.get("classes") or []:
                simple = _simple_name(descriptor)
                if simple:
                    self.classes.append((name, simple, descriptor))

    def templates(self, scheme):
        return list((self.schemes.get(scheme.lower()) or {}).get("templates") or [])

    def dexes_for(self, scheme):
        return set((self.schemes.get(scheme.lower()) or {}).get("dexes") or set())

    def templates_for_host(self, host):
        return list(self.by_host.get(host) or [])


def _host_of(template, scheme):
    rest = template[len(scheme) + 3:]
    return re.split(r"[/?#]", rest, 1)[0]


def routing_for(link, pool):
    """What the DEX says about one declared link: templates, keys, values, classes."""
    scheme = link["scheme"]
    host = link["host"]
    schemes_seen = []
    if link.get("scheme_unresolved") and host:
        # The manifest names its own scheme as a resource reference, so the
        # declared text is `@0x7f120501` rather than a scheme. The host is what
        # the app does declare, and the DEX carries the links it builds for that
        # host, so the routing is recovered from the host and the schemes the
        # templates actually use are named beside it.
        templates = pool.templates_for_host(host)
        matching = list(templates)
        other = []
        schemes_seen = sorted({item.split("://", 1)[0] for item in matching})
    else:
        templates = pool.templates(scheme)
        matching = [item for item in templates if host and _host_of(item, scheme) == host]
        other = [item for item in templates if item not in matching]

    keys = {}
    for template in (matching or templates):
        for key in QUERY_KEY.findall(template):
            record = keys.setdefault(key, {"assigned": set(), "declared_in": [], "open_ended": False})
            if len(record["declared_in"]) < 5 and template not in record["declared_in"]:
                record["declared_in"].append(template)
            # `?key=` with nothing after it is a parameter the caller fills in.
            # That is the most useful shape in the list: it names a value the
            # sending app chooses, and the receiver parses it.
            if re.search(r"[?&]%s=(?:&|$)" % re.escape(key), template):
                record["open_ended"] = True
    assigned = set()
    for key, record in keys.items():
        for value in sorted(pool.keys.get(key) or []):
            record["assigned"].add(value)
            assigned.add(value)

    # An upper-case literal is a value the app names, not a value the router
    # accepts, so it is reported as a candidate and never merged into a key's
    # assigned values. It is only looked for on a custom scheme: for an http(s)
    # link the path and the query keys are the routing, and a constant in the
    # pool says nothing about which page it maps to.
    candidates = []
    if scheme.lower() not in ("http", "https"):
        for dex in pool.dexes_for(scheme):
            for token in pool.upper_by_dex.get(dex) or []:
                if token not in assigned and token not in candidates:
                    candidates.append(token)
        candidates.sort()

    screens = []
    for value, basis in [(item, "assigned") for item in sorted(assigned)] + \
                        [(item, "candidate") for item in candidates]:
        wanted = _normalise(value)
        if len(wanted) < 5:
            continue
        for _dex, simple, descriptor in pool.classes:
            if wanted in _normalise(simple):
                screens.append({"value": value, "class": descriptor, "basis": basis})
                break
        if len(screens) >= MAX_SCREENS:
            break

    return {
        "schemes_seen": schemes_seen,
        "templates": matching[:MAX_TEMPLATES],
        "templates_on_other_hosts": other[:MAX_TEMPLATES],
        "keys": {key: {"assigned_values": sorted(record["assigned"])[:MAX_VALUES],
                       "value_supplied_by_caller": record["open_ended"],
                       "declared_in": record["declared_in"]}
                 for key, record in sorted(keys.items())[:MAX_KEYS]},
        "candidates": candidates[:MAX_VALUES],
        "screens": screens,
        "basis": ("templates are string-pool literals that start with the scheme; a key is a "
                  "parameter those literals assign and its assigned values are literals the app "
                  "carries for it; candidates are upper-case literals in a DEX that builds a link "
                  "for a custom scheme, which the app names but which is not proof the router "
                  "accepts it; a screen is a class whose name contains one of those values"),
    }


def build_report(path):
    _contract.count_reads()
    package = package_reader.read_package(path, include_strings=True)
    model = package["manifest"]
    links = []
    for component in model["components"]:
        links.extend(component["deeplinks"])
    pool = Pool(package["dex"])

    enriched = []
    for link in links:
        record = dict(link)
        record["routing"] = routing_for(link, pool)
        enriched.append(record)

    schemes = {}
    for link in enriched:
        entry = schemes.setdefault(link["scheme"], {"links": 0, "hosts": set(), "handlers": set(),
                                                    "reachable": 0})
        entry["links"] += 1
        if link["host"]:
            entry["hosts"].add(link["host"])
        entry["handlers"].add(link["component"])
        if link["reachable"]:
            entry["reachable"] += 1
    for entry in schemes.values():
        entry["hosts"] = sorted(entry["hosts"])
        entry["handlers"] = sorted(entry["handlers"])

    reachable = [link for link in enriched if link["reachable"]]
    guarded = [link for link in enriched if link["permission"]]
    findings = []
    for link in reachable:
        custom = link["scheme"] not in ("http", "https")
        findings.append(_contract.finding(
            title="%s reachable by any app: %s" % (link["uri"], link["component"]),
            severity="high" if custom else "medium",
            kind="android_deeplink_entry_point",
            detail=("%s declares %s on %s, which is exported (%s), not disabled, and guarded by no "
                    "permission; the DEX names %d key(s) and %d candidate screen name(s) for it%s"
                    % (link["component"], link["uri"], link["kind"], link["exported_basis"],
                       len(link["routing"]["keys"]), len(link["routing"]["candidates"]),
                       "" if not link["unresolved"]
                       else "; %s is a resource reference the manifest does not resolve"
                            % ", ".join(link["unresolved"]))),
            checked="read the declared filters, resolved the effective export state and the guard, and indexed the DEX string pools",
            evidence_items=[_contract.evidence(
                "manifest", "%s %s" % (link["kind"], link["component"]),
                "%s (%s)%s" % (link["uri"], link["exported_basis"],
                               "" if link["browsable"] else "; not browsable"))],
            why_it_matters=("a URI is an entry point any installed app can send without a session, "
                            "and the screen behind it decides whether the app answers with data"),
            remediation="require a signature permission on the component, or validate the intent's caller and parameters.",
        ))

    counts = {
        "links": len(enriched),
        "schemes": len(schemes),
        "reachable": len(reachable),
        "guarded": len(guarded),
        "components": len(model["components"]),
        "templates": sum(len(link["routing"]["templates"]) for link in enriched),
    }
    if enriched:
        summary = ("%s %s: %d deep link(s) over %d scheme(s); %d reachable by any app with no "
                   "permission (%s)"
                   % (model["package"] or os.path.basename(path),
                      model["version_name"] or model["version_code"] or "",
                      counts["links"], counts["schemes"], counts["reachable"],
                      ", ".join(sorted({link["uri"] for link in reachable})[:4]) or "none"))
    else:
        summary = ("%s: no deep links declared - %d component(s) read, no intent filter carries a "
                   "scheme, so there is nothing here to drive from another app"
                   % (model["package"] or os.path.basename(path), counts["components"]))

    results = {
        "apk": package["apk"],
        "package": model["package"],
        "version_code": model["version_code"],
        "version_name": model["version_name"],
        "min_sdk": model["min_sdk"],
        "target_sdk": model["target_sdk"],
        "links": enriched,
        "schemes": schemes,
        "counts": counts,
        "strings_indexed": pool.strings_seen,
        "limits": ("one link per <data> element that names a scheme; sibling data elements merge "
                   "under Android's matching rules and are not merged here; a string is attributed "
                   "to its DEX, not to a component"),
    }
    payload = _contract.report(
        tool=TOOL_ID,
        target=model["package"] or path,
        status="completed",
        summary=summary,
        findings=findings,
        results=results,
        diagnostics=package["diagnostics"],
    )
    payload["version"] = __version__
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apk", required=True, help="local .apk file; nothing is installed or run")
    parser.add_argument("--json", action="store_true", help="print the JSON report (the default shape)")
    args = parser.parse_args(argv)
    try:
        payload = build_report(args.apk)
    except package_reader.Refusal as refusal:
        return _refuse(refusal.kind, refusal.detail)
    print(json.dumps(payload, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

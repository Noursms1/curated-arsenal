#!/bin/sh
# Decode one Android package with apktool and print a JSON summary.
#
# Runs inside curated-arsenal/security-lab-deep. One argument, the package at
# /target/<name>. /out is the only writable path and it is a tmpfs, so the
# decoded tree lives in memory and dies with the container: nothing apktool
# writes reaches the host, and nothing it writes can be executed there.
#
# What it answers: the manifest as XML (components, exported flags, permissions,
# intent filters), the resource table's size, and the config files a hunt reads -
# the network security config, the backup rules, the file-provider paths. What
# it does not answer: what a resource *reference* resolves to. That is aapt2's
# job and aapt2 is not in this image; the summary says so.
set -eu

target="${1:?usage: manifest.sh <package>}"
export HOME=/out/home
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-17-openjdk-amd64}"
mkdir -p "$HOME" /out/decoded

status=ok
if ! java -jar /opt/apktool/apktool.jar d --no-src --force --frame-path "$HOME/framework" \
        --output /out/decoded "$target" >/out/apktool.log 2>&1; then
    status=failed
fi

/usr/local/bin/python3 - "$target" "$status" <<'PY'
import json
import os
import sys
import xml.etree.ElementTree as ET

target, status = sys.argv[1], sys.argv[2]
root_dir = "/out/decoded"
manifest_path = os.path.join(root_dir, "AndroidManifest.xml")

summary = {
    "reader": "manifest",
    "decoder": "apktool 3.0.3",
    "status": status,
    "input": {"name": os.path.basename(target), "bytes": os.path.getsize(target)},
    "manifest_xml": None,
    "resources": {},
    "config_files": {},
    "note": "resource references are not resolved: aapt2 is not in this image",
}

def cap(text, limit):
    if len(text) <= limit:
        return text, False
    return text[:limit], True

if os.path.isfile(manifest_path):
    text = open(manifest_path, encoding="utf-8", errors="replace").read()
    body, cut = cap(text, 12000)
    summary["manifest_xml"] = {"text": body, "bytes": len(text), "cut": cut}
    try:
        root = ET.fromstring(text)
        application = root.find("application")
        summary["manifest"] = {
            "package": root.get("package"),
            "debuggable": (application.get("android:debuggable") if application is not None else None),
            "allow_backup": (application.get("android:allowBackup") if application is not None else None),
            "uses_cleartext": (application.get("android:usesCleartextTraffic")
                               if application is not None else None),
            "network_security_config": (application.get("android:networkSecurityConfig")
                                        if application is not None else None),
        }
    except ET.ParseError as exc:
        summary["manifest"] = {"error": "the decoded manifest did not parse: %s" % exc}

resources = os.path.join(root_dir, "res")
if os.path.isdir(resources):
    counts = {}
    for base, _dirs, files in os.walk(resources):
        for name in files:
            kind = os.path.relpath(base, resources).split(os.sep)[0]
            counts[kind] = counts.get(kind, 0) + 1
    summary["resources"] = {"kinds": counts, "files": sum(counts.values())}

values = os.path.join(resources, "values", "strings.xml")
if os.path.isfile(values):
    try:
        tree = ET.parse(values)
        summary["resources"]["strings"] = len(list(tree.getroot()))
    except ET.ParseError:
        summary["resources"]["strings_error"] = "strings.xml did not parse"

wanted = {
    "network_security_config": ("res/xml/network_security_config.xml",),
    "backup_rules": ("res/xml/backup_rules.xml", "res/xml/data_extraction_rules.xml"),
    "file_provider_paths": ("res/xml/file_paths.xml", "res/xml/*paths*.xml"),
}
import glob
for label, patterns in wanted.items():
    found = []
    for pattern in patterns:
        for path in glob.glob(os.path.join(root_dir, pattern)):
            found.append(os.path.relpath(path, root_dir))
    summary["config_files"][label] = found

print(json.dumps(summary))
PY

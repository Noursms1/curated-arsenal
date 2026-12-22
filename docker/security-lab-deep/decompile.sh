#!/bin/sh
# Decompile one Android package with jadx and print a JSON summary of what the
# code does, not the code itself.
#
# Runs inside curated-arsenal/security-lab-deep. One argument, the package at
# /target/<name>. jadx writes its tree to /out/src, which is a tmpfs: bounded,
# noexec, and gone with the container. The tree never crosses the boundary, so
# the host never holds megabytes of attacker-controlled source; what leaves is a
# summary that names the evidence and says how much of it was cut.
#
# What it answers: what the code does with what it receives - endpoints, WebView
# configuration, JavaScript bridges, intent extras read, crypto calls, dynamic
# loading - each with the class it sits in. jadx on a 66 MB package is minutes of
# work and gigabytes of heap, which is why this reader has the longest wall clock
# and why the image's memory cap is 4 GB rather than the first image's 256 MB.
set -eu

target="${1:?usage: decompile.sh <package>}"
export HOME=/out/home
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-17-openjdk-amd64}"
mkdir -p "$HOME" /out/src

status=ok
start=$(date +%s)
if ! /opt/jadx/bin/jadx --no-res --threads-count 4 --output-dir /out/src "$target" \
        >/out/jadx.log 2>&1; then
    status=failed
fi
elapsed=$(( $(date +%s) - start ))

/usr/local/bin/python3 - "$target" "$status" "$elapsed" <<'PY'
import json
import os
import re
import sys

target, status, elapsed = sys.argv[1], sys.argv[2], int(sys.argv[3])
root = "/out/src"

# What a hunt reads the code for. Each pattern is a question about behaviour, not
# a verdict: a hit says this construct is in this class, and a person decides
# whether the value reaching it is attacker-controlled.
PATTERNS = (
    ("network_endpoint", re.compile(r'"(https?://[^"\s]{6,120})"')),
    ("websocket_endpoint", re.compile(r'"(wss?://[^"\s]{6,120})"')),
    ("webview_javascript_enabled", re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)")),
    ("webview_javascript_bridge", re.compile(r"addJavascriptInterface\s*\(")),
    ("webview_load_url", re.compile(r"\.loadUrl\s*\(")),
    ("webview_allow_file_access", re.compile(r"setAllowFileAccess\s*\(\s*true\s*\)")),
    ("intent_extra_read", re.compile(r"get(String|Int|Boolean|Parcelable|Serializable)?Extra\s*\(")),
    ("dynamic_code_load", re.compile(r"DexClassLoader|PathClassLoader|System\.load\s*\(|System\.loadLibrary\s*\(")),
    ("crypto_cipher", re.compile(r'Cipher\.getInstance\s*\(\s*"([^"]+)"')),
    ("weak_hash", re.compile(r'MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-?1)"')),
    ("reflection", re.compile(r"Class\.forName\s*\(")),
    ("world_readable_file", re.compile(r"MODE_WORLD_(READABLE|WRITEABLE)")),
)

LIMIT_PER_SHAPE = 12
files = 0
classes = 0
bytes_total = 0
hits = {name: [] for name, _pattern in PATTERNS}
counts = {name: 0 for name, _pattern in PATTERNS}

if os.path.isdir(root):
    for base, _dirs, names in os.walk(root):
        for name in names:
            if not name.endswith(".java"):
                continue
            path = os.path.join(base, name)
            files += 1
            classes += 1
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            bytes_total += len(text)
            for shape, pattern in PATTERNS:
                for match in pattern.finditer(text):
                    counts[shape] += 1
                    if len(hits[shape]) < LIMIT_PER_SHAPE:
                        line = text.count("\n", 0, match.start()) + 1
                        hits[shape].append({
                            "class": os.path.relpath(path, root)[:-5].replace(os.sep, "."),
                            "line": line,
                            "match": match.group(0)[:160],
                        })

summary = {
    "reader": "decompile",
    "decompiler": "jadx 1.5.7",
    "status": status,
    "input": {"name": os.path.basename(target), "bytes": os.path.getsize(target)},
    "seconds": elapsed,
    "source": {"files": files, "bytes": bytes_total},
    "behaviour": {shape: {"count": counts[shape], "examples": hits[shape],
                          "cut": max(0, counts[shape] - len(hits[shape]))}
                  for shape, _pattern in PATTERNS},
    "note": "a hit is a construct in a class, not a verdict: whether the value "
            "reaching it is attacker-controlled needs a dataflow, which is not in this image",
}
print(json.dumps(summary))
PY

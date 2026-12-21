#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read what a live in-scope host actually serves, then run the detectors over it.

Repositories were the cheap target and they are picked clean. What a host serves is the expensive
target: the JavaScript bundle is the application's own source, minified, and it carries API paths,
staging hosts, storage references, project identifiers and occasionally a credential.

Four rules, carried from the sweep that came before this:

* **A canary in every batch.** A provider-shaped value is scanned first; a batch whose canary is not
  found is marked INVALID rather than reported as clean.
* **A refusal has a class.** The precision layer decides, and what it refuses is counted, so a change
  in the count reads as a change in the input.
* **A 403 or a 429 is not a conclusion.** Statuses are recorded; only 200 with a real body is a body.
* **No load.** One request at a time, a pause between them, and stop at the first host that limits.

Usage:
    python3 scripts/serve_scan.py --url https://gifts.grab.com/ --program grab --wellknown --write \
        --out cases/grab-gifts-serve.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.secrets import scan_text  # noqa: E402
from engine.secret_precision import judge  # noqa: E402

UA = {"User-Agent": "Mozilla/5.0 (compatible; curated-arsenal-serve-scan)"}
CANARY = '+const aws = "%s";\n' % ("AKIA" + "CANARYSERVE12345")
MAX_BODY = 3 * 1024 * 1024

WELL_KNOWN = [
    "/.git/config", "/.env", "/.DS_Store", "/backup.zip", "/backup.sql", "/db.sql",
    "/swagger.json", "/openapi.json", "/api/swagger.json", "/actuator/env", "/actuator/health",
    "/server-status", "/phpinfo.php", "/.svn/entries", "/config.json", "/manifest.json",
]
CONTROL = "/control-cannot-exist-9f2c"

SCRIPT_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
SOURCE_MAP = re.compile(r'//[#@]\s*sourceMappingURL=([^\s*]+)')
URL_IN_JS = re.compile(r'https?://[A-Za-z0-9._~:/?#\[\]@!$&\'()*+,;=%-]{6,200}')
PATH_IN_JS = re.compile(r'["\'](/[a-zA-Z0-9_\-/]{3,60})["\']')
STORAGE = re.compile(r'(s3[.-][a-z0-9-]+\.amazonaws\.com|storage\.googleapis\.com|[a-z0-9-]+\.blob\.core\.windows\.net|[a-z0-9-]+\.cloudfront\.net|[a-z0-9-]+\.s3\.amazonaws\.com)', re.I)
FIREBASE = re.compile(r'"projectId"\s*:\s*"([a-z0-9-]{3,40})"')
SENTRY = re.compile(r'https://([0-9a-f]{16,32})@([a-z0-9.-]+)/\d+')


def fetch(url, timeout=20):
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as handle:
            body = handle.read(MAX_BODY)
            return {"url": url, "status": handle.status, "bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest()[:16],
                    "headers": {k.lower(): v for k, v in handle.headers.items()},
                    "body": body}
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_BODY) if hasattr(exc, "read") else b""
        return {"url": url, "status": exc.code, "bytes": len(body), "body": body,
                "headers": {k.lower(): v for k, v in (exc.headers or {}).items()}}
    except Exception as exc:
        return {"url": url, "error": str(exc)[:160]}


def canary_ok():
    return bool(scan_text(CANARY, path="<canary>"))


def judge_hits(text, path, batch):
    kept = []
    for hit in scan_text(text, path=path):
        lines = text.split("\n")
        line = lines[hit["line"] - 1] if 0 < hit["line"] <= len(lines) else ""
        verdict = judge(line)
        if verdict["verdict"] == "accept":
            hit["reason"] = verdict["reason"]
            kept.append(hit)
        else:
            cls = "ci_variable_expansion" if re.search(r"[:=]\s*\$", line) else (
                "sourcemap_url" if "sourceMappingURL" in line else "other")
            batch["refused_by_class"][cls] = batch["refused_by_class"].get(cls, 0) + 1
            batch.setdefault("refused", []).append(
                {"path": path, "line": hit["line"], "shape": hit.get("shape"),
                 "reason": verdict["reason"]})
    return kept


def scan_url(url, max_scripts, pause, wellknown):
    batch = {"url": url, "canary_found": canary_ok(), "refused_by_class": {}, "hits": [],
             "scripts": [], "maps": [], "references": {}}
    if not batch["canary_found"]:
        batch["verdict"] = "INVALID: canary not found"
        return batch

    page = fetch(url)
    batch["page"] = {k: v for k, v in page.items() if k != "body"}
    if "error" in page:
        batch["verdict"] = "unreachable"
        return batch
    html = page["body"].decode("utf-8", "replace")
    batch["page_scripts"] = len(SCRIPT_SRC.findall(html))
    next_data = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', html, re.S)
    if next_data:
        batch["has_next_data"] = True
        batch["hits"].extend(judge_hits(next_data.group(1), url + "#__NEXT_DATA__", batch))
        refs0 = batch["references"]
        refs0.setdefault("absolute_urls", set()).update(URL_IN_JS.findall(next_data.group(1))[:200])
        refs0.setdefault("api_paths", set()).update(PATH_IN_JS.findall(next_data.group(1))[:200])

    base = urllib.parse.urljoin(url, "/")
    srcs = []
    for src in SCRIPT_SRC.findall(html):
        absolute = urllib.parse.urljoin(base, src)
        if urllib.parse.urlparse(absolute).netloc == urllib.parse.urlparse(url).netloc:
            srcs.append(absolute)
    srcs = list(dict.fromkeys(srcs))[:max_scripts]
    batch["scripts_requested"] = len(srcs)

    for src in srcs:
        time.sleep(pause)
        res = fetch(src)
        row = {k: v for k, v in res.items() if k != "body"}
        if "error" in res or res.get("status") != 200:
            batch["scripts"].append(row)
            continue
        text = res["body"].decode("utf-8", "replace")
        row["is_minified"] = text.count("\n") < max(5, len(text) // 500)
        batch["scripts"].append(row)
        batch["hits"].extend(judge_hits(text, src, batch))
        map_candidates = SOURCE_MAP.findall(text)[:2]
        if not map_candidates:
            map_candidates = [src.split("?")[0] + ".map"]
        for match in map_candidates:
            map_url = urllib.parse.urljoin(src, match)
            if urllib.parse.urlparse(map_url).netloc == urllib.parse.urlparse(url).netloc:
                time.sleep(pause)
                mres = fetch(map_url)
                mrow = {k: v for k, v in mres.items() if k != "body"}
                if "error" not in mres and mres.get("status") == 200:
                    mtext = mres["body"].decode("utf-8", "replace")
                    mrow["is_source_map"] = (mtext.lstrip()[:1] == "{" and '"mappings"' in mtext)
                    if mrow["is_source_map"]:
                        mrow["has_sources_content"] = '"sourcesContent"' in mtext
                        batch["hits"].extend(judge_hits(mtext, map_url, batch))
                    else:
                        # A 200 with an HTML body is a fallback page, not a map. Recording it as a
                        # map would be the same defect as calling a catch-all a real path.
                        mrow["not_a_map"] = "the body is not JSON with a mappings field"
                        mrow["content_type"] = mres.get("headers", {}).get("content-type")
                batch["maps"].append(mrow)
        refs = batch["references"]
        refs.setdefault("absolute_urls", set()).update(URL_IN_JS.findall(text)[:200])
        refs.setdefault("api_paths", set()).update(PATH_IN_JS.findall(text)[:200])
        refs.setdefault("storage_hosts", set()).update(STORAGE.findall(text)[:50])
        refs.setdefault("firebase_projects", set()).update(FIREBASE.findall(text)[:20])
        refs.setdefault("sentry", set()).update(SENTRY.findall(text)[:10])

    for key in list(batch["references"]):
        values = batch["references"][key]
        batch["references"][key] = sorted(values)[:60]

    if wellknown:
        base_url = urllib.parse.urljoin(url, "/")
        rows = []
        for path in [CONTROL] + WELL_KNOWN:
            time.sleep(pause)
            res = fetch(base_url.rstrip("/") + path)
            rows.append({"path": path, "status": res.get("status"),
                         "bytes": res.get("bytes"), "error": res.get("error")})
            if res.get("status") == 429:
                rows[-1]["stopped"] = "rate limited: stopping this host"
                break
        batch["wellknown"] = rows
    batch["verdict"] = "scanned"
    return batch


def probe_paths(base_url, paths, pause):
    """Ask a host what its own bundles say exists: one request per path, control first.

    A status is a status. 200 with a JSON body is an endpoint that answered; 403 and 429 are the
    host refusing and are never turned into a conclusion. The control path proves the host does not
    answer everything with 200, because a catch-all would make every row below meaningless.
    """
    rows = []
    control = fetch(base_url.rstrip("/") + CONTROL)
    rows.append({"path": CONTROL, "role": "control", "status": control.get("status"),
                 "bytes": control.get("bytes"), "sha256": control.get("sha256"),
                 "content_type": (control.get("headers") or {}).get("content-type")})
    control_is_catch_all = control.get("status") == 200
    for path in paths:
        time.sleep(pause)
        res = fetch(base_url.rstrip("/") + path)
        row = {"path": path, "status": res.get("status"), "bytes": res.get("bytes"),
               "sha256": res.get("sha256"), "error": res.get("error"),
               "content_type": (res.get("headers") or {}).get("content-type")}
        body = res.get("body") or b""
        if res.get("status") == 200 and body[:1] in (b"{", b"["):
            try:
                parsed = json.loads(body.decode("utf-8", "replace"))
                if isinstance(parsed, dict):
                    row["json_keys"] = sorted(parsed)[:12]
                elif isinstance(parsed, list):
                    row["json_list_len"] = len(parsed)
                    if parsed and isinstance(parsed[0], dict):
                        row["json_item_keys"] = sorted(parsed[0])[:12]
            except Exception:
                row["json_error"] = "body starts with a brace but does not parse"
        if control_is_catch_all and res.get("status") == 200 and res.get("sha256") == control.get("sha256"):
            row["void"] = "identical to the control: the host answers any path"
        rows.append(row)
        if res.get("status") == 429:
            rows[-1]["stopped"] = "rate limited: stopping this host"
            break
    return {"base": base_url, "control_is_catch_all": control_is_catch_all, "rows": rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", action="append", required=True)
    ap.add_argument("--program", required=True)
    ap.add_argument("--max-scripts", type=int, default=12)
    ap.add_argument("--pause", type=float, default=1.5)
    ap.add_argument("--wellknown", action="store_true")
    ap.add_argument("--paths", action="append", default=[],
                    help="paths to probe on the host, usually taken from the bundles' own references")
    ap.add_argument("--out", default=None)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    batches = [scan_url(u, args.max_scripts, args.pause, args.wellknown) for u in args.url]
    probes = [probe_paths(u, args.paths, args.pause) for u in args.url] if args.paths else []
    doc = {"generator": "scripts/serve_scan.py", "program": args.program,
           "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "batches": batches}
    if probes:
        doc["probes"] = probes
        for probe in probes:
            print("probe %s control=%s catch_all=%s" % (
                probe["base"], probe["rows"][0]["status"], probe["control_is_catch_all"]))
            for row in probe["rows"][1:]:
                print("   %-45s %-4s %-7s %s %s" % (row["path"][:45], row["status"], row["bytes"],
                                                   (row.get("content_type") or "")[:24],
                                                   row.get("json_keys") or row.get("json_item_keys") or ""))
    for b in batches:
        print("%-34s status=%-4s scripts=%d/%d maps=%d hits=%d refused=%s canary=%s" % (
            b["url"][:34], (b.get("page") or {}).get("status"), len(b.get("scripts") or []),
            b.get("scripts_requested", 0),
            sum(1 for m in (b.get("maps") or []) if m.get("is_source_map")), len(b["hits"]),
            b.get("refused_by_class") or {}, b["canary_found"]))
        for h in b["hits"][:10]:
            print("   HIT %-50s %-22s %s" % ((h.get("path") or "")[:50], h.get("shape"), h.get("reason", "")[:40]))
        refs = b.get("references") or {}
        if refs:
            print("   refs: urls=%d paths=%d storage=%d firebase=%d sentry=%d" % (
                len(refs.get("absolute_urls") or []), len(refs.get("api_paths") or []),
                len(refs.get("storage_hosts") or []), len(refs.get("firebase_projects") or []),
                len(refs.get("sentry") or [])))
    if args.write and args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, indent=1, default=list)
            handle.write("\n")
        print("wrote", args.out)


if __name__ == "__main__":
    main()

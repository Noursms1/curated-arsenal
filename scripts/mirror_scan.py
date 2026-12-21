#!/usr/bin/env python3
"""Send the same request to every in-scope mirror of a program and record what came back.

    python3 scripts/mirror_scan.py --handle snapchat --limit 4 --write

Mirrors come from the program's structured scope as the HackerOne API returns it - never from DNS
discovery, certificate transparency or a guess about what a company usually runs. If the asset list
does not name it, it is not scanned. A mirror that is not in scope is not a mirror.

The result is written after each request, so a run that is killed still leaves evidence.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VAULT = "/home/sandbox/.vault/hackerone-api-token-replaces-the-rejected-one-7f86d8"


def _auth():
    user = open(os.path.join(VAULT, "username")).read().strip()
    pw = open(os.path.join(VAULT, "password")).read().strip()
    return "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()


def scopes(handle, auth, timeout=20):
    out, page = [], 1
    while page <= 3:
        url = ("https://api.hackerone.com/v1/hackers/programs/%s/structured_scopes"
               "?page%%5Bsize%%5D=100&page%%5Bnumber%%5D=%d" % (handle, page))
        req = urllib.request.Request(url, headers={"Accept": "application/json",
                                                   "Authorization": auth})
        d = json.load(urllib.request.urlopen(req, timeout=timeout))
        out += [r["attributes"] for r in (d.get("data") or [])]
        if not (d.get("links") or {}).get("next"):
            break
        page += 1
    return out


def mirrors(handle, auth, limit):
    """In-scope URL assets, in the order the program lists them."""
    urls = []
    for a in scopes(handle, auth):
        ident, typ = a.get("asset_identifier"), (a.get("asset_type") or "")
        # In scope for submission, or not named either way. An asset the program marks out of
        # scope is not a mirror: testing it is testing a different target.
        if a.get("eligible_for_submission") is False:
            continue
        if typ.upper() != "URL" or not ident:
            continue
        if "*" in ident:
            continue  # a wildcard names a family, not a host; expanding it is enumeration
        if not ident.startswith("http"):
            ident = "https://" + ident
        if ident not in urls:
            urls.append(ident)
    return urls[:limit], len(urls)


HEADERS_OF_INTEREST = ("strict-transport-security", "content-security-policy",
                       "x-frame-options", "access-control-allow-origin", "x-content-type-options")


def probe(url, timeout=20, path="/"):
    """One request. An HTTP error status is a status, not a failure: a 403 is an answer."""
    req = urllib.request.Request(url.rstrip("/") + path,
                                 headers={"User-Agent": "arsenal-mirror-scan/1"})
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        body = r.read()
        status, headers = r.status, r.headers
    except urllib.error.HTTPError as exc:
        body = exc.read() or b""
        status, headers = exc.code, exc.headers
    return {"url": url.rstrip("/") + path, "status": status, "bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest()[:16],
            "server": headers.get("server"), "content_type": headers.get("content-type"),
            "headers": {h: headers.get(h) for h in HEADERS_OF_INTEREST}}


def registrable(host):
    """The last two labels. A grouping rule from the asset list, not a judgement about the app."""
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def families(urls):
    """Group assets by registrable domain: surfaces that share a domain, before any request."""
    from urllib.parse import urlsplit
    out = {}
    for u in urls:
        host = urlsplit(u).netloc
        out.setdefault(registrable(host), []).append(u)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--handle", required=True)
    ap.add_argument("--limit", type=int, default=4)
    ap.add_argument("--family", default=None,
                    help="only probe assets in this registrable domain, and say how many that is")
    ap.add_argument("--path", default="/")
    ap.add_argument("--pause", type=float, default=0.5)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    auth = _auth()
    all_urls, total = mirrors(args.handle, auth, 10_000)
    fams = families(all_urls)
    if args.family:
        pool = fams.get(args.family, [])
        picks = pool[:args.limit]
        print("family %s: %d surfaces in scope, probing %d" % (args.family, len(pool), len(picks)))
    else:
        picks = all_urls[:args.limit]
        print("families: " + ", ".join("%s(%d)" % (k, len(v)) for k, v in sorted(fams.items())))
    path = os.path.join(ROOT, "cases", "%s-mirrors.json" % args.handle)
    state = {"handle": args.handle, "in_scope_urls": total, "tested": len(picks),
             "family": args.family, "families": {k: len(v) for k, v in fams.items()}, "rows": []}
    for url in picks:
        try:
            state["rows"].append(probe(url, path=args.path))
        except Exception as exc:  # a mirror that refuses is a row, not a silence
            state["rows"].append({"url": url, "error": "%s: %s" % (type(exc).__name__, exc)[:120]})
        if args.write:
            with open(path, "w") as fh:
                json.dump(state, fh, indent=1)
        time.sleep(args.pause)
    ok = [r for r in state["rows"] if "status" in r]
    state["distinct_bodies"] = len({r["sha256"] for r in ok})
    state["divergent_in_family"] = state["distinct_bodies"] > 1 if args.family else None
    if args.write:
        with open(path, "w") as fh:
            json.dump(state, fh, indent=1)
    print(json.dumps({k: v for k, v in state.items() if k != "rows"}, indent=1))
    for r in state["rows"]:
        if "error" in r:
            print("  ERR %-55s %s" % (r["url"][:55], r["error"][:60]))
        else:
            print("  %3d %7d %s %-14s %s" % (r["status"], r["bytes"], r["sha256"],
                                             r["server"] or "-", r["url"][:55]))
            print("        hsts=%s csp=%s xfo=%s acao=%s" % (
                bool(r["headers"].get("strict-transport-security")),
                bool(r["headers"].get("content-security-policy")),
                bool(r["headers"].get("x-frame-options")),
                r["headers"].get("access-control-allow-origin")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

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


def probe(url, timeout=20, path="/", method="GET"):
    """One request. An HTTP error status is a status, not a failure: a 403 is an answer."""
    req = urllib.request.Request(url.rstrip("/") + path, method=method,
                                 headers={"User-Agent": "arsenal-mirror-scan/1"})
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        body = r.read()
        status, headers = r.status, r.headers
    except urllib.error.HTTPError as exc:
        body = exc.read() or b""
        status, headers = exc.code, exc.headers
    return {"url": url.rstrip("/") + path, "method": method, "status": status, "bytes": len(body),
            "body_head": body[:400].decode("utf-8", "replace"),
            "sha256": hashlib.sha256(body).hexdigest()[:16],
            "server": headers.get("server"), "content_type": headers.get("content-type"),
            "headers": {h: headers.get(h) for h in HEADERS_OF_INTEREST}}


# Suffixes where the registrable domain is three labels, not two. A short list, because the
# alternative - grouping foo.co.uk and bar.co.uk as one family - is a wrong answer that looks like
# a right one. A host under a suffix not listed here is grouped on two labels, and that is stated.
TWO_LABEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
                      "co.nz", "co.jp", "co.kr", "co.in", "co.za", "com.br", "com.tr", "com.cn"}


def registrable(host):
    """The registrable domain: three labels under a known two-label suffix, else two."""
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LABEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def families(urls):
    """Group assets by registrable domain: surfaces that share a domain, before any request."""
    from urllib.parse import urlsplit
    out = {}
    for u in urls:
        host = urlsplit(u).netloc
        out.setdefault(registrable(host), []).append(u)
    return out


def catch_alls(rows):
    """A surface is a catch-all when its control row - a path that cannot exist - answers 200.

    Derived from the rows, never kept as a list: a list goes stale the moment a surface changes, and
    an earlier version of this file treated geofilters as a catch-all when its /robots.txt is a
    45-byte text/plain file.
    """
    return sorted({r["url"].split("//")[1].split("/")[0]
                   for r in rows if r.get("control") and r.get("status") == 200})


def shell_rows(rows):
    """Rows that are the catch-all shell rather than a file.

    A surface can serve real files for real paths and still answer a missing path with its
    application shell - geofilters does exactly that: a 45-byte text/plain robots.txt, and a 396KB
    shell for anything else. So the test is per response, not per host.
    """
    control = {}
    for row in rows:
        if row.get("control") and "status" in row:
            control[row["url"].split("//")[1].split("/")[0]] = row
    shell = set()
    for row in rows:
        if row.get("control") or "status" not in row:
            continue
        host = row["url"].split("//")[1].split("/")[0]
        c = control.get(host)
        # Only a control that answered 200 identifies a shell. An empty or 404 control matches
        # every other 404 on that host, and calling those "shells" is how the count went wrong.
        if not c or c.get("status") != 200:
            continue
        if row.get("sha256") == c.get("sha256"):
            shell.add(row["url"])
        elif ((c.get("content_type") or "").startswith("text/html")
              and (row.get("content_type") or "").startswith("text/html")
              and c.get("bytes", 0) > 5000
              and abs(row.get("bytes", 0) - c["bytes"]) <= 0.06 * c["bytes"]):
            # Same type, same shape, large: a shell with a per-request nonce rather than a file.
            shell.add(row["url"])
    return shell


def _save(path, state):
    """One row per URL: a run adds rows and never duplicates or drops one."""
    seen = {}
    for row in state.get("rows", []):
        seen[(row["url"], row.get("method", "GET"))] = row
    state["rows"] = list(seen.values())
    with open(path, "w") as fh:
        json.dump(state, fh, indent=1)


def plan(fams, all_urls, args):
    """What to probe. A family that is not in the list probes nothing - it never falls back."""
    if args.family:
        pool = list(fams.get(args.family, []))
        if args.only:
            wanted = [w.strip() for w in args.only.split(",") if w.strip()]
            pool = [u for u in pool
                    if u.split("//")[-1].split(".")[0] in wanted or
                    any(u.split("//")[-1].startswith(w + ".") for w in wanted)]
        return pool[:args.limit]
    return all_urls[:args.limit]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--handle", required=True)
    ap.add_argument("--limit", type=int, default=4)
    ap.add_argument("--family", default=None,
                    help="only probe assets in this registrable domain, and say how many that is")
    ap.add_argument("--methods", default=None,
                    help="comma-separated HTTP methods for each path, e.g. GET,OPTIONS,HEAD")
    ap.add_argument("--path", default="/",
                    help="one path, or several separated by commas: the same request on every surface")
    ap.add_argument("--http", action="store_true",
                    help="also probe the plain-HTTP scheme: a missing HSTS header means nothing "
                         "without knowing whether the host upgrades")
    ap.add_argument("--control", default=None,
                    help="a path that cannot exist; if it answers like a real one, the surface has a "
                         "catch-all and a 200 there means nothing")
    ap.add_argument("--only", default=None,
                    help="comma-separated hosts to restrict the run to, e.g. www,next,m")
    ap.add_argument("--pause", type=float, default=0.5)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    auth = _auth()
    all_urls, total = mirrors(args.handle, auth, 10_000)
    fams = families(all_urls)
    picks = plan(fams, all_urls, args)
    if args.family:
        print("family %s: %d surfaces in scope, probing %d"
              % (args.family, len(fams.get(args.family, [])), len(picks)))
    else:
        print("families: " + ", ".join("%s(%d)" % (k, len(v)) for k, v in sorted(fams.items())))
    path = os.path.join(ROOT, "cases", "%s-mirrors.json" % args.handle)
    state = {"handle": args.handle, "in_scope_urls": total, "tested": len(picks),
             "family": args.family, "families": {k: len(v) for k, v in fams.items()}, "rows": []}
    # Keep what earlier runs measured: a later run of one path must not erase another path's rows.
    if os.path.exists(path):
        try:
            old = json.load(open(path))
            kept = {r["url"]: r for r in old.get("rows", [])
                    if "headers" in r or "error" in r}
            state["rows"] = list(kept.values())
        except ValueError:
            pass
    paths = [x.strip() for x in args.path.split(",") if x.strip()]
    if args.control:
        state["control_path"] = args.control
    methods = [m.strip().upper() for m in (args.methods or "GET").split(",") if m.strip()]
    for url in picks:
        for one_path in paths:
          for one_method in methods:
            try:
                state["rows"].append(probe(url, path=one_path, method=one_method))
            except Exception as exc:  # a mirror that refuses is a row, not a silence
                state["rows"].append({"url": url + one_path, "method": one_method,
                                      "error": "%s: %s" % (type(exc).__name__, exc)[:120]})
            if args.write:
                _save(path, state)
            time.sleep(args.pause)
    if args.http:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(_NoRedirect)
        for url in picks:
            plain = "http://" + url.split("//", 1)[1].split("/")[0] + paths[0]
            try:
                r = opener.open(urllib.request.Request(
                    plain, headers={"User-Agent": "arsenal-mirror-scan/1"}), timeout=15)
                body = r.read()
                state["rows"].append({"url": plain, "scheme": "http", "status": r.status,
                                      "bytes": len(body),
                                      "sha256": hashlib.sha256(body).hexdigest()[:16],
                                      "location": r.headers.get("location"),
                                      "headers": {h: r.headers.get(h)
                                                  for h in HEADERS_OF_INTEREST}})
            except urllib.error.HTTPError as exc:
                body = exc.read() or b""
                state["rows"].append({"url": plain, "scheme": "http", "status": exc.code,
                                      "bytes": len(body),
                                      "sha256": hashlib.sha256(body).hexdigest()[:16],
                                      "location": exc.headers.get("location"),
                                      "headers": {h: exc.headers.get(h)
                                                  for h in HEADERS_OF_INTEREST}})
            except Exception as exc:
                state["rows"].append({"url": plain, "scheme": "http",
                                      "error": "%s: %s" % (type(exc).__name__, exc)[:120]})
            time.sleep(args.pause)
    if args.control:
        # The control runs last: it is the thing that decides whether any 200 above meant anything.
        for url in picks:
            try:
                state["rows"].append(dict(probe(url, path=args.control), control=True))
            except Exception as exc:
                state["rows"].append({"url": url + args.control, "control": True,
                                      "error": "%s: %s" % (type(exc).__name__, exc)[:120]})
            time.sleep(args.pause)
        state["catch_all"] = catch_alls(state["rows"])
    ok = [r for r in state["rows"] if "status" in r and not r.get("control")]
    # A catch-all serves a per-request shell, so its hashes measure the nonce, not a difference.
    shell = shell_rows(state["rows"])
    for r in state["rows"]:
        if "status" in r:
            r["shell"] = r["url"] in shell
    stable = [r for r in ok if r["url"] not in shell]
    state["distinct_bodies"] = len({r["sha256"] for r in stable})
    state["distinct_bodies_note"] = ("computed over responses that are not the catch-all shell; "
                                     "%d shell row(s) excluded" % (len(ok) - len(stable)))
    state["divergent_in_family"] = state["distinct_bodies"] > 1 if args.family else None
    if args.write:
        _save(path, state)
    print(json.dumps({k: v for k, v in state.items() if k != "rows"}, indent=1))
    for r in state["rows"]:
        if "error" in r:
            print("  ERR %-55s %s" % (r["url"][:55], r["error"][:60]))
        else:
            print("  %3d %7d %s %-14s %s" % (r["status"], r["bytes"], r["sha256"],
                                             r.get("server") or "-", r["url"][:55]))
            print("        hsts=%s csp=%s xfo=%s acao=%s" % (
                bool(r["headers"].get("strict-transport-security")),
                bool(r["headers"].get("content-security-policy")),
                bool(r["headers"].get("x-frame-options")),
                r["headers"].get("access-control-allow-origin")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
